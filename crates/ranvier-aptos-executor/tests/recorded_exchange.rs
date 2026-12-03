//! Offline differential over two recorded executions, not an executor or a guest input format.
use anyhow::{ensure, Context, Result};
use aptos_aggregator::{
    bounded_math::{BoundedMath, SignedU128},
    types::DelayedFieldValue,
};
use aptos_crypto::HashValue;
use aptos_types::{
    account_config::{primary_apt_store, ConcurrentSupplyResource, ObjectGroupResource},
    state_store::state_key::StateKey,
    transaction::{
        ExecutionStatus, SignedTransaction, TransactionOutput, TransactionPayload,
        TransactionStatus,
    },
};
use move_binary_format::errors::PartialVMResult;
use move_core_types::{
    account_address::AccountAddress,
    move_resource::MoveStructType,
    transaction_argument::TransactionArgument,
    value::{IdentifierMappingKind, MoveStructLayout, MoveTypeLayout as L},
};
use move_vm_types::{
    delayed_values::delayed_field_id::{DelayedFieldID, ExtractWidth, TryFromMoveValue},
    value_serde::{ValueSerDeContext as Serde, ValueToIdentifierMapping},
    value_traversal::find_identifiers_in_value,
    values::Value,
};
use ranvier_aptos_executor::{
    apply_outputs, state_commitment,
    wire::{batch_digest, decode_snapshot, encode_batch},
    StateSnapshot,
};
use std::cell::Cell;

const PARENT: &str = "cdd3d5ced976e70e6a69d8a0a6523ea3f4e012f0bc306da954fb89868356288a";
const ROOT: &str = "9d6fb9d5d2330d239b743da5cd0fa5e11fe8e055c9a931880048e3cdd554be73";
const OUTPUT: &str = "9b014a34149755c6c27c4a42ef42242b587f010c88114e61fec08bb5a0add61b";
macro_rules! vector {
    ($file:literal) => {
        include_bytes!(concat!(
            "../../../docs/evidence/native-delayed-field-exchange/",
            $file
        ))
    };
}

// A single binding for the one traced member. No transaction calls this mapping.
struct RecordedBinding {
    index: u32,
    base: Cell<Option<u128>>,
    resolved: Cell<Option<u128>>,
}
impl ValueToIdentifierMapping for RecordedBinding {
    fn value_to_identifier(
        &self,
        kind: &IdentifierMappingKind,
        layout: &L,
        value: Value,
    ) -> PartialVMResult<DelayedFieldID> {
        let (v, width) = DelayedFieldValue::try_from_move_value(layout, value, kind)?;
        let DelayedFieldValue::Aggregator(n) = v else {
            panic!("not an aggregator")
        };
        assert_eq!(self.base.replace(Some(n)), None);
        Ok(DelayedFieldID::new_with_width(self.index, width))
    }
    fn identifier_to_value(&self, layout: &L, id: DelayedFieldID) -> PartialVMResult<Value> {
        assert_eq!(id, DelayedFieldID::new_with_width(self.index, 16));
        DelayedFieldValue::Aggregator(
            self.resolved
                .take()
                .expect("one resolve after bounded updates"),
        )
        .try_into_move_value(layout, id.extract_width())
    }
}

fn expected_trace(index: u32, raw: &[u8]) -> Result<String> {
    let oracle = vector!("oracle-output.bcs");
    ensure!(
        oracle.len() == 2898 && raw == oracle,
        "complete native output differs"
    );
    let snap = decode_snapshot(vector!("after-a.bcs"))?;
    ensure!(snap.root == PARENT);
    let mut state: StateSnapshot = snap
        .entries
        .into_iter()
        .map(|(k, v)| Ok((bcs::from_bytes(&k)?, bcs::from_bytes(&v)?)))
        .collect::<Result<_>>()?;
    let tx: SignedTransaction = bcs::from_bytes(include_bytes!(
        "../../../proofs/signed-account-precheck/fixtures/agent_pay.signed.bcs"
    ))?;
    tx.verify_signature()?;
    let batch = encode_batch(
        snap.version,
        HashValue::from_hex(PARENT)?,
        snap.chain_id,
        std::slice::from_ref(&tx),
    )?;
    let TransactionPayload::Script(script) = tx.payload() else {
        anyhow::bail!("expected script")
    };
    let [_, _, _, TransactionArgument::Address(recipient), TransactionArgument::U64(amount), _] =
        script.args()
    else {
        anyhow::bail!("expected payment args")
    };
    let outputs: Vec<TransactionOutput> = bcs::from_bytes(raw)?;
    ensure!(
        outputs.len() == 1
            && bcs::to_bytes(&outputs)? == raw
            && outputs[0].status() == &TransactionStatus::Keep(ExecutionStatus::Success)
    );
    let fee = u128::from(tx.gas_unit_price()) * u128::from(outputs[0].gas_used());
    let group_key = |addr| StateKey::resource_group(&addr, &ObjectGroupResource::struct_tag());
    let key = group_key(AccountAddress::TEN);
    let member = ConcurrentSupplyResource::struct_tag();
    let mut group: ObjectGroupResource = bcs::from_bytes(state[&key].bytes())?;
    let stored = group
        .group
        .get_mut(&member)
        .context("missing ConcurrentSupply")?;
    let (_, max): (u128, u128) = bcs::from_bytes(stored)?;
    let structure = |fields| L::Struct(MoveStructLayout::new(fields));
    let layout = structure(vec![structure(vec![
        L::Native(IdentifierMappingKind::Aggregator, Box::new(L::U128)),
        L::U128,
    ])]);
    let binding = RecordedBinding {
        index,
        base: Cell::new(None),
        resolved: Cell::new(None),
    };
    let ctx = || Serde::new(None);
    let lifted = ctx()
        .with_delayed_fields_replacement(&binding)
        .deserialize(stored, &layout)
        .context("lift")?;
    let before = ctx()
        .with_delayed_fields_serde()
        .serialize(&lifted, &layout)?
        .context("serialize ID")?;
    let base = binding.base.get().context("missing lift")?;
    let id = DelayedFieldID::new_with_width(index, 16);
    let mut lines = vec![
        format!("DELAY_TRACE START sequential=true counter={index}"),
        format!(
            "DELAY_TRACE LIFT txn=0 id={id:?} kind=Aggregator width=16 base=Aggregator({base})"
        ),
    ];
    let math = BoundedMath::new(max);
    let mut prior = SignedU128::Positive(0);
    for delta in [
        SignedU128::Positive((*amount).into()),
        SignedU128::Negative(fee),
    ] {
        let current = math.unsigned_add_delta(base, &prior).unwrap();
        lines.push(format!("DELAY_TRACE BOUNDED txn=0 id={id:?} base={base} prior_delta={prior:?} before={current} delta={delta:?} max={max}"));
        let next = math.unsigned_add_delta(current, &delta).unwrap();
        prior = math.signed_add(&prior, &delta).unwrap();
        assert_eq!(math.unsigned_add_delta(base, &prior).unwrap(), next);
    }
    let resolved = math.unsigned_add_delta(base, &prior).unwrap();
    binding.resolved.set(Some(resolved));
    let delayed = ctx()
        .with_delayed_fields_serde()
        .deserialize(&before, &layout)
        .context("deserialize ID")?;
    let mut identifiers = std::collections::HashSet::new();
    find_identifiers_in_value(&delayed, &mut identifiers)?;
    ensure!(identifiers.len() == 1 && identifiers.contains(&id.as_u64()));
    let after = ctx()
        .with_delayed_fields_replacement(&binding)
        .serialize(&delayed, &layout)?
        .context("resolve")?;
    ensure!(binding.resolved.get().is_none());
    *stored = after.clone();
    let parent = state.clone();
    apply_outputs(&mut state, &outputs);
    ensure!(state[&key].bytes().as_ref() == bcs::to_bytes(&group)?);
    for addr in [
        primary_apt_store(*recipient),
        primary_apt_store(tx.sender()),
        AccountAddress::TEN,
    ] {
        let k = group_key(addr);
        let exchange = k == key;
        let md = parent.get(&k).context("missing parent group")?.metadata();
        ensure!(state[&k].metadata() == md);
        lines.push(format!("DELAY_TRACE GROUP_METADATA key={k:?} read_needs_exchange={exchange} size={} metadata={:?}",state[&k].bytes().len(),Some(md)));
    }
    lines.push(format!(
        "DELAY_TRACE RESOLVE txn=0 id={id:?} value=Aggregator({resolved})"
    ));
    lines.push(format!(
        "DELAY_TRACE GROUP_EXCHANGE key={key:?} member={member:?} before={:02x?} after={:02x?}",
        Some(before),
        Some(after)
    ));
    let root = format!("{:x}", state_commitment(&state)?);
    let out = batch_digest(raw);
    ensure!(root == ROOT && out == OUTPUT);
    lines.push(format!(
        "FINAL bytes={} parent={} root={root} batch_sha3={} output_sha3={out}",
        raw.len(),
        snap.root,
        batch_digest(&batch)
    ));
    Ok(lines.join("\n") + "\n")
}

fn check(index: u32, trace: &[u8], raw: &[u8]) -> Result<()> {
    let expected = expected_trace(index, raw)?;
    ensure!(
        trace == expected.as_bytes(),
        "recorded trace differs for namespace {index}"
    );
    Ok(())
}

#[test]
fn both_recorded_namespaces_match_the_uninstrumented_oracle() -> Result<()> {
    for (index, trace, output) in [
        (
            372000000,
            vector!("run-1.txt").as_slice(),
            vector!("run-1-output.bcs"),
        ),
        (
            561000000,
            vector!("run-2.txt").as_slice(),
            vector!("run-2-output.bcs"),
        ),
    ] {
        check(index, trace, output)?;
    }
    Ok(())
}

#[test]
fn incomplete_or_changed_evidence_is_rejected() -> Result<()> {
    let index = 372000000;
    let output = vector!("run-1-output.bcs");
    let original = std::str::from_utf8(vector!("run-1.txt"))?;
    for (from, to) in [
        ("unique_index: 372000000", "unique_index: 561000000"),
        ("width: 16", "width: 8"),
        ("delta=Negative(43400)", "delta=Positive(43400)"),
        ("before=Some([10", "before=Some([11"),
        ("after=Some([92", "after=Some([93"),
        (
            "size=655 metadata=Some(StateValueMetadata { inner: None })",
            "size=655 metadata=None",
        ),
    ] {
        let changed = original.replacen(from, to, 1);
        ensure!(changed != original && check(index, changed.as_bytes(), output).is_err());
    }
    ensure!(check(
        index,
        original
            .lines()
            .skip(1)
            .collect::<Vec<_>>()
            .join("\n")
            .as_bytes(),
        output
    )
    .is_err());
    let mut corrupted = *output;
    corrupted[0] ^= 1;
    ensure!(check(index, original.as_bytes(), &corrupted).is_err());
    Ok(())
}
