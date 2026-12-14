use super::*;
use aptos_types::{state_store::state_value::StateValue, write_set::TransactionWrite};
use std::collections::BTreeMap;

pub fn batch_digest(bytes: &[u8]) -> String {
    format!("{:x}", HashValue::sha3_256_of(bytes))
}

/// Native BCS-encoded StateKey and StateValue, including storage metadata.
pub struct SnapshotRows {
    pub test_tao: Option<crate::profile::TestTaoSpec>,
    pub version: u64,
    pub chain_id: u8,
    pub root: String,
    pub entries: Vec<(Vec<u8>, Vec<u8>)>,
}

pub fn decode_snapshot(bytes: &[u8]) -> Result<SnapshotRows> {
    ensure!(bytes.starts_with(&PARENT_V1), "not a native parent");
    let parent: Parent = bcs::from_bytes(bytes)?;
    ensure!(
        parent.version < u64::MAX && bcs::to_bytes(&parent)? == bytes,
        "invalid native snapshot"
    );
    let chain_id = ChainId::fetch_config(&parent)
        .context("missing chain id")?
        .id();
    ensure!(chain_id > 1, "native ledger is non-mainnet only");
    let root = format!("{:x}", state_commitment(&parent.values)?);
    let test_tao = crate::profile::classify(&parent.values)?;
    let entries = parent
        .values
        .into_iter()
        .map(|(k, v)| Ok((bcs::to_bytes(&k)?, bcs::to_bytes(&v)?)))
        .collect::<Result<_>>()?;
    Ok(SnapshotRows {
        test_tao,
        version: parent.version,
        chain_id,
        root,
        entries,
    })
}

/// Verified full native snapshot and its canonical bytes for independent peers.
/// Only the checked row decoder below can create an instance.
pub struct PinnedParent {
    parent: Parent,
    root: HashValue,
    bytes: Vec<u8>,
}

impl PinnedParent {
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
    pub fn into_bytes(self) -> Vec<u8> {
        self.bytes
    }
    pub fn execute(self, batch: &[u8], mode: Mode, workers: usize) -> Result<NativeOutput> {
        let decoded = Prepared::decode_batch(batch)?;
        let prepared = Prepared::from_verified(self.parent, self.root, decoded, batch, workers)?;
        materialize(prepared, mode)
    }
}

/// Reconstruct a complete parent, rejecting corrupted or noncanonical rows
/// instead of handing a partial snapshot to the VM.
pub fn pin_snapshot_rows(
    version: u64,
    entries: Vec<(Vec<u8>, Vec<u8>)>,
    expected_root: &str,
) -> Result<PinnedParent> {
    ensure!(version < u64::MAX, "native parent version exhausted");
    let mut values = StateSnapshot::new();
    for (key, val) in entries {
        let k: StateKey = bcs::from_bytes(&key)?;
        let v: StateValue = bcs::from_bytes(&val)?;
        ensure!(
            key == bcs::to_bytes(&k)? && val == bcs::to_bytes(&v)?,
            "noncanonical native state row"
        );
        ensure!(values.insert(k, v).is_none(), "duplicate state key");
    }
    let root = state_commitment(&values)?;
    ensure!(
        format!("{root:x}") == expected_root,
        "stored state root mismatch"
    );
    let parent = Parent {
        tag: PARENT_V1,
        version,
        values,
    };
    let bytes = bcs::to_bytes(&parent)?;
    Ok(PinnedParent {
        parent,
        root,
        bytes,
    })
}

pub struct NativeOutput {
    pub test_tao: Option<crate::profile::TestTaoSpec>,
    pub parent_version: u64,
    pub parent_root: String,
    pub chain_id: u8,
    pub outputs_bcs: Vec<u8>,
    pub outputs_digest: String,
    pub batch_digest: String,
    pub final_root: String,
    pub kept: u64,
    pub execution_us: u64,
    /// Final value per changed key. None deletes the native value.
    pub changes: BTreeMap<Vec<u8>, Option<Vec<u8>>>,
}

/// Durable-ledger mode accepts only complete user transaction batches in one
/// epoch. Do not silently consume Retry or cross an epoch without block metadata.
pub fn execute_native(
    parent: &[u8],
    batch: &[u8],
    mode: Mode,
    workers: usize,
) -> Result<NativeOutput> {
    materialize(Prepared::load(parent, batch, workers)?, mode)
}

/// Parent fields from the signed work and the peer's configured chain, not from the batch.
#[cfg(not(target_os = "zkvm"))]
pub struct ExpectedParent<'a> {
    pub version: u64,
    pub state_root: &'a str,
    pub chain_id: u8,
}

#[cfg(not(target_os = "zkvm"))]
impl ExpectedParent<'_> {
    pub(super) fn check(&self, version: u64, root: &HashValue, chain_id: u8) -> Result<()> {
        ensure!(
            version == self.version
                && format!("{root:x}") == self.state_root
                && chain_id == self.chain_id,
            "VM input did not match signed parent"
        );
        Ok(())
    }
}

/// Execute on an ordinary native profile only after binding the prepared input to the expected head.
#[cfg(not(target_os = "zkvm"))]
pub fn execute_native_for_head(
    parent: &[u8],
    batch: &[u8],
    domain: &str,
    expected: &ExpectedParent<'_>,
    mode: Mode,
    workers: usize,
) -> Result<NativeOutput> {
    let input = Prepared::load(parent, batch, workers)?;
    expected.check(input.parent.version, &input.parent_root, input.chain_id)?;
    crate::profile::validate_ledger_domain(domain, input.test_tao.as_ref())?;
    materialize(input, mode)
}

/// Execute the canonical batch through the same signed VM path and ledger
/// finalization as native execution, without consulting a host clock.
pub fn execute_serial_transition(parent: &[u8], batch: &[u8]) -> Result<SerialTransition> {
    let input = Prepared::load(parent, batch, 1)?;
    let outputs = input.execute_outputs(Mode::SequentialOnly, input.txns.clone())?;
    input.check_output_count(&outputs)?;
    finalize(input, outputs)
}

#[derive(serde::Serialize)]
pub struct StorageFeeObservation {
    pub gas_used: u64,
    pub gas_price_rao: u64,
    pub gross_charge_rao: u128,
    pub storage_fee_rao: u64,
    pub storage_refund_rao: u64,
    pub principal: crate::storage_principal::StoragePrincipal,
}

/// Offline measurement on the pinned *test* gas policy. Fees are read from a new
/// execution, not from caller-supplied receipts. Discarded transactions do not
/// represent a settled charge and are outside the scope of this report.
pub fn observe_test_storage_fees(
    parent: &[u8],
    batch: &[u8],
) -> Result<(SerialTransition, Vec<StorageFeeObservation>)> {
    let input = Prepared::load(parent, batch, 1)?;
    ensure!(input.test_tao.is_some(), "requires test TaoCoin");
    let outputs = input.execute_outputs(Mode::SequentialOnly, input.txns.clone())?;
    input.check_output_count(&outputs)?;
    let mut state = input.parent.values.clone();
    let mut observations = Vec::with_capacity(outputs.len());
    for (txn, out) in input.txns.iter().zip(&outputs) {
        ensure!(
            matches!(out.status(), TransactionStatus::Keep(_)),
            "expected kept output"
        );
        let fee = out
            .try_extract_fee_statement()?
            .context("no fee statement")?;
        ensure!(out.gas_used() == fee.gas_used(), "inconsistent gas units");
        let price = txn.gas_unit_price();
        observations.push(StorageFeeObservation {
            gas_used: out.gas_used(),
            gas_price_rao: price,
            gross_charge_rao: u128::from(out.gas_used()) * u128::from(price),
            storage_fee_rao: fee.storage_fee_used(),
            storage_refund_rao: fee.storage_fee_refund(),
            principal: crate::storage_principal::storage_principal(&state, out),
        });
        apply_outputs(&mut state, std::slice::from_ref(out));
    }
    Ok((finalize(input, outputs)?, observations))
}

/// Fixture-only proof experiment. This rejects transactions outside the exact
/// recorded payment module and Ed25519 fee-payer shape before VM execution.
/// It does not authenticate the parent against an accepted head or emit proof
/// public values, and is not a general Aptos transaction executor.
pub fn execute_serial_fixture_payment(parent: &[u8], batch: &[u8]) -> Result<SerialTransition> {
    use aptos_types::transaction::{
        authenticator::{AccountAuthenticator, TransactionAuthenticator},
        TransactionPayload,
    };
    use move_core_types::{account_address::AccountAddress, ident_str, language_storage::ModuleId};

    let input = Prepared::load(parent, batch, 1)?;
    ensure!(
        input.test_tao.is_some(),
        "fixture payment requires test TaoCoin profile"
    );
    let address: AccountAddress = "0xa11ce".parse()?;
    for (name, digest) in [
        (
            ident_str!("fixture_alpha"),
            "929748b22199ebe18284ee73947e831ab99a20fc460b70db8b29780626d88a8c",
        ),
        (
            ident_str!("payment_vault"),
            "a86fa4ce207070ba114100ec552ecfa5d0676e82dd53dc16d6d6aba2e04d20ea",
        ),
    ] {
        let value = input
            .parent
            .values
            .get(&StateKey::module(&address, name))
            .context("fixture payment module missing")?;
        ensure!(
            format!("{:x}", HashValue::sha3_256_of(value.bytes())) == digest,
            "fixture payment module hash mismatch"
        );
    }
    ensure!(!input.txns.is_empty(), "empty fixture payment batch");
    for tx in &input.txns {
        match tx.authenticator_ref() {
            TransactionAuthenticator::FeePayer {
                sender: AccountAuthenticator::Ed25519 { .. },
                secondary_signer_addresses,
                secondary_signers,
                fee_payer_signer: AccountAuthenticator::Ed25519 { .. },
                ..
            } if secondary_signer_addresses.is_empty() && secondary_signers.is_empty() => (),
            _ => anyhow::bail!("fixture payment requires Ed25519 fee payer and sender only"),
        }
        let TransactionPayload::EntryFunction(entry) = tx.payload() else {
            anyhow::bail!("fixture payment requires an entry function");
        };
        ensure!(
            entry.module() == &ModuleId::new(address, ident_str!("fixture_alpha").to_owned())
                && entry.function() == ident_str!("pay")
                && entry.ty_args().is_empty()
                && entry.args().len() == 4,
            "unsupported fixture payment entry"
        );
        let _: AccountAddress = bcs::from_bytes(&entry.args()[0])?;
        let _: u64 = bcs::from_bytes(&entry.args()[1])?;
        let _: AccountAddress = bcs::from_bytes(&entry.args()[2])?;
        let _: u64 = bcs::from_bytes(&entry.args()[3])?;
    }
    // The upstream executor still verifies every signature and enforces the
    // sender, secondary-signer, fee-payer, and prologue rules.
    let outputs = input.execute_outputs(Mode::SequentialOnly, input.txns.clone())?;
    input.check_output_count(&outputs)?;
    finalize(input, outputs)
}

/// Canonical results of a complete signed sequential execution. The caller
/// must authenticate the parent root against the accepted chain head.
pub struct SerialTransition {
    pub test_tao: Option<crate::profile::TestTaoSpec>,
    pub parent_version: u64,
    pub parent_root: String,
    pub chain_id: u8,
    pub batch_digest: String,
    pub outputs_bcs: Vec<u8>,
    pub outputs_digest: String,
    pub final_root: String,
    pub kept: u64,
    pub changes: BTreeMap<Vec<u8>, Option<Vec<u8>>>,
}

fn materialize(input: Prepared, mode: Mode) -> Result<NativeOutput> {
    let (outputs, execution_us) = input.run(mode)?;
    let output = finalize(input, outputs)?;
    Ok(NativeOutput {
        test_tao: output.test_tao,
        parent_version: output.parent_version,
        parent_root: output.parent_root,
        chain_id: output.chain_id,
        outputs_bcs: output.outputs_bcs,
        outputs_digest: output.outputs_digest,
        batch_digest: output.batch_digest,
        final_root: output.final_root,
        kept: output.kept,
        execution_us,
        changes: output.changes,
    })
}

fn finalize(input: Prepared, outputs: Vec<TransactionOutput>) -> Result<SerialTransition> {
    ensure!(!outputs.is_empty(), "empty native ledger batch");
    let mut kept = 0;
    let mut changes = BTreeMap::new();
    for out in &outputs {
        ensure!(
            !out.has_new_epoch_event(),
            "native ledger requires a fixed epoch"
        );
        match out.status() {
            TransactionStatus::Keep(_) => kept += 1,
            TransactionStatus::Discard(_) => {
                ensure!(out.write_set().is_empty(), "discard has writes");
                continue;
            }
            TransactionStatus::Retry => anyhow::bail!("native ledger batch requires retry"),
        }
        for (key, op) in out.write_set().write_op_iter() {
            changes.insert(
                bcs::to_bytes(key)?,
                op.as_state_value()
                    .as_ref()
                    .map(bcs::to_bytes)
                    .transpose()?,
            );
        }
    }
    let mut post = input.parent.values;
    apply_outputs(&mut post, &outputs);
    crate::profile::check_unchanged(&input.test_tao, &post)?;
    let final_root = format!("{:x}", state_commitment(&post)?);
    let outputs_bcs = bcs::to_bytes(&outputs)?;
    Ok(SerialTransition {
        test_tao: input.test_tao,
        parent_version: input.parent.version,
        parent_root: format!("{:x}", input.parent_root),
        chain_id: input.chain_id,
        batch_digest: format!("{:x}", input.batch_digest),
        outputs_digest: batch_digest(&outputs_bcs),
        outputs_bcs,
        final_root,
        kept,
        changes,
    })
}

#[cfg(all(test, not(target_os = "zkvm")))]
mod expected_parent_tests {
    use super::*;

    #[test]
    fn requires_version_exact_root_spelling_and_chain() {
        let root = HashValue::new([0xab; 32]);
        let canonical = format!("{root:x}");
        let expected = ExpectedParent {
            version: 7,
            state_root: &canonical,
            chain_id: 4,
        };
        assert!(expected.check(7, &root, 4).is_ok());
        assert!(expected.check(8, &root, 4).is_err());
        assert!(expected.check(7, &HashValue::zero(), 4).is_err());
        assert!(expected.check(7, &root, 5).is_err());

        let upper = canonical.to_ascii_uppercase();
        let noncanonical = ExpectedParent {
            state_root: &upper,
            ..expected
        };
        assert!(noncanonical.check(7, &root, 4).is_err());
    }
}
