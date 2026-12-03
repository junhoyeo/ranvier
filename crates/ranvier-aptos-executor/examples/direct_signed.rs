//! Host-only qualification of a scheduler-free, single signed Aptos transaction.
//! The block executor is an independent comparison, never the implementation of the direct path.
use anyhow::{ensure, Context, Result};
use aptos_types::{
    state_store::{
        state_key::StateKey, state_slot::StateSlot, state_storage_usage::StateStorageUsage,
        StateViewResult, TStateView,
    },
    transaction::{
        signature_verified_transaction::SignatureVerifiedTransaction, AuxiliaryInfo,
        PersistedAuxiliaryInfo, SignedTransaction, Transaction,
    },
};
use aptos_vm::{data_cache::AsMoveResolver, AptosVM};
use aptos_vm_environment::environment::AptosEnvironment;
use aptos_vm_logging::log_schema::AdapterLogSchema;
use aptos_vm_types::module_and_script_storage::AsAptosCodeStorage;
use ranvier_aptos_executor::{
    apply_outputs, state_commitment, wire, AptosExecutor, ExecutionSettings, StateSnapshot,
};
use ranvier_core::Mode;
use std::{env, fs};

// Match RVAPAR01's full cold view; never replace missing data in a partial snapshot with absence.
struct Parent {
    version: u64,
    rows: StateSnapshot,
}
impl TStateView for Parent {
    type Key = StateKey;
    fn next_version(&self) -> u64 {
        self.version + 1
    }
    fn get_usage(&self) -> StateViewResult<StateStorageUsage> {
        Ok(StateStorageUsage::Untracked)
    }
    fn get_state_slot(&self, key: &StateKey) -> StateViewResult<StateSlot> {
        Ok(StateSlot::from_db_get(
            self.rows
                .get(key)
                .cloned()
                .map(|value| (self.version, value)),
        ))
    }
}
fn main() -> Result<()> {
    let [parent_file, batch_file]: [String; 2] = env::args()
        .skip(1)
        .collect::<Vec<_>>()
        .try_into()
        .ok()
        .context("usage: direct_signed PARENT.bcs BATCH.bcs")?;
    let parent = wire::decode_snapshot(&fs::read(parent_file)?)?;
    let expected_root = parent.root.clone();
    let batch_bytes = fs::read(batch_file)?;
    // Do not silently take the first transaction in a multi-transaction context.
    let (_, _, _, _, _, txns): (
        [u8; 8],
        String,
        u8,
        u64,
        aptos_crypto::HashValue,
        Vec<Vec<u8>>,
    ) = bcs::from_bytes(&batch_bytes)?;
    ensure!(
        txns.len() == 1,
        "expected a single-transaction native batch"
    );
    let tx: SignedTransaction = bcs::from_bytes(&txns[0])?;
    ensure!(
        tx.chain_id().id() == parent.chain_id
            && wire::encode_batch(
                parent.version,
                aptos_crypto::HashValue::from_hex(&expected_root)?,
                parent.chain_id,
                std::slice::from_ref(&tx)
            )? == batch_bytes,
        "incorrect batch binding or noncanonical signed bytes"
    );
    let mut view = Parent {
        version: parent.version,
        rows: parent
            .entries
            .into_iter()
            .map(|(k, v)| Ok((bcs::from_bytes(&k)?, bcs::from_bytes(&v)?)))
            .collect::<Result<_>>()?,
    };
    let environment = AptosEnvironment::new(&view);
    let vm = AptosVM::new(&environment, &view);
    let aux = AuxiliaryInfo::new(
        PersistedAuxiliaryInfo::V1 {
            transaction_index: 0,
        },
        None,
    );
    let direct = {
        let resolver = view.as_move_resolver();
        let code = view.as_aptos_code_storage(&environment);
        let verified = SignatureVerifiedTransaction::from(Transaction::UserTransaction(tx.clone()));
        let (_, output) = vm
            .execute_single_transaction(
                &verified,
                &resolver,
                &code,
                &AdapterLogSchema::new(view.id(), 0),
                &aux,
            )
            .map_err(|e| anyhow::anyhow!("direct VM failed: {e:?}"))?;
        output
            .try_materialize_into_transaction_output(&resolver)
            .map_err(|e| anyhow::anyhow!("cannot materialize: {e:?}"))?
    };
    let reference = AptosExecutor::new(ExecutionSettings {
        concurrency_level: 2,
        ..Default::default()
    })?
    .execute(&view, vec![tx], Mode::BothComparison)?;
    let direct = vec![direct];
    let got = bcs::to_bytes(&direct)?;
    let expected = bcs::to_bytes(&reference)?;
    if got != expected {
        let mut other_state = view.rows.clone();
        apply_outputs(&mut other_state, &reference);
        let ref_root = state_commitment(&other_state)?;
        other_state.clone_from(&view.rows);
        apply_outputs(&mut other_state, &direct);
        eprintln!(
            "post roots: direct {:x}, block {ref_root:x}",
            state_commitment(&other_state)?
        );
        use aptos_types::write_set::TransactionWrite;
        let a = direct[0]
            .write_set()
            .write_op_iter()
            .collect::<std::collections::BTreeMap<_, _>>();
        let b = reference[0]
            .write_set()
            .write_op_iter()
            .collect::<std::collections::BTreeMap<_, _>>();
        for key in a
            .keys()
            .chain(b.keys())
            .collect::<std::collections::BTreeSet<_>>()
        {
            if a.get(key) != b.get(key) {
                let describe = |op: &&aptos_types::write_set::WriteOp| {
                    (
                        op.write_op_kind(),
                        op.bytes().map(|v| (v.len(), wire::batch_digest(v))),
                        op.as_state_value_metadata(),
                    )
                };
                eprintln!(
                    "write {key:?}: parent metadata {:?}, direct {:?}, block {:?}",
                    view.rows.get(*key).map(|value| value.metadata()),
                    a.get(key).map(describe),
                    b.get(key).map(describe)
                );
            }
        }
        eprintln!(
            "events match = {}; direct events {}, block events {}",
            direct[0].events() == reference[0].events(),
            direct[0].events().len(),
            reference[0].events().len()
        );
        if direct[0].events() != reference[0].events() {
            eprintln!(
                "direct events {:?}\nblock events {:?}",
                direct[0].events(),
                reference[0].events()
            );
        }
    }
    ensure!(got == expected, "output mismatch: direct {} bytes {} / reference {} bytes {}; status {:?} / {:?}; gas {} / {}",
        got.len(), wire::batch_digest(&got), expected.len(), wire::batch_digest(&expected), direct[0].status(), reference[0].status(), direct[0].gas_used(), reference[0].gas_used());
    apply_outputs(&mut view.rows, &direct);
    println!(
        "{}",
        serde_json::json!({"parent_version":view.version, "parent_root":expected_root,"status":format!("{:?}",direct[0].status()),"gas_used":direct[0].gas_used(),"outputs_bytes":got.len(),"outputs_sha3":wire::batch_digest(&got),"post_root":format!("{:x}",state_commitment(&view.rows)?)})
    );
    Ok(())
}
