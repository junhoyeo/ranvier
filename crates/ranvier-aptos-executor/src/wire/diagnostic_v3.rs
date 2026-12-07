//! Fixed local 144082c3 secondary-escrow diagnostic genesis identity.
//! This does not audit authority or admit a ledger.
use super::*;
use aptos_types::on_chain_config::{Features, GasScheduleV2};
use move_core_types::{account_address::AccountAddress, ident_str};

const PARENT_SHA3: &str = "15e5b2719e5d0f0e10baff0e864b189af0f7d59138ed2dab53a71bb23bb1801c";
const ROOT: &str = "e3e63359eb0bafe2171f1dd77408d83915c538daaca1370f2b99f6d579af6dae";
const FRAMEWORK: &str = "0cab40ce0de19bfa7d22cb909a413b9adc55b6eb925ece27a2f17bd4b7adfd93";
const FEE: &str = "b8afc7e4667acecebc530b89c7e87ea4555b5c1064c9e1386208cd620ee447f3";
const VALIDATION: &str = "3f63ddbd4cb805c6930ce1b028b92edc62725c841448ee777f5d9f50912d5fac";
const FEATURES: &str = "7f0aebd6c00f921c8e88462c0f5394e92ed7dcd849f87049fa01cf09426404f0";
const GAS: &str = "55ac7ee133effe7a0072e93301aee3be5a1adc6b0ee778b5ae8f838434219bbc";

/// Verify the one local genesis fixture, not a production anchor or a proof.
/// This function neither executes transactions nor enables the v3 VM path.
pub fn verify_genesis(parent_bytes: &[u8]) -> Result<()> {
    ensure!(
        format!("{:x}", HashValue::sha3_256_of(parent_bytes)) == PARENT_SHA3,
        "wrong diagnostic parent bytes"
    );
    let parent: Parent = bcs::from_bytes(parent_bytes).context("invalid diagnostic parent")?;
    ensure!(
        parent.tag == PARENT_V1 && parent.version == 0 && bcs::to_bytes(&parent)? == parent_bytes,
        "noncanonical diagnostic parent"
    );
    ensure!(
        format!("{:x}", state_commitment(&parent.values)?) == ROOT,
        "wrong diagnostic root"
    );
    ensure!(
        crate::profile::framework_digest(&parent.values)? == FRAMEWORK,
        "wrong diagnostic framework"
    );
    let check = |key: StateKey, expected: &str| -> Result<()> {
        let value = parent
            .values
            .get(&key)
            .context("missing diagnostic state")?;
        ensure!(
            format!("{:x}", HashValue::sha3_256_of(value.bytes())) == expected,
            "wrong diagnostic state value"
        );
        Ok(())
    };
    check(
        StateKey::module(&AccountAddress::ONE, ident_str!("transaction_fee")),
        FEE,
    )?;
    check(
        StateKey::module(&AccountAddress::ONE, ident_str!("transaction_validation")),
        VALIDATION,
    )?;
    check(StateKey::on_chain_config::<Features>()?, FEATURES)?;
    check(StateKey::on_chain_config::<GasScheduleV2>()?, GAS)?;
    Ok(())
}

/// Encode a native output for diagnostic review. This is not proof of execution.
pub fn output_bcs(output: &TransactionOutput) -> Result<Vec<u8>> {
    let encoded = bcs::to_bytes(output)?;
    let decoded: TransactionOutput = bcs::from_bytes(&encoded)?;
    // Upstream serialization skips auxiliary_data and WriteSet hotness. Do not
    // treat a digest as binding those fields when either is present.
    ensure!(
        &decoded == output,
        "output has nonserialized auxiliary data or hotness"
    );
    Ok(encoded)
}

/// Hash a canonical native output for reviewed diagnostic transcript matching.
/// This is not a proof that the output came from execution.
pub fn output_digest(output: &TransactionOutput) -> Result<String> {
    Ok(format!(
        "{:x}",
        HashValue::sha3_256_of(&output_bcs(output)?)
    ))
}

/// Read an exact state value from a canonical complete diagnostic parent.
/// This does not authenticate the parent or authorize the returned value.
pub fn snapshot_value(
    parent_bytes: &[u8],
    key: &StateKey,
) -> Result<Option<aptos_types::state_store::state_value::StateValue>> {
    let parent: Parent = bcs::from_bytes(parent_bytes).context("invalid diagnostic parent")?;
    ensure!(
        parent.tag == PARENT_V1 && bcs::to_bytes(&parent)? == parent_bytes,
        "noncanonical diagnostic parent"
    );
    Ok(parent.values.get(key).cloned())
}

/// Compute a root for a canonical complete diagnostic parent. This observation
/// does not authenticate the parent; callers must anchor it separately.
pub fn snapshot_root(parent_bytes: &[u8]) -> Result<HashValue> {
    let parent: Parent = bcs::from_bytes(parent_bytes).context("invalid diagnostic parent")?;
    ensure!(
        parent.tag == PARENT_V1 && bcs::to_bytes(&parent)? == parent_bytes,
        "noncanonical diagnostic parent"
    );
    state_commitment(&parent.values)
}

/// Observe per-key metadata principal from a canonical complete parent and
/// an output. This does not authenticate either input or authorize refunds.
pub fn observe_principal(
    parent_bytes: &[u8],
    output: &TransactionOutput,
) -> Result<crate::storage_principal::StoragePrincipal> {
    output_bcs(output)?;
    let parent: Parent = bcs::from_bytes(parent_bytes).context("invalid diagnostic parent")?;
    ensure!(
        parent.tag == PARENT_V1 && bcs::to_bytes(&parent)? == parent_bytes,
        "noncanonical diagnostic parent"
    );
    Ok(crate::storage_principal::storage_principal(
        &parent.values,
        output,
    ))
}

/// Check a complete successor against a preceding parent and native output.
///
/// This is a consistency check, not an authenticated execution, root anchor,
/// ledger admission, or proof. It does not independently execute the output.
/// A diagnostic harness must supply the actual output from its sealed VM and
/// authenticate the immediate parent and starting genesis separately.
pub fn check_successor(
    parent_bytes: &[u8],
    output: &TransactionOutput,
    successor_bytes: &[u8],
) -> Result<(HashValue, HashValue)> {
    ensure!(
        matches!(output.status(), TransactionStatus::Keep(_)),
        "non-kept output has no successor"
    );
    output_bcs(output)?;
    let parent: Parent = bcs::from_bytes(parent_bytes).context("invalid diagnostic parent")?;
    let successor: Parent =
        bcs::from_bytes(successor_bytes).context("invalid diagnostic successor")?;
    ensure!(
        parent.tag == PARENT_V1 && successor.tag == PARENT_V1,
        "wrong diagnostic parent tag"
    );
    ensure!(
        bcs::to_bytes(&parent)? == parent_bytes && bcs::to_bytes(&successor)? == successor_bytes,
        "noncanonical diagnostic state"
    );
    ensure!(
        parent.version.checked_add(1) == Some(successor.version),
        "wrong diagnostic successor version"
    );
    // apply_outputs is a materializer, not a validator: enforce operation kind
    // and deletion metadata against the immediate complete parent first.
    use aptos_types::write_set::{TransactionWrite, WriteOpKind};
    let mut seen = std::collections::BTreeSet::new();
    for (key, op) in output.write_set().write_op_iter() {
        ensure!(seen.insert(key), "duplicate diagnostic write key");
        let prior = parent.values.get(key);
        match op.write_op_kind() {
            WriteOpKind::Creation => ensure!(prior.is_none(), "creation over existing state"),
            WriteOpKind::Modification => ensure!(prior.is_some(), "modification of missing state"),
            WriteOpKind::Deletion => {
                let value = prior.context("deletion of missing state")?;
                ensure!(
                    value.metadata() == op.metadata(),
                    "deletion metadata mismatch"
                );
            }
        }
    }
    let old_root = state_commitment(&parent.values)?;
    let mut replay = parent.values;
    apply_outputs(&mut replay, std::slice::from_ref(output));
    ensure!(
        replay == successor.values,
        "successor differs from committed output"
    );
    let replay_root = state_commitment(&replay)?;
    let successor_root = state_commitment(&successor.values)?;
    ensure!(
        replay_root == successor_root,
        "diagnostic successor root mismatch"
    );
    Ok((old_root, successor_root))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore = "requires the independently built diagnostic genesis parent"]
    fn accepts_saved_genesis_and_rejects_mutated_state() -> Result<()> {
        let bytes = std::fs::read(std::env::var("RANVIER_DIAGNOSTIC_V3_PARENT")?)?;
        verify_genesis(&bytes)?;
        for key in [
            StateKey::module(&AccountAddress::ONE, ident_str!("transaction_fee")),
            StateKey::module(&AccountAddress::ONE, ident_str!("transaction_validation")),
            StateKey::on_chain_config::<Features>()?,
            StateKey::on_chain_config::<GasScheduleV2>()?,
        ] {
            let mut parent: Parent = bcs::from_bytes(&bytes)?;
            assert!(parent.values.remove(&key).is_some());
            assert!(verify_genesis(&bcs::to_bytes(&parent)?).is_err());
        }
        let mut parent: Parent = bcs::from_bytes(&bytes)?;
        parent.version = 1;
        assert!(verify_genesis(&bcs::to_bytes(&parent)?).is_err());
        Ok(())
    }

    #[test]
    fn successor_replay_rejects_mismatch_without_mutating_inputs() -> Result<()> {
        use aptos_types::write_set::{WriteOp, WriteSetMut};
        let key = StateKey::raw(b"diagnostic-slot");
        let parent = encode_parent(0, StateSnapshot::new())?;
        let writes = WriteSetMut::new(vec![(
            key.clone(),
            WriteOp::legacy_creation(vec![7].into()),
        )])
        .freeze()?;
        let output = TransactionOutput::new_success_with_write_set(writes);
        let mut state = StateSnapshot::new();
        apply_outputs(&mut state, std::slice::from_ref(&output));
        let successor = encode_parent(1, state)?;
        let roots = check_successor(&parent, &output, &successor)?;
        assert_ne!(roots.0, roots.1);
        assert!(
            check_successor(&parent, &output, &encode_parent(1, StateSnapshot::new())?).is_err()
        );
        assert!(
            check_successor(&parent, &output, &encode_parent(2, StateSnapshot::new())?).is_err()
        );
        assert_eq!(parent, encode_parent(0, StateSnapshot::new())?);
        Ok(())
    }

    #[test]
    fn successor_rejects_invalid_operations_and_deleted_metadata() -> Result<()> {
        use aptos_types::{
            state_store::state_value::{
                PersistedStateValueMetadata, StateValue, StateValueMetadata,
            },
            write_set::{WriteOp, WriteSetMut},
        };
        let key = StateKey::raw(b"slot");
        let metadata = PersistedStateValueMetadata::V1 {
            slot_deposit: 9,
            bytes_deposit: 4,
            creation_time_usecs: 1,
        }
        .into_in_mem_form();
        let mut existing = StateSnapshot::new();
        existing.insert(
            key.clone(),
            StateValue::new_with_metadata(vec![7].into(), metadata.clone()),
        );
        let check = |parent_state: StateSnapshot, op: WriteOp| -> Result<()> {
            let parent = encode_parent(0, parent_state.clone())?;
            let output = TransactionOutput::new_success_with_write_set(
                WriteSetMut::new(vec![(key.clone(), op)]).freeze()?,
            );
            let mut next = parent_state;
            apply_outputs(&mut next, std::slice::from_ref(&output));
            let successor = encode_parent(1, next)?;
            check_successor(&parent, &output, &successor)?;
            Ok(())
        };
        assert!(check(existing.clone(), WriteOp::legacy_creation(vec![1].into())).is_err());
        assert!(check(
            StateSnapshot::new(),
            WriteOp::legacy_modification(vec![1].into())
        )
        .is_err());
        assert!(check(StateSnapshot::new(), WriteOp::legacy_deletion()).is_err());
        assert!(check(
            existing.clone(),
            WriteOp::deletion(StateValueMetadata::none())
        )
        .is_err());
        let wrong_bytes = PersistedStateValueMetadata::V1 {
            slot_deposit: 9,
            bytes_deposit: 5,
            creation_time_usecs: 1,
        }
        .into_in_mem_form();
        assert!(check(existing.clone(), WriteOp::deletion(wrong_bytes.clone())).is_err());
        assert!(check(existing, WriteOp::deletion(metadata.clone())).is_ok());

        // Same key and bytes, but the staged successor changes one metadata field.
        let parent = encode_parent(0, StateSnapshot::new())?;
        let output = TransactionOutput::new_success_with_write_set(
            WriteSetMut::new(vec![(
                key.clone(),
                WriteOp::creation(vec![7].into(), metadata),
            )])
            .freeze()?,
        );
        let mut tampered = StateSnapshot::new();
        tampered.insert(
            key,
            StateValue::new_with_metadata(vec![7].into(), wrong_bytes),
        );
        assert!(check_successor(&parent, &output, &encode_parent(1, tampered)?).is_err());
        Ok(())
    }

    #[test]
    fn successor_rejects_discard_and_version_overflow() -> Result<()> {
        use aptos_types::{transaction::TransactionAuxiliaryData, write_set::WriteSet};
        use move_core_types::vm_status::StatusCode;
        let parent = encode_parent(0, StateSnapshot::new())?;
        let successor = encode_parent(1, StateSnapshot::new())?;
        let discard = TransactionOutput::new(
            WriteSet::default(),
            vec![],
            0,
            TransactionStatus::Discard(StatusCode::INVALID_SIGNATURE),
            TransactionAuxiliaryData::None,
        );
        assert!(check_successor(&parent, &discard, &successor).is_err());
        let maximal = bcs::to_bytes(&Parent {
            tag: PARENT_V1,
            version: u64::MAX,
            values: StateSnapshot::new(),
        })?;
        let kept = TransactionOutput::new_success_with_write_set(WriteSet::default());
        assert!(check_successor(&maximal, &kept, &successor).is_err());
        Ok(())
    }

    #[test]
    fn output_hash_rejects_unserialized_fields() -> Result<()> {
        use aptos_types::{
            transaction::{ExecutionStatus, TransactionAuxiliaryData, TransactionAuxiliaryDataV1},
            write_set::{HotStateOp, WriteSet},
        };
        let plain = TransactionOutput::new_success_with_write_set(WriteSet::default());
        output_bcs(&plain)?;
        let auxiliary = TransactionOutput::new(
            WriteSet::default(),
            vec![],
            0,
            TransactionStatus::Keep(ExecutionStatus::Success),
            TransactionAuxiliaryData::V1(TransactionAuxiliaryDataV1::default()),
        );
        assert!(output_bcs(&auxiliary).is_err());
        let mut hot = plain;
        hot.add_hotness(std::collections::BTreeMap::from([(
            StateKey::raw(b"hot"),
            HotStateOp::make_hot(),
        )]));
        assert!(output_bcs(&hot).is_err());
        Ok(())
    }

    #[test]
    fn rejects_unpinned_parent() {
        assert!(verify_genesis(&[]).is_err());
    }
}
