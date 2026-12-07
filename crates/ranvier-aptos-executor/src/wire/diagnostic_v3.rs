//! Fixed local diagnostic fixture identity. This does not admit a ledger.
use super::*;
use aptos_types::on_chain_config::{Features, GasScheduleV2};
use move_core_types::{account_address::AccountAddress, ident_str};

const PARENT_SHA3: &str = "7c172a9c17e7915047ff3dcb8ca32eab316da74ba3b7bb56fb9ecde102dcbbe7";
const ROOT: &str = "e7109e1d13b1c71774d591e286f73c1488f5d33cbf960eabcdd26fccf24315da";
const FRAMEWORK: &str = "0b92a0a8f8f555a4fa987899d9e25c5d2f688ccde0b67f32d8e04f3586af2d11";
const FEE: &str = "e88c4a5f186d0833ac39c1811f0f8d76878dbe2abc375ff413ede9fd8c5f347c";
const VALIDATION: &str = "2d93ff2ae2809c6dc3f3b9f4edcb36f2228d80d50572ffeb7e9fe8ffbd13141b";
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

/// Check a complete successor against a preceding parent and native output.
///
/// This is a consistency check, not an authenticated execution, root anchor,
/// ledger admission, or proof. A qualified diagnostic harness must supply the
/// actual output from its sealed VM and anchor the starting genesis separately.
pub fn check_successor(
    parent_bytes: &[u8],
    output: &TransactionOutput,
    successor_bytes: &[u8],
) -> Result<(HashValue, HashValue)> {
    ensure!(
        matches!(output.status(), TransactionStatus::Keep(_)),
        "non-kept output has no successor"
    );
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
    fn rejects_unpinned_parent() {
        assert!(verify_genesis(&[]).is_err());
    }
}
