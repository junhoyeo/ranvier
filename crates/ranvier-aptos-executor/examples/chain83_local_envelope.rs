//! Offline chain-83 local envelope production for the measured windows.
//! Local-only diagnostic: not funded activation, admission, or a proof.
//!
//! Encodes the v7->v9 payment and v9->v10 withdrawal windows as canonical
//! RVQBAT01 envelopes from the actual run artifacts, re-derives each window
//! from an independent second source, validates every envelope against the
//! state-derived qualification, and prints the SHA3-256 `ordered_inputs`
//! digests. Large parent snapshots stay outside the repository; only the small
//! envelopes and vectors are exported.
use anyhow::{ensure, Context, Result};
use aptos_crypto::HashValue;
use aptos_types::transaction::SignedTransaction;
use ranvier_aptos_executor::{
    state_commitment,
    wire::chain83_local::{
        chain83_local_spec, encode_chain83_local_batch, is_chain83_local_batch,
        verify_chain83_local, verify_chain83_local_batch, LocalBatchAnchor,
        CHAIN83_LOCAL_EXECUTION_SPEC_ID,
    },
    StateSnapshot,
};
use std::{env, fs, path::PathBuf};

/// Pinned before-states of the two measured windows (see #137 manifest).
const PAYMENT_VERSION: u64 = 7;
const PAYMENT_ROOT: &str = "8e8c7a4f42c3aaeb36bf2a13677845422836a2d075e57802d48d43da30fad57c";
const WITHDRAW_VERSION: u64 = 9;
const WITHDRAW_ROOT: &str = "4f55acbfa2b1dd186832341099cc6fd947d4b884847402dba3b935deac66aac9";

#[derive(serde::Serialize, serde::Deserialize)]
struct Parent {
    tag: [u8; 8],
    version: u64,
    values: StateSnapshot,
}

fn load_parent(path: &PathBuf, version: u64, root: &str) -> Result<(Vec<u8>, u64, HashValue)> {
    let bytes = fs::read(path)?;
    let parent: Parent = bcs::from_bytes(&bytes).context("invalid parent BCS")?;
    ensure!(parent.tag == *b"RVAPAR01", "unexpected parent tag");
    let actual_root = state_commitment(&parent.values)?;
    ensure!(parent.version == version, "unexpected parent version");
    ensure!(format!("{actual_root:x}") == root, "unexpected parent root");
    ensure!(
        bcs::to_bytes(&parent)? == bytes,
        "noncanonical parent bytes"
    );
    Ok((bytes, parent.version, actual_root))
}

fn load_txs(path: &PathBuf, chain: u8) -> Result<Vec<SignedTransaction>> {
    let txs: Vec<SignedTransaction> =
        bcs::from_bytes(&fs::read(path)?).context("invalid signed batch BCS")?;
    ensure!(!txs.is_empty(), "empty signed batch");
    for tx in &txs {
        ensure!(tx.chain_id().id() == chain, "transaction chain mismatch");
    }
    Ok(txs)
}

fn anchor(version: u64, root: HashValue, count: u64, digest: HashValue) -> LocalBatchAnchor {
    LocalBatchAnchor {
        execution_spec_id: CHAIN83_LOCAL_EXECUTION_SPEC_ID.into(),
        chain_id: 83,
        parent_version: version,
        parent_root: *root.as_ref(),
        input_count: count,
        ordered_inputs: *digest.as_ref(),
    }
}

fn window(
    label: &str,
    parent: &PathBuf,
    txs: &PathBuf,
    version: u64,
    root: &str,
) -> Result<(Vec<u8>, Vec<u8>, u64, HashValue)> {
    let (parent_bytes, version, root) = load_parent(parent, version, root)?;
    let values = bcs::from_bytes::<Parent>(&parent_bytes)?.values;
    let spec = chain83_local_spec(&values)?;
    println!(
        "{label}: spec={} fee_policy={} framework={} modules={} gas={} features={}",
        spec.execution_spec_id,
        spec.fee_policy_id,
        spec.framework_digest,
        spec.module_bytecode_digest,
        spec.gas_preimage_sha3,
        spec.features_preimage_sha3
    );
    let signed = load_txs(txs, 83)?;
    let envelope = encode_chain83_local_batch(&spec, version, root, &signed)?;
    let digest = HashValue::sha3_256_of(&envelope);
    let verified = verify_chain83_local(&parent_bytes, &envelope)?;
    ensure!(verified.digest() == digest, "envelope digest mismatch");
    ensure!(
        bcs::to_bytes(&verified.signed_batch_bcs()?)? == fs::read(txs)?,
        "envelope transactions differ from the source batch"
    );
    verify_chain83_local_batch(
        &envelope,
        &anchor(version, root, u64::try_from(signed.len())?, digest),
    )?;
    println!(
        "{label}: parent_version={version} parent_root={root:x} input_count={} ordered_inputs={digest:x} envelope_len={}",
        signed.len(),
        envelope.len()
    );
    Ok((envelope, parent_bytes, version, root))
}

fn main() -> Result<()> {
    let args: Vec<PathBuf> = env::args_os().skip(1).map(Into::into).collect();
    let [out, payment_parent, payment_txs, payment_parent_2, payment_txs_2, withdraw_parent, withdraw_txs, withdraw_txs_2] =
        args.as_slice()
    else {
        anyhow::bail!("usage: chain83_local_envelope OUT PAYMENT_PARENT PAYMENT_TXS PAYMENT_PARENT_2 PAYMENT_TXS_2 WITHDRAW_PARENT WITHDRAW_TXS WITHDRAW_TXS_2");
    };
    fs::create_dir_all(out)?;

    // Dual independent sources: two separate local runs exported the payment
    // window; the withdrawal window uses the committed v9 snapshot with two
    // independent signed-batch copies.
    let (payment, payment_parent_bytes, payment_version, payment_root) = window(
        "payment-v7-9",
        payment_parent,
        payment_txs,
        PAYMENT_VERSION,
        PAYMENT_ROOT,
    )?;
    let (payment_2, ..) = window(
        "payment-v7-9-independent",
        payment_parent_2,
        payment_txs_2,
        PAYMENT_VERSION,
        PAYMENT_ROOT,
    )?;
    ensure!(payment == payment_2, "independent payment envelopes differ");
    let (withdrawal, withdrawal_parent_bytes, withdraw_version, withdraw_root) = window(
        "withdrawal-v9-10",
        withdraw_parent,
        withdraw_txs,
        WITHDRAW_VERSION,
        WITHDRAW_ROOT,
    )?;
    let (withdrawal_2, ..) = window(
        "withdrawal-v9-10-independent",
        withdraw_parent,
        withdraw_txs_2,
        WITHDRAW_VERSION,
        WITHDRAW_ROOT,
    )?;
    ensure!(
        withdrawal == withdrawal_2,
        "independent withdrawal envelopes differ"
    );

    fs::write(out.join("payment-envelope.bcs"), &payment)?;
    fs::write(out.join("withdrawal-envelope.bcs"), &withdrawal)?;
    let vectors = serde_json::json!({
        "kind": "ranvier/chain83-local-envelope/vectors/v1",
        "tag": "RVQBAT01",
        "chain_id": 83,
        "scope": "local-only-diagnostic",
        "schema_version": 1,
        "aptos_pin": "e33e3c1b9e8c4780b488df66fed58ee990de8b16",
        "execution_spec_id": CHAIN83_LOCAL_EXECUTION_SPEC_ID,
        "fee_policy_id": "e263283b25dd6fd19082cd785e4afa1209c4aefa171fcb415aa95d5e0797cae2",
        "fee_policy": "ranvier/chain83-local/fee/v1/holding-store-zero-refund",
        "genesis_root": "16e2eb2733faf566a735bb0bb3be14b15cb749a24e9877008bde1919d44b9da2",
        "framework_digest": "1f6d96bafcb1d187fd16239cfe130f5cd7f3743cef08a96c89d65f6f6f91bebf",
        "module_bytecode_digest": "60e21b193bc4df2b91137043ce292420637fe8b4e38435c43e1e4bb812e0956a",
        "gas_preimage_sha3": "55ac7ee133effe7a0072e93301aee3be5a1adc6b0ee778b5ae8f838434219bbc",
        "features_preimage_sha3": "6dfb77183d283a1bec48419a2b2b32a0d53678204e2a2ce400a1b0302aea935e",
        "windows": [
            {
                "name": "payment-v7-9",
                "envelope": "payment-envelope.bcs",
                "parent_version": payment_version,
                "parent_root": format!("{payment_root:x}"),
                "parent_sha3": format!("{:x}", HashValue::sha3_256_of(&payment_parent_bytes)),
                "input_count": 2,
                "ordered_inputs": format!("{:x}", HashValue::sha3_256_of(&payment)),
                "transactions": "../taocoin-combined-local-observations/alpha-payment-transactions.bcs",
            },
            {
                "name": "withdrawal-v9-10",
                "envelope": "withdrawal-envelope.bcs",
                "parent": "../tao-withdraw-linear/parent.bcs",
                "parent_version": withdraw_version,
                "parent_root": format!("{withdraw_root:x}"),
                "parent_sha3": format!("{:x}", HashValue::sha3_256_of(&withdrawal_parent_bytes)),
                "input_count": 1,
                "ordered_inputs": format!("{:x}", HashValue::sha3_256_of(&withdrawal)),
                "transactions": "../taocoin-combined-local-observations/withdrawal-transactions.bcs",
            },
        ],
    });
    fs::write(
        out.join("vectors.json"),
        serde_json::to_vec_pretty(&vectors)?,
    )?;
    println!("vectors written to {}", out.display());

    // Inline negative checks on the real artifacts: state-derived and
    // envelope-level qualifications must fail closed.
    let parent: Parent = bcs::from_bytes(&withdrawal_parent_bytes)?;
    let mut wrong = parent.values.clone();
    let flip = |state: &StateSnapshot, key: &aptos_types::state_store::state_key::StateKey| {
        let mut bytes = state.get(key).unwrap().bytes().as_ref().to_vec();
        let last = bytes.len() - 1;
        bytes[last] ^= 1;
        aptos_types::state_store::state_value::StateValue::new_legacy(bytes.into())
    };
    wrong.insert(
        aptos_types::state_store::state_key::StateKey::on_chain_config::<
            aptos_types::on_chain_config::GasScheduleV2,
        >()?,
        flip(
            &parent.values,
            &aptos_types::state_store::state_key::StateKey::on_chain_config::<
                aptos_types::on_chain_config::GasScheduleV2,
            >()?,
        ),
    );
    assert!(chain83_local_spec(&wrong).is_err(), "mutated gas accepted");
    let mut wrong = parent.values.clone();
    wrong.insert(
        aptos_types::state_store::state_key::StateKey::on_chain_config::<
            aptos_types::on_chain_config::Features,
        >()?,
        flip(
            &parent.values,
            &aptos_types::state_store::state_key::StateKey::on_chain_config::<
                aptos_types::on_chain_config::Features,
            >()?,
        ),
    );
    assert!(
        chain83_local_spec(&wrong).is_err(),
        "mutated features accepted"
    );
    let mut wrong = parent.values.clone();
    let coin = aptos_types::state_store::state_key::StateKey::module(
        &move_core_types::account_address::AccountAddress::ONE,
        move_core_types::ident_str!("coin"),
    );
    wrong.remove(&coin);
    assert!(
        chain83_local_spec(&wrong).is_err(),
        "removed framework module accepted"
    );
    let mut wrong = parent.values.clone();
    wrong.insert(
        aptos_types::state_store::state_key::StateKey::on_chain_config::<
            aptos_types::chain_id::ChainId,
        >()?,
        aptos_types::state_store::state_value::StateValue::new_legacy(
            bcs::to_bytes(&aptos_types::chain_id::ChainId::new(79))?.into(),
        ),
    );
    assert!(chain83_local_spec(&wrong).is_err(), "wrong chain accepted");
    let mut swapped = payment.clone();
    // Tag swap into the chain-79 domain must never verify here.
    swapped[..8].copy_from_slice(b"RVRBAT01");
    let good = anchor(
        payment_version,
        payment_root,
        2,
        HashValue::sha3_256_of(&payment),
    );
    assert!(is_chain83_local_batch(&payment));
    assert!(!is_chain83_local_batch(&swapped));
    assert!(
        verify_chain83_local_batch(&swapped, &good).is_err(),
        "RVRBAT01 tag accepted"
    );
    let mut wrong_chain = payment.clone();
    wrong_chain[8 + 1 + 64] = 79;
    assert!(
        verify_chain83_local_batch(&wrong_chain, &good).is_err(),
        "chain-79 field accepted"
    );
    let mut wrong_root = payment.clone();
    wrong_root[8 + 1 + 64 + 1 + 8] ^= 1;
    assert!(
        verify_chain83_local_batch(&wrong_root, &good).is_err(),
        "wrong parent root accepted"
    );
    // The generic native ledger path must keep rejecting this tag outright.
    assert!(
        ranvier_aptos_executor::wire::execute_native(
            &withdrawal_parent_bytes,
            &withdrawal,
            ranvier_core::Mode::SequentialOnly,
            1
        )
        .is_err(),
        "generic ledger admitted the chain83 local envelope"
    );
    println!("all negative checks rejected");
    Ok(())
}
