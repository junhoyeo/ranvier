//! Source-only non-authoritative publication capture driver.
//! This is not linked into the #276 crate. Integrate only into the reviewed
//! isolated diagnostic workspace. It does not qualify a signed transition.
use anyhow::{ensure, Result};
use aptos_crypto::HashValue;
use aptos_transaction_simulation::Account;
use aptos_types::{
    chain_id::ChainId,
    transaction::{EntryFunction, ExecutionStatus, TransactionStatus},
};
use move_core_types::{identifier::Identifier, vm_status::VMStatus};
use ranvier_v3_native_diagnostic::RootCheckedDiagnostic;
use std::{env, fs, path::PathBuf};

const PUBLISHER: &str = "0xad8a90ea7bbda704b0c9e2c8a69d727f9e711d93b9a98968d91cc433f5984042";
const CREATION_SPONSOR: &str = "0xdb7884e2a0062826ce0fa2c3ecfdbaaa040498cd29b1e1477cd0df08d80dc685";
const MODULE_SHA3: &str = "f4ba4337d0db0949c0e44867ebc3d93edc3bc8fff6a0ab1e06a56dd2d0f5ee50";
const METADATA_SHA3: &str = "0290fe888e1f7f1447aaf78d5197b5625f7ee1ae466cdc014eaafddf083152bd";
const GAS_PRICE: u64 = 100;
const MAX_GAS: u64 = 500_000;
const EXPIRY_SECONDS: u64 = 4_000_000_000;

fn hash(bytes: &[u8]) -> String {
    format!("{:x}", HashValue::sha3_256_of(bytes))
}
fn main() -> Result<()> {
    let args = env::args().skip(1).map(PathBuf::from).collect::<Vec<_>>();
    let [genesis_file, module_file, metadata_file, output_dir] = args.as_slice() else {
        anyhow::bail!("usage: capture_publication_candidate GENESIS_BCS MODULE_MV RAW_METADATA_BCS NEW_OUTPUT_DIR");
    };
    let genesis = fs::read(genesis_file)?;
    let module = fs::read(module_file)?;
    let metadata = fs::read(metadata_file)?;
    ensure!(
        module.len() == 485 && hash(&module) == MODULE_SHA3,
        "wrong compiled fixture module"
    );
    ensure!(
        metadata.len() == 454 && hash(&metadata) == METADATA_SHA3,
        "wrong raw package metadata"
    );
    let mut keys = aptos_keygen::KeyGen::from_seed([71; 32]);
    let publisher = Account::new_from_seed(&mut keys);
    let _creator = Account::new_from_seed(&mut keys);
    let sponsor = Account::new_from_seed(&mut keys);
    ensure!(
        publisher.address().to_hex_literal() == PUBLISHER
            && sponsor.address().to_hex_literal() == CREATION_SPONSOR,
        "wrong diagnostic actors"
    );
    let entry = EntryFunction::new(
        "0x1::code".parse()?,
        Identifier::new("publish_package_txn")?,
        vec![],
        vec![bcs::to_bytes(&metadata)?, bcs::to_bytes(&vec![module])?],
    );
    let signed = publisher
        .transaction()
        .sequence_number(0)
        .chain_id(ChainId::new(184))
        .ttl(EXPIRY_SECONDS)
        .gas_unit_price(GAS_PRICE)
        .max_gas_amount(MAX_GAS)
        .entry_function(entry)
        .fee_payer(sponsor)
        .sign_fee_payer();
    signed.verify_signature()?;
    let signed_bytes = bcs::to_bytes(&signed)?;

    // `open` authenticates the fixed diagnostic genesis. The runner contains
    // the sole issuance pin source and commits each verified two-record batch.
    let mut runner = RootCheckedDiagnostic::open(&genesis)?;
    let first = runner.issue_next_batch()?;
    ensure!(first.len() == 2, "wrong first issuance batch size");
    let first_parent = runner.parent_bcs()?;
    let first_root = runner.root().to_string();
    let second = runner.issue_next_batch()?;
    ensure!(second.len() == 2, "wrong second issuance batch size");
    let parent = runner.parent_bcs()?;
    let parent_root = runner.root().to_string();
    let (status, output, successor, successor_root) =
        runner.capture_publication_candidate(&signed_bytes)?;
    ensure!(
        runner.parent_bcs()? == parent && runner.root() == parent_root,
        "candidate capture advanced diagnostic state"
    );
    let output_bytes = bcs::to_bytes(&output)?;
    // Retain even a failed result, but never label it a successful candidate.
    fs::create_dir(output_dir)?;
    fs::write(output_dir.join("publish.signed.bcs"), &signed_bytes)?;
    fs::write(output_dir.join("publish.parent.bcs"), &parent)?;
    fs::write(output_dir.join("publish.output.bcs"), &output_bytes)?;
    fs::write(output_dir.join("publish.successor.bcs"), &successor)?;
    fs::write(
        output_dir.join("issuance-batch-0.parent.bcs"),
        &first_parent,
    )?;
    let first_roots = first
        .iter()
        .map(|(_, root)| root.clone())
        .collect::<Vec<_>>();
    let second_roots = second
        .iter()
        .map(|(_, root)| root.clone())
        .collect::<Vec<_>>();
    let manifest = serde_json::json!({
        "scope":"synthetic, non-authoritative diagnostic candidate; no L1 or production admission",
        "first_batch_roots":first_roots,"first_batch_root":first_root,"second_batch_roots":second_roots,
        "parent_sha3":hash(&parent),"parent_root":parent_root,"signed_sha3":hash(&signed_bytes),
        "output_sha3":hash(&output_bytes),"successor_sha3":hash(&successor),"successor_root":successor_root,
        "vm_status":format!("{status:?}"),"transaction_status":format!("{:?}", output.status()),
        "metadata_sha3":METADATA_SHA3,"module_sha3":MODULE_SHA3
    });
    fs::write(
        output_dir.join("capture.json"),
        serde_json::to_vec_pretty(&manifest)?,
    )?;
    ensure!(
        matches!(status, VMStatus::Executed)
            && output.status() == &TransactionStatus::Keep(ExecutionStatus::Success),
        "candidate did not execute successfully; inspect retained artifacts"
    );
    println!("{}", serde_json::to_string_pretty(&manifest)?);
    Ok(())
}
