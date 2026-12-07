//! Candidate capture ONLY. No result is an approved pin, L1 evidence, proof,
//! or production authority. Integrate only into the reviewed isolated VM graph.
#[path = "support/sign_fixed_cases.rs"]
mod sign_fixed_cases;

use anyhow::{ensure, Context, Result};
use aptos_crypto::HashValue;
use aptos_types::{
    state_store::state_key::StateKey,
    transaction::{ExecutionStatus, TransactionStatus},
};
use move_core_types::{
    account_address::AccountAddress,
    identifier::Identifier,
    language_storage::StructTag,
    vm_status::{AbortLocation, VMStatus},
};
use ranvier_v3_native_diagnostic::{FixtureCandidateResult, RootCheckedDiagnostic};
use serde::{Deserialize, Serialize};
use std::{
    env, fs,
    path::{Path, PathBuf},
};

#[derive(Deserialize, Serialize)]
struct Parent {
    tag: [u8; 8],
    version: u64,
    values: ranvier_aptos_executor::StateSnapshot,
}

fn hash(bytes: &[u8]) -> String {
    format!("{:x}", HashValue::sha3_256_of(bytes))
}
fn save(dir: &Path, name: &str, signed: &[u8], result: &FixtureCandidateResult) -> Result<()> {
    let output = bcs::to_bytes(&result.output)?;
    fs::write(dir.join(format!("{name}.signed.bcs")), signed)?;
    fs::write(dir.join(format!("{name}.parent.bcs")), &result.parent_bcs)?;
    fs::write(dir.join(format!("{name}.output.bcs")), &output)?;
    fs::write(
        dir.join(format!("{name}.successor.bcs")),
        &result.successor_bcs,
    )?;
    let record = serde_json::json!({
        "scope":"synthetic non-authoritative candidate; not an approved pin, L1 or proof",
        "case":name, "signed_sha3":hash(signed), "parent_sha3":hash(&result.parent_bcs),
        "output_sha3":hash(&output), "successor_sha3":hash(&result.successor_bcs),
        "parent_root":result.parent_root, "successor_root":result.successor_root,
        "vm_status":format!("{:?}", result.status), "transaction_status":format!("{:?}", result.output.status()),
        "principal":result.principal
    });
    fs::write(
        dir.join(format!("{name}.json")),
        serde_json::to_vec_pretty(&record)?,
    )?;
    Ok(())
}
fn main() -> Result<()> {
    let args = env::args().skip(1).map(PathBuf::from).collect::<Vec<_>>();
    let [genesis_file, publication_file, output] = args.as_slice() else {
        anyhow::bail!("usage: capture_fixed_cases_candidate GENESIS_BCS APPROVED_PUBLICATION_BCS NEW_OUTPUT_DIR");
    };
    let genesis = fs::read(genesis_file)?;
    let publication = fs::read(publication_file)?;
    let cases = sign_fixed_cases::signed_cases()?;
    ensure!(cases.len() == 6, "unexpected number of signed cases");
    let encoded = cases
        .iter()
        .map(|(_, tx)| bcs::to_bytes(tx))
        .collect::<Result<Vec<_>, _>>()?;
    let mut runner = RootCheckedDiagnostic::open(&genesis)?;
    ensure!(
        runner.issue_next_batch()?.len() == 2,
        "invalid first issuance batch"
    );
    ensure!(
        runner.issue_next_batch()?.len() == 2,
        "invalid second issuance batch"
    );
    let (pub_status, pub_output, _) = runner.step(&publication)?;
    ensure!(
        matches!(pub_status, VMStatus::Executed)
            && pub_output.status() == &TransactionStatus::Keep(ExecutionStatus::Success),
        "approved publication replay failed"
    );
    let approved_parent = runner.parent_bcs()?;
    let approved_root = runner.root().to_owned();
    let mut candidate = runner.fork_fixture_candidates()?;
    fs::create_dir(output)?;
    for i in 0..4 {
        let name = ["create", "delete", "recreate", "abort"][i];
        let result = candidate.capture_next(&encoded[i])?;
        save(output, name, &encoded[i], &result)?;
        if i < 3 {
            ensure!(
                result.output.status() == &TransactionStatus::Keep(ExecutionStatus::Success),
                "{name} candidate did not succeed; inspect retained output"
            );
        } else {
            let publisher: AccountAddress =
                "0xad8a90ea7bbda704b0c9e2c8a69d727f9e711d93b9a98968d91cc433f5984042".parse()?;
            let module = move_core_types::language_storage::ModuleId::new(
                publisher,
                Identifier::new("refund_slot")?,
            );
            ensure!(
                matches!(result.output.status(), TransactionStatus::Keep(ExecutionStatus::MoveAbort {
                location: AbortLocation::Module(location), code: 17, ..
            }) if location == &module),
                "abort candidate did not abort at expected location/code"
            );
        }
    }
    // The control and execution-limit branches share the post-abort parent. Neither changes
    // the approved runner, and neither output is promoted to a signed pin here.
    let mut control = candidate.fork_oog_control()?;
    let control_result = control.capture_next(&encoded[5])?;
    save(output, "oog_control", &encoded[5], &control_result)?;
    let execution_limit = candidate.capture_next(&encoded[4])?;
    save(output, "execution_limit", &encoded[4], &execution_limit)?;
    ensure!(
        control_result.parent_bcs == execution_limit.parent_bcs
            && control_result.parent_root == execution_limit.parent_root,
        "execution-limit/control parents differ"
    );
    ensure!(
        control_result.output.status() == &TransactionStatus::Keep(ExecutionStatus::Success),
        "control failed"
    );
    use move_core_types::vm_status::StatusCode;
    ensure!(
        matches!(&execution_limit.status, VMStatus::ExecutionFailure {
            status_code: StatusCode::EXECUTION_LIMIT_REACHED,
            sub_status: None, location: AbortLocation::Module(module),
            function: 3, code_offset: 24, message: None,
        } if module.address().to_hex_literal() == "0xad8a90ea7bbda704b0c9e2c8a69d727f9e711d93b9a98968d91cc433f5984042" && module.name().as_str() == "refund_slot")
            && matches!(
                execution_limit.output.status(),
                TransactionStatus::Keep(ExecutionStatus::MiscellaneousError(Some(
                    StatusCode::EXECUTION_LIMIT_REACHED
                )))
            ),
        "execution-limit candidate has different status"
    );
    let creator: AccountAddress =
        "0xbc32ee337dfdad33665506717850c880865de9d97261bfbe0aea08c2b75c2718".parse()?;
    let publisher: AccountAddress =
        "0xad8a90ea7bbda704b0c9e2c8a69d727f9e711d93b9a98968d91cc433f5984042".parse()?;
    let slot = StateKey::resource(
        &creator,
        &StructTag {
            address: publisher,
            module: Identifier::new("refund_slot")?,
            name: Identifier::new("Slot")?,
            type_args: vec![],
        },
    )?;
    let op = control_result
        .output
        .write_set()
        .write_op_iter()
        .find(|(key, _)| *key == &slot)
        .map(|(_, op)| op)
        .context("control slot write missing")?;
    let value = op.as_state_value_opt().context("control deleted slot")?;
    let pre: Parent = bcs::from_bytes(&control_result.parent_bcs)?;
    ensure!(
        pre.tag == *b"RVAPAR01" && bcs::to_bytes(&pre)? == control_result.parent_bcs,
        "noncanonical control parent"
    );
    let before = pre
        .values
        .get(&slot)
        .context("control parent slot missing")?;
    let mut expected: Vec<u8> = bcs::from_bytes(before.bytes())?;
    ensure!(
        expected == vec![0x5au8; 4096],
        "unexpected control slot preimage"
    );
    expected.push(1);
    ensure!(
        bcs::from_bytes::<Vec<u8>>(value.bytes())? == expected,
        "control did not append exactly one byte to the actual preimage"
    );
    ensure!(
        execution_limit
            .output
            .write_set()
            .write_op_iter()
            .all(|(key, _)| key != &slot),
        "execution-limit failure committed slot write"
    );
    ensure!(
        runner.parent_bcs()? == approved_parent && runner.root() == approved_root,
        "candidate mutated approved runner"
    );
    println!("local candidate capture complete; every result remains unapproved and requires independent audit");
    Ok(())
}
