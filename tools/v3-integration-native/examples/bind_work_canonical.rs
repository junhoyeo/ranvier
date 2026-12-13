// SPDX-License-Identifier: AGPL-3.0-or-later
//! Diagnostic for one pinned bind fixture: decode the request and profile with
//! the repository types and print the abstract bind-batch charge as JSON.
//! It executes nothing and approves no value.
use anyhow::{ensure, Result};
use aptos_crypto::HashValue;
use ranvier_aptos_executor::{
    proving_cost_policy::evaluate_cost,
    proving_work_spec::Calibrated,
    wire::v3_general::{Envelope, Request, TrustedProfile},
};
use std::fs;

const PROFILE_SHA3: &[u8; 32] =
    include_bytes!("../../../proofs/general-move-v3/profile/profile-sha3.bin");

fn value(v: &Calibrated<u64>) -> Result<u64> {
    match v {
        Calibrated::Value(v) => Ok(*v),
        _ => anyhow::bail!("uncalibrated value"),
    }
}

fn main() -> Result<()> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    ensure!(
        args.len() == 2,
        "usage: bind_work_canonical PROFILE.bcs REQUEST.bcs"
    );
    let profile_bytes = fs::read(&args[0])?;
    let request_bytes = fs::read(&args[1])?;
    let profile = TrustedProfile::from_bytes_owned(&profile_bytes, PROFILE_SHA3)?;
    let request: Request = bcs::from_bytes(&request_bytes)?;
    ensure!(
        bcs::to_bytes(&request)? == request_bytes,
        "noncanonical request"
    );
    let envelope: Envelope = bcs::from_bytes(&request.envelope_bcs)?;
    ensure!(
        bcs::to_bytes(&envelope)? == request.envelope_bcs,
        "noncanonical envelope"
    );
    let Envelope::Bind { instance } = envelope else {
        anyhow::bail!("not a bind envelope");
    };
    ensure!(
        instance == request.context.instance,
        "bind instance differs from context"
    );
    let data = profile.data();
    let policy = &data.spec.proving_work;
    let witness_bytes = u64::try_from(request.witness_bcs.len())?;
    let witness_cap = value(&data.spec.witness.max_bytes)?;
    ensure!(witness_bytes <= witness_cap, "witness exceeds profile cap");
    let batch = evaluate_cost(policy, witness_bytes, 0, &[])
        .map_err(|e| anyhow::anyhow!("cost policy: {e:?}"))?;
    let total = batch
        .checked_add(data.bind_work)
        .ok_or_else(|| anyhow::anyhow!("overflow"))?;
    let budget = value(&policy.batch_budget)?;
    ensure!(total <= budget, "bind batch exceeds budget");
    let record = serde_json::json!({
        "schema": "ranvier/bind-work-canonical/v1",
        "profile_sha3": format!("{:x}", HashValue::sha3_256_of(&profile_bytes)),
        "request_bytes": request_bytes.len(),
        "request_sha3": format!("{:x}", HashValue::sha3_256_of(&request_bytes)),
        "envelope": "Bind",
        "witness_bytes": witness_bytes,
        "witness_cap": witness_cap,
        "batch_fixed": value(&policy.batch_fixed)?,
        "witness_byte": value(&policy.witness_byte)?,
        "evaluate_cost_no_items_no_deposits": batch,
        "bind_work": data.bind_work,
        "total_bind_batch": total,
        "batch_budget": budget,
    });
    println!("{}", serde_json::to_string_pretty(&record)?);
    Ok(())
}
