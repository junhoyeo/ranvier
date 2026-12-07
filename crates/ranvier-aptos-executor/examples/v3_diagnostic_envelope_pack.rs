// SPDX-License-Identifier: AGPL-3.0-or-later
//! Pack a local issuance+publish+call diagnostic. No context is authenticated
//! here. The system-deposit issuance is dispatched natively so the envelope's
//! expected roots cover the combined ordered outputs the guest will produce.
use anyhow::{ensure, Context, Result};
use aptos_crypto::HashValue;
use aptos_types::{
    account_address::AccountAddress,
    state_store::{state_key::StateKey, state_slot::StateSlot, state_storage_usage::StateStorageUsage,
        StateViewResult, TStateView},
    transaction::{ExecutionStatus, SignedTransaction, TransactionOutput, TransactionStatus},
};
use ranvier_aptos_executor::{execution_spec::CompiledExecutionSpecV1,
    apply_outputs, proving_work_spec::Calibrated, state_commitment,
    strict_fee_statement, tao_system_dispatch::{self, Deposit as SystemDeposit},
    v3_replay_envelope::{DecodedReplay, DepositV1, ENVELOPE_DOMAIN, Limits, ReplayEnvelope, ReplayEnvelopeV1},
    wire::{deposit_transition::move_prefix, v3_boundary_state},
    StateSnapshot};
use ranvier_core::tao_deposits::{DepositPrefix, TaoDeposit};
use std::{fs::{self, OpenOptions}, io::Write, path::Path};

#[derive(serde::Serialize, serde::Deserialize)]
struct Parent { tag: [u8; 8], version: u64, values: StateSnapshot }
impl TStateView for Parent {
    type Key = StateKey;
    fn next_version(&self) -> u64 { self.version + 1 }
    fn get_usage(&self) -> StateViewResult<StateStorageUsage> {
        Ok(StateStorageUsage::Untracked)
    }
    fn get_state_slot(&self, key: &StateKey) -> StateViewResult<StateSlot> {
        // This materialized snapshot has no earlier history or hot-state cache.
        Ok(StateSlot::from_db_get(
            self.values.get(key).cloned().map(|v| (self.version, v)),
        ))
    }
}
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct DepositInput { receiver: String, refund: String, rao: u64 }
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ContextInput {
    chain_id: String, vault: String, queue: String, instance: String,
    predecessor: String, height: u64, epoch: u64, mode: u8,
    forced_from: String, forced_acc_from: String, anchor_block: String,
    deposits: Vec<DepositInput>,
}
#[derive(serde::Serialize)]
struct Expected { outputs_sha3: [u8; 32], post_root: [u8; 32], da_commitment: [u8; 32] }

fn fixed<const N: usize>(text: &str) -> Result<[u8; N]> {
    ensure!(text.len() == N * 2 && text.bytes().all(|b| b.is_ascii_hexdigit()), "bad fixed hex");
    let mut result = [0u8; N];
    for (index, pair) in text.as_bytes().chunks_exact(2).enumerate() {
        result[index] = u8::from_str_radix(std::str::from_utf8(pair)?, 16)?;
    }
    Ok(result)
}
fn write_new(dir: &Path, name: &str, bytes: &[u8]) -> Result<()> {
    OpenOptions::new().write(true).create_new(true).open(dir.join(name))?.write_all(bytes)?;
    Ok(())
}
/// The #222 profile fee holder: `account::create_resource_address(
/// &@aptos_framework, b"ranvier fee holding")` — sha3-256 over the BCS source
/// address bytes, the seed, and the 0xff resource-account scheme byte. The
/// genesis inventory pins this address; the guest carries the same constant.
fn fee_holding_address() -> Result<AccountAddress> {
    let mut preimage = Vec::with_capacity(52);
    preimage.extend_from_slice(&AccountAddress::ONE.to_vec());
    preimage.extend_from_slice(b"ranvier fee holding");
    preimage.push(255u8);
    let digest = HashValue::sha3_256_of(&preimage);
    Ok(AccountAddress::new(digest.to_vec().try_into()?))
}

/// Domain-separated canonical BCS tuple (issuance vector, ordinary signed
/// byte vector); vector lengths make counts and byte counts unambiguous.
fn batch_pin(issuance: &[DepositV1], ordinary: &[Vec<u8>]) -> Result<[u8; 32]> {
    let mut preimage = Vec::new();
    preimage.extend_from_slice(b"ranvier/v3-diagnostic-batch/v1\0");
    preimage.extend_from_slice(&bcs::to_bytes(&(issuance, ordinary))?);
    Ok(*HashValue::sha3_256_of(&preimage).as_ref())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(b: u8) -> DepositV1 {
        DepositV1 { receiver: [b; 32], refund: [b.wrapping_add(1); 32], amount_rao: u64::from(b) }
    }

    #[test]
    fn pin_matches_independent_python_vector() {
        // Positive/negative controls from the independent Python BCS
        // implementation committed at
        // proofs/v3-execution-diagnostic/fixtures/chain184-v6-diagnostic-batch-pin-vector.json.
        let vector: serde_json::Value = serde_json::from_str(include_str!(
            "../../../proofs/v3-execution-diagnostic/fixtures/chain184-v6-diagnostic-batch-pin-vector.json"
        )).expect("vector fixture");
        let decode32 = |s: &str| {
            let mut out = [0u8; 32];
            for (i, pair) in (0..s.len()).step_by(2).enumerate() {
                out[i] = u8::from_str_radix(&s[pair..pair + 2], 16).unwrap();
            }
            out
        };
        let issuance: Vec<DepositV1> = vector["sample"]["issuance"].as_array().unwrap().iter()
            .map(|d| DepositV1 {
                receiver: decode32(d["receiver"].as_str().unwrap()),
                refund: decode32(d["refund"].as_str().unwrap()),
                amount_rao: d["amount_rao"].as_u64().unwrap(),
            }).collect();
        let ordinary: Vec<Vec<u8>> = vector["sample"]["ordinary"].as_array().unwrap().iter()
            .map(|b| {
                let hex = b.as_str().unwrap();
                (0..hex.len()).step_by(2)
                    .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap()).collect()
            }).collect();
        let mut expected = [0u8; 32];
        let hex = vector["sample"]["pin_hex"].as_str().unwrap();
        for (i, pair) in (0..hex.len()).step_by(2).enumerate() {
            expected[i] = u8::from_str_radix(&hex[pair..pair + 2], 16).unwrap();
        }
        assert_eq!(batch_pin(&issuance, &ordinary).unwrap(), expected,
            "Rust pin diverges from the independent Python vector");
        for (name, control) in vector["negative_controls"].as_object().unwrap() {
            let control_hex = control["pin_hex"].as_str().unwrap();
            assert_ne!(&hex, &control_hex, "negative control {name} does not differ");
        }
    }

    #[test]
    fn pin_is_domain_length_and_content_sensitive() {
        let records = vec![record(1), record(2)];
        let ordinary = vec![vec![3u8; 10], vec![4u8; 12]];
        let pin = batch_pin(&records, &ordinary).unwrap();
        // Deterministic.
        assert_eq!(pin, batch_pin(&records, &ordinary).unwrap());
        // Count sensitivity (independent vectors).
        assert_ne!(pin, batch_pin(&records[..1], &ordinary).unwrap());
        assert_ne!(pin, batch_pin(&records, &ordinary[..1]).unwrap());
        // Content sensitivity in both vectors.
        let mut other_records = records.clone();
        other_records[0].amount_rao += 1;
        assert_ne!(pin, batch_pin(&other_records, &ordinary).unwrap());
        let mut other_ordinary = ordinary.clone();
        other_ordinary[1][0] ^= 1;
        assert_ne!(pin, batch_pin(&records, &other_ordinary).unwrap());
        // An extra ordinary item changes the pin.
        let mut longer = ordinary.clone();
        longer.push(vec![5u8; 1]);
        assert_ne!(pin, batch_pin(&records, &longer).unwrap());
    }
}
fn main() -> Result<()> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let [parent_path, signed_path, outputs_path, post_root_path, context_path, out_dir] = args.as_slice() else {
        anyhow::bail!("usage: v3_diagnostic_envelope_pack PARENT SIGNED_USER_OUTPUTS POST_ROOT CONTEXT_JSON(deposits included) EMPTY_OUTPUT_DIR");
    };
    let compiled = CompiledExecutionSpecV1::from_embedded(
        include_bytes!("../../../proofs/v3-execution-diagnostic/fixtures/chain184-v6-genesis-spec.bcs"),
        include_bytes!("../../../proofs/v3-execution-diagnostic/fixtures/chain184-v6-genesis-spec-digest.bin"),
    )?;
    let commitment = compiled.spec().v3_spec_commitment()?;
    ensure!(&commitment == include_bytes!("../../../proofs/v3-execution-diagnostic/fixtures/chain184-v6-genesis-spec-commitment.bin"),
        "compiled spec commitment mismatch");
    let parent_bytes = fs::read(parent_path)?;
    let mut parent: Parent = bcs::from_bytes(&parent_bytes)?;
    ensure!(parent.tag == *b"RVAPAR01" && bcs::to_bytes(&parent)? == parent_bytes,
        "noncanonical parent");
    // The genesis version is preserved verbatim for the envelope and report;
    // the per-dispatch version bumps below only model the advancing view.
    let genesis_version = parent.version;
    let root = state_commitment(&parent.values)?;
    ensure!(compiled.spec().genesis_state_root == ranvier_aptos_executor::proving_work_spec::Calibrated::Value(*root.as_ref())
        && compiled.spec().genesis_version == ranvier_aptos_executor::proving_work_spec::Calibrated::Value(parent.version),
        "diagnostic parent does not match compiled genesis");
    let context: ContextInput = serde_json::from_slice(&fs::read(context_path)?)?;
    ensure!(context.mode == 0, "diagnostic requires normal mode");
    // Issuance records are encoded exactly as the guest will decode them, and
    // dispatched natively against the genesis snapshot so the combined roots
    // cover the same ordered outputs the guest must reproduce.
    let Calibrated::Value(max_deposits) = &compiled.spec().proving_work.max_deposits else {
        anyhow::bail!("uncalibrated issuance cap");
    };
    ensure!(!context.deposits.is_empty()
        && context.deposits.len() <= usize::try_from(*max_deposits)?, "issuance count out of spec cap");
    // Old-boundary prestate evidence, mirroring the guest.
    let pre_supply = v3_boundary_state::supply(&parent)?;
    ensure!(pre_supply == 0, "genesis supply is not zero");
    let instance_bytes = fixed::<32>(&context.instance)?;
    ensure!(move_prefix(&parent, &instance_bytes)? == DepositPrefix::default(),
        "genesis deposit cursor is not the default prefix");
    let fee_holder = fee_holding_address()?;
    let fee_pre = u128::from(v3_boundary_state::holding_fa_balance(&parent, fee_holder)?);
    let mut prefix = DepositPrefix::default();
    let mut issuance = Vec::with_capacity(context.deposits.len());
    let mut system_outputs = Vec::with_capacity(context.deposits.len());
    for deposit in &context.deposits {
        let supply_before = v3_boundary_state::supply(&parent)?;
        let receiver = AccountAddress::new(fixed::<32>(&deposit.receiver)?);
        let receiver_before = v3_boundary_state::tao_balance(&parent, receiver)?;
        let record = DepositV1 {
            receiver: fixed::<32>(&deposit.receiver)?,
            refund: fixed::<32>(&deposit.refund)?,
            amount_rao: deposit.rao,
        };
        let index = prefix.count;
        prefix = prefix.append(&instance_bytes, &TaoDeposit {
            move_receiver: record.receiver,
            native_refund_account: record.refund,
            amount_rao: record.amount_rao,
        }).context("issuance record rejected by prefix fold")?;
        let output = tao_system_dispatch::dispatch(&parent, &SystemDeposit {
            instance: instance_bytes,
            receiver,
            refund: AccountAddress::new(record.refund),
            index,
            rao: record.amount_rao,
        }).context("native system deposit dispatch")?;
        ensure!(matches!(output.status(), TransactionStatus::Keep(ExecutionStatus::Success))
            && output.gas_used() == 0, "system dispatch output is not a zero-gas Keep");
        apply_outputs(&mut parent.values, std::slice::from_ref(&output));
        // Mirror the native capture's advancing parent version per output.
        parent.version = parent.version.checked_add(1).context("parent version overflow")?;
        ensure!(move_prefix(&parent, &instance_bytes)? == prefix,
            "Move deposit cursor diverged from the native fold");
        ensure!(v3_boundary_state::tao_balance(&parent, receiver)?.checked_sub(receiver_before)
            == Some(record.amount_rao), "receiver credit mismatch");
        ensure!(v3_boundary_state::supply(&parent)?.checked_sub(supply_before)
            == Some(u128::from(record.amount_rao)), "supply mint mismatch");
        issuance.push(record);
        system_outputs.push(output);
    }
    let signed_bytes = fs::read(signed_path)?;
    let signed: Vec<SignedTransaction> = bcs::from_bytes(&signed_bytes)?;
    ensure!(signed.len() == 2 && bcs::to_bytes(&signed)? == signed_bytes,
        "expected canonical two-transaction vector");
    for tx in &signed { tx.verify_signature().context("invalid signature")?; }
    let user_output_bytes = fs::read(outputs_path)?;
    let user_outputs: Vec<TransactionOutput> = bcs::from_bytes(&user_output_bytes)?;
    ensure!(user_outputs.len() == 2 && bcs::to_bytes(&user_outputs)? == user_output_bytes &&
        user_outputs.iter().all(|o| matches!(o.status(), TransactionStatus::Keep(ExecutionStatus::Success))),
        "expected canonical successful user output vector");
    // The parent already carries the applied system outputs; the user outputs
    // complete the combined post state the capture's post root was taken over.
    let system_len = system_outputs.len();
    let user_len = user_outputs.len();
    apply_outputs(&mut parent.values, &user_outputs);
    let mut outputs = system_outputs;
    outputs.extend(user_outputs);
    let output_bytes = bcs::to_bytes(&outputs)?;
    let post_root: [u8; 32] = fs::read(post_root_path)?.try_into().map_err(|_| anyhow::anyhow!("post root length"))?;
    let post_version = parent.version.checked_add(u64::try_from(user_len)?)
        .context("post version overflow")?;
    ensure!(state_commitment(&parent.values)?.as_ref() == &post_root,
        "supplied post root differs from the combined dispatch+user writes");
    // The Move deposit cursor must be unchanged across the ordinary suffix.
    ensure!(move_prefix(&parent, &instance_bytes)? == prefix,
        "deposit cursor changed across the user block");
    // Supply conservation over the combined batch: genesis supply plus the
    // minted issuance, nothing else.
    let mut minted = 0u128;
    for deposit in &issuance {
        minted = minted.checked_add(u128::from(deposit.amount_rao))
            .context("issuance sum overflow")?;
    }
    ensure!(v3_boundary_state::supply(&parent)? == pre_supply.checked_add(minted).context("supply overflow")?,
        "post supply does not conserve the minted issuance");
    // Fee reconciliation against the actual fee holder flow (pre-#276 primary
    // holding reader; refunds are disabled at this profile).
    // Storage fees are already included in the total gas charge; refunds are
    // disabled at this profile. The holder's actual attributed flow must
    // equal the checked gross sum exactly.
    let mut fee_gross = 0u128;
    for signed_index in 0..signed.len() {
        let fee = strict_fee_statement::extract(&outputs[system_len + signed_index])?;
        ensure!(fee.storage_fee_refund() == 0, "storage refund at a refund-disabled profile");
        fee_gross = fee_gross.checked_add(
            u128::from(fee.gas_used()).checked_mul(u128::from(signed[signed_index].gas_unit_price()))
                .context("fee gross overflow")?,
        ).context("fee gross overflow")?;
    }
    let fee_post = u128::from(holding_fa_balance(&parent, fee_holder)?);
    ensure!(fee_post.checked_sub(fee_pre) == Some(fee_gross),
        "fee holder balance does not reconcile with the per-output statements");
    let deposits_count = issuance.len();
    // The build-owned batch pin the guest embeds: domain-separated canonical
    // BCS tuple (issuance vector, ordinary byte vector), so lengths and
    // counts are unambiguous. Diagnostic fixture identity only; never
    // authenticated vault context.
    let ordinary_bytes = signed.iter().map(bcs::to_bytes).collect::<Result<Vec<_>, _>>()?;
    let batch_pin = batch_pin(&issuance, &ordinary_bytes)?;
    ensure!(batch_pin != [0u8; 32], "unset batch pin");
    let body = ReplayEnvelopeV1 {
        domain: ENVELOPE_DOMAIN, chain_id: fixed(&context.chain_id)?, vault: fixed(&context.vault)?,
        queue: fixed(&context.queue)?, instance: fixed(&context.instance)?, spec_commitment: commitment,
        predecessor: fixed(&context.predecessor)?, height: context.height, epoch: context.epoch, mode: context.mode,
        parent_root: *root.as_ref(), parent_version: genesis_version,
        forced_from: fixed(&context.forced_from)?, forced_acc_from: fixed(&context.forced_acc_from)?,
        anchor_block: fixed(&context.anchor_block)?, issuance, forced: vec![],
        ordinary: ordinary_bytes,
    };
    let envelope_bytes = bcs::to_bytes(&ReplayEnvelope::V1(body))?;
    let limits = Limits { max_envelope_bytes: 1024 * 1024,
        max_deposit_items: usize::try_from(*max_deposits)?,
        max_forced_items: 0, max_ordinary_items: 2, max_forced_signed_bytes: 0,
        max_ordinary_signed_bytes: 1024 * 1024 };
    let replay = DecodedReplay::decode(&envelope_bytes, &limits)?;
    let expected = Expected { outputs_sha3: *HashValue::sha3_256_of(&output_bytes).as_ref(),
        post_root, da_commitment: replay.da_commitment()? };
    let expected_bytes = bcs::to_bytes(&expected)?;
    ensure!(expected_bytes.len() == 96, "unexpected expected-value encoding");
    let report = serde_json::json!({"diagnostic_only":true,"context_authenticated":false,
        "parent_root":format!("{root:x}"),"parent_version":genesis_version,"post_version":post_version,
        "spec_digest":format!("{:x}",HashValue::new(*compiled.digest())),
        "spec_commitment":format!("{:x}",HashValue::new(commitment)),
        "envelope_sha3":format!("{:x}",HashValue::sha3_256_of(&envelope_bytes)),
        "da_commitment":format!("{:x}",HashValue::new(expected.da_commitment)),
        "outputs_sha3":format!("{:x}",HashValue::new(expected.outputs_sha3)),
        "post_root":format!("{:x}",HashValue::new(post_root)),
        "deposits_count":deposits_count,
        "deposit_prefix":{"count":prefix.count,
            "digest":format!("{:x}",HashValue::new(prefix.digest)),
            "cumulative_rao":prefix.cumulative_rao}});
    let out = Path::new(out_dir);
    ensure!(out.is_dir() && fs::read_dir(out)?.next().is_none(), "output directory must be empty");
    write_new(out, "envelope.bcs", &envelope_bytes)?;
    write_new(out, "expected.bcs", &expected_bytes)?;
    write_new(out, "batch-pin.bin", &batch_pin)?;
    write_new(out, "packer-observation.json", &serde_json::to_vec_pretty(&report)?)?;
    Ok(())
}
