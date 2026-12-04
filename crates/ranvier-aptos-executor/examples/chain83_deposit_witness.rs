//! Witness-driven chain-83 system-deposit replay and native differential.
//!
//! Local qualification only. This example owns the witness vector and its
//! expected public bytes; the VM adapter (`system_dispatch_qualification`)
//! is reused unchanged. The witness endpoints are measured facts of the
//! retained private runtime, never authenticated L1 authority: replaying
//! them proves the native executor and the vector agree with each other and
//! with the #136 native reference, not that the deposits are eligible.
//! Never wire this to a network, L1 submission, or payout.
//!
//! Modes:
//!   produce GENESIS_PARENT.bcs OUT_DIR
//!     Build the canonical witness vector from the committed #133 evidence
//!     (report + independent readback) and the actual #137 genesis bytes,
//!     fold-check it, and emit OUT_DIR/witness-v1.bcs.
//!   replay GENESIS_PARENT.bcs WITNESS.bcs OUT_DIR [REFERENCE_OUTPUTS.bcs]
//!     Decode the witness, replay every record through the real private
//!     system session against the genesis, and differentially compare the
//!     full outputs and post-root with the independent native reference
//!     (default: the committed #136 deposit-outputs fixture). Emits the
//!     expected public bytes derived from this native execution.
use anyhow::{ensure, Context, Result};
use aptos_crypto::HashValue;
use aptos_types::{
    chain_id::ChainId, on_chain_config::OnChainConfig, transaction::TransactionOutput,
};
use aptos_vm::AptosVM;
use move_core_types::{
    account_address::AccountAddress,
    identifier::Identifier,
    language_storage::{ModuleId, TypeTag},
};
use ranvier_core::tao_deposit_witness::{DepositWitness, SystemDepositPublicValues};
use ranvier_core::tao_deposits::DepositPrefix;
use serde_json::Value;

#[allow(dead_code)]
#[path = "system_dispatch_qualification.rs"]
mod system;
use system::{Deposit, Parent};

// Pinned #137 strict chain-83 genesis identity (move-profiles/taocoin-combined-experiment).
const GENESIS_PARENT_SHA3: &str =
    "5491cafe1ce26a742eb792078963523163336d12c8ed4db7f7bc2f74b3059eee";
const GENESIS_ROOT: &str = "16e2eb2733faf566a735bb0bb3be14b15cb749a24e9877008bde1919d44b9da2";
const GENESIS_FRAMEWORK: &str = "1f6d96bafcb1d187fd16239cfe130f5cd7f3743cef08a96c89d65f6f6f91bebf";
// Externally fixed qualification instance: the retained private #133 runtime.
const PINNED_INSTANCE: &str = "0x888aae7782d1d362495064d9e347b67ec10d21cffe8b5defa896286ab85b9bdb";
// Independent native reference for the same window (#136 combined-final-issued-1).
const REFERENCE_OUTPUTS_SHA3: &str =
    "26f366ddb91bd36fb78ff6c18d30c92c6fd9f5978326ded5b9928fc8aab72f52";
const ISSUED_PARENT_SHA3: &str = "7676edaa245a01c7fad05aa3f0d551ab4a23a4b8d3ae790b26797057b0aa9306";
// Frozen canonical fixture (this PR): witness vector and expected public bytes.
const FIXTURE_WITNESS: &[u8] =
    include_bytes!("../../../fixtures/chain83-deposit-witness/witness-v1.bcs");
const FIXTURE_PUBLIC: &[u8] =
    include_bytes!("../../../fixtures/chain83-deposit-witness/expected-public-v1.bin");
const FIXTURE_OUTPUTS: &[u8] =
    include_bytes!("../../../fixtures/taocoin-combined-local-observations/deposit-outputs.bcs");
const REPORT: &str = include_str!("../../../docs/evidence/tao-loop-live-498.json");
const READBACK: &str = include_str!("../../../docs/evidence/tao-loop-live-readback-498.json");

fn addr(value: &Value) -> Result<AccountAddress> {
    Ok(value.as_str().context("expected address string")?.parse()?)
}

fn prefix(value: &Value) -> Result<DepositPrefix> {
    Ok(DepositPrefix {
        count: value["count"].as_u64().context("count")?,
        digest: addr(&value["digest"])?.into_bytes(),
        cumulative_rao: value["cumulative_rao"]
            .as_u64()
            .context("cumulative_rao")?
            .into(),
    })
}

fn view(
    parent: &Parent,
    module: &str,
    function: &str,
    types: Vec<TypeTag>,
    args: Vec<Vec<u8>>,
) -> Result<Vec<Vec<u8>>> {
    AptosVM::execute_view_function(
        parent,
        ModuleId::new(AccountAddress::ONE, Identifier::new(module)?),
        Identifier::new(function)?,
        types,
        args,
        2_000_000,
    )
    .values
    .map_err(|e| anyhow::anyhow!("{module}::{function}: {e:?}"))
}

/// Decode and fully pin the #137 strict genesis parent. The witness must
/// never select its own genesis; the replay rejects any other parent bytes.
fn load_genesis(path: &std::ffi::OsStr) -> Result<Parent> {
    let bytes = std::fs::read(path)?;
    let parent: Parent = bcs::from_bytes(&bytes).context("invalid parent BCS")?;
    ensure!(
        parent.tag == *b"RVAPAR01" && bcs::to_bytes(&parent)? == bytes,
        "invalid or noncanonical parent"
    );
    ensure!(parent.version == 0, "genesis parent must be version 0");
    ensure!(
        ChainId::fetch_config(&parent).map(|c| c.id()) == Some(83),
        "wrong chain id"
    );
    ensure!(
        format!("{:x}", HashValue::sha3_256_of(&bytes)) == GENESIS_PARENT_SHA3,
        "wrong genesis parent identity"
    );
    ensure!(
        format!(
            "{:x}",
            ranvier_aptos_executor::state_commitment(&parent.values)?
        ) == GENESIS_ROOT,
        "wrong genesis state root"
    );
    ensure!(
        ranvier_aptos_executor::profile::framework_digest(&parent.values)? == GENESIS_FRAMEWORK,
        "wrong genesis framework digest"
    );
    Ok(parent)
}

fn supply(parent: &Parent) -> Result<u128> {
    let tao: TypeTag = "0x1::tao_coin::TaoCoin".parse()?;
    let values = view(parent, "coin", "supply", vec![tao], vec![])?;
    bcs::from_bytes::<Option<u128>>(&values[0])?
        .ok_or_else(|| anyhow::anyhow!("missing TaoCoin supply"))
}

/// Read the Move deposit cursor exactly as the guest must: next_index,
/// prefix_digest, cumulative_rao under 0x1::tao_deposit.
fn move_cursor(parent: &Parent) -> Result<DepositPrefix> {
    let index = view(parent, "tao_deposit", "next_index", vec![], vec![])?;
    let total = view(parent, "tao_deposit", "cumulative_rao", vec![], vec![])?;
    let digest = view(parent, "tao_deposit", "prefix_digest", vec![], vec![])?;
    let digest: Vec<u8> = bcs::from_bytes(&digest[0])?;
    Ok(DepositPrefix {
        count: bcs::from_bytes::<u64>(&index[0])?,
        digest: digest
            .try_into()
            .map_err(|_| anyhow::anyhow!("digest length"))?,
        cumulative_rao: bcs::from_bytes::<u128>(&total[0])?,
    })
}

fn build_witness_from_evidence(genesis: &Parent) -> Result<DepositWitness> {
    let report: Value = serde_json::from_str(REPORT)?;
    let observed: Value = serde_json::from_str(READBACK)?;
    for field in [
        "container",
        "substrate_genesis",
        "code_hash",
        "live_head",
        "inbox",
        "vault",
        "instance",
    ] {
        ensure!(
            !report[field].is_null() && report[field] == observed[field],
            "independent identity mismatch: {field}"
        );
    }
    let instance = addr(&report["instance"])?.into_bytes();
    ensure!(
        AccountAddress::new(instance) == PINNED_INSTANCE.parse::<AccountAddress>()?,
        "wrong instance"
    );
    let rows = report["deposits"].as_array().context("missing deposits")?;
    let events = observed["events"].as_array().context("missing events")?;
    let history = observed["prefixes"]
        .as_array()
        .context("missing prefixes")?;
    ensure!(
        rows.len() == 2 && events.len() == 2 && history.len() == 3,
        "wrong input length"
    );
    let mut records = Vec::new();
    for (row, event) in rows.iter().zip(events) {
        for field in [
            "index",
            "receiver",
            "refund",
            "amount_rao",
            "value_wei",
            "calldata",
        ] {
            ensure!(
                row[field] == event[field],
                "independent record mismatch: {field}"
            );
        }
        let receiver = addr(&event["receiver"])?;
        let refund = addr(&event["refund"])?;
        let amount = event["amount_rao"].as_u64().context("amount")?;
        ensure!(
            event["value_wei"].as_u64() == amount.checked_mul(1_000_000_000),
            "unit mismatch"
        );
        records.push(ranvier_core::tao_deposits::TaoDeposit {
            move_receiver: receiver.into_bytes(),
            native_refund_account: refund.into_bytes(),
            amount_rao: amount,
        });
    }
    let old = prefix(&history[0])?;
    ensure!(
        old == prefix(&report["initial"])?,
        "initial prefix mismatch"
    );
    let end = prefix(&history[2])?;
    let witness = DepositWitness {
        instance,
        pre_version: genesis.version,
        pre_state_root: ranvier_aptos_executor::state_commitment(&genesis.values)?
            .to_vec()
            .try_into()
            .unwrap(),
        old,
        end,
        records,
    };
    // The #116 fold must land exactly on the readback end, checkpoint by checkpoint.
    let mut cursor = witness.old;
    for (i, record) in witness.records.iter().enumerate() {
        cursor = cursor
            .append(&witness.instance, record)
            .ok_or_else(|| anyhow::anyhow!("fold overflow at record {i}"))?;
        ensure!(
            cursor == prefix(&history[i + 1])?,
            "fold checkpoint mismatch"
        );
        ensure!(
            addr(&events[i]["digest"])?.into_bytes() == cursor.digest,
            "event digest mismatch"
        );
    }
    ensure!(cursor == witness.end, "fold does not land on end");
    ensure!(
        observed["vault_free_rao"].as_u64().map(u128::from) == Some(witness.end.cumulative_rao),
        "vault balance mismatch"
    );
    Ok(witness)
}

fn produce(genesis_path: &std::ffi::OsStr, out: &std::ffi::OsStr) -> Result<()> {
    let genesis = load_genesis(genesis_path)?;
    let witness = build_witness_from_evidence(&genesis)?;
    let pinned_root: [u8; 32] = GENESIS_ROOT
        .parse::<HashValue>()?
        .to_vec()
        .try_into()
        .unwrap();
    ensure!(
        witness.pre_state_root == pinned_root,
        "witness pre root is not the pinned genesis root"
    );
    let bytes = witness.encode();
    ensure!(bytes.len() == 329, "unexpected witness length");
    let sha3 = HashValue::sha3_256_of(&bytes);
    // Differential against the frozen canonical fixture: production must be
    // reproducible from the committed evidence alone.
    ensure!(
        bytes.as_slice() == FIXTURE_WITNESS,
        "produced witness differs from fixture"
    );
    let out_dir = std::path::Path::new(out);
    std::fs::create_dir(out_dir)?;
    std::fs::write(out_dir.join("witness-v1.bcs"), &bytes)?;
    println!(
        "witness: {} bytes sha3={} sha256={} records={} end=({},{},{})",
        bytes.len(),
        sha3,
        ranvier_core::sha256::sha256_hex(&bytes),
        witness.records.len(),
        witness.end.count,
        ranvier_core::sha256::hex(&witness.end.digest),
        witness.end.cumulative_rao
    );
    Ok(())
}

fn replay(
    genesis_path: &std::ffi::OsStr,
    witness_path: &std::ffi::OsStr,
    out: &std::ffi::OsStr,
    reference: Option<&std::ffi::OsStr>,
) -> Result<()> {
    let mut parent = load_genesis(genesis_path)?;
    let witness_bytes = std::fs::read(witness_path)?;
    let witness = DepositWitness::decode(&witness_bytes)
        .map_err(|e| anyhow::anyhow!("witness decode failed closed: {e:?}"))?;
    ensure!(
        witness.encode() == witness_bytes,
        "noncanonical witness bytes"
    );
    // The witness is pinned to this genesis: version, root and instance.
    ensure!(
        witness.pre_version == parent.version,
        "witness pre version differs from genesis"
    );
    let root = ranvier_aptos_executor::state_commitment(&parent.values)?;
    ensure!(
        witness.pre_state_root.as_slice() == root.as_slice(),
        "witness pre root differs from genesis"
    );
    ensure!(
        AccountAddress::new(witness.instance) == PINNED_INSTANCE.parse::<AccountAddress>()?,
        "witness instance is not the pinned qualification instance"
    );
    // Recompute the #116 SHA prefix fold from the records: internal
    // consistency only, never acceptance of the endpoints.
    ensure!(witness.verifies_fold(), "fold does not land on end");
    let mut cursor = witness.old;
    // Pre-state invariants the guest must also derive: Move cursor and supply.
    ensure!(
        move_cursor(&parent)? == witness.old,
        "Move cursor differs from old prefix"
    );
    let pre_supply = supply(&parent)?;
    ensure!(
        pre_supply == witness.old.cumulative_rao,
        "pre supply mismatch"
    );
    ensure!(
        pre_supply == 0,
        "qualification genesis must start at zero supply"
    );
    let mut outputs: Vec<TransactionOutput> = Vec::new();
    for (position, record) in witness.records.iter().enumerate() {
        let index = witness
            .dispatch_index(position)
            .ok_or_else(|| anyhow::anyhow!("index overflow"))?;
        let deposit = Deposit {
            instance: witness.instance,
            receiver: AccountAddress::new(record.move_receiver),
            refund: AccountAddress::new(record.native_refund_account),
            index,
            rao: record.amount_rao,
        };
        // A gap (index + 1) must abort with the exact tao_deposit code 3.
        let gap = Deposit {
            index: index.checked_add(1).context("gap index overflow")?,
            ..deposit
        };
        system::expect_not_contiguous(system::dispatch(&parent, &gap))?;
        let output = system::dispatch(&parent, &deposit)?;
        println!(
            "record {position}: index={index} status={:?} writes={} events={}",
            output.status(),
            output.write_set().write_op_iter().count(),
            output.events().len()
        );
        ranvier_aptos_executor::apply_outputs(&mut parent.values, std::slice::from_ref(&output));
        outputs.push(output);
        parent.version += 1;
        // Replay of the same record must abort with the exact code 3.
        system::expect_not_contiguous(system::dispatch(&parent, &deposit))?;
        cursor = cursor
            .append(&witness.instance, record)
            .ok_or_else(|| anyhow::anyhow!("fold overflow"))?;
        ensure!(
            supply(&parent)? == cursor.cumulative_rao,
            "mint conservation mismatch"
        );
        ensure!(
            move_cursor(&parent)? == cursor,
            "Move cursor mismatch after record"
        );
    }
    ensure!(cursor == witness.end, "cursor does not land on end");
    ensure!(
        move_cursor(&parent)? == witness.end,
        "Move cursor differs from end prefix"
    );
    let post_supply = supply(&parent)?;
    ensure!(
        post_supply == witness.end.cumulative_rao,
        "post supply mismatch"
    );
    let post_version = parent.version;
    ensure!(
        post_version == witness.pre_version + witness.records.len() as u64,
        "post version is not pre plus records"
    );
    let post_root = ranvier_aptos_executor::state_commitment(&parent.values)?;
    let outputs_bcs = bcs::to_bytes(&outputs)?;
    // Independent native reference for the full outputs: byte-identical or fail.
    let reference: Vec<u8> = match reference {
        Some(path) => std::fs::read(path)?,
        None => FIXTURE_OUTPUTS.to_vec(),
    };
    ensure!(
        format!("{:x}", HashValue::sha3_256_of(&reference)) == REFERENCE_OUTPUTS_SHA3,
        "reference outputs are not the pinned #136 native artifacts"
    );
    ensure!(
        outputs_bcs == reference,
        "native outputs differ from the independent native reference"
    );
    let issued =
        ranvier_aptos_executor::wire::encode_parent(parent.version, parent.values.clone())?;
    ensure!(
        format!("{:x}", HashValue::sha3_256_of(&issued)) == ISSUED_PARENT_SHA3,
        "issued parent differs from the pinned #136 native parent"
    );
    // Expected public bytes: every post field derived from this execution.
    let public = SystemDepositPublicValues {
        instance: witness.instance,
        pre_version: witness.pre_version,
        pre_state_root: witness.pre_state_root,
        old: witness.old,
        end: witness.end,
        post_version,
        post_state_root: post_root.to_vec().try_into().unwrap(),
        outputs_sha3: HashValue::sha3_256_of(&outputs_bcs)
            .to_vec()
            .try_into()
            .unwrap(),
        pre_total_supply: pre_supply,
        post_total_supply: post_supply,
    };
    let public_bytes = public.encode();
    ensure!(public_bytes.len() == 328, "unexpected public length");
    ensure!(
        public_bytes.as_slice() == FIXTURE_PUBLIC,
        "derived public bytes differ from the frozen fixture"
    );
    let out_dir = std::path::Path::new(out);
    std::fs::create_dir(out_dir)?;
    std::fs::write(out_dir.join("outputs.bcs"), &outputs_bcs)?;
    std::fs::write(out_dir.join("parent.bcs"), &issued)?;
    std::fs::write(out_dir.join("expected-public-v1.bin"), &public_bytes)?;
    let summary = serde_json::json!({
        "witness_sha3": format!("{:x}", HashValue::sha3_256_of(&witness_bytes)),
        "witness_sha256": ranvier_core::sha256::sha256_hex(&witness_bytes),
        "pre_root": format!("{:x}", root),
        "post_root": format!("{:x}", post_root),
        "post_version": post_version,
        "outputs_sha3": format!("{:x}", HashValue::sha3_256_of(&outputs_bcs)),
        "pre_total_supply": pre_supply,
        "post_total_supply": post_supply,
        "end_count": witness.end.count,
        "end_digest": ranvier_core::sha256::hex(&witness.end.digest),
        "end_cumulative_rao": witness.end.cumulative_rao,
        "public_sha256": ranvier_core::sha256::sha256_hex(&public_bytes),
        "reference_outputs_sha3": REFERENCE_OUTPUTS_SHA3,
        "qualification": "native differential only; not proof, admission, or authority",
    });
    std::fs::write(
        out_dir.join("summary.json"),
        serde_json::to_string_pretty(&summary)?,
    )?;
    println!(
        "replay: post_version={} post_root={:x} outputs_sha3={} public_sha256={}",
        post_version,
        post_root,
        HashValue::sha3_256_of(&outputs_bcs),
        ranvier_core::sha256::sha256_hex(&public_bytes)
    );
    Ok(())
}

fn main() -> Result<()> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    match args.first().and_then(|m| m.to_str()) {
        Some("produce") if args.len() == 3 => produce(&args[1], &args[2]),
        Some("replay") if (4..=5).contains(&args.len()) => {
            replay(&args[1], &args[2], &args[3], args.get(4).map(|v| &**v))
        }
        _ => anyhow::bail!(
            "usage: chain83_deposit_witness produce GENESIS_PARENT.bcs OUT_DIR | \
             replay GENESIS_PARENT.bcs WITNESS.bcs OUT_DIR [REFERENCE_OUTPUTS.bcs]"
        ),
    }
}
