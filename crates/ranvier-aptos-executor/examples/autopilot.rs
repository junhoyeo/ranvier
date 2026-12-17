// SPDX-License-Identifier: AGPL-3.0-or-later
//! Persistent, local-only signed transaction harness for the Ranvier demo.
//!
//! This is intentionally a laboratory ledger. It never talks to an Aptos RPC
//! endpoint and its receipt profile is explicitly `lab-native-batch-v1`, not a
//! SP1/v3 settlement proof.
use anyhow::{anyhow, bail, ensure, Context, Result};
use aptos_crypto::ed25519::{Ed25519PrivateKey, Ed25519PublicKey};
use aptos_transaction_simulation::{Account, InMemoryStateStore, SimulationStateStore};
use aptos_types::{
    account_address::{create_object_address, AccountAddress},
    on_chain_config::{CurrentTimeMicroseconds, FeatureFlag, Features},
    state_store::{state_key::StateKey, state_value::StateValue},
    transaction::{
        EntryFunction, ExecutionStatus, SignedTransaction, TransactionOutput, TransactionPayload,
        TransactionStatus,
    },
};
use move_core_types::{
    identifier::Identifier,
    language_storage::{ModuleId, StructTag, TypeTag},
};
use ranvier_aptos_executor::{
    apply_outputs, state_commitment,
    wire::{decode_snapshot, encode_batch, encode_parent, execute_native_for_head, ExpectedParent},
    StateSnapshot,
};
use ranvier_core::{sha256, Mode};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    fs,
    io::{self, Read},
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

const PROFILE: &str = "lab-native-batch-v1";
const STRATEGY: &str = "0x5a17";
const FLOWX: &str = "0xc1aa";
const ASSETS: &str = "0xd3f1";
const STAGING: &str = "0xcafe";

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Request {
    op: String,
    owner: Option<String>,
    instance: Option<String>,
    budget: Option<u64>,
    cap: Option<u64>,
    slippage_bps: Option<u64>,
    expires_at: Option<u64>,
    nonce: Option<u64>,
    epoch: Option<u64>,
    action_nonce: Option<u64>,
    signature: Option<String>,
    amount: Option<u64>,
    id: Option<String>,
}

#[derive(Serialize, Deserialize)]
struct StoredIdentity {
    agent_seed: String,
    relayer_seed: String,
}

#[derive(Default, Serialize, Deserialize)]
struct Meta {
    initialized: bool,
    version: u64,
    logical_time_secs: u64,
    sequences: BTreeMap<String, u64>,
    instance: String,
}

/// The on-chain V2 event emitted by `vault::execute_swap`.
///
/// Keeping this local schema deliberately mirrors the Move event layout so a
/// replay receipt is derived from the VM output, rather than its human-facing
/// JSON sidecar.
#[derive(Deserialize, Serialize)]
struct ExecutionReceipt {
    vault: AccountAddress,
    agent: AccountAddress,
    epoch: u64,
    action_nonce: u64,
    amount_in: u64,
    amount_out: u64,
    min_output: u64,
    spent_after: u64,
}

fn hex(bytes: &[u8]) -> String {
    format!("0x{}", sha256::hex(bytes))
}
fn dehex(value: &str) -> Result<Vec<u8>> {
    sha256::hex_decode(value.strip_prefix("0x").unwrap_or(value)).map_err(|e| anyhow!(e))
}
fn address(value: &str) -> Result<AccountAddress> {
    Ok(AccountAddress::from_hex_literal(value)?)
}
fn owner_bytes(request: &Request) -> Result<Vec<u8>> {
    let bytes = dehex(request.owner.as_deref().context("owner is required")?)?;
    ensure!(bytes.len() == 20, "owner must be a raw 20-byte EVM address");
    Ok(bytes)
}
fn now_secs() -> Result<u64> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())
}
fn write_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    let tmp = path.with_extension("tmp");
    fs::write(&tmp, bytes)?;
    fs::rename(tmp, path)?;
    Ok(())
}
fn read_json<T: for<'a> Deserialize<'a> + Default>(path: &Path) -> Result<T> {
    if path.exists() {
        Ok(serde_json::from_slice(&fs::read(path)?)?)
    } else {
        Ok(T::default())
    }
}
fn save_json<T: Serialize>(path: &Path, value: &T) -> Result<()> {
    write_atomic(path, &serde_json::to_vec(value)?)
}

fn account_from_seed(seed: &[u8]) -> Result<Account> {
    ensure!(seed.len() == 32, "invalid persisted Ed25519 seed");
    let private = Ed25519PrivateKey::try_from(seed)?;
    let public: Ed25519PublicKey = (&private).into();
    Ok(Account::with_keypair(private, public))
}
fn identities(data: &Path) -> Result<(Account, Account)> {
    let path = data.join("identities.json");
    let stored: StoredIdentity = if path.exists() {
        serde_json::from_slice(&fs::read(&path)?)?
    } else {
        // Account::new uses Aptos' OS-backed CSPRNG. Only the raw private
        // material is persisted, mode 0600 on Unix, and never emitted.
        let agent = Account::new();
        let relayer = Account::new();
        let stored = StoredIdentity {
            agent_seed: hex(&agent.privkey.to_bytes()),
            relayer_seed: hex(&relayer.privkey.to_bytes()),
        };
        write_atomic(&path, &serde_json::to_vec(&stored)?)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
        }
        stored
    };
    Ok((
        account_from_seed(&dehex(&stored.agent_seed)?)?,
        account_from_seed(&dehex(&stored.relayer_seed)?)?,
    ))
}
fn fixed_account(value: &str) -> Result<Account> {
    Ok(Account::new_genesis_account(address(value)?))
}
fn evm_agent(address: AccountAddress) -> String {
    format!("0x{}", sha256::hex(&address.to_vec()))
}
fn seq(meta: &Meta, account: &Account) -> u64 {
    *meta
        .sequences
        .get(&account.address().to_hex_literal())
        .unwrap_or(&0)
}
fn advance(meta: &mut Meta, account: &Account, status: &TransactionStatus) {
    if matches!(status, TransactionStatus::Keep(_)) {
        meta.sequences
            .insert(account.address().to_hex_literal(), seq(meta, account) + 1);
    }
}

fn snapshot_from_parent(bytes: &[u8]) -> Result<(u64, StateSnapshot)> {
    let rows = decode_snapshot(bytes)?;
    let mut values = StateSnapshot::new();
    for (key, value) in rows.entries {
        values.insert(bcs::from_bytes(&key)?, bcs::from_bytes(&value)?);
    }
    Ok((rows.version, values))
}
fn set_clock(snapshot: &mut StateSnapshot, secs: u64) -> Result<()> {
    let key = StateKey::on_chain_config::<CurrentTimeMicroseconds>()?;
    let old = snapshot.get(&key).context("missing Aptos clock")?;
    let mut clock: CurrentTimeMicroseconds = bcs::from_bytes(old.bytes())?;
    clock.microseconds = secs.checked_mul(1_000_000).context("clock overflow")?;
    snapshot.insert(
        key,
        StateValue::new_with_metadata(bcs::to_bytes(&clock)?.into(), old.metadata().clone()),
    );
    Ok(())
}

/// The execution guest refuses parents that enable V2 delayed fields.  This
/// profile is set only while constructing a fresh local genesis; accepted
/// parents, including sealed replay evidence, are never rewritten.
fn disable_delayed_fields_at_genesis(values: &mut StateSnapshot) -> Result<()> {
    let key = StateKey::on_chain_config::<Features>()?;
    let old = values.get(&key).context("missing genesis features")?;
    let mut features: Features = bcs::from_bytes(old.bytes())?;
    ensure!(
        features.is_enabled(FeatureFlag::AGGREGATOR_V2_DELAYED_FIELDS),
        "genesis delayed-fields feature was unexpectedly disabled"
    );
    features.disable(FeatureFlag::AGGREGATOR_V2_DELAYED_FIELDS);
    ensure!(
        !features.is_enabled(FeatureFlag::AGGREGATOR_V2_DELAYED_FIELDS),
        "unable to disable delayed-fields feature"
    );
    values.insert(
        key,
        StateValue::new_with_metadata(bcs::to_bytes(&features)?.into(), old.metadata().clone()),
    );
    Ok(())
}

fn execution_compatible(snapshot: &StateSnapshot) -> Result<bool> {
    let key = StateKey::on_chain_config::<Features>()?;
    let features: Features =
        bcs::from_bytes(snapshot.get(&key).context("missing features")?.bytes())?;
    let state = InMemoryStateStore::new_with_state_values(snapshot.clone());
    let environment = aptos_vm_environment::environment::AptosEnvironment::new_with_delayed_field_optimization_enabled(&state);
    Ok(
        !features.is_enabled(FeatureFlag::AGGREGATOR_V2_DELAYED_FIELDS)
            && !environment.vm_config().delayed_field_optimization_enabled,
    )
}
fn entry(module: &str, name: &str, args: Vec<Vec<u8>>) -> Result<EntryFunction> {
    Ok(EntryFunction::new(
        module.parse::<ModuleId>()?,
        Identifier::new(name)?,
        vec![],
        args,
    ))
}
fn signed(
    signer: &Account,
    sequence: u64,
    module: &str,
    name: &str,
    args: Vec<Vec<u8>>,
) -> Result<SignedTransaction> {
    Ok(signer
        .transaction()
        .sequence_number(sequence)
        .gas_unit_price(100)
        .max_gas_amount(2_000_000)
        // The VM admission TTL is distinct from the vault's signed policy
        // expiry. It must outlive the monotonic local test clock.
        .ttl(now_secs()?.saturating_add(300))
        .entry_function(entry(module, name, args)?)
        .sign())
}
fn status_code(status: &TransactionStatus) -> String {
    match status {
        TransactionStatus::Keep(ExecutionStatus::Success) => "success".into(),
        TransactionStatus::Keep(ExecutionStatus::MoveAbort { code, .. }) => {
            format!("move_abort:{code}")
        }
        TransactionStatus::Keep(other) => format!("kept:{other:?}"),
        TransactionStatus::Discard(other) => format!("discard:{other:?}"),
        TransactionStatus::Retry => "retry".into(),
    }
}
fn abort_location(status: &TransactionStatus) -> Option<String> {
    match status {
        TransactionStatus::Keep(ExecutionStatus::MoveAbort { location, .. }) => {
            Some(format!("{location:?}"))
        }
        _ => None,
    }
}
fn require_success(receipt: &Value, label: &str) -> Result<()> {
    ensure!(
        receipt["ok"] == Value::Bool(true),
        "{label} failed: {}",
        receipt["code"]
    );
    Ok(())
}
fn publish(
    vm: &ranvier_aptos_executor::AptosExecutor,
    snapshot: &mut StateSnapshot,
    meta: &mut Meta,
    signer: &Account,
    package: &Path,
) -> Result<()> {
    let metadata = fs::read(package.join("package-metadata.bcs"))
        .with_context(|| format!("missing package metadata: {}", package.display()))?;
    let mut modules = fs::read_dir(package.join("bytecode_modules"))?
        .map(|entry| entry.map(|e| e.path()))
        .collect::<std::io::Result<Vec<_>>>()?;
    modules.retain(|path| path.extension().is_some_and(|x| x == "mv"));
    modules.sort();
    let modules = modules
        .into_iter()
        .map(fs::read)
        .collect::<std::io::Result<Vec<_>>>()?;
    let tx = signed(
        signer,
        seq(meta, signer),
        "0x1::code",
        "publish_package_txn",
        vec![bcs::to_bytes(&metadata)?, bcs::to_bytes(&modules)?],
    )?;
    let state = InMemoryStateStore::new_with_state_values(snapshot.clone());
    let output = vm
        .execute(&state, vec![tx], Mode::SequentialOnly)?
        .remove(0);
    ensure!(
        matches!(
            output.status(),
            TransactionStatus::Keep(ExecutionStatus::Success)
        ),
        "publish {} failed: {:?}",
        package.display(),
        output.status()
    );
    apply_outputs(snapshot, std::slice::from_ref(&output));
    advance(meta, signer, output.status());
    meta.version += 1;
    Ok(())
}

/// The FlowX package exceeds a normal transaction. The local staging package
/// exposes Aptos' chunked publisher; every chunk remains a separately signed
/// transaction in the persistent synthetic ledger.
fn publish_chunked(
    vm: &ranvier_aptos_executor::AptosExecutor,
    snapshot: &mut StateSnapshot,
    meta: &mut Meta,
    signer: &Account,
    package: &Path,
) -> Result<()> {
    let metadata = fs::read(package.join("package-metadata.bcs"))?;
    let mut paths = fs::read_dir(package.join("bytecode_modules"))?
        .map(|entry| entry.map(|e| e.path()))
        .collect::<std::io::Result<Vec<_>>>()?;
    paths.retain(|path| path.extension().is_some_and(|x| x == "mv"));
    paths.sort();
    let modules = paths
        .into_iter()
        .map(fs::read)
        .collect::<std::io::Result<Vec<_>>>()?;
    ensure!(!modules.is_empty(), "cannot chunk-publish an empty package");
    let call = |function: &str,
                args: Vec<Vec<u8>>,
                snapshot: &mut StateSnapshot,
                meta: &mut Meta|
     -> Result<()> {
        let tx = signed(
            signer,
            seq(meta, signer),
            "0xcafe::large_packages",
            function,
            args,
        )?;
        let state = InMemoryStateStore::new_with_state_values(snapshot.clone());
        let output = vm
            .execute(&state, vec![tx], Mode::SequentialOnly)?
            .remove(0);
        ensure!(
            matches!(
                output.status(),
                TransactionStatus::Keep(ExecutionStatus::Success)
            ),
            "{function} failed: {:?}",
            output.status()
        );
        apply_outputs(snapshot, std::slice::from_ref(&output));
        advance(meta, signer, output.status());
        meta.version += 1;
        Ok(())
    };
    call(
        "stage_code_chunk",
        vec![
            bcs::to_bytes(&metadata)?,
            bcs::to_bytes(&Vec::<u16>::new())?,
            bcs::to_bytes(&Vec::<Vec<u8>>::new())?,
        ],
        snapshot,
        meta,
    )?;
    let groups: Vec<_> = modules.chunks(4).collect();
    for (group_no, group) in groups.iter().enumerate() {
        let indices: Vec<u16> = (group_no * 4..group_no * 4 + group.len())
            .map(|index| index as u16)
            .collect();
        call(
            if group_no + 1 == groups.len() {
                "stage_code_chunk_and_publish_to_account"
            } else {
                "stage_code_chunk"
            },
            vec![
                bcs::to_bytes(&Vec::<u8>::new())?,
                bcs::to_bytes(&indices)?,
                bcs::to_bytes(group)?,
            ],
            snapshot,
            meta,
        )?;
    }
    Ok(())
}

fn artifact(
    data: &Path,
    id: &str,
    tx: &SignedTransaction,
    parent: &[u8],
    batch: &[u8],
    output: &[u8],
    receipt: &Value,
) -> Result<String> {
    let tx_hash = sha256::sha256_hex(&bcs::to_bytes(tx)?);
    let root = data.join("receipts");
    fs::create_dir_all(&root)?;
    let receipt_id = if id.len() == 64
        && id
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        id.to_owned()
    } else {
        tx_hash.clone()
    };
    let final_dir = root.join(receipt_id);
    let temp = root.join(format!(".{tx_hash}.tmp-{}", std::process::id()));
    if temp.exists() {
        fs::remove_dir_all(&temp)?;
    }
    fs::create_dir(&temp)?;
    let signed = bcs::to_bytes(tx)?;
    let files = [
        ("signed-transaction.bcs", signed.as_slice()),
        ("parent.bcs", parent),
        ("batch.bcs", batch),
        ("output.bcs", output),
    ];
    let mut digests = serde_json::Map::new();
    for (name, bytes) in files {
        fs::write(temp.join(name), bytes)?;
        digests.insert(name.into(), Value::String(sha256::sha256_hex(bytes)));
    }
    let receipt_bytes = serde_json::to_vec(receipt)?;
    fs::write(temp.join("receipt.json"), &receipt_bytes)?;
    digests.insert(
        "receipt.json".into(),
        Value::String(sha256::sha256_hex(&receipt_bytes)),
    );
    let proof = json!({"profile":{"kind":PROFILE,"proof_eligible":false,"reason":"native lab receipt is not a ranvier-v3-generic proof input"},"id":id,"txHash":format!("0x{tx_hash}"),"preRoot":receipt["preRoot"],"postRoot":receipt["postRoot"],"artifacts":digests,"deployment":{"strategy":STRATEGY,"flowx":FLOWX,"assets":ASSETS}});
    fs::write(temp.join("proof-input.json"), serde_json::to_vec(&proof)?)?;
    ensure!(
        !final_dir.exists(),
        "refusing to overwrite execution evidence"
    );
    fs::rename(&temp, &final_dir)?;
    Ok(final_dir.display().to_string())
}

struct Call<'a> {
    module: &'a str,
    function: &'a str,
    args: Vec<Vec<u8>>,
    id: &'a str,
    swap: Option<(&'a [u8], u64)>,
}

fn execute_one(
    data: &Path,
    meta: &mut Meta,
    snapshot: &mut StateSnapshot,
    signer: &Account,
    call: Call<'_>,
) -> Result<Value> {
    let Call {
        module,
        function,
        args,
        id,
        swap,
    } = call;
    let swap_args = if swap.is_some() {
        Some((
            bcs::from_bytes::<u64>(&args[1])?,
            bcs::from_bytes::<u64>(&args[2])?,
            bcs::from_bytes::<u64>(&args[5])?,
        ))
    } else {
        None
    };
    let root = state_commitment(snapshot)?;
    let parent_root = format!("{root:x}");
    let parent = encode_parent(meta.version, snapshot.clone())?;
    let tx = signed(signer, seq(meta, signer), module, function, args)?;
    let chain_id = InMemoryStateStore::new_with_state_values(snapshot.clone())
        .get_chain_id()?
        .id();
    let batch = encode_batch(meta.version, root, chain_id, std::slice::from_ref(&tx))?;
    let expected = ExpectedParent {
        version: meta.version,
        state_root: &parent_root,
        chain_id,
    };
    let native = execute_native_for_head(
        &parent,
        &batch,
        "ordinary",
        &expected,
        Mode::SequentialOnly,
        1,
    )?;
    let outputs: Vec<TransactionOutput> = bcs::from_bytes(&native.outputs_bcs)?;
    let output = outputs.first().context("missing VM output")?;
    let code = status_code(output.status());
    let ok = matches!(
        output.status(),
        TransactionStatus::Keep(ExecutionStatus::Success)
    );
    ensure!(
        outputs.len() == 1 && native.kept == 1,
        "transaction was not kept: {code}"
    );
    apply_outputs(snapshot, &outputs);
    advance(meta, signer, output.status());
    meta.version += 1;
    let mut receipt = json!({"id":id,"type":function,"ok":ok,"code":code,"abortModule":abort_location(output.status()),"amount":0u64,"output":0u64,"txHash":format!("0x{}", sha256::sha256_hex(&bcs::to_bytes(&tx)?)),"preRoot":native.parent_root,"postRoot":native.final_root,"gasUsed":output.gas_used(),"executedAt":meta.logical_time_secs,"profile":PROFILE});
    if let (Some((owner, before_btc)), Some((epoch, nonce, amount))) = (swap, swap_args) {
        receipt["epoch"] = epoch.into();
        receipt["actionNonce"] = nonce.into();
        receipt["amount"] = amount.into();
        let after = balances_and_policy(snapshot, owner)?;
        let after_btc = after["btc"].as_u64().context("invalid tBTC balance")?;
        receipt["output"] = after_btc.saturating_sub(before_btc).into();
    }
    let output_bcs = bcs::to_bytes(&outputs)?;
    let artifact_dir = artifact(data, id, &tx, &parent, &batch, &output_bcs, &receipt)?;
    receipt["artifactDir"] = artifact_dir.into();
    Ok(receipt)
}

fn view(snapshot: &StateSnapshot, function: &str, args: Vec<Vec<u8>>) -> Result<Vec<Vec<u8>>> {
    let state = InMemoryStateStore::new_with_state_values(snapshot.clone());
    aptos_vm::AptosVM::execute_view_function(
        &state,
        "0x5a17::vault".parse()?,
        Identifier::new(function)?,
        vec![],
        args,
        2_000_000,
    )
    .values
    .map_err(|e| anyhow!("view {function}: {e:?}"))
}
fn balances_and_policy(snapshot: &StateSnapshot, owner: &[u8]) -> Result<Value> {
    let b = view(snapshot, "balances", vec![bcs::to_bytes(&owner.to_vec())?])?;
    let p = view(snapshot, "policy", vec![bcs::to_bytes(&owner.to_vec())?])?;
    ensure!(b.len() == 2 && p.len() == 9, "unexpected vault view result");
    let agent: AccountAddress = bcs::from_bytes(&p[0])?;
    Ok(
        json!({"agent":evm_agent(agent),"usdc":bcs::from_bytes::<u64>(&b[0])?,"btc":bcs::from_bytes::<u64>(&b[1])?,"cap":bcs::from_bytes::<u64>(&p[1])? / 1_000_000,"budget":bcs::from_bytes::<u64>(&p[2])? / 1_000_000,"used":bcs::from_bytes::<u64>(&p[3])? / 1_000_000,"slippageBps":bcs::from_bytes::<u64>(&p[4])?,"expiresAt":bcs::from_bytes::<u64>(&p[5])?,"epoch":bcs::from_bytes::<u64>(&p[6])?,"nonce":bcs::from_bytes::<u64>(&p[6])?,"actionNonce":bcs::from_bytes::<u64>(&p[7])?,"enabled":bcs::from_bytes::<bool>(&p[8])?}),
    )
}
fn vault_address(snapshot: &StateSnapshot, owner: &[u8]) -> Result<AccountAddress> {
    let value = view(
        snapshot,
        "vault_address",
        vec![bcs::to_bytes(&owner.to_vec())?],
    )?;
    ensure!(value.len() == 1, "unexpected vault address view result");
    Ok(bcs::from_bytes(&value[0])?)
}

/// Hash the canonical BCS bytes of the vault resource in the supplied state.
/// This deliberately reads the sealed VM state rather than a local package or
/// a reconstructed policy projection, so callers can compare the full
/// resource across transitions.
fn vault_resource_sha256(snapshot: &StateSnapshot, vault: AccountAddress) -> Result<String> {
    let tag: StructTag = "0x5a17::vault::Vault".parse()?;
    let key = StateKey::resource(&vault, &tag)?;
    let value = snapshot
        .get(&key)
        .with_context(|| format!("missing vault resource at {vault}"))?;
    Ok(hex(&sha256::sha256(value.bytes())))
}

fn canonical_arg<T: serde::de::DeserializeOwned + Serialize>(bytes: &[u8]) -> Result<T> {
    let value: T = bcs::from_bytes(bytes)?;
    ensure!(
        bcs::to_bytes(&value)? == bytes,
        "noncanonical transaction argument"
    );
    Ok(value)
}

fn execution_receipt(output: &TransactionOutput) -> Result<ExecutionReceipt> {
    let wanted: TypeTag = "0x5a17::vault::ExecutionReceipt".parse()?;
    let receipts: Vec<_> = output
        .events()
        .iter()
        .filter(|event| event.is_v2() && event.type_tag() == &wanted)
        .collect();
    ensure!(
        receipts.len() == 1,
        "expected exactly one vault execution receipt"
    );
    let receipt: ExecutionReceipt = bcs::from_bytes(receipts[0].event_data())?;
    ensure!(
        bcs::to_bytes(&receipt)? == receipts[0].event_data(),
        "noncanonical vault execution receipt"
    );
    Ok(receipt)
}

fn initialize(
    data: &Path,
    artifacts: &Path,
    meta: &mut Meta,
    snapshot: &mut StateSnapshot,
    instance: &[u8],
) -> Result<Value> {
    ensure!(instance.len() == 32, "instance must be 32 bytes");
    let vm = ranvier_aptos_executor::AptosExecutor::new(Default::default())?;
    let assets = fixed_account(ASSETS)?;
    let flowx = fixed_account(FLOWX)?;
    let strategy = fixed_account(STRATEGY)?;
    let staging = fixed_account(STAGING)?;
    // The synthetic ledger funds fixed module publishers and persistent random relayer/agent accounts.
    let genesis = InMemoryStateStore::from_head_genesis();
    let mut seeded = genesis.to_btree_map();
    disable_delayed_fields_at_genesis(&mut seeded)?;
    for account in [&assets, &flowx, &strategy, &staging] {
        let state = InMemoryStateStore::new_with_state_values(seeded);
        state.store_and_fund_account(account.clone(), 1_000_000_000, 0)?;
        seeded = state.to_btree_map();
    }
    // Recreate the random identities from disk before funding them.
    let (agent, relayer) = identities(data)?;
    for account in [&agent, &relayer] {
        let state = InMemoryStateStore::new_with_state_values(seeded);
        state.store_and_fund_account(account.clone(), 1_000_000_000, 0)?;
        seeded = state.to_btree_map();
    }
    *snapshot = seeded;
    publish(&vm, snapshot, meta, &assets, &artifacts.join("assets"))?;
    publish(&vm, snapshot, meta, &staging, &artifacts.join("staging"))?;
    publish_chunked(&vm, snapshot, meta, &flowx, &artifacts.join("clmm"))?;
    publish(&vm, snapshot, meta, &strategy, &artifacts.join("strategy"))?;
    let id = "init";
    let approve = execute_one(
        data,
        meta,
        snapshot,
        &flowx,
        Call {
            module: "0x5a17::vault",
            function: "approve_lab_assets",
            args: vec![],
            id,
            swap: None,
        },
    )?;
    require_success(&approve, "approve lab assets")?;
    // assets helpers are intentionally not VM views; metadata objects are
    // deterministic named-object addresses rooted at the assets publisher.
    let usdc = create_object_address(*assets.address(), b"tUSDC");
    let btc = create_object_address(*assets.address(), b"tBTC");
    let mint_usdc = execute_one(
        data,
        meta,
        snapshot,
        &assets,
        Call {
            module: "0xd3f1::assets",
            function: "mint",
            args: vec![
                bcs::to_bytes(&usdc)?,
                bcs::to_bytes(strategy.address())?,
                bcs::to_bytes(&10_000_000_000_000_000u64)?,
            ],
            id: "mint-usdc",
            swap: None,
        },
    )?;
    require_success(&mint_usdc, "mint pool tUSDC")?;
    let mint_btc = execute_one(
        data,
        meta,
        snapshot,
        &assets,
        Call {
            module: "0xd3f1::assets",
            function: "mint",
            args: vec![
                bcs::to_bytes(&btc)?,
                bcs::to_bytes(strategy.address())?,
                bcs::to_bytes(&10_000_000_000_000_000u64)?,
            ],
            id: "mint-btc",
            swap: None,
        },
    )?;
    require_success(&mint_btc, "mint pool tBTC")?;
    let initialize = execute_one(
        data,
        meta,
        snapshot,
        &strategy,
        Call {
            module: "0x5a17::vault",
            function: "initialize",
            args: vec![bcs::to_bytes(&instance.to_vec())?],
            id,
            swap: None,
        },
    )?;
    require_success(&initialize, "initialize strategy")?;
    let receipt = execute_one(
        data,
        meta,
        snapshot,
        &strategy,
        Call {
            module: "0x5a17::vault",
            function: "bootstrap_lab_market",
            args: vec![
                bcs::to_bytes(&10_000_000_000_000u128)?,
                bcs::to_bytes(&10_000_000_000_000_000u64)?,
                bcs::to_bytes(&10_000_000_000_000_000u64)?,
            ],
            id,
            swap: None,
        },
    )?;
    require_success(&receipt, "bootstrap lab market")?;
    meta.initialized = true;
    meta.instance = hex(instance);
    Ok(receipt)
}

/// The laboratory advances Aptos time outside transaction execution. This
/// extra checksum compares consecutive snapshots with only that one clock
/// normalized. It is not a settlement root or part of the SP1 statement.
fn without_lab_time(snapshot: &StateSnapshot) -> Result<String> {
    let mut copy = snapshot.clone();
    set_clock(&mut copy, 0)?;
    Ok(hex(state_commitment(&copy)?.as_ref()))
}

fn strategy_modules(snapshot: &StateSnapshot) -> Result<BTreeMap<String, String>> {
    let mut hashes = BTreeMap::new();
    for (package, publisher, names) in [
        ("strategy", STRATEGY, &["vault", "mandate"][..]),
        ("assets", ASSETS, &["assets"][..]),
        ("clmm", FLOWX, &["pool", "tick_math", "swap_math"][..]),
    ] {
        for &name in names {
            let key = StateKey::module(&address(publisher)?, &Identifier::new(name)?);
            let value = snapshot.get(&key).context("missing strategy module")?;
            hashes.insert(
                format!("{package}/bytecode_modules/{name}.mv"),
                sha256::sha256_hex(value.bytes()),
            );
        }
    }
    Ok(hashes)
}

/// Re-run a single signed swap from its sealed parent. No local keys or clock edits.
fn replay(dir: &Path) -> Result<Value> {
    let parent = fs::read(dir.join("parent.bcs"))?;
    let signed = fs::read(dir.join("signed-transaction.bcs"))?;
    let tx: SignedTransaction = bcs::from_bytes(&signed)?;
    ensure!(bcs::to_bytes(&tx)? == signed, "noncanonical transaction");
    let TransactionPayload::EntryFunction(call) = tx.payload() else {
        bail!("expected a Move entry");
    };
    ensure!(
        call.module() == &"0x5a17::vault".parse::<ModuleId>()?
            && call.function().as_str() == "execute_swap"
            && call.ty_args().is_empty()
            && call.args().len() == 8,
        "not a strategy swap"
    );
    let owner: Vec<u8> = canonical_arg(&call.args()[0])?;
    ensure!(owner.len() == 20, "owner must be a raw 20-byte EVM address");
    let expected_epoch: u64 = canonical_arg(&call.args()[1])?;
    let expected_action_nonce: u64 = canonical_arg(&call.args()[2])?;
    let operation: u8 = canonical_arg(&call.args()[3])?;
    let recipient: AccountAddress = canonical_arg(&call.args()[4])?;
    let amount: u64 = canonical_arg(&call.args()[5])?;
    let min_output: u64 = canonical_arg(&call.args()[6])?;
    let _: u64 = canonical_arg(&call.args()[7])?;
    ensure!(
        operation == 1 && amount > 0,
        "not a strategy swap operation"
    );
    let (version, mut snapshot) = snapshot_from_parent(&parent)?;
    let previous = without_lab_time(&snapshot)?;
    let execution_compatible = execution_compatible(&snapshot)?;
    let root = state_commitment(&snapshot)?;
    let chain_id = InMemoryStateStore::new_with_state_values(snapshot.clone())
        .get_chain_id()?
        .id();
    let batch = encode_batch(version, root, chain_id, std::slice::from_ref(&tx))?;
    ensure!(
        batch == fs::read(dir.join("batch.bcs"))?,
        "signed batch mismatch"
    );
    let before = balances_and_policy(&snapshot, &owner)?;
    let vault = vault_address(&snapshot, &owner)?;
    let before_vault_resource_sha256 = vault_resource_sha256(&snapshot, vault)?;
    ensure!(
        recipient == vault,
        "swap recipient is not the isolated vault"
    );
    let clock = StateKey::on_chain_config::<CurrentTimeMicroseconds>()?;
    let time: CurrentTimeMicroseconds =
        bcs::from_bytes(snapshot.get(&clock).context("clock")?.bytes())?;
    let native = ranvier_aptos_executor::wire::execute_serial_transition(&parent, &batch)?;
    ensure!(
        native.parent_version == version,
        "native parent version mismatch"
    );
    ensure!(native.chain_id == chain_id, "native chain id mismatch");
    ensure!(
        native.parent_root == format!("{root:x}"),
        "native parent root mismatch"
    );
    ensure!(
        native.outputs_bcs == fs::read(dir.join("output.bcs"))?,
        "output mismatch"
    );
    let outputs: Vec<TransactionOutput> = bcs::from_bytes(&native.outputs_bcs)?;
    ensure!(
        matches!(outputs.as_slice(), [o] if matches!(o.status(),
        TransactionStatus::Keep(ExecutionStatus::Success))),
        "not a successful VM swap"
    );
    apply_outputs(&mut snapshot, &outputs);
    let after = balances_and_policy(&snapshot, &owner)?;
    let after_vault_resource_sha256 = vault_resource_sha256(&snapshot, vault)?;
    let receipt = execution_receipt(&outputs[0])?;
    ensure!(receipt.vault == vault, "receipt vault mismatch");
    ensure!(receipt.agent == tx.sender(), "receipt agent mismatch");
    ensure!(receipt.epoch == expected_epoch, "receipt epoch mismatch");
    ensure!(
        receipt.action_nonce == expected_action_nonce,
        "receipt action nonce mismatch"
    );
    ensure!(receipt.amount_in == amount, "receipt input mismatch");
    ensure!(
        receipt.min_output == min_output,
        "receipt minimum output mismatch"
    );
    ensure!(
        receipt.amount_out >= receipt.min_output,
        "receipt output below minimum"
    );
    ensure!(
        receipt.spent_after >= receipt.amount_in,
        "receipt cumulative spending is invalid"
    );
    let after_btc = after["btc"].as_u64().context("invalid post tBTC balance")?;
    let before_btc = before["btc"].as_u64().context("invalid pre tBTC balance")?;
    ensure!(
        after_btc.checked_sub(before_btc) == Some(receipt.amount_out),
        "receipt output does not match vault balance delta"
    );
    let raw_policy = view(&snapshot, "policy", vec![bcs::to_bytes(&owner)?])?;
    ensure!(raw_policy.len() == 9, "unexpected post-swap policy result");
    let spent_after: u64 = bcs::from_bytes(&raw_policy[3])?;
    ensure!(
        spent_after == receipt.spent_after,
        "receipt cumulative spending mismatch"
    );
    let post_root = state_commitment(&snapshot)?;
    ensure!(
        native.final_root == format!("{post_root:x}"),
        "native final root mismatch"
    );
    let mut execution_public = Vec::with_capacity(282);
    execution_public.extend_from_slice(b"RVAE");
    execution_public.push(1);
    execution_public.push(chain_id);
    execution_public.extend_from_slice(&version.to_be_bytes());
    execution_public.extend_from_slice(root.as_ref());
    execution_public.extend_from_slice(post_root.as_ref());
    execution_public.extend_from_slice(&sha256::sha256(&signed));
    execution_public.extend_from_slice(&sha256::sha256(&native.outputs_bcs));
    execution_public.extend_from_slice(vault.as_ref());
    execution_public.extend_from_slice(tx.sender().as_ref());
    execution_public.extend_from_slice(&owner);
    execution_public.extend_from_slice(&(time.microseconds / 1_000_000).to_be_bytes());
    execution_public.extend_from_slice(&receipt.epoch.to_be_bytes());
    execution_public.extend_from_slice(&receipt.action_nonce.to_be_bytes());
    execution_public.extend_from_slice(&receipt.amount_in.to_be_bytes());
    execution_public.extend_from_slice(&receipt.amount_out.to_be_bytes());
    execution_public.extend_from_slice(&receipt.min_output.to_be_bytes());
    execution_public.extend_from_slice(&receipt.spent_after.to_be_bytes());
    ensure!(
        execution_public.len() == 282,
        "invalid execution public ABI length"
    );
    Ok(json!({
        "owner": hex(&owner), "agent": evm_agent(tx.sender()),
        "executedAt": time.microseconds / 1_000_000, "gasUsed": outputs[0].gas_used(),
        "preRoot":native.parent_root, "postRoot":native.final_root,
        "txHash":format!("0x{}", sha256::sha256_hex(&signed)),
        "amount":amount, "before":before, "after":after,
        "beforeVaultResourceSha256": before_vault_resource_sha256,
        "parentVersion": version, "previousSnapshot": previous, "nextSnapshot": without_lab_time(&snapshot)?,
        "vault": hex(vault.as_ref()),
        "afterVaultResourceSha256": after_vault_resource_sha256,
        "executionCompatible": execution_compatible,
        "executionPublic": hex(&execution_public), "executionPublicBytes": execution_public.len()
    }))
}

/// Replay both exact faucet calls from the first grant's post-state. The
/// caller supplies no keys, clock changes, owner override or replacement gas.
fn replay_seeds(
    dir: &Path,
    version: u64,
    snapshot: &mut StateSnapshot,
    vault: AccountAddress,
) -> Result<Vec<String>> {
    let publisher = address(ASSETS)?;
    let mut hashes = Vec::new();
    for (i, (filename, name, amount)) in [
        ("seed-usdc.bcs", b"tUSDC".as_slice(), 20_000_000_000u64),
        ("seed-btc.bcs", b"tBTC".as_slice(), 6_000_000u64),
    ]
    .into_iter()
    .enumerate()
    {
        let bytes = fs::read(dir.join(filename))?;
        let tx: SignedTransaction = bcs::from_bytes(&bytes)?;
        ensure!(
            tx.sender() == publisher && bcs::to_bytes(&tx)? == bytes,
            "unexpected test asset publisher"
        );
        tx.verify_signature()?;
        let expected = entry(
            "0xd3f1::assets",
            "mint",
            vec![
                bcs::to_bytes(&create_object_address(publisher, name))?,
                bcs::to_bytes(&vault)?,
                bcs::to_bytes(&amount)?,
            ],
        )?;
        ensure!(
            matches!(tx.payload(),TransactionPayload::EntryFunction(call) if call==&expected),
            "unexpected test funding call"
        );
        let v = version
            .checked_add(i as u64 + 1)
            .context("parent version overflow")?;
        let parent = encode_parent(v, snapshot.clone())?;
        let batch = encode_batch(v, state_commitment(snapshot)?, 4, std::slice::from_ref(&tx))?;
        let native = ranvier_aptos_executor::wire::execute_serial_transition(&parent, &batch)?;
        let outputs: Vec<TransactionOutput> = bcs::from_bytes(&native.outputs_bcs)?;
        ensure!(
            matches!(outputs.as_slice(),[o] if matches!(o.status(),TransactionStatus::Keep(ExecutionStatus::Success))),
            "test funding did not succeed"
        );
        apply_outputs(snapshot, &outputs);
        ensure!(
            native.final_root == format!("{:x}", state_commitment(snapshot)?),
            "test funding root mismatch"
        );
        hashes.push(hex(&sha256::sha256(&bytes)));
    }
    Ok(hashes)
}

/// Re-run a sealed EIP-712 mandate grant or revoke. This path only parses the original
/// signed transaction and its sealed parent/output; it never initializes the
/// local harness, reads identities, or signs a replacement transaction.
fn replay_mandate(dir: &Path) -> Result<Value> {
    let parent = fs::read(dir.join("parent.bcs"))?;
    let signed = fs::read(dir.join("signed-transaction.bcs"))?;
    let tx: SignedTransaction = bcs::from_bytes(&signed)?;
    ensure!(bcs::to_bytes(&tx)? == signed, "noncanonical transaction");
    let TransactionPayload::EntryFunction(call) = tx.payload() else {
        bail!("expected a Move entry");
    };
    ensure!(
        call.module() == &"0x5a17::vault".parse::<ModuleId>()?
            && matches!(call.function().as_str(), "grant" | "revoke")
            && call.ty_args().is_empty()
            && call.args().len() == 8,
        "not a strategy mandate"
    );
    let action = if call.function().as_str() == "grant" {
        "Grant"
    } else {
        "Revoke"
    };
    let owner: Vec<u8> = canonical_arg(&call.args()[0])?;
    ensure!(owner.len() == 20, "owner must be a raw 20-byte EVM address");
    let agent: AccountAddress = canonical_arg(&call.args()[1])?;
    let budget: u64 = canonical_arg(&call.args()[2])?;
    let cap: u64 = canonical_arg(&call.args()[3])?;
    let slippage_bps: u64 = canonical_arg(&call.args()[4])?;
    let expires_at: u64 = canonical_arg(&call.args()[5])?;
    let nonce: u64 = canonical_arg(&call.args()[6])?;
    let signature: Vec<u8> = canonical_arg(&call.args()[7])?;
    let (version, mut snapshot) = snapshot_from_parent(&parent)?;
    let previous = without_lab_time(&snapshot)?;
    let root = state_commitment(&snapshot)?;
    let chain_id = InMemoryStateStore::new_with_state_values(snapshot.clone())
        .get_chain_id()?
        .id();
    let batch = fs::read(dir.join("batch.bcs"))?;
    ensure!(
        encode_batch(version, root, chain_id, std::slice::from_ref(&tx))? == batch,
        "signed batch mismatch"
    );
    let vault = vault_address(&snapshot, &owner)?;
    let prior_resource = if nonce == 0 {
        None
    } else {
        Some(vault_resource_sha256(&snapshot, vault)?)
    };
    let clock = StateKey::on_chain_config::<CurrentTimeMicroseconds>()?;
    let time: CurrentTimeMicroseconds =
        bcs::from_bytes(snapshot.get(&clock).context("clock")?.bytes())?;
    let native = ranvier_aptos_executor::wire::execute_serial_transition(&parent, &batch)?;
    ensure!(
        native.parent_version == version,
        "native parent version mismatch"
    );
    ensure!(native.chain_id == chain_id, "native chain id mismatch");
    ensure!(
        native.parent_root == format!("{root:x}"),
        "native parent root mismatch"
    );
    ensure!(
        native.outputs_bcs == fs::read(dir.join("output.bcs"))?,
        "output mismatch"
    );
    let outputs: Vec<TransactionOutput> = bcs::from_bytes(&native.outputs_bcs)?;
    ensure!(
        matches!(outputs.as_slice(), [o] if matches!(o.status(), TransactionStatus::Keep(ExecutionStatus::Success))),
        "not a successful mandate"
    );
    apply_outputs(&mut snapshot, &outputs);
    let policy = balances_and_policy(&snapshot, &owner)?;
    ensure!(
        policy["epoch"] == nonce.checked_add(1).context("mandate overflow")?,
        "wrong grant epoch"
    );
    ensure!(
        policy["agent"] == evm_agent(agent),
        "mandate agent mismatch"
    );
    if action == "Grant" {
        ensure!(policy["budget"] == budget, "mandate budget mismatch");
        ensure!(policy["cap"] == cap, "mandate cap mismatch");
        ensure!(
            policy["slippageBps"] == slippage_bps,
            "mandate slippage mismatch"
        );
        ensure!(policy["expiresAt"] == expires_at, "mandate expiry mismatch");
        ensure!(
            policy["enabled"] == Value::Bool(true),
            "mandate is not active"
        );
    } else {
        ensure!(
            policy["enabled"] == Value::Bool(false),
            "mandate revoke did not disable the vault"
        );
    }
    let post_root = state_commitment(&snapshot)?;
    ensure!(
        native.final_root == format!("{post_root:x}"),
        "native final root mismatch"
    );
    let seeds = if action == "Grant"
        && nonce == 0
        && (dir.join("seed-usdc.bcs").exists() || dir.join("seed-btc.bcs").exists())
    {
        replay_seeds(dir, version, &mut snapshot, vault)?
    } else {
        Vec::new()
    };
    Ok(json!({
        "parentVersion": version, "previousSnapshot": previous, "nextSnapshot": without_lab_time(&snapshot)?,
        "funding": seeds, "head": hex(state_commitment(&snapshot)?.as_ref()),
        "modules": strategy_modules(&snapshot)?, "policy": balances_and_policy(&snapshot, &owner)?,
        "gasUsed": outputs[0].gas_used(),
        "action": action, "owner": hex(&owner), "agent": evm_agent(agent), "vault": hex(vault.as_ref()),
        "budget": budget, "cap": cap, "slippageBps": slippage_bps,
        "expiresAt": expires_at, "nonce": nonce,
        "epoch": policy["epoch"].clone(), "executedAt": time.microseconds / 1_000_000,
        "txHash": format!("0x{}", sha256::sha256_hex(&signed)),
        "preRoot": native.parent_root, "postRoot": native.final_root,
        "vaultResourceSha256": vault_resource_sha256(&snapshot, vault)?,
        "beforeVaultResourceSha256": prior_resource,
        "signature": hex(&signature),
    }))
}

/// Re-run a sealed rejected swap and prove that the vault itself was untouched.
/// A kept Move abort still charges gas and advances the sender sequence, so the
/// global state root may change; vault balances, policy, and resource bytes may not.
fn replay_abort(dir: &Path) -> Result<Value> {
    let parent = fs::read(dir.join("parent.bcs"))?;
    let signed = fs::read(dir.join("signed-transaction.bcs"))?;
    let tx: SignedTransaction = bcs::from_bytes(&signed)?;
    ensure!(bcs::to_bytes(&tx)? == signed, "noncanonical transaction");
    let TransactionPayload::EntryFunction(call) = tx.payload() else {
        bail!("expected a Move entry");
    };
    ensure!(
        call.module() == &"0x5a17::vault".parse::<ModuleId>()?
            && call.function().as_str() == "execute_swap"
            && call.ty_args().is_empty()
            && call.args().len() == 8,
        "not a strategy swap"
    );
    let owner: Vec<u8> = canonical_arg(&call.args()[0])?;
    ensure!(owner.len() == 20, "owner must be a raw 20-byte EVM address");
    let _: u64 = canonical_arg(&call.args()[1])?;
    let _: u64 = canonical_arg(&call.args()[2])?;
    let _: u8 = canonical_arg(&call.args()[3])?;
    let _: AccountAddress = canonical_arg(&call.args()[4])?;
    let amount: u64 = canonical_arg(&call.args()[5])?;
    let _: u64 = canonical_arg(&call.args()[6])?;
    let _: u64 = canonical_arg(&call.args()[7])?;
    let (version, mut snapshot) = snapshot_from_parent(&parent)?;
    let previous = without_lab_time(&snapshot)?;
    let root = state_commitment(&snapshot)?;
    let chain_id = InMemoryStateStore::new_with_state_values(snapshot.clone())
        .get_chain_id()?
        .id();
    let batch = fs::read(dir.join("batch.bcs"))?;
    ensure!(
        encode_batch(version, root, chain_id, std::slice::from_ref(&tx))? == batch,
        "signed batch mismatch"
    );
    let before = balances_and_policy(&snapshot, &owner)?;
    let vault = vault_address(&snapshot, &owner)?;
    let before_vault_resource_sha256 = vault_resource_sha256(&snapshot, vault)?;
    let clock = StateKey::on_chain_config::<CurrentTimeMicroseconds>()?;
    let time: CurrentTimeMicroseconds =
        bcs::from_bytes(snapshot.get(&clock).context("clock")?.bytes())?;
    let native = ranvier_aptos_executor::wire::execute_serial_transition(&parent, &batch)?;
    ensure!(
        native.parent_version == version,
        "native parent version mismatch"
    );
    ensure!(native.chain_id == chain_id, "native chain id mismatch");
    ensure!(
        native.parent_root == format!("{root:x}"),
        "native parent root mismatch"
    );
    ensure!(
        native.outputs_bcs == fs::read(dir.join("output.bcs"))?,
        "output mismatch"
    );
    let outputs: Vec<TransactionOutput> = bcs::from_bytes(&native.outputs_bcs)?;
    let code = match outputs.as_slice() {
        [output] => match output.status() {
            TransactionStatus::Keep(ExecutionStatus::MoveAbort {
                location: move_core_types::vm_status::AbortLocation::Module(module),
                code,
                ..
            }) if module == call.module() => *code,
            _ => bail!("expected a kept strategy vault abort"),
        },
        _ => bail!("expected one VM output"),
    };
    ensure!(
        matches!(code, 6 | 9 | 10 | 11 | 20 | 21),
        "abort is not a denied vault guard: {code}"
    );
    apply_outputs(&mut snapshot, &outputs);
    let after = balances_and_policy(&snapshot, &owner)?;
    let after_vault_resource_sha256 = vault_resource_sha256(&snapshot, vault)?;
    ensure!(
        before == after,
        "aborted swap changed vault balances or policy"
    );
    ensure!(
        before_vault_resource_sha256 == after_vault_resource_sha256,
        "aborted swap changed vault resource"
    );
    let post_root = state_commitment(&snapshot)?;
    ensure!(
        native.final_root == format!("{post_root:x}"),
        "native final root mismatch"
    );
    Ok(json!({
        "parentVersion": version, "previousSnapshot": previous, "nextSnapshot": without_lab_time(&snapshot)?,
        "amount": amount, "agent": evm_agent(tx.sender()), "executedAt": time.microseconds / 1_000_000,
        "owner": hex(&owner), "vault": hex(vault.as_ref()), "code": format!("move_abort:{code}"),
        "abortModule": abort_location(outputs[0].status()), "txHash": format!("0x{}", sha256::sha256_hex(&signed)),
        "preRoot": native.parent_root, "postRoot": native.final_root, "root": native.final_root,
        "policy": after, "gasUsed": outputs[0].gas_used(),
        "vaultResourceSha256": after_vault_resource_sha256,
    }))
}

fn run(data: PathBuf, artifacts: PathBuf, request: Request) -> Result<Value> {
    match request.op.as_str() {
        "replay" => return replay(&data),
        "replay-mandate" => return replay_mandate(&data),
        "replay-abort" => return replay_abort(&data),
        _ => {}
    }
    fs::create_dir_all(&data)?;
    fs::create_dir_all(&artifacts)?;
    let meta_path = data.join("meta.json");
    let head_path = data.join("ledger-head.bcs");
    let mut meta: Meta = read_json(&meta_path)?;
    let (agent, relayer) = identities(&data)?;
    if request.op == "init" {
        ensure!(!meta.initialized, "already initialized");
        let instance = dehex(
            request
                .instance
                .as_deref()
                .context("instance is required")?,
        )?;
        let mut snapshot = StateSnapshot::new();
        let receipt = initialize(&data, &artifacts, &mut meta, &mut snapshot, &instance)?;
        write_atomic(&head_path, &encode_parent(meta.version, snapshot.clone())?)?;
        save_json(&meta_path, &meta)?;
        return Ok(
            json!({"agent":evm_agent(*agent.address()),"instance":meta.instance,"head":format!("{:x}",state_commitment(&snapshot)?),"receipt":receipt,"profile":PROFILE,"trustedTime":meta.logical_time_secs}),
        );
    }
    ensure!(meta.initialized && head_path.exists(), "run init first");
    let (_, mut snapshot) = snapshot_from_parent(&fs::read(&head_path)?)?;
    let owner = owner_bytes(&request)?;
    let mut receipt = None;
    if request.op != "state" {
        let current = now_secs()?;
        meta.logical_time_secs = meta.logical_time_secs.max(current);
        set_clock(&mut snapshot, meta.logical_time_secs)?;
    }
    match request.op.as_str() {
        "state" => {}
        "grant" | "revoke" => {
            let function = request.op.as_str();
            let args = vec![
                bcs::to_bytes(&owner)?,
                bcs::to_bytes(agent.address())?,
                bcs::to_bytes(&request.budget.context("budget")?)?,
                bcs::to_bytes(&request.cap.context("cap")?)?,
                bcs::to_bytes(&request.slippage_bps.context("slippageBps")?)?,
                bcs::to_bytes(&request.expires_at.context("expiresAt")?)?,
                bcs::to_bytes(&request.nonce.context("nonce")?)?,
                bcs::to_bytes(&dehex(request.signature.as_deref().context("signature")?)?)?,
            ];
            let grant_receipt = execute_one(
                &data,
                &mut meta,
                &mut snapshot,
                &relayer,
                Call {
                    module: "0x5a17::vault",
                    function,
                    args,
                    id: request.id.as_deref().unwrap_or(function),
                    swap: None,
                },
            )?;
            // An invalid grant may not have created a vault at all. Report the
            // original VM abort, not a secondary error from reading its state.
            if grant_receipt["ok"] != Value::Bool(true) {
                return Ok(json!({"receipt": grant_receipt}));
            }
            if request.op == "grant" && request.nonce == Some(0) {
                let vault = vault_address(&snapshot, &owner)?;
                let usdc = create_object_address(address(ASSETS)?, b"tUSDC");
                let btc = create_object_address(address(ASSETS)?, b"tBTC");
                let seed = execute_one(
                    &data,
                    &mut meta,
                    &mut snapshot,
                    &fixed_account(ASSETS)?,
                    Call {
                        module: "0xd3f1::assets",
                        function: "mint",
                        args: vec![
                            bcs::to_bytes(&usdc)?,
                            bcs::to_bytes(&vault)?,
                            bcs::to_bytes(&20_000_000_000u64)?,
                        ],
                        id: "seed-usdc",
                        swap: None,
                    },
                )?;
                require_success(&seed, "seed vault tUSDC")?;
                let btc_seed = execute_one(
                    &data,
                    &mut meta,
                    &mut snapshot,
                    &fixed_account(ASSETS)?,
                    Call {
                        module: "0xd3f1::assets",
                        function: "mint",
                        args: vec![
                            bcs::to_bytes(&btc)?,
                            bcs::to_bytes(&vault)?,
                            bcs::to_bytes(&6_000_000u64)?,
                        ],
                        id: "seed-btc",
                        swap: None,
                    },
                )?;
                require_success(&btc_seed, "seed vault tBTC")?;
                let mut combined = grant_receipt;
                combined["seedReceipt"] = seed;
                combined["seedBtcReceipt"] = btc_seed;
                receipt = Some(combined);
            } else {
                receipt = Some(grant_receipt);
            }
        }
        "swap" | "limit" | "slip" | "transfer" => {
            let whole = request.amount.context("amount")?;
            let amount = whole.checked_mul(1_000_000).context("amount overflow")?;
            let min_output = match request.op.as_str() {
                "slip" => 0,
                // Must match vault::minimum_output's ceiling division; a
                // rounded-down host floor is intentionally rejected on-chain.
                _ => {
                    amount
                        .saturating_mul(10_000 - request.slippage_bps.unwrap_or(50))
                        .saturating_add(7_999_999)
                        / 8_000_000
                }
            };
            // `transfer` deliberately targets the sole execution entry with a
            // forbidden operation and external recipient; it cannot become an
            // arbitrary-send path.
            let owner_arg = owner.clone();
            let policy = balances_and_policy(&snapshot, &owner)?;
            let expected_epoch = request
                .epoch
                .unwrap_or(policy["epoch"].as_u64().context("invalid vault epoch")?);
            let expected_action_nonce = request.action_nonce.unwrap_or(
                policy["actionNonce"]
                    .as_u64()
                    .context("invalid action nonce")?,
            );
            let deadline = meta.logical_time_secs;
            let vault = vault_address(&snapshot, &owner)?;
            let operation = if request.op == "transfer" { 0u8 } else { 1u8 };
            let recipient = if request.op == "transfer" {
                AccountAddress::ZERO
            } else {
                vault
            };
            let before_btc = policy["btc"].as_u64().context("invalid tBTC balance")?;
            let swap_receipt = execute_one(
                &data,
                &mut meta,
                &mut snapshot,
                &agent,
                Call {
                    module: "0x5a17::vault",
                    function: "execute_swap",
                    args: vec![
                        bcs::to_bytes(&owner_arg)?,
                        bcs::to_bytes(&expected_epoch)?,
                        bcs::to_bytes(&expected_action_nonce)?,
                        bcs::to_bytes(&operation)?,
                        bcs::to_bytes(&recipient)?,
                        bcs::to_bytes(&amount)?,
                        bcs::to_bytes(&min_output)?,
                        bcs::to_bytes(&deadline)?,
                    ],
                    id: request.id.as_deref().unwrap_or(&request.op),
                    swap: Some((&owner, before_btc)),
                },
            )?;
            receipt = Some(swap_receipt);
        }
        other => bail!("unknown op {other}"),
    }
    let policy = if request.op == "state" {
        balances_and_policy(&snapshot, &owner).unwrap_or_else(|_| json!({"agent":evm_agent(*agent.address()),"usdc":0u64,"btc":0u64,"cap":0u64,"budget":0u64,"used":0u64,"slippageBps":0u64,"expiresAt":0u64,"epoch":0u64,"actionNonce":0u64,"enabled":false}))
    } else {
        balances_and_policy(&snapshot, &owner)?
    };
    let head = format!("{:x}", state_commitment(&snapshot)?);
    // Publish the canonical 32-byte Move resource-account address only when
    // this owner already has a vault. This keeps an invalid first grant's
    // early response unchanged, while binding all real vault operations to
    // their isolated reserve account.
    let vault = vault_address(&snapshot, &owner).ok();
    if request.op != "state" {
        write_atomic(&head_path, &encode_parent(meta.version, snapshot)?)?;
        save_json(&meta_path, &meta)?;
    }
    let mut out = policy;
    out["instance"] = meta.instance.into();
    out["owner"] = request.owner.unwrap_or_default().into();
    out["head"] = head.into();
    out["trustedTime"] = meta.logical_time_secs.into();
    out["profile"] = PROFILE.into();
    if let Some(vault) = vault {
        out["vault"] = hex(vault.as_ref()).into();
    }
    if let Some(receipt) = receipt {
        out["receipt"] = receipt;
    }
    Ok(out)
}

fn main() {
    let result = (|| -> Result<Value> {
        let mut args = std::env::args_os().skip(1);
        let data = PathBuf::from(
            args.next()
                .context("usage: autopilot DATA_DIR ARTIFACTS_DIR")?,
        );
        let artifacts = PathBuf::from(
            args.next()
                .context("usage: autopilot DATA_DIR ARTIFACTS_DIR")?,
        );
        ensure!(
            args.next().is_none(),
            "usage: autopilot DATA_DIR ARTIFACTS_DIR"
        );
        let mut input = String::new();
        io::stdin().read_to_string(&mut input)?;
        run(data, artifacts, serde_json::from_str(&input)?)
    })();
    match result {
        Ok(value) => println!(
            "{}",
            serde_json::to_string(&value).expect("JSON serializes")
        ),
        Err(error) => println!("{}", json!({"ok":false,"error":format!("{error:#}" )})),
    }
}
