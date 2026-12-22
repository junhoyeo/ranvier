// SPDX-License-Identifier: AGPL-3.0-or-later
//! Private, persistent Aave Move supply-vault runner for the local demo.
//!
//! It only uses the in-process Aptos VM.  Nothing in this binary opens a
//! socket or contacts an Aptos/Ethereum RPC endpoint.
use anyhow::{anyhow, bail, ensure, Context, Result};
use aptos_crypto::ed25519::{Ed25519PrivateKey, Ed25519PublicKey};
use aptos_transaction_simulation::{Account, InMemoryStateStore, SimulationStateStore};
use aptos_types::{
    account_address::{create_object_address, create_resource_address, AccountAddress},
    on_chain_config::{CurrentTimeMicroseconds, FeatureFlag, Features},
    state_store::{state_key::StateKey, state_value::StateValue},
    transaction::{EntryFunction, ExecutionStatus, SignedTransaction, TransactionStatus},
};
use move_core_types::{identifier::Identifier, language_storage::StructTag};
use ranvier_aptos_executor::{
    apply_outputs, state_commitment,
    wire::{decode_snapshot, encode_parent},
    AptosExecutor, ExecutionSettings, StateSnapshot,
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

const ASSET_PUBLISHER: &str = "0x49";
const NATIVE: &str = "0x50";
/// 0.001 APT, charged to the vault by each supply or withdrawal.
const FEE: u64 = 100_000;
/// The test asset every new owner starts with. Its object address follows from the symbol.
const ASSET_SYMBOL: &str = "tUSDC";
const ASSET_DECIMALS: u8 = 6;
const OWNER_SEED: u64 = 1_000 * 10u64.pow(ASSET_DECIMALS as u32);

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Request {
    op: String,
    evm_owner: Option<String>,
    timestamp: Option<u64>,
    amount: Option<u64>,
    fee_buffer: Option<u64>,
    cap: Option<u64>,
    expires_at: Option<u64>,
}
#[derive(Default, Serialize, Deserialize)]
struct Meta {
    initialized: bool,
    version: u64,
    sequences: BTreeMap<String, u64>,
}
#[derive(Serialize, Deserialize)]
struct KeyFile {
    owner_seed: String,
    agent_seed: String,
}

fn dehex(s: &str) -> Result<Vec<u8>> {
    sha256::hex_decode(s.strip_prefix("0x").unwrap_or(s)).map_err(|e| anyhow!(e))
}
fn hex32(a: AccountAddress) -> String {
    format!("0x{}", sha256::hex(&a.to_vec()))
}
fn write_atomic(path: &Path, data: &[u8]) -> Result<()> {
    let tmp = path.with_extension("tmp");
    fs::write(&tmp, data)?;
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
fn key_account(seed: &[u8]) -> Result<Account> {
    let key = Ed25519PrivateKey::try_from(seed)?;
    let public = Ed25519PublicKey::from(&key);
    Ok(Account::with_keypair(key, public))
}
fn addr(s: &str) -> Result<AccountAddress> {
    Ok(AccountAddress::from_hex_literal(s)?)
}
fn fixed(s: &str) -> Result<Account> {
    Ok(Account::new_genesis_account(addr(s)?))
}
fn entry(module: &str, function: &str, args: Vec<Vec<u8>>) -> Result<EntryFunction> {
    Ok(EntryFunction::new(
        module.parse()?,
        Identifier::new(function)?,
        vec![],
        args,
    ))
}
fn now() -> Result<u64> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())
}
fn signed(
    a: &Account,
    sequence: u64,
    module: &str,
    function: &str,
    args: Vec<Vec<u8>>,
) -> Result<SignedTransaction> {
    Ok(a.transaction()
        .sequence_number(sequence)
        .gas_unit_price(100)
        .max_gas_amount(2_000_000)
        .ttl(now()?.saturating_add(300))
        .entry_function(entry(module, function, args)?)
        .sign())
}
fn sequence(meta: &Meta, account: &Account) -> u64 {
    *meta
        .sequences
        .get(&account.address().to_hex_literal())
        .unwrap_or(&0)
}
fn advance(meta: &mut Meta, a: &Account, status: &TransactionStatus) {
    if matches!(status, TransactionStatus::Keep(_)) {
        let next = sequence(meta, a) + 1;
        meta.sequences.insert(a.address().to_hex_literal(), next);
    }
}
fn amount256(v: u64) -> [u8; 32] {
    let mut x = [0; 32];
    x[..8].copy_from_slice(&v.to_le_bytes());
    x
}
fn state_from(path: &Path) -> Result<(u64, StateSnapshot)> {
    let decoded = decode_snapshot(&fs::read(path)?)?;
    let mut out = StateSnapshot::new();
    for (k, v) in decoded.entries {
        out.insert(bcs::from_bytes(&k)?, bcs::from_bytes(&v)?);
    }
    Ok((decoded.version, out))
}
fn set_clock(snapshot: &mut StateSnapshot, seconds: u64) -> Result<()> {
    let key = StateKey::on_chain_config::<CurrentTimeMicroseconds>()?;
    let old = snapshot.get(&key).context("missing Aptos clock")?;
    let mut current: CurrentTimeMicroseconds = bcs::from_bytes(old.bytes())?;
    current.microseconds = seconds
        .checked_mul(1_000_000)
        .context("timestamp overflow")?;
    snapshot.insert(
        key,
        StateValue::new_with_metadata(bcs::to_bytes(&current)?.into(), old.metadata().clone()),
    );
    Ok(())
}
fn disable_delayed(snapshot: &mut StateSnapshot) -> Result<()> {
    let key = StateKey::on_chain_config::<Features>()?;
    let old = snapshot.get(&key).context("missing features")?;
    let mut flags: Features = bcs::from_bytes(old.bytes())?;
    flags.disable(FeatureFlag::AGGREGATOR_V2_DELAYED_FIELDS);
    snapshot.insert(
        key,
        StateValue::new_with_metadata(bcs::to_bytes(&flags)?.into(), old.metadata().clone()),
    );
    Ok(())
}

fn wallet_dir(root: &Path, evm: &str) -> Result<PathBuf> {
    let raw = dehex(evm)?;
    ensure!(
        raw.len() == 20,
        "evmOwner must be 0x followed by 40 hex characters"
    );
    let path = root.join("wallets").join(sha256::hex(&raw));
    fs::create_dir_all(&path)?;
    Ok(path)
}
fn identities(root: &Path, evm: &str) -> Result<(Account, Account)> {
    let path = wallet_dir(root, evm)?.join("keys.json");
    let keys: KeyFile = if path.exists() {
        serde_json::from_slice(&fs::read(&path)?)?
    } else {
        let o = Account::new();
        let a = Account::new();
        let stored = KeyFile {
            owner_seed: format!("0x{}", sha256::hex(&o.privkey.to_bytes())),
            agent_seed: format!("0x{}", sha256::hex(&a.privkey.to_bytes())),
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
        key_account(&dehex(&keys.owner_seed)?)?,
        key_account(&dehex(&keys.agent_seed)?)?,
    ))
}

fn run_tx(
    vm: &AptosExecutor,
    snapshot: &mut StateSnapshot,
    meta: &mut Meta,
    signer: &Account,
    module: &str,
    function: &str,
    args: Vec<Vec<u8>>,
) -> Result<(bool, String, String)> {
    let tx = signed(signer, sequence(meta, signer), module, function, args)?;
    let hash = format!("0x{}", sha256::sha256_hex(&bcs::to_bytes(&tx)?));
    let state = InMemoryStateStore::new_with_state_values(snapshot.clone());
    let out = vm
        .execute(&state, vec![tx], Mode::SequentialOnly)?
        .remove(0);
    let ok = matches!(
        out.status(),
        TransactionStatus::Keep(ExecutionStatus::Success)
    );
    let status = match out.status() {
        TransactionStatus::Keep(ExecutionStatus::MoveAbort { code, .. }) => {
            format!("move abort {code}")
        }
        TransactionStatus::Keep(ExecutionStatus::Success) => "success".into(),
        x => format!("{x:?}"),
    };
    apply_outputs(snapshot, std::slice::from_ref(&out));
    advance(meta, signer, out.status());
    meta.version += 1;
    Ok((ok, status, hash))
}
fn publish_chunked(
    vm: &AptosExecutor,
    snapshot: &mut StateSnapshot,
    meta: &mut Meta,
    signer: &Account,
    package: &Path,
) -> Result<()> {
    let metadata = fs::read(package.join("package-metadata.bcs"))?;
    let mut files: Vec<_> = fs::read_dir(package.join("bytecode_modules"))?
        .map(|x| x.map(|v| v.path()))
        .collect::<std::io::Result<_>>()?;
    files.retain(|p| p.extension().is_some_and(|x| x == "mv"));
    files.sort();
    let modules: Vec<Vec<u8>> = files
        .into_iter()
        .map(fs::read)
        .collect::<std::io::Result<_>>()?;
    // Metadata for AavePool alone exceeds Aptos' ordinary transaction cap.
    // The staging module accepts it over multiple normal, signed chunks.
    for part in metadata.chunks(30_000) {
        let (ok, status, _) = run_tx(
            vm,
            snapshot,
            meta,
            signer,
            "0xcafe::large_packages",
            "stage_code_chunk",
            vec![
                bcs::to_bytes(&part.to_vec())?,
                bcs::to_bytes(&Vec::<u16>::new())?,
                bcs::to_bytes(&Vec::<Vec<u8>>::new())?,
            ],
        )?;
        ensure!(ok, "staging metadata: {status}");
    }
    for (part, group) in modules.chunks(4).enumerate() {
        let indices: Vec<u16> = (part * 4..part * 4 + group.len())
            .map(|x| x as u16)
            .collect();
        let name = if part + 1 == modules.chunks(4).len() {
            "stage_code_chunk_and_publish_to_account"
        } else {
            "stage_code_chunk"
        };
        let (ok, status, _) = run_tx(
            vm,
            snapshot,
            meta,
            signer,
            "0xcafe::large_packages",
            name,
            vec![
                bcs::to_bytes(&Vec::<u8>::new())?,
                bcs::to_bytes(&indices)?,
                bcs::to_bytes(&group.to_vec())?,
            ],
        )?;
        ensure!(ok, "publish {}: {status}", package.display());
    }
    Ok(())
}
fn initialize(root: &Path, packages: &Path) -> Result<()> {
    let ledger = root.join("ledger.bcs");
    if ledger.exists() {
        return Ok(());
    }
    fs::create_dir_all(root)?;
    let vm = AptosExecutor::new(ExecutionSettings::default())?;
    let genesis = InMemoryStateStore::from_head_genesis();
    let mut snapshot = genesis.to_btree_map();
    disable_delayed(&mut snapshot)?;
    set_clock(&mut snapshot, now()?)?;
    let mut meta = Meta::default();
    let staging = fixed("0xcafe")?;
    let config = fixed("0x42")?;
    let math = fixed("0x43")?;
    let acl = fixed("0x44")?;
    let feeds = fixed("0x46")?;
    let oracle = fixed("0x45")?;
    let pool = fixed("0x48")?;
    let mock = fixed("0x49")?;
    let native = fixed(NATIVE)?;
    for a in [
        &staging, &config, &math, &acl, &feeds, &oracle, &pool, &mock, &native,
    ] {
        let s = InMemoryStateStore::new_with_state_values(snapshot);
        s.store_and_fund_account(a.clone(), 1_000_000_000, 0)?;
        snapshot = s.to_btree_map();
    }
    // Staging lives at 0xcafe and carries the only chunk publisher.
    let stage_meta = fs::read(packages.join("staging/package-metadata.bcs"))?;
    let stage_module = fs::read(packages.join("staging/bytecode_modules/large_packages.mv"))?;
    let stage_module_len = stage_module.len();
    let (ok, status, _) = run_tx(
        &vm,
        &mut snapshot,
        &mut meta,
        &staging,
        "0x1::code",
        "publish_package_txn",
        vec![
            bcs::to_bytes(&stage_meta)?,
            bcs::to_bytes(&vec![stage_module])?,
        ],
    )?;
    ensure!(
        ok,
        "stage package {} metadata={} module={}: {status}",
        packages.display(),
        stage_meta.len(),
        stage_module_len
    );
    for (signer, name) in [
        (&config, "aave-config"),
        (&math, "aave-math"),
        (&acl, "aave-acl"),
        (&feeds, "local-feeds"),
        (&oracle, "aave-oracle"),
        (&pool, "aave-pool"),
        (&mock, "aave-mock-underlyings"),
        (&native, "native-lending"),
    ] {
        publish_chunked(&vm, &mut snapshot, &mut meta, signer, &packages.join(name))?;
    }
    let asset = create_object_address(addr(ASSET_PUBLISHER)?, ASSET_SYMBOL.as_bytes());
    let calls: Vec<(&Account, &str, &str, Vec<Vec<u8>>)> = vec![
        (
            &acl,
            "0x44::acl_manage",
            "add_pool_admin",
            vec![bcs::to_bytes(pool.address())?],
        ),
        (
            &mock,
            "0x49::mock_underlying_token_factory",
            "create_token",
            vec![
                bcs::to_bytes(&0u128)?,
                bcs::to_bytes(&"Ranvier Test USD Coin")?,
                bcs::to_bytes(&ASSET_SYMBOL)?,
                bcs::to_bytes(&ASSET_DECIMALS)?,
                bcs::to_bytes(&"")?,
                bcs::to_bytes(&"")?,
            ],
        ),
        (
            &pool,
            "0x48::pool_configurator",
            "init_reserves",
            vec![
                bcs::to_bytes(&vec![asset])?,
                bcs::to_bytes(&vec![*pool.address()])?,
                bcs::to_bytes(&vec!["Ranvier receipt"])?,
                bcs::to_bytes(&vec![format!("a{ASSET_SYMBOL}")])?,
                bcs::to_bytes(&vec!["Ranvier debt"])?,
                bcs::to_bytes(&vec![format!("v{ASSET_SYMBOL}")])?,
                bcs::to_bytes(&vec![Option::<AccountAddress>::None])?,
                bcs::to_bytes(&vec![amount256(400)])?,
                bcs::to_bytes(&vec![amount256(100)])?,
                bcs::to_bytes(&vec![amount256(200)])?,
                bcs::to_bytes(&vec![amount256(300)])?,
            ],
        ),
        (
            &pool,
            "0x48::pool_configurator",
            "set_reserve_borrowing",
            vec![bcs::to_bytes(&asset)?, bcs::to_bytes(&false)?],
        ),
        (
            &pool,
            "0x48::pool_configurator",
            "set_apt_fee",
            vec![bcs::to_bytes(&asset)?, bcs::to_bytes(&FEE)?],
        ),
    ];
    for (signer, module, function, args) in calls {
        let (ok, status, _) = run_tx(
            &vm,
            &mut snapshot,
            &mut meta,
            signer,
            module,
            function,
            args,
        )?;
        ensure!(ok, "{module}::{function}: {status}");
    }
    meta.initialized = true;
    write_atomic(&ledger, &encode_parent(meta.version, snapshot)?)?;
    save_json(&root.join("meta.json"), &meta)?;
    Ok(())
}
fn view(snapshot: &StateSnapshot, f: &str, args: Vec<Vec<u8>>) -> Result<Vec<Vec<u8>>> {
    let state = InMemoryStateStore::new_with_state_values(snapshot.clone());
    aptos_vm::AptosVM::execute_view_function(
        &state,
        "0x50::vault".parse()?,
        Identifier::new(f)?,
        vec![],
        args,
        2_000_000,
    )
    .values
    .map_err(|e| anyhow!("view {f}: {e:?}"))
}
fn response(
    snapshot: &StateSnapshot,
    meta: &Meta,
    owner: &Account,
    agent: &Account,
    tx: Option<String>,
) -> Result<Value> {
    let asset = create_object_address(addr(ASSET_PUBLISHER)?, ASSET_SYMBOL.as_bytes());
    let vault = create_resource_address(*owner.address(), b"ranvier-native-lending-v1");
    let mut out = json!({
        "owner":hex32(*owner.address()), "agent":hex32(*agent.address()),
        "vault":hex32(vault), "asset":hex32(asset), "symbol":ASSET_SYMBOL, "decimals":ASSET_DECIMALS,
        "created":false, "active":false, "expiresAt":0, "cap":0, "supplied":0,
        "ownerBalance":0, "available":0, "receipts":"0", "feeBalance":0,
        "feeSpent":0, "feePerAction":FEE, "txHash":tx,
        "head":format!("0x{:x}",state_commitment(snapshot)?), "version":meta.version
    });
    let tag: StructTag = "0x50::vault::Vault".parse()?;
    if !snapshot.contains_key(&StateKey::resource(&vault, &tag)?) {
        ensure!(tx.is_none(), "missing vault after successful action");
        return Ok(out);
    }
    let configured = view(
        snapshot,
        "configured_asset",
        vec![bcs::to_bytes(owner.address())?],
    )?;
    ensure!(configured == [bcs::to_bytes(&asset)?], "unexpected reserve");
    let policy = view(snapshot, "policy", vec![bcs::to_bytes(owner.address())?])?;
    let receipts = view(
        snapshot,
        "receipt_balance",
        vec![bcs::to_bytes(owner.address())?],
    )?;
    let balances = view(snapshot, "balances", vec![bcs::to_bytes(owner.address())?])?;
    ensure!(
        policy.len() == 6 && receipts.len() == 1 && balances.len() == 3,
        "bad vault views"
    );
    let receipt_u256: [u8; 32] = bcs::from_bytes(&receipts[0])?;
    ensure!(
        policy[0] == bcs::to_bytes(agent.address())?,
        "unexpected vault agent"
    );
    ensure!(
        receipt_u256[8..].iter().all(|b| *b == 0),
        "receipt amount exceeds u64"
    );
    let receipt = u64::from_le_bytes(receipt_u256[..8].try_into().expect("u256 prefix"));
    out["created"] = true.into();
    out["active"] = bcs::from_bytes::<bool>(&policy[5])?.into();
    out["expiresAt"] = bcs::from_bytes::<u64>(&policy[4])?.into();
    out["cap"] = bcs::from_bytes::<u64>(&policy[1])?.into();
    out["supplied"] = bcs::from_bytes::<u64>(&policy[2])?.into();
    out["feeSpent"] = bcs::from_bytes::<u64>(&policy[3])?.into();
    out["receipts"] = receipt.to_string().into();
    out["ownerBalance"] = bcs::from_bytes::<u64>(&balances[0])?.into();
    out["available"] = bcs::from_bytes::<u64>(&balances[1])?.into();
    out["feeBalance"] = bcs::from_bytes::<u64>(&balances[2])?.into();
    Ok(out)
}
fn run(root: PathBuf, packages: PathBuf, request: Request) -> Result<Value> {
    initialize(&root, &packages)?;
    if request.op == "genesis" {
        return Ok(json!({"initialized":true}));
    }
    let evm = request
        .evm_owner
        .as_deref()
        .context("evmOwner is required")?;
    let (owner, agent) = identities(&root, evm)?;
    let ledger = root.join("ledger.bcs");
    let (version, mut snapshot) = state_from(&ledger)?;
    let mut meta: Meta = read_json(&root.join("meta.json"))?;
    ensure!(
        meta.initialized && meta.version == version,
        "inconsistent ledger metadata"
    );
    let tx = if request.op == "state" || request.op == "init" {
        None
    } else {
        let timestamp = request.timestamp.context("timestamp is required")?;
        let key = StateKey::on_chain_config::<CurrentTimeMicroseconds>()?;
        let clock: CurrentTimeMicroseconds =
            bcs::from_bytes(snapshot.get(&key).context("missing clock")?.bytes())?;
        ensure!(
            timestamp >= clock.microseconds / 1_000_000,
            "clock moved backwards"
        );
        set_clock(&mut snapshot, timestamp)?;
        let vm = AptosExecutor::new(ExecutionSettings::default())?;
        let asset = create_object_address(addr(ASSET_PUBLISHER)?, ASSET_SYMBOL.as_bytes());
        let (signer, module, function, args) = match request.op.as_str() {
            "create" => {
                let cap = request.cap.context("cap is required")?;
                let expiry = request.expires_at.context("expiresAt is required")?; // synthetic local funding occurs once before the signed user creates the vault.
                let state = InMemoryStateStore::new_with_state_values(snapshot);
                state.store_and_fund_account(owner.clone(), 1_000_000_000, 0)?;
                state.store_and_fund_account(agent.clone(), 1_000_000_000, 0)?;
                snapshot = state.to_btree_map();
                let (ok, status, _) = run_tx(
                    &vm,
                    &mut snapshot,
                    &mut meta,
                    &fixed(ASSET_PUBLISHER)?,
                    "0x49::mock_underlying_token_factory",
                    "mint",
                    vec![
                        bcs::to_bytes(owner.address())?,
                        bcs::to_bytes(&OWNER_SEED)?,
                        bcs::to_bytes(&asset)?,
                    ],
                )?;
                ensure!(ok, "seed test asset: {status}");
                (
                    &owner,
                    "0x50::vault",
                    "create",
                    vec![
                        bcs::to_bytes(agent.address())?,
                        bcs::to_bytes(&asset)?,
                        bcs::to_bytes(&cap)?,
                        bcs::to_bytes(&expiry)?,
                    ],
                )
            }
            "fund" => (
                &owner,
                "0x50::vault",
                "fund",
                vec![
                    bcs::to_bytes(&request.amount.context("amount is required")?)?,
                    bcs::to_bytes(&request.fee_buffer.unwrap_or(0))?,
                ],
            ),
            "supply" => (
                &agent,
                "0x50::vault",
                "supply_from_vault",
                vec![
                    bcs::to_bytes(owner.address())?,
                    bcs::to_bytes(&request.amount.context("amount is required")?)?,
                ],
            ),
            "withdraw" => (
                &agent,
                "0x50::vault",
                "withdraw_to_vault",
                vec![
                    bcs::to_bytes(owner.address())?,
                    bcs::to_bytes(&request.amount.context("amount is required")?)?,
                ],
            ),
            "revoke" => (&owner, "0x50::vault", "revoke", vec![]),
            "emergency" => (
                &owner,
                "0x50::vault",
                "emergency_withdraw_to_vault",
                vec![
                    bcs::to_bytes(&request.amount.context("amount is required")?)?,
                    bcs::to_bytes(&request.fee_buffer.unwrap_or(0))?,
                ],
            ),
            "redeem" => (
                &owner,
                "0x50::vault",
                "redeem_to_owner",
                vec![bcs::to_bytes(
                    &request.amount.context("amount is required")?,
                )?],
            ),
            x => bail!("unknown op {x}"),
        };
        let (ok, status, hash) = run_tx(
            &vm,
            &mut snapshot,
            &mut meta,
            signer,
            module,
            function,
            args,
        )?;
        ensure!(ok, "{status}");
        Some(hash)
    };
    if request.op != "state" {
        write_atomic(&ledger, &encode_parent(meta.version, snapshot.clone())?)?;
        save_json(&root.join("meta.json"), &meta)?;
    }
    response(&snapshot, &meta, &owner, &agent, tx)
}
fn main() {
    let result = (|| -> Result<Value> {
        let mut args = std::env::args_os().skip(1);
        let data = PathBuf::from(
            args.next()
                .context("usage: lending DATA_DIR PACKAGES_DIR")?,
        );
        let packages = PathBuf::from(
            args.next()
                .context("usage: lending DATA_DIR PACKAGES_DIR")?,
        );
        ensure!(
            args.next().is_none(),
            "usage: lending DATA_DIR PACKAGES_DIR"
        );
        let mut input = String::new();
        io::stdin().read_to_string(&mut input)?;
        run(data, packages, serde_json::from_str(&input)?)
    })();
    match result {
        Ok(value) => println!("{}", serde_json::to_string(&value).expect("JSON")),
        Err(error) => println!("{}", json!({"error":format!("{error:#}")})),
    }
}
