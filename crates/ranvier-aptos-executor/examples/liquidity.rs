// SPDX-License-Identifier: AGPL-3.0-or-later
//! Signed, in-process Aptos VM for the isolated native-liquidity test market.
//! The host serializes access to one ledger. No chain RPCs or external funds.
use anyhow::{anyhow, bail, ensure, Context, Result};
use aptos_crypto::ed25519::{Ed25519PrivateKey, Ed25519PublicKey};
use aptos_transaction_simulation::{Account, InMemoryStateStore, SimulationStateStore};
use aptos_types::{
    account_address::AccountAddress,
    on_chain_config::{CurrentTimeMicroseconds, FeatureFlag, Features},
    state_store::{state_key::StateKey, state_value::StateValue},
    transaction::{EntryFunction, ExecutionStatus, TransactionStatus},
};
use move_core_types::identifier::Identifier;
use ranvier_aptos_executor::{
    apply_outputs, state_commitment, AptosExecutor, ExecutionSettings, StateSnapshot,
};
use ranvier_core::{sha256, Mode};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    fs,
    io::{self, Read, Write},
    path::{Path, PathBuf},
};

const MODULE: &str = "0x51::market";
const FORMAT: [u8; 8] = *b"RVLP0001";
const MAX_LIQUIDITY: u64 = 60_000_000_000_000;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Request {
    op: String,
    evm_owner: Option<String>,
    timestamp: Option<u64>,
    lower: Option<i32>,
    upper: Option<i32>,
    liquidity: Option<u64>,
    position_id: Option<u64>,
    amount: Option<u64>,
    max_x: Option<u64>,
    max_y: Option<u64>,
    min_x: Option<u64>,
    min_y: Option<u64>,
}

// Keep local test identities and the exact VM snapshot in one atomic file.
// A copied ledger derives the same signer for a new wallet during previews.
#[derive(Serialize, Deserialize)]
struct Ledger {
    format: [u8; 8],
    seed: [u8; 32],
    version: u64,
    sequences: BTreeMap<AccountAddress, u64>,
    state: StateSnapshot,
}

fn address(a: AccountAddress) -> String {
    format!("0x{}", sha256::hex(&a.to_vec()))
}

impl Ledger {
    fn save(&self, path: &Path) -> Result<()> {
        let tmp = path.with_extension("tmp");
        let mut options = fs::OpenOptions::new();
        options.create(true).truncate(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&tmp)?;
        file.write_all(&bcs::to_bytes(self)?)?;
        file.sync_all()?;
        fs::rename(tmp, path)?;
        Ok(())
    }

    fn owner(&self, evm: &str) -> Result<Account> {
        let hex = evm
            .strip_prefix("0x")
            .context("evmOwner must start with 0x")?;
        ensure!(
            hex.len() == 40 && hex.bytes().all(|x| x.is_ascii_hexdigit()),
            "invalid evmOwner"
        );
        let raw = sha256::hex_decode(hex).map_err(|e| anyhow!(e))?;
        let seed = sha256::sha256(&[b"ranvier-local-lp-v1" as &[u8], &self.seed, &raw].concat());
        let key = Ed25519PrivateKey::try_from(seed.as_slice())?;
        let public = Ed25519PublicKey::from(&key);
        Ok(Account::with_keypair(key, public))
    }

    fn fund_gas(&mut self, signer: &Account) -> Result<()> {
        let store = InMemoryStateStore::new_with_state_values(std::mem::take(&mut self.state));
        store.store_and_fund_account(signer.clone(), 10_000_000_000, 0)?;
        self.state = store.to_btree_map();
        Ok(())
    }

    fn clock(&self) -> Result<u64> {
        let key = StateKey::on_chain_config::<CurrentTimeMicroseconds>()?;
        let time: CurrentTimeMicroseconds =
            bcs::from_bytes(self.state.get(&key).context("missing clock")?.bytes())?;
        Ok(time.microseconds / 1_000_000)
    }

    fn set_clock(&mut self, seconds: u64) -> Result<()> {
        let key = StateKey::on_chain_config::<CurrentTimeMicroseconds>()?;
        let old = self.state.get(&key).context("missing clock")?;
        let mut time: CurrentTimeMicroseconds = bcs::from_bytes(old.bytes())?;
        ensure!(
            seconds >= time.microseconds / 1_000_000,
            "clock moved backwards"
        );
        time.microseconds = seconds
            .checked_mul(1_000_000)
            .context("timestamp overflow")?;
        self.state.insert(
            key,
            StateValue::new_with_metadata(bcs::to_bytes(&time)?.into(), old.metadata().clone()),
        );
        Ok(())
    }

    fn call(
        &mut self,
        vm: &AptosExecutor,
        signer: &Account,
        module: &str,
        function: &str,
        args: Vec<Vec<u8>>,
    ) -> Result<String> {
        let sequence = *self.sequences.get(signer.address()).unwrap_or(&0);
        let tx = signer
            .transaction()
            .sequence_number(sequence)
            .gas_unit_price(100)
            .max_gas_amount(2_000_000)
            .ttl(self.clock()? + 300)
            .entry_function(EntryFunction::new(
                module.parse()?,
                Identifier::new(function)?,
                vec![],
                args,
            ))
            .sign();
        let hash = format!("0x{:x}", tx.committed_hash());
        let state = InMemoryStateStore::new_with_state_values(self.state.clone());
        let outputs = vm.execute(&state, vec![tx], Mode::SequentialOnly)?;
        match outputs[0].status() {
            TransactionStatus::Keep(ExecutionStatus::Success) => (),
            TransactionStatus::Keep(ExecutionStatus::MoveAbort { code, location, .. }) => {
                bail!("{function}: move abort {code} at {location:?}")
            }
            status => bail!("{function}: {status:?}"),
        }
        apply_outputs(&mut self.state, &outputs);
        self.sequences.insert(*signer.address(), sequence + 1);
        self.version += 1;
        Ok(hash)
    }

    fn publish(&mut self, vm: &AptosExecutor, signer: &Account, package: &Path) -> Result<()> {
        let metadata = fs::read(package.join("package-metadata.bcs"))?;
        let mut files: Vec<_> = fs::read_dir(package.join("bytecode_modules"))?
            .map(|x| x.map(|v| v.path()))
            .collect::<io::Result<_>>()?;
        files.retain(|p| p.extension().is_some_and(|x| x == "mv"));
        files.sort();
        let modules: Vec<Vec<u8>> = files.into_iter().map(fs::read).collect::<io::Result<_>>()?;
        ensure!(!modules.is_empty(), "empty package");
        if modules.len() == 1 {
            self.call(
                vm,
                signer,
                "0x1::code",
                "publish_package_txn",
                vec![bcs::to_bytes(&metadata)?, bcs::to_bytes(&modules)?],
            )?;
            return Ok(());
        }
        // The CLMM package exceeds the normal signed transaction size.
        let stage = "0xcafe::large_packages";
        for part in metadata.chunks(30_000) {
            self.call(
                vm,
                signer,
                stage,
                "stage_code_chunk",
                vec![
                    bcs::to_bytes(part)?,
                    bcs::to_bytes(&Vec::<u16>::new())?,
                    bcs::to_bytes(&Vec::<Vec<u8>>::new())?,
                ],
            )?;
        }
        for (i, chunk) in modules.chunks(4).enumerate() {
            let indices: Vec<u16> = (i * 4..i * 4 + chunk.len()).map(|n| n as u16).collect();
            let function = if i + 1 == modules.chunks(4).len() {
                "stage_code_chunk_and_publish_to_account"
            } else {
                "stage_code_chunk"
            };
            self.call(
                vm,
                signer,
                stage,
                function,
                vec![
                    bcs::to_bytes(&Vec::<u8>::new())?,
                    bcs::to_bytes(&indices)?,
                    bcs::to_bytes(chunk)?,
                ],
            )?;
        }
        Ok(())
    }

    fn genesis(vm: &AptosExecutor, packages: &Path) -> Result<Self> {
        let mut state = InMemoryStateStore::from_head_genesis().to_btree_map();
        let key = StateKey::on_chain_config::<Features>()?;
        let old = state.get(&key).context("missing features")?;
        let mut flags: Features = bcs::from_bytes(old.bytes())?;
        flags.disable(FeatureFlag::AGGREGATOR_V2_DELAYED_FIELDS);
        state.insert(
            key,
            StateValue::new_with_metadata(bcs::to_bytes(&flags)?.into(), old.metadata().clone()),
        );
        let mut ledger = Self {
            format: FORMAT,
            seed: Account::new().privkey.to_bytes(),
            version: 0,
            sequences: BTreeMap::new(),
            state,
        };
        let fixed = |s: &str| -> Result<Account> {
            Ok(Account::new_genesis_account(
                AccountAddress::from_hex_literal(s)?,
            ))
        };
        let staging = fixed("0xcafe")?;
        let clmm = fixed("0xc1aa")?;
        let market = fixed("0x51")?;
        let maker = fixed("0x52")?;
        for (signer, name) in [
            (&staging, "staging"),
            (&clmm, "ranvier-clmm"),
            (&market, "native-liquidity"),
        ] {
            ledger.fund_gas(signer)?;
            ledger
                .publish(vm, signer, &packages.join(name))
                .with_context(|| format!("publish {name}"))?;
        }
        ledger.fund_gas(&maker)?;
        ledger.call(vm, &clmm, MODULE, "approve", vec![])?;
        ledger.call(vm, &maker, MODULE, "fund", vec![])?;
        ledger.call(vm, &maker, MODULE, "seed", vec![])?;
        Ok(ledger)
    }
}

// BCS layout of the local Move view, including the CLMM's two's-complement ticks.
#[derive(Deserialize)]
struct Range {
    lower: u32,
    upper: u32,
    liquidity: u128,
}
#[derive(Deserialize)]
struct Detail {
    id: u64,
    position: AccountAddress,
    range: Range,
    principal_x: u64,
    principal_y: u64,
    owed_x: u64,
    owed_y: u64,
    fees_x: u64,
    fees_y: u64,
}
#[derive(Deserialize)]
struct Snapshot {
    pool: AccountAddress,
    asset_x: AccountAddress,
    asset_y: AccountAddress,
    fee_rate: u64,
    spacing: u32,
    price: u128,
    tick: u32,
    liquidity: u128,
    reserve_x: u64,
    reserve_y: u64,
    balance_x: u64,
    balance_y: u64,
    ranges: Vec<Range>,
    positions: Vec<Detail>,
    last_fee: u64,
}

fn response(
    ledger: &Ledger,
    owner: Option<&Account>,
    tx: Option<String>,
    swap: bool,
    head: String,
    version: u64,
) -> Result<Value> {
    let state = InMemoryStateStore::new_with_state_values(ledger.state.clone());
    let user = owner.map(|x| *x.address()).unwrap_or(AccountAddress::ZERO);
    let result = aptos_vm::AptosVM::execute_view_function(
        &state,
        MODULE.parse()?,
        Identifier::new("snapshot")?,
        vec![],
        vec![bcs::to_bytes(&user)?],
        2_000_000,
    )
    .values
    .map_err(|e| anyhow!("snapshot view: {e:?}"))?;
    ensure!(result.len() == 1, "invalid snapshot result");
    let s: Snapshot = bcs::from_bytes(&result[0])?;
    ensure!(s.fee_rate == 3000 && s.spacing == 60, "unexpected fee tier");
    let mut ranges = BTreeMap::<(i32, i32), u128>::new();
    for r in &s.ranges {
        if r.liquidity > 0 {
            *ranges.entry((r.lower as i32, r.upper as i32)).or_default() += r.liquidity;
        }
    }
    let ranges: Vec<_> = ranges.into_iter().map(|((lower,upper),liquidity)| {
        json!({"lower":lower, "upper":upper, "liquidity":liquidity})
    }).collect();
    let mut out = json!({
        "initialized":true, "pool":address(s.pool), "assetX":address(s.asset_x), "assetY":address(s.asset_y),
        "symbolX":"tUSDC","decimalsX":6,"symbolY":"tBTC","decimalsY":8,
        "feeRate":s.fee_rate, "tickSpacing":s.spacing, "sqrtPriceX64":s.price.to_string(),
        "currentTick":s.tick as i32, "liquidity":s.liquidity, "reserveX":s.reserve_x, "reserveY":s.reserve_y,
        "ranges":ranges, "nextPositionId":s.ranges.len()+1,
        "head":head, "version":version, "txHash":tx,
    });
    if owner.is_some() {
        out["owner"] = address(user).into();
        out["balanceX"] = s.balance_x.into();
        out["balanceY"] = s.balance_y.into();
        out["positions"] = Value::Array(s.positions.into_iter().map(|p| json!({
            "positionId":p.id,"position":address(p.position),"lower":p.range.lower as i32,"upper":p.range.upper as i32,
            "liquidity":p.range.liquidity,"principalX":p.principal_x,"principalY":p.principal_y,
            "owedX":p.owed_x,"owedY":p.owed_y,"feesX":p.fees_x,"feesY":p.fees_y,
        })).collect());
    }
    if swap {
        out["feeX"] = s.last_fee.into();
    }
    Ok(out)
}

fn arguments(request: &Request) -> Result<Vec<Vec<u8>>> {
    let id = request.position_id.unwrap_or(0);
    ensure!(id <= 128, "invalid positionId");
    let amount = |x: u64| bcs::to_bytes(&x);
    let size = || -> Result<Vec<u8>> {
        let n = request.liquidity.context("liquidity is required")?;
        ensure!((1..=MAX_LIQUIDITY).contains(&n), "invalid liquidity");
        Ok(amount(n)?)
    };
    Ok(match request.op.as_str() {
        "add" => {
            let (lo, hi) = match (request.lower, request.upper) {
                (None, None) if id > 0 => (0, 0),
                (Some(lo), Some(hi))
                    if lo >= -443580 && hi <= 443580 && lo < hi && lo % 60 == 0 && hi % 60 == 0 =>
                {
                    (lo, hi)
                }
                _ => bail!("invalid tick range"),
            };
            vec![
                amount(id)?,
                bcs::to_bytes(&(lo as u32))?,
                bcs::to_bytes(&(hi as u32))?,
                size()?,
                amount(request.max_x.context("maxX is required")?)?,
                amount(request.max_y.context("maxY is required")?)?,
            ]
        }
        "remove" => vec![
            amount(id)?,
            size()?,
            amount(request.min_x.context("minX is required")?)?,
            amount(request.min_y.context("minY is required")?)?,
        ],
        "collect" => {
            ensure!(
                request.max_x.unwrap_or(u64::MAX) == u64::MAX
                    && request.max_y.unwrap_or(u64::MAX) == u64::MAX,
                "collect requires full limits"
            );
            vec![amount(id)?]
        }
        "swap" => {
            let x = request.amount.context("amount is required")?;
            ensure!((1..=100_000_000_000).contains(&x), "invalid swap amount");
            vec![
                amount(x)?,
                amount(request.min_y.context("minY is required")?)?,
            ]
        }
        _ => bail!("unknown operation"),
    })
}

fn run(root: PathBuf, packages: PathBuf, request: Request) -> Result<Value> {
    let path = root.join("ledger.bcs");
    let vm = AptosExecutor::new(ExecutionSettings::default())?;
    let fresh = !path.exists();
    let mut ledger = if fresh {
        ensure!(request.op == "genesis", "missing liquidity genesis");
        fs::create_dir_all(&root)?;
        Ledger::genesis(&vm, &packages)?
    } else {
        let ledger: Ledger = bcs::from_bytes(&fs::read(&path)?)?;
        ensure!(ledger.format == FORMAT, "wrong liquidity ledger format");
        ledger
    };
    let owner = request
        .evm_owner
        .as_deref()
        .map(|evm| ledger.owner(evm))
        .transpose()?;
    let write = !matches!(request.op.as_str(), "genesis" | "state");
    let previous = if !write {
        Some((
            format!("0x{:x}", state_commitment(&ledger.state)?),
            ledger.version,
        ))
    } else {
        None
    };
    if write {
        ensure!(owner.is_some(), "evmOwner is required");
        ledger.set_clock(request.timestamp.context("timestamp is required")?)?;
    }
    if let Some(signer) = owner.as_ref() {
        ensure!(request.op != "genesis", "genesis is public");
        if !ledger.sequences.contains_key(signer.address()) {
            // For a first read the new test wallet exists only in this disposable
            // snapshot. A successful first action commits funding and action together.
            ledger.fund_gas(signer)?;
            ledger.call(&vm, signer, MODULE, "fund", vec![])?;
        }
    }
    let tx = if write {
        Some(ledger.call(
            &vm,
            owner.as_ref().context("missing owner")?,
            MODULE,
            &request.op,
            arguments(&request)?,
        )?)
    } else {
        None
    };
    let (head, version) = match previous {
        Some(checkpoint) => checkpoint,
        None => (
            format!("0x{:x}", state_commitment(&ledger.state)?),
            ledger.version,
        ),
    };
    let result = response(
        &ledger,
        owner.as_ref(),
        tx,
        request.op == "swap",
        head,
        version,
    )?;
    if fresh || write {
        ledger.save(&path)?;
    }
    Ok(result)
}

fn main() {
    let result = (|| -> Result<Value> {
        let mut args = std::env::args_os().skip(1);
        let usage = "usage: liquidity DATA_DIR PACKAGES_DIR";
        let data = PathBuf::from(args.next().context(usage)?);
        let packages = PathBuf::from(args.next().context(usage)?);
        ensure!(args.next().is_none(), usage);
        let mut input = String::new();
        io::stdin().take(8193).read_to_string(&mut input)?;
        ensure!(input.len() <= 8192, "request too large");
        run(data, packages, serde_json::from_str(&input)?)
    })();
    match result {
        Ok(value) => println!("{value}"),
        Err(error) => println!("{}", json!({"error":format!("{error:#}")})),
    }
}
