// SPDX-License-Identifier: AGPL-3.0-or-later
//! Independent reconstruction of the frozen 24-transaction AMM lab observation (#248, #320).
//!
//! Scope: offline and read-only. The tool reads an exported
//! `local-full-state-no-delayed-fields-diagnostic` corpus (chain 4, the #235 export format)
//! and rebuilds from the exported bytes alone: every state root, the funded and final
//! snapshots, the pool balances and square-root prices around both swaps, the
//! fungible-asset events of the pool setup and the swaps, and the 445-byte observation.
//! Each swap is also recomputed from the pool state with the concentrated-liquidity
//! formulas, and the modules in state are matched to the bytes the signed transactions carry.
//!
//! File pins are integrity locks (exact size and SHA3-256), not chain commitments. A supplied
//! observation digest or candidate file is compared after the reconstruction and never
//! trusted. No transaction is re-executed, so the Aptos types, the state commitment and the
//! VM view call are shared with the exporter. This does not show that a guest or proof
//! agrees with these bytes, nor chain admission, finality, custody or production readiness.
//! The `controls` subcommand runs negative controls on an export; it is not a `cargo test`.
use anyhow::{anyhow, ensure, Context, Result};
use aptos_crypto::HashValue;
use aptos_transaction_simulation::InMemoryStateStore;
use aptos_types::{
    account_address::create_derived_object_address,
    account_config::AccountResource,
    contract_event::ContractEvent,
    on_chain_config::{FeatureFlag, Features, GasSchedule, GasScheduleV2},
    state_store::{
        state_key::{inner::StateKeyInner, StateKey},
        state_value::StateValue,
    },
    transaction::{
        authenticator::AuthenticationProof, EntryFunction, ExecutionStatus, SignedTransaction,
        TransactionOutput, TransactionPayload, TransactionStatus,
    },
};
use aptos_vm_environment::environment::AptosEnvironment;
use move_binary_format::CompiledModule;
use move_core_types::{
    account_address::AccountAddress,
    identifier::Identifier,
    int256::U256,
    language_storage::{ModuleId, StructTag, TypeTag},
};
use ranvier_aptos_executor::{
    apply_outputs, state_commitment,
    wire::{decode_snapshot, encode_parent},
    StateSnapshot, APTOS_PIN,
};
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    ffi::OsString,
    fmt,
    fs::{self, OpenOptions},
    io::Write,
    path::Path,
};
/// One named mutation of raw module bytes for the control harness.
type ByteEdit = (&'static str, fn(&mut Vec<u8>));

const USAGE: &str = "usage: amm_independent_observation <export-dir> <new-observation-file> \
[--unpinned] [--candidate <observation-file>]\n       amm_independent_observation controls \
<export-dir> [<stale-profile-export-dir>]";
const LABEL: &str = "local-full-state-no-delayed-fields-diagnostic";
const CHAIN_ID: u8 = 4;
const FAUCET: &str = "0xa11ce";
const FUND: u64 = 1_000_000_000;
const MINT: u64 = 1_000_000;
const TX_GAS: u64 = 2_000_000;
const GAS_PRICE: u64 = 100;
const BLOCK_GAS: u64 = 100_000_000;
const SWAP_IN: u64 = 100;
const FEE_DENOMINATOR: u64 = 1_000_000;
const SETUP_VERSION: u64 = 0;
const PARENT_VERSION: u64 = 2;
const FINAL_VERSION: u64 = PARENT_VERSION + SCRIPT.len() as u64;

/// Files read from the export directory. `reads.bcs`, `setup-reads.bcs`, the
/// `incompatible-*` negative window, `source-info.json` and `compiler.json` are not read.
const INPUTS: [&str; 11] = [
    "setup-parent.bcs",
    "setup-transactions.bcs",
    "setup-outputs.bcs",
    "parent.bcs",
    "transactions.bcs",
    "outputs.bcs",
    "final-parent.bcs",
    "manifest.json",
    "features.bcs",
    "original-features.bcs",
    "gas-v2.bcs",
];
/// Size and SHA3-256 of the retained feature-36-off export from #235 `bc3f709f`.
#[rustfmt::skip]
const RETAINED: [(&str, usize, &str); 11] = [
    ("setup-parent.bcs", 1203260, "3e18e5f5c462c7e5bd3b8f1ba66a84bd5c3c9f7116fb40b0754b6db46134fc9d"),
    ("setup-transactions.bcs", 529, "72477e64d286c36311eba6cf2b74b6c27c84609cfe85727d3bde4f0f8253be67"),
    ("setup-outputs.bcs", 4129, "8ea81e75630dfa432381d61f4ba52aa58bb8f463d54fae7c77e5b78a31e70253"),
    ("parent.bcs", 1203999, "1c2e7e9dee1393a6f502688f686af35050a9aa43daa95501f830203f85a6f4da"),
    ("transactions.bcs", 171820, "e92dda86ff523ba9906055712dd2eb0ac17f03486ca45a2750256e8118952997"),
    ("outputs.bcs", 849819, "ec0a67f06e3213ee03a229bed57a6582dfd58ebeae63a95c87693c98f07e8316"),
    ("final-parent.bcs", 1304285, "9188ca07521a4cd91015e9291fc8e5cb8700cf8aef94d6187409e5efe9e0e44e"),
    ("manifest.json", 3436, "99e9a9a562b836d1c25f7d92ecd3180a3240cffa846cd6204f3b590117712b39"),
    ("features.bcs", 14, "20573a13d25d9d4c14a5123bc441a26d0601c645220abe422000a555c0d6b316"),
    ("original-features.bcs", 14, "6dfb77183d283a1bec48419a2b2b32a0d53678204e2a2ce400a1b0302aea935e"),
    ("gas-v2.bcs", 23235, "55ac7ee133effe7a0072e93301aee3be5a1adc6b0ee778b5ae8f838434219bbc"),
];
/// Length and SHA3-256 of the observation recorded in `docs/evidence/amm-execute-only-host-history.md`.
const RETAINED_OBSERVATION: (usize, &str) = (
    445,
    "7cc313581ade87360755dfd37eab6bc5079cc1eed23409632c81d0546d630389",
);

/// One entry per class of rejection, so that every control names the check that must fire.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Check {
    Input,
    Decode,
    Count,
    Script,
    Signature,
    Admission,
    Status,
    Root,
    Snapshot,
    Manifest,
    Profile,
    Binding,
    Swap,
    Event,
    Model,
    Observation,
}

#[derive(Debug)]
struct Rejected {
    check: Check,
    detail: String,
}
impl fmt::Display for Rejected {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}: {}", self.check, self.detail)
    }
}
impl std::error::Error for Rejected {}

fn reject(check: Check, detail: impl Into<String>) -> anyhow::Error {
    Rejected {
        check,
        detail: detail.into(),
    }
    .into()
}
fn rejecting<E: fmt::Display>(check: Check, what: &str) -> impl FnOnce(E) -> anyhow::Error + '_ {
    move |e| reject(check, format!("{what}: {e}"))
}
macro_rules! require {
    ($cond:expr, $check:expr, $($detail:tt)+) => {
        if !$cond {
            return Err(reject($check, format!($($detail)+)));
        }
    };
}

fn sha3_hex(bytes: &[u8]) -> String {
    format!("{:x}", HashValue::sha3_256_of(bytes))
}

#[derive(Clone)]
struct Export(BTreeMap<&'static str, Vec<u8>>);
impl Export {
    fn read(dir: &Path) -> Result<Self> {
        let mut files = BTreeMap::new();
        for name in INPUTS {
            let bytes = fs::read(dir.join(name)).with_context(|| format!("read {name}"))?;
            files.insert(name, bytes);
        }
        Ok(Self(files))
    }
    /// `dir` where it has a file, `fallback` elsewhere. Used only to build mixed-profile controls.
    fn read_over(dir: &Path, fallback: &Export) -> Result<Self> {
        let mut files = fallback.0.clone();
        for name in INPUTS {
            if dir.join(name).exists() {
                files.insert(
                    name,
                    fs::read(dir.join(name)).with_context(|| format!("read {name}"))?,
                );
            }
        }
        Ok(Self(files))
    }
    fn file(&self, name: &str) -> Result<&[u8]> {
        match self.0.get(name) {
            Some(bytes) => Ok(bytes.as_slice()),
            None => Err(reject(Check::Input, format!("{name} is missing"))),
        }
    }
}

struct Pin {
    name: &'static str,
    len: usize,
    sha3: String,
}
fn pins_of(export: &Export) -> Vec<Pin> {
    let pin = |(name, bytes): (&&'static str, &Vec<u8>)| Pin {
        name,
        len: bytes.len(),
        sha3: sha3_hex(bytes),
    };
    export.0.iter().map(pin).collect()
}
fn retained_pins() -> Vec<Pin> {
    let pin = |&(name, len, sha3): &(&'static str, usize, &str)| Pin {
        name,
        len,
        sha3: sha3.into(),
    };
    RETAINED.iter().map(pin).collect()
}
fn check_pins(export: &Export, pins: &[Pin]) -> Result<()> {
    for pin in pins {
        let bytes = export.file(pin.name)?;
        require!(
            bytes.len() == pin.len,
            Check::Input,
            "{} has {} bytes, pinned {}",
            pin.name,
            bytes.len(),
            pin.len
        );
        let digest = sha3_hex(bytes);
        require!(
            digest == pin.sha3,
            Check::Input,
            "{} has SHA3-256 {digest}, pinned {}",
            pin.name,
            pin.sha3
        );
    }
    Ok(())
}

/// What the reconstruction is compared against. `None` skips the comparison.
struct Policy {
    pins: Option<Vec<Pin>>,
    observation: Option<(usize, String)>,
}
struct Report {
    lines: Vec<String>,
    observation: Vec<u8>,
    swaps: Vec<(Snap, Snap)>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Actor {
    Publisher,
    Caller,
}
struct Step {
    actor: Actor,
    module: &'static str,
    function: &'static str,
    args: usize,
}
const fn act(actor: Actor, module: &'static str, function: &'static str, args: usize) -> Step {
    Step {
        actor,
        module,
        function,
        args,
    }
}
const PUBLISH: Step = act(Actor::Publisher, "code", "publish_package_txn", 2);
const STAGE: Step = act(Actor::Publisher, "large_packages", "stage_code_chunk", 3);
const STAGE_PUBLISH: Step = act(
    Actor::Publisher,
    "large_packages",
    "stage_code_chunk_and_publish_to_account",
    3,
);
const SWAP: Step = act(Actor::Caller, "fixture", "swap", 0);
const ASSERT: Step = act(Actor::Caller, "fixture", "assert_pool_version", 1);
/// The ordered scenario of the #235 export: three package publications, a staged CLMM
/// publication, funding and pool setup, a swap, a staged compatible upgrade, a swap.
#[rustfmt::skip]
const SCRIPT: [Step; 24] = [
    PUBLISH, PUBLISH,                                   // 0-1 assets and staging packages
    STAGE, STAGE, STAGE, STAGE, STAGE, STAGE_PUBLISH,   // 2-7 CLMM: metadata chunk and 20 modules
    PUBLISH,                                            // 8 fixture package
    act(Actor::Publisher, "fixture", "approve", 0),     // 9
    act(Actor::Publisher, "assets", "mint", 3),         // 10
    act(Actor::Publisher, "fixture", "mint_y", 2),      // 11
    act(Actor::Caller, "fixture", "setup", 0),          // 12 pool, position and liquidity
    SWAP, ASSERT,                                       // 13-14 first swap, pool version 1
    STAGE, STAGE, STAGE, STAGE, STAGE, STAGE, STAGE_PUBLISH, // 15-21 compatible upgrade
    ASSERT, SWAP,                                       // 22-23 pool version 2, second swap
];

struct Actors {
    faucet: AccountAddress,
    publisher: AccountAddress,
    caller: AccountAddress,
}
impl Actors {
    fn new(txs: &[SignedTransaction]) -> Result<Self> {
        let first = |actor| {
            let index = SCRIPT.iter().position(|step| step.actor == actor);
            txs[index.expect("script has both actors")].sender()
        };
        let actors = Self {
            faucet: AccountAddress::from_hex_literal(FAUCET)?,
            publisher: first(Actor::Publisher),
            caller: first(Actor::Caller),
        };
        require!(
            actors.publisher != actors.caller
                && !actors.publisher.is_special()
                && !actors.caller.is_special(),
            Check::Script,
            "publisher and caller must be distinct, non-reserved addresses"
        );
        Ok(actors)
    }
    fn of(&self, actor: Actor) -> AccountAddress {
        match actor {
            Actor::Publisher => self.publisher,
            Actor::Caller => self.caller,
        }
    }
}

fn decode_list<T: serde::Serialize + serde::de::DeserializeOwned>(
    export: &Export,
    name: &'static str,
) -> Result<Vec<T>> {
    let bytes = export.file(name)?;
    let list: Vec<T> = bcs::from_bytes(bytes).map_err(rejecting(Check::Decode, name))?;
    require!(
        bcs::to_bytes(&list)? == bytes,
        Check::Decode,
        "{name} is not canonical BCS"
    );
    Ok(list)
}

/// Signature, chain, gas and signer shape of one transaction.
fn signed(tx: &SignedTransaction, what: &str) -> Result<()> {
    tx.verify_signature()
        .map_err(rejecting(Check::Signature, what))?;
    require!(
        tx.chain_id().id() == CHAIN_ID,
        Check::Signature,
        "{what}: chain id {}, expected {CHAIN_ID}",
        tx.chain_id().id()
    );
    let authenticator = tx.authenticator_ref();
    require!(
        authenticator.secondary_signer_addresses().is_empty()
            && authenticator.fee_payer_address().is_none(),
        Check::Signature,
        "{what}: not a single-signer transaction"
    );
    require!(
        tx.max_gas_amount() == TX_GAS && tx.gas_unit_price() == GAS_PRICE,
        Check::Script,
        "{what}: gas {} at price {}, expected {TX_GAS} at {GAS_PRICE}",
        tx.max_gas_amount(),
        tx.gas_unit_price()
    );
    Ok(())
}
fn signer_key(tx: &SignedTransaction, what: &str) -> Result<Vec<u8>> {
    match tx.authenticator_ref().sender().authentication_proof() {
        AuthenticationProof::Key(key) => Ok(key),
        _ => Err(reject(Check::Signature, format!("{what}: no signing key"))),
    }
}
fn entry<'a>(
    tx: &'a SignedTransaction,
    sender: AccountAddress,
    sequence: u64,
    what: &str,
) -> Result<&'a EntryFunction> {
    signed(tx, what)?;
    require!(
        tx.sender() == sender && tx.sequence_number() == sequence,
        Check::Script,
        "{what}: sender {} sequence {}, expected {} and {sequence}",
        tx.sender().to_hex_literal(),
        tx.sequence_number(),
        sender.to_hex_literal()
    );
    match tx.payload() {
        TransactionPayload::EntryFunction(entry) => Ok(entry),
        _ => Err(reject(
            Check::Script,
            format!("{what}: not an entry function"),
        )),
    }
}

/// The two faucet funding transfers that precede the window.
fn check_setup_script(txs: &[SignedTransaction], actors: &Actors) -> Result<()> {
    let transfer: ModuleId = "0x1::aptos_account".parse()?;
    for (i, (tx, to)) in txs
        .iter()
        .zip([actors.publisher, actors.caller])
        .enumerate()
    {
        let e = entry(tx, actors.faucet, i as u64, &format!("setup tx {i}"))?;
        let args = vec![bcs::to_bytes(&to)?, bcs::to_bytes(&FUND)?];
        require!(
            e.module() == &transfer
                && e.function().as_str() == "transfer"
                && e.ty_args().is_empty()
                && e.args() == args.as_slice(),
            Check::Script,
            "setup tx {i} is not a transfer of {FUND} to {}",
            to.to_hex_literal()
        );
    }
    Ok(())
}

/// Sender, per-sender sequence, function and arguments of the 24 transactions.
/// Returns the asset minted for the pool's X side.
fn check_script(txs: &[SignedTransaction], actors: &Actors) -> Result<AccountAddress> {
    let mut sequence: BTreeMap<AccountAddress, u64> = BTreeMap::new();
    let (mut versions, mut asset_x) = (0u64, None);
    for (i, (tx, step)) in txs.iter().zip(&SCRIPT).enumerate() {
        let who = actors.of(step.actor);
        let next = sequence.entry(who).or_default();
        let e = entry(tx, who, *next, &format!("tx {i}"))?;
        *next += 1;
        let home = if step.module == "code" {
            AccountAddress::ONE
        } else {
            actors.publisher
        };
        require!(
            *e.module().address() == home
                && e.module().name().as_str() == step.module
                && e.function().as_str() == step.function
                && e.ty_args().is_empty()
                && e.args().len() == step.args,
            Check::Script,
            "tx {i} is not {}::{} with {} arguments",
            step.module,
            step.function,
            step.args
        );
        let args = e.args();
        let (caller, mint) = (bcs::to_bytes(&actors.caller)?, bcs::to_bytes(&MINT)?);
        match step.function {
            "assert_pool_version" => {
                versions += 1;
                require!(
                    args[0] == bcs::to_bytes(&versions)?,
                    Check::Script,
                    "tx {i} must assert pool version {versions}"
                );
            }
            "mint" => {
                require!(
                    args[1] == caller && args[2] == mint,
                    Check::Script,
                    "tx {i}: wrong mint"
                );
                asset_x = Some(
                    bcs::from_bytes::<AccountAddress>(&args[0])
                        .map_err(rejecting(Check::Decode, "mint asset"))?,
                );
            }
            "mint_y" => {
                require!(
                    args[0] == caller && args[1] == mint,
                    Check::Script,
                    "tx {i}: wrong mint_y"
                );
            }
            _ => {}
        }
    }
    Ok(asset_x.expect("script mints the X asset"))
}

type Rows = StateSnapshot;
type Wire = (Vec<Vec<u8>>, u128);

/// Layout of `flowx_clmm::pool::Pool` and its oracle entries. Decoding must consume every byte.
#[allow(dead_code)]
#[derive(Clone, serde::Deserialize)]
struct Oracle {
    timestamp_s: u64,
    tick_cumulative: u64,
    seconds_per_liquidity: [u8; 32],
    initialized: bool,
}
#[allow(dead_code)]
#[derive(Clone, serde::Deserialize)]
struct PoolState {
    signer_ref: AccountAddress,
    asset_x: AccountAddress,
    asset_y: AccountAddress,
    fee_rate: u64,
    tick_spacing: u32,
    max_liquidity_per_tick: u128,
    sqrt_price: u128,
    tick: u32,
    liquidity: u128,
    fee_growth_x: u128,
    fee_growth_y: u128,
    ticks: AccountAddress,
    bitmap: AccountAddress,
    observations: Vec<Oracle>,
    observation_index: u64,
    observation_cardinality: u64,
    observation_cardinality_next: u64,
}

/// `fixture::snapshot` view values (pool, pool X, pool Y, caller X, caller Y) plus the pool resource.
#[derive(Clone)]
struct Snap {
    values: Vec<Vec<u8>>,
    pool: PoolState,
}
impl Snap {
    fn balances(&self) -> Result<[u64; 4]> {
        let mut out = [0u64; 4];
        for (slot, bytes) in out.iter_mut().zip(&self.values[1..]) {
            *slot = bcs::from_bytes(bytes).map_err(rejecting(Check::Decode, "snapshot balance"))?;
        }
        Ok(out)
    }
    fn wire(&self) -> Wire {
        (self.values.clone(), self.pool.sqrt_price)
    }
    fn pool_address(&self) -> Result<AccountAddress> {
        bcs::from_bytes(&self.values[0]).map_err(rejecting(Check::Decode, "snapshot pool"))
    }
}

fn snapshot(rows: &Rows, fixture: &ModuleId, actors: &Actors) -> Result<Snap> {
    let store = InMemoryStateStore::new_with_state_values(rows.clone());
    let values = aptos_vm::AptosVM::execute_view_function(
        &store,
        fixture.clone(),
        Identifier::new("snapshot")?,
        vec![],
        vec![bcs::to_bytes(&actors.caller)?],
        TX_GAS,
    )
    .values
    .map_err(|e| anyhow!("snapshot view: {e:?}"))?;
    require!(
        values.len() == 5,
        Check::Decode,
        "snapshot returns {} values, expected 5",
        values.len()
    );
    let pool: AccountAddress =
        bcs::from_bytes(&values[0]).map_err(rejecting(Check::Decode, "snapshot pool"))?;
    let tag: StructTag = format!("{}::pool::Pool", actors.publisher.to_hex_literal()).parse()?;
    let Some(row) = rows.get(&StateKey::resource(&pool, &tag)?) else {
        return Err(reject(Check::Decode, "pool resource is missing"));
    };
    let pool = bcs::from_bytes(row.bytes()).map_err(rejecting(Check::Decode, "pool resource"))?;
    Ok(Snap { values, pool })
}

/// The assertions the exporter makes about each swap (#235 `check_swap`).
fn check_swap(before: &Snap, after: &Snap) -> Result<()> {
    require!(
        before.values[0] == after.values[0],
        Check::Swap,
        "pool address changed"
    );
    let [px0, py0, ux0, uy0] = before.balances()?;
    let [px1, py1, ux1, uy1] = after.balances()?;
    require!(
        px1.checked_sub(px0) == Some(SWAP_IN) && ux0.checked_sub(ux1) == Some(SWAP_IN),
        Check::Swap,
        "X moved by {px0}->{px1} in the pool and {ux0}->{ux1} for the caller, expected {SWAP_IN}"
    );
    let out = py0.checked_sub(py1);
    require!(
        out.is_some_and(|out| out > 0 && uy1.checked_sub(uy0) == Some(out)),
        Check::Swap,
        "Y moved by {py0}->{py1} in the pool and {uy0}->{uy1} for the caller"
    );
    require!(
        after.pool.sqrt_price < before.pool.sqrt_price,
        Check::Swap,
        "sqrt_price did not decrease"
    );
    Ok(())
}

/// Fungible-asset `Withdraw` and `Deposit` events of one output as (is_deposit, store, amount).
type Move = (bool, AccountAddress, u64);
fn fa_moves(out: &TransactionOutput) -> Result<Vec<Move>> {
    let withdraw: StructTag = "0x1::fungible_asset::Withdraw".parse()?;
    let deposit: StructTag = "0x1::fungible_asset::Deposit".parse()?;
    let mut moves = Vec::new();
    for event in out.events() {
        let TypeTag::Struct(tag) = event.type_tag() else {
            continue;
        };
        let is_deposit = if **tag == deposit {
            true
        } else if **tag == withdraw {
            false
        } else {
            continue;
        };
        let (store, amount): (AccountAddress, u64) = bcs::from_bytes(event.event_data())
            .map_err(rejecting(Check::Decode, "fungible-asset event"))?;
        moves.push((is_deposit, store, amount));
    }
    Ok(moves)
}
/// The events of one output carry exactly the expected fungible-asset moves, in order.
fn check_moves(out: &TransactionOutput, want: &[Move], what: &str) -> Result<()> {
    let got = fa_moves(out)?;
    require!(
        got == want,
        Check::Event,
        "{what}: fungible-asset events {got:?}, expected {want:?}"
    );
    Ok(())
}
/// Primary store of `owner` for `asset`: the object derived from both addresses.
fn store(owner: AccountAddress, asset: AccountAddress) -> AccountAddress {
    create_derived_object_address(owner, asset)
}

struct Quote {
    sqrt_price: u128,
    amount_in: u64,
    amount_out: u64,
    fee: u64,
    fee_growth: u128,
}
/// Exact-input X-for-Y swap that stays inside one liquidity range: the FlowX
/// `compute_swap_step` formulas in Q64.64, with the fee taken from the input.
fn quote_x_for_y(pool: &PoolState, amount: u64) -> Result<Quote> {
    let big = |v: u128| U256::from(v);
    let q64 = big(1u128 << 64);
    let mul = |a: U256, b: U256| U256::checked_mul(a, b).context("overflow");
    let div = |n: U256, d: U256, up: bool| -> Result<U256> {
        let q = U256::checked_div(n, d).context("division by zero")?;
        let r = U256::checked_rem(n, d).context("division by zero")?;
        if up && r != U256::ZERO {
            U256::checked_add(q, U256::ONE).context("overflow")
        } else {
            Ok(q)
        }
    };
    let (price, liquidity) = (big(pool.sqrt_price), big(pool.liquidity));
    let kept = FEE_DENOMINATOR
        .checked_sub(pool.fee_rate)
        .context("fee rate above 100%")?;
    let net = amount as u128 * kept as u128 / FEE_DENOMINATOR as u128;
    let numerator = mul(mul(liquidity, price)?, q64)?;
    let denominator =
        U256::checked_add(mul(liquidity, q64)?, mul(price, big(net))?).context("overflow")?;
    let next = u128::try_from(div(numerator, denominator, true)?)?;
    ensure!(next <= pool.sqrt_price, "the swap would raise the price");
    let moved = mul(liquidity, big(pool.sqrt_price - next))?;
    let amount_in = u64::try_from(div(mul(moved, q64)?, mul(price, big(next))?, true)?)?;
    let amount_out = u64::try_from(div(moved, q64, false)?)?;
    let fee = amount
        .checked_sub(amount_in)
        .context("price movement exceeds the input")?;
    let fee_growth = u128::try_from(div(mul(big(fee as u128), q64)?, liquidity, false)?)?;
    Ok(Quote {
        sqrt_price: next,
        amount_in,
        amount_out,
        fee,
        fee_growth,
    })
}

/// Recompute the swap from the pool state before it and compare with the state after it.
fn check_model(before: &Snap, after: &Snap) -> Result<Quote> {
    let quote =
        quote_x_for_y(&before.pool, SWAP_IN).map_err(rejecting(Check::Model, "price model"))?;
    let [px0, py0, ux0, uy0] = before.balances()?;
    let [px1, py1, ux1, uy1] = after.balances()?;
    let (b, a) = (&before.pool, &after.pool);
    require!(
        a.sqrt_price == quote.sqrt_price,
        Check::Model,
        "sqrt_price after the swap is {}, the formulas give {}",
        a.sqrt_price,
        quote.sqrt_price
    );
    require!(
        a.liquidity == b.liquidity
            && a.fee_growth_x == b.fee_growth_x.wrapping_add(quote.fee_growth)
            && a.fee_growth_y == b.fee_growth_y,
        Check::Model,
        "liquidity or fee growth differs from the formulas (fee {} raises X growth by {})",
        quote.fee,
        quote.fee_growth
    );
    require!(
        px1.checked_sub(px0) == Some(quote.amount_in + quote.fee)
            && ux0.checked_sub(ux1) == Some(quote.amount_in + quote.fee),
        Check::Model,
        "X input is not {} plus fee {}",
        quote.amount_in,
        quote.fee
    );
    require!(
        py0.checked_sub(py1) == Some(quote.amount_out)
            && uy1.checked_sub(uy0) == Some(quote.amount_out),
        Check::Model,
        "Y output is not {}",
        quote.amount_out
    );
    Ok(quote)
}

fn rows_of(export: &Export, name: &'static str, version: u64) -> Result<(Rows, String)> {
    let snapshot = decode_snapshot(export.file(name)?).map_err(rejecting(Check::Decode, name))?;
    require!(
        snapshot.version == version && snapshot.chain_id == CHAIN_ID,
        Check::Snapshot,
        "{name} is version {} on chain {}, expected {version} on chain {CHAIN_ID}",
        snapshot.version,
        snapshot.chain_id
    );
    let rows = snapshot
        .entries
        .iter()
        .map(|(key, value)| Ok((bcs::from_bytes(key)?, bcs::from_bytes(value)?)))
        .collect::<Result<Rows, bcs::Error>>()
        .map_err(rejecting(Check::Decode, name))?;
    Ok((rows, snapshot.root))
}

fn roots(manifest: &Value, key: &str, len: usize) -> Result<Vec<String>> {
    let listed = manifest
        .get(key)
        .and_then(Value::as_array)
        .filter(|list| list.len() == len);
    let strings = listed.and_then(|list| {
        list.iter()
            .map(|v| v.as_str().map(str::to_owned))
            .collect::<Option<Vec<_>>>()
    });
    strings.ok_or_else(|| {
        reject(
            Check::Manifest,
            format!("manifest.{key} must list {len} roots"),
        )
    })
}

fn row_bytes(rows: &Rows, key: Result<StateKey>) -> Result<Option<&[u8]>> {
    Ok(rows.get(&key?).map(|value| &value.bytes()[..]))
}

struct Profile {
    disabled: Vec<usize>,
    feature_41: bool,
    default_accounts: bool,
    delayed_field_optimization: bool,
}
/// Features and gas rows of the setup parent against the exported files, and the lab
/// profile relative to the upstream feature vector.
fn profile(rows: &Rows, export: &Export) -> Result<Profile> {
    let (lab, original, gas) = (
        export.file("features.bcs")?,
        export.file("original-features.bcs")?,
        export.file("gas-v2.bcs")?,
    );
    require!(
        row_bytes(rows, StateKey::on_chain_config::<Features>())? == Some(lab),
        Check::Profile,
        "features.bcs is not the Features row of the setup parent"
    );
    require!(
        row_bytes(rows, StateKey::on_chain_config::<GasScheduleV2>())? == Some(gas),
        Check::Profile,
        "gas-v2.bcs is not the GasScheduleV2 row of the setup parent"
    );
    require!(
        row_bytes(rows, StateKey::on_chain_config::<GasSchedule>())?.is_none(),
        Check::Profile,
        "the setup parent has a GasSchedule v1 row"
    );
    let decode = |bytes: &[u8], what: &str| -> Result<Features> {
        let features: Features = bcs::from_bytes(bytes).map_err(rejecting(Check::Decode, what))?;
        require!(
            bcs::to_bytes(&features)? == bytes,
            Check::Decode,
            "{what} is not canonical BCS"
        );
        Ok(features)
    };
    let (lab, original) = (
        decode(lab, "features.bcs")?,
        decode(original, "original-features.bcs")?,
    );
    let bit = |features: &Features, at: usize| {
        features
            .features
            .get(at / 8)
            .is_some_and(|byte| byte >> (at % 8) & 1 == 1)
    };
    let width = lab.features.len().max(original.features.len()) * 8;
    let disabled: Vec<usize> = (0..width)
        .filter(|&at| bit(&original, at) && !bit(&lab, at))
        .collect();
    let enabled: Vec<usize> = (0..width)
        .filter(|&at| !bit(&original, at) && bit(&lab, at))
        .collect();
    require!(
        enabled.is_empty(),
        Check::Profile,
        "the lab profile enables features {enabled:?}"
    );
    let store = InMemoryStateStore::new_with_state_values(rows.clone());
    let environment = AptosEnvironment::new_with_delayed_field_optimization_enabled(&store);
    Ok(Profile {
        disabled,
        feature_41: lab.is_enabled(FeatureFlag::RESOURCE_GROUPS_SPLIT_IN_VM_CHANGE_SET),
        default_accounts: lab.is_enabled(FeatureFlag::DEFAULT_ACCOUNT_RESOURCE),
        delayed_field_optimization: environment.vm_config().delayed_field_optimization_enabled,
    })
}

/// Every claim of `manifest.json` that can be derived from the other files.
fn check_manifest(
    manifest: &Value,
    export: &Export,
    actors: &Actors,
    profile: &Profile,
) -> Result<()> {
    let (features, gas) = (export.file("features.bcs")?, export.file("gas-v2.bcs")?);
    let config = |bytes: &[u8]| json!({"present": true, "sha256": ranvier_core::sha256::sha256_hex(bytes), "sha3_256": sha3_hex(bytes)});
    let claims = [
        ("scope", json!(LABEL)),
        ("aptos_pin", json!(APTOS_PIN)),
        ("lab_features_disabled", json!(profile.disabled)),
        ("feature_41_enabled", json!(profile.feature_41)),
        (
            "delayed_field_optimization_enabled",
            json!(profile.delayed_field_optimization),
        ),
        (
            "original_features_sha256",
            json!(ranvier_core::sha256::sha256_hex(
                export.file("original-features.bcs")?
            )),
        ),
        ("publisher", json!(actors.publisher.to_hex_literal())),
        ("caller", json!(actors.caller.to_hex_literal())),
        ("chain_id", json!(CHAIN_ID)),
        ("parent_version", json!(PARENT_VERSION)),
        ("final_version", json!(FINAL_VERSION)),
        ("transaction_count", json!(SCRIPT.len())),
        ("block_gas_cap", json!(BLOCK_GAS)),
        ("transaction_max_gas", json!(TX_GAS)),
        ("features_sha3", json!(sha3_hex(features))),
        ("gas_v1_sha3", Value::Null),
        ("gas_v2_sha3", json!(sha3_hex(gas))),
        (
            "parent_config",
            json!({"features.bcs": config(features), "gas-v1.bcs": {"present": false}, "gas-v2.bcs": config(gas)}),
        ),
    ];
    for (key, derived) in claims {
        claim(manifest, key, &derived)?;
    }
    Ok(())
}
/// A claim of `manifest.json` must equal the value derived from the other files.
fn claim(manifest: &Value, key: &str, derived: &Value) -> Result<()> {
    let claimed = manifest.get(key);
    require!(
        claimed == Some(derived),
        Check::Manifest,
        "manifest.{key} is {}, derived {derived}",
        claimed.map_or("absent".to_owned(), Value::to_string)
    );
    Ok(())
}

type Sent = BTreeMap<AccountAddress, (u64, Vec<u8>)>;

/// One transaction: sender admission from the state before it (sequence and key), kept
/// success, write-set application, and the state root against the manifest.
fn apply_step(
    rows: &mut Rows,
    sent: &mut Sent,
    tx: &SignedTransaction,
    out: &TransactionOutput,
    default_accounts: bool,
    what: &str,
    claimed: &str,
) -> Result<()> {
    let (sender, key) = (tx.sender(), signer_key(tx, what)?);
    match rows.get(&StateKey::resource_typed::<AccountResource>(&sender)?) {
        Some(value) => {
            let account: AccountResource =
                bcs::from_bytes(value.bytes()).map_err(rejecting(Check::Decode, what))?;
            require!(
                account.sequence_number() == tx.sequence_number(),
                Check::Admission,
                "{what}: the sender account is at sequence {}, the transaction signs sequence {}",
                account.sequence_number(),
                tx.sequence_number()
            );
            require!(
                account.authentication_key() == key.as_slice(),
                Check::Admission,
                "{what}: the signing key is not the authentication key of the sender account"
            );
        }
        None => require!(
            default_accounts && tx.sequence_number() == 0 && key == sender.to_vec(),
            Check::Admission,
            "{what}: sender has no account resource and is not a default account at sequence 0"
        ),
    }
    require!(
        out.status() == &TransactionStatus::Keep(ExecutionStatus::Success),
        Check::Status,
        "{what}: {:?}",
        out.status()
    );
    apply_outputs(rows, std::slice::from_ref(out));
    let root = format!("{:x}", state_commitment(rows)?);
    require!(
        root == claimed,
        Check::Root,
        "{what}: state root {root}, manifest {claimed}"
    );
    let entry = sent.entry(sender).or_insert((0, key));
    entry.0 += 1;
    Ok(())
}

fn modules_at<'a>(rows: &'a Rows, address: &AccountAddress) -> BTreeMap<ModuleId, &'a [u8]> {
    let module = |(key, value): (&'a StateKey, &'a StateValue)| match key.inner() {
        StateKeyInner::AccessPath(path) if path.address == *address => {
            path.try_get_module_id().map(|id| (id, &value.bytes()[..]))
        }
        _ => None,
    };
    rows.iter().filter_map(module).collect()
}
/// Module bytes carried by the signed publication transactions, later publications replacing earlier ones.
fn carried_modules(txs: &[SignedTransaction]) -> Result<BTreeMap<ModuleId, Vec<u8>>> {
    let mut carried = BTreeMap::new();
    for tx in txs {
        let TransactionPayload::EntryFunction(e) = tx.payload() else {
            continue;
        };
        let at = match e.function().as_str() {
            "publish_package_txn" => 1,
            "stage_code_chunk" | "stage_code_chunk_and_publish_to_account" => 2,
            _ => continue,
        };
        let code: Vec<Vec<u8>> =
            bcs::from_bytes(&e.args()[at]).map_err(rejecting(Check::Decode, "module arguments"))?;
        for bytes in code {
            let module = CompiledModule::deserialize(&bytes)
                .map_err(rejecting(Check::Decode, "carried module"))?;
            carried.insert(module.self_id(), bytes);
        }
    }
    Ok(carried)
}
/// The modules stored at the publisher are exactly the modules the signed transactions carried.
fn check_bound(
    rows: &Rows,
    publisher: &AccountAddress,
    carried: &BTreeMap<ModuleId, Vec<u8>>,
    when: &str,
) -> Result<usize> {
    let stored = modules_at(rows, publisher);
    for (id, bytes) in carried {
        require!(
            stored.get(id) == Some(&bytes.as_slice()),
            Check::Binding,
            "{when}: stored {id} differs from the bytes the signed transactions carried"
        );
    }
    require!(
        stored.len() == carried.len(),
        Check::Binding,
        "{when}: {} modules stored, {} carried by the transactions",
        stored.len(),
        carried.len()
    );
    Ok(stored.len())
}

fn audit(export: &Export, policy: &Policy) -> Result<Report> {
    let mut lines = Vec::new();
    match &policy.pins {
        Some(pins) => {
            check_pins(export, pins)?;
            lines.push(format!(
                "inputs: {} files match their pinned size and SHA3-256 (integrity locks, not chain commitments)",
                pins.len()
            ));
        }
        None => {
            lines.push("inputs: UNPINNED, so the result is self-consistency only".to_owned());
            for pin in pins_of(export) {
                lines.push(format!(
                    "  observed {} {} bytes sha3_256={}",
                    pin.name, pin.len, pin.sha3
                ));
            }
        }
    }
    let manifest: Value = serde_json::from_slice(export.file("manifest.json")?)
        .map_err(rejecting(Check::Decode, "manifest.json"))?;
    let setup_txs: Vec<SignedTransaction> = decode_list(export, "setup-transactions.bcs")?;
    let setup_outs: Vec<TransactionOutput> = decode_list(export, "setup-outputs.bcs")?;
    let txs: Vec<SignedTransaction> = decode_list(export, "transactions.bcs")?;
    let outs: Vec<TransactionOutput> = decode_list(export, "outputs.bcs")?;
    require!(
        setup_txs.len() == 2
            && setup_outs.len() == 2
            && txs.len() == SCRIPT.len()
            && outs.len() == SCRIPT.len(),
        Check::Count,
        "{}/{} setup and {}/{} window transactions and outputs, expected 2 and {}",
        setup_txs.len(),
        setup_outs.len(),
        txs.len(),
        outs.len(),
        SCRIPT.len()
    );
    let actors = Actors::new(&txs)?;
    check_setup_script(&setup_txs, &actors)?;
    let asset_x = check_script(&txs, &actors)?;
    lines.push(format!(
        "script: {} setup and {} window transactions have the expected sender, sequence, function, arguments, Ed25519 signature and chain {CHAIN_ID}",
        setup_txs.len(),
        txs.len()
    ));

    let (mut rows, _) = rows_of(export, "setup-parent.bcs", SETUP_VERSION)?;
    let profile = profile(&rows, export)?;
    require!(
        profile.disabled == [FeatureFlag::AGGREGATOR_V2_DELAYED_FIELDS as usize]
            && profile.feature_41
            && !profile.delayed_field_optimization,
        Check::Profile,
        "the lab profile must disable only feature 36, keep 41 and run without delayed-field optimization"
    );
    check_manifest(&manifest, export, &actors, &profile)?;
    lines.push("profile: only feature 36 differs from original-features.bcs, feature 41 is on, delayed-field optimization is off; manifest claims match".to_owned());

    let mut sent = Sent::new();
    let claimed = roots(&manifest, "setup_roots", 2)?;
    for (i, (tx, out)) in setup_txs.iter().zip(&setup_outs).enumerate() {
        let what = format!("setup output {i}");
        apply_step(
            &mut rows,
            &mut sent,
            tx,
            out,
            profile.default_accounts,
            &what,
            &claimed[i],
        )?;
    }
    require!(
        encode_parent(PARENT_VERSION, rows.clone())? == export.file("parent.bcs")?,
        Check::Snapshot,
        "parent.bcs is not the setup parent plus the two funding outputs"
    );
    let (_, parent_root) = rows_of(export, "parent.bcs", PARENT_VERSION)?;
    let present = |who: &AccountAddress| -> Result<bool> {
        Ok(rows.contains_key(&StateKey::resource_typed::<AccountResource>(who)?))
    };
    for (key, derived) in [
        ("parent_root", json!(parent_root)),
        (
            "setup_account_resources_present",
            json!([present(&actors.publisher)?, present(&actors.caller)?]),
        ),
    ] {
        claim(&manifest, key, &derived)?;
    }
    require!(
        modules_at(&rows, &actors.publisher).is_empty(),
        Check::Snapshot,
        "the publisher holds modules before the window"
    );
    lines.push(format!("setup: funding outputs applied, roots match the manifest, parent.bcs rebuilt byte for byte (version {PARENT_VERSION}, root {parent_root})"));

    let claimed = roots(&manifest, "roots_after", SCRIPT.len())?;
    let fixture = ModuleId::new(actors.publisher, Identifier::new("fixture")?);
    let pool_module = StateKey::module(&actors.publisher, &Identifier::new("pool")?);
    let (mut swaps, mut hashes): (Vec<(Snap, Snap)>, Vec<Vec<u8>>) = (Vec::new(), Vec::new());
    let (mut swap_at, mut version_at) = (Vec::new(), Vec::new());
    for (i, (tx, out)) in txs.iter().zip(&outs).enumerate() {
        let function = SCRIPT[i].function;
        let before = if function == "swap" {
            swap_at.push(i);
            Some(snapshot(&rows, &fixture, &actors)?)
        } else {
            None
        };
        if function == "assert_pool_version" {
            version_at.push(i);
            let Some(code) = rows.get(&pool_module) else {
                return Err(reject(
                    Check::Binding,
                    format!("tx {i}: pool module is missing"),
                ));
            };
            hashes.push(HashValue::sha3_256_of(code.bytes()).as_ref().to_vec());
            let carried = carried_modules(&txs[..i])?;
            check_bound(
                &rows,
                &actors.publisher,
                &carried,
                &format!("before tx {i}"),
            )?;
        }
        let what = format!("window output {i}");
        apply_step(
            &mut rows,
            &mut sent,
            tx,
            out,
            profile.default_accounts,
            &what,
            &claimed[i],
        )?;
        if let Some(before) = before {
            let after = snapshot(&rows, &fixture, &actors)?;
            require!(
                before.pool.asset_x == asset_x,
                Check::Binding,
                "the pool's X asset is not the asset the publisher minted"
            );
            check_swap(&before, &after)?;
            let quote = check_model(&before, &after)?;
            let (pool, asset_y) = (before.pool_address()?, before.pool.asset_y);
            let (paid, received) = (quote.amount_in + quote.fee, quote.amount_out);
            let moves = [
                (false, store(actors.caller, asset_x), paid),
                (true, store(pool, asset_x), paid),
                (false, store(pool, asset_y), received),
                (true, store(actors.caller, asset_y), received),
            ];
            check_moves(out, &moves, &format!("swap output {i}"))?;
            let (b, a) = (before.balances()?, after.balances()?);
            lines.push(format!(
                "swap at tx {i}: pool X {}->{} Y {}->{}, caller X {}->{} Y {}->{}, sqrt_price {}->{}; formulas: input {} + fee {}, output {}, price {}, X fee growth +{}",
                b[0], a[0], b[1], a[1], b[2], a[2], b[3], a[3],
                before.pool.sqrt_price, after.pool.sqrt_price,
                quote.amount_in, quote.fee, quote.amount_out, quote.sqrt_price, quote.fee_growth
            ));
            swaps.push((before, after));
        }
    }
    let setup_at = SCRIPT.iter().position(|s| s.function == "setup");
    let setup_at = setup_at.expect("script has a pool setup");
    let [rx, ry, cx, cy] = swaps[0].0.balances()?;
    let (pool, asset_y) = (swaps[0].0.pool_address()?, swaps[0].0.pool.asset_y);
    require!(
        cx.checked_add(rx) == Some(MINT) && cy.checked_add(ry) == Some(MINT),
        Check::Swap,
        "caller and pool balances before the first swap do not add up to the {MINT} minted"
    );
    let funding = [
        (false, store(actors.caller, asset_x), rx),
        (true, store(pool, asset_x), rx),
        (false, store(actors.caller, asset_y), ry),
        (true, store(pool, asset_y), ry),
    ];
    check_moves(&outs[setup_at], &funding, "pool setup")?;
    require!(
        hashes.len() == 2 && hashes[0] != hashes[1],
        Check::Binding,
        "the pool module did not change between the two version assertions"
    );
    require!(
        swaps[0].1.wire() == swaps[1].0.wire(),
        Check::Swap,
        "pool, balances or price changed between the swaps"
    );
    require!(
        encode_parent(FINAL_VERSION, rows.clone())? == export.file("final-parent.bcs")?,
        Check::Snapshot,
        "final-parent.bcs differs from the reconstructed state at version {FINAL_VERSION}"
    );
    let carried = carried_modules(&txs)?;
    let modules = check_bound(&rows, &actors.publisher, &carried, "final state")?;
    for (who, (count, key)) in &sent {
        let Some(row) = rows.get(&StateKey::resource_typed::<AccountResource>(who)?) else {
            return Err(reject(
                Check::Admission,
                format!("{} has no account after sending", who.to_hex_literal()),
            ));
        };
        let account: AccountResource =
            bcs::from_bytes(row.bytes()).map_err(rejecting(Check::Decode, "account resource"))?;
        require!(
            account.sequence_number() == *count && account.authentication_key() == key.as_slice(),
            Check::Admission,
            "{} ends at sequence {}, expected {count}",
            who.to_hex_literal(),
            account.sequence_number()
        );
    }
    lines.push(format!("window: all {} outputs applied, every root matches the manifest, final-parent.bcs rebuilt byte for byte (version {FINAL_VERSION}, root {})", outs.len(), claimed[outs.len() - 1]));
    lines.push(format!("modules: the {modules} modules stored at the publisher equal the bytes carried by the signed transactions (checked before each version assertion and at the end); sender sequences and keys match"));
    lines.push("events: the fungible-asset Withdraw and Deposit events of the pool setup and both swaps move the derived primary-store balances by the recomputed amounts".to_owned());
    lines.push(format!(
        "swap_indices={swap_at:?} version_indices={version_at:?}"
    ));

    let probe_key = StateKey::module(&actors.publisher, &Identifier::new("upgrade_probe")?);
    let Some(probe) = rows.get(&probe_key) else {
        return Err(reject(Check::Binding, "upgrade probe module is missing"));
    };
    let probe = HashValue::sha3_256_of(probe.bytes()).as_ref().to_vec();
    let pairs: Vec<(Wire, Wire)> = swaps.iter().map(|(b, a)| (b.wire(), a.wire())).collect();
    let observation = bcs::to_bytes(&(pairs, hashes, probe))?;
    lines.push(format!(
        "observation_bytes={} sha3={}",
        observation.len(),
        sha3_hex(&observation)
    ));
    if let Some((len, digest)) = &policy.observation {
        require!(
            observation.len() == *len && sha3_hex(&observation) == *digest,
            Check::Observation,
            "the reconstruction has {} bytes and SHA3-256 {}, supplied {len} bytes and {digest}",
            observation.len(),
            sha3_hex(&observation)
        );
        lines.push("observation: length and SHA3-256 equal the supplied pin (a supplied digest is compared, not trusted)".to_owned());
    }
    Ok(Report {
        lines,
        observation,
        swaps,
    })
}

/// Exact length and full byte equality with a candidate produced elsewhere.
fn candidate_difference(observation: &[u8], candidate: &[u8]) -> Option<String> {
    let first = observation.iter().zip(candidate).position(|(a, b)| a != b);
    if candidate.len() == observation.len() && first.is_none() {
        return None;
    }
    Some(format!(
        "candidate of {} bytes differs from the reconstruction of {} bytes (SHA3-256 {}) at byte {}",
        candidate.len(),
        observation.len(),
        sha3_hex(observation),
        first.unwrap_or(candidate.len().min(observation.len()))
    ))
}

/// The candidate is read only here, after the reconstruction is complete. The output file is
/// written when there is no candidate or the candidate is byte for byte equal, never otherwise.
fn finish(observation: &[u8], output: &Path, candidate: Option<&Path>) -> Result<Option<usize>> {
    let mut checked = None;
    if let Some(path) = candidate {
        let bytes = fs::read(path).with_context(|| format!("read {}", path.display()))?;
        if let Some(difference) = candidate_difference(observation, &bytes) {
            return Err(reject(
                Check::Observation,
                format!("{difference}; no output file was written"),
            ));
        }
        checked = Some(bytes.len());
    }
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(output)?
        .write_all(observation)?;
    Ok(checked)
}

struct Controls {
    passed: usize,
    failed: Vec<String>,
}
impl Controls {
    /// The result must be a typed rejection by exactly the named check.
    fn expect<T>(&mut self, name: &str, want: Check, result: Result<T>) {
        let verdict = match result {
            Ok(_) => Err("accepted".to_owned()),
            Err(error) => match error.downcast_ref::<Rejected>() {
                Some(r) if r.check == want => Ok(r.to_string()),
                Some(r) => Err(format!("rejected by another check: {r}")),
                None => Err(format!("failed without a typed rejection: {error:#}")),
            },
        };
        match verdict {
            Ok(why) => {
                self.passed += 1;
                println!(
                    "ok    {name}: {}",
                    why.chars().take(140).collect::<String>()
                );
            }
            Err(why) => {
                println!(
                    "FAIL  {name}: {}",
                    why.chars().take(300).collect::<String>()
                );
                self.failed.push(name.to_owned());
            }
        }
    }
}

fn mutated(base: &Export, name: &'static str, edit: impl FnOnce(&mut Vec<u8>)) -> Export {
    let mut export = base.clone();
    edit(export.0.get_mut(name).expect("control input exists"));
    export
}
fn edit_list<T: serde::Serialize + serde::de::DeserializeOwned>(
    base: &Export,
    name: &'static str,
    edit: impl FnOnce(&mut Vec<T>),
) -> Export {
    mutated(base, name, |bytes| {
        let mut list: Vec<T> = bcs::from_bytes(bytes).expect("control list decodes");
        edit(&mut list);
        *bytes = bcs::to_bytes(&list).expect("control list encodes");
    })
}
fn edit_manifest(base: &Export, edit: impl FnOnce(&mut Value)) -> Export {
    mutated(base, "manifest.json", |bytes| {
        let mut manifest: Value = serde_json::from_slice(bytes).expect("control manifest decodes");
        edit(&mut manifest);
        *bytes = serde_json::to_vec_pretty(&manifest).expect("control manifest encodes");
    })
}
fn flip(bytes: &mut [u8], at: usize) {
    bytes[at] ^= 1;
}
fn u64_value(bytes: &[u8]) -> u64 {
    bcs::from_bytes(bytes).expect("control balance decodes")
}

/// Negative controls on the export itself. Controls on the pin check keep the original pins.
/// Every other control re-pins the mutated bytes with their own digests, so only the
/// reconstruction can reject it. Each control must fail with the named check.
fn controls(dir: &Path, stale: Option<&Path>) -> Result<()> {
    let base = Export::read(dir)?;
    let own = || Policy {
        pins: Some(pins_of(&base)),
        observation: None,
    };
    let positive = audit(&base, &own())?;
    println!(
        "ok    unmodified export is accepted ({} observation bytes)",
        positive.observation.len()
    );
    let unpinned = audit(
        &base,
        &Policy {
            pins: None,
            observation: None,
        },
    )?;
    ensure!(
        unpinned.observation == positive.observation,
        "the unpinned audit reconstructs another observation"
    );
    println!("ok    unpinned audit of the unmodified export reconstructs the same observation");
    let mut c = Controls {
        passed: 0,
        failed: Vec::new(),
    };
    let pinned = |export: &Export| audit(export, &own());
    let repinned = |export: &Export| {
        audit(
            export,
            &Policy {
                pins: Some(pins_of(export)),
                observation: None,
            },
        )
    };
    let module_magic = |bytes: &[u8]| bytes.windows(4).position(|w| w == [0xa1, 0x1c, 0xeb, 0x0b]);
    let digest = || "00".repeat(32);

    let half = base.0["parent.bcs"].len() / 2;
    c.expect(
        "input: one byte flipped",
        Check::Input,
        pinned(&mutated(&base, "parent.bcs", |b| flip(b, half))),
    );
    c.expect(
        "input: one byte removed",
        Check::Input,
        pinned(&mutated(&base, "manifest.json", |b| {
            b.pop();
        })),
    );
    c.expect(
        "input: one byte appended",
        Check::Input,
        pinned(&mutated(&base, "outputs.bcs", |b| b.push(0))),
    );
    let mut missing = base.clone();
    missing.0.remove("gas-v2.bcs");
    c.expect("input: file missing", Check::Input, pinned(&missing));

    c.expect(
        "decode: outputs.bcs truncated",
        Check::Decode,
        repinned(&mutated(&base, "outputs.bcs", |b| {
            b.pop();
        })),
    );
    c.expect(
        "decode: outputs.bcs trailing byte",
        Check::Decode,
        repinned(&mutated(&base, "outputs.bcs", |b| b.push(0))),
    );
    c.expect(
        "decode: transactions.bcs truncated",
        Check::Decode,
        repinned(&mutated(&base, "transactions.bcs", |b| {
            b.pop();
        })),
    );
    c.expect(
        "decode: manifest.json truncated",
        Check::Decode,
        repinned(&mutated(&base, "manifest.json", |b| {
            b.truncate(b.len() / 2)
        })),
    );
    c.expect(
        "decode: setup-parent.bcs is not a snapshot",
        Check::Decode,
        repinned(&mutated(&base, "setup-parent.bcs", |b| b.truncate(100))),
    );

    c.expect(
        "count: one output dropped",
        Check::Count,
        repinned(&edit_list::<TransactionOutput>(&base, "outputs.bcs", |l| {
            l.pop();
        })),
    );
    c.expect(
        "count: one transaction dropped",
        Check::Count,
        repinned(&edit_list::<SignedTransaction>(
            &base,
            "transactions.bcs",
            |l| {
                l.pop();
            },
        )),
    );
    c.expect(
        "count: setup transfer dropped",
        Check::Count,
        repinned(&edit_list::<SignedTransaction>(
            &base,
            "setup-transactions.bcs",
            |l| {
                l.pop();
            },
        )),
    );

    c.expect(
        "script: the two swaps exchanged",
        Check::Script,
        repinned(&edit_list::<SignedTransaction>(
            &base,
            "transactions.bcs",
            |l| l.swap(13, 23),
        )),
    );
    c.expect(
        "script: the two version assertions exchanged",
        Check::Script,
        repinned(&edit_list::<SignedTransaction>(
            &base,
            "transactions.bcs",
            |l| l.swap(14, 22),
        )),
    );
    c.expect(
        "signature: window sequence byte flipped",
        Check::Signature,
        repinned(&mutated(&base, "transactions.bcs", |b| flip(b, 1 + 32))),
    );
    c.expect(
        "signature: last byte of the setup transfers flipped",
        Check::Signature,
        repinned(&mutated(&base, "setup-transactions.bcs", |b| {
            let at = b.len() - 1;
            flip(b, at)
        })),
    );

    c.expect(
        "status: window output 5 is out of gas",
        Check::Status,
        repinned(&edit_list::<TransactionOutput>(&base, "outputs.bcs", |l| {
            let (write_set, events, gas, _, aux) = l[5].clone().unpack();
            let status = TransactionStatus::Keep(ExecutionStatus::OutOfGas);
            l[5] = TransactionOutput::new(write_set, events, gas, status, aux);
        })),
    );
    c.expect(
        "root: outputs 3 and 4 exchanged",
        Check::Root,
        repinned(&edit_list::<TransactionOutput>(&base, "outputs.bcs", |l| {
            l.swap(3, 4)
        })),
    );
    c.expect(
        "root: one module byte flipped in the outputs",
        Check::Root,
        repinned(&mutated(&base, "outputs.bcs", |b| {
            let at = module_magic(b).expect("a module in the outputs");
            flip(b, at + 24)
        })),
    );
    c.expect(
        "root: manifest window root 7 altered",
        Check::Root,
        repinned(&edit_manifest(&base, |m| {
            m["roots_after"][7] = json!(digest())
        })),
    );
    c.expect(
        "root: manifest setup root 1 altered",
        Check::Root,
        repinned(&edit_manifest(&base, |m| {
            m["setup_roots"][1] = json!(digest())
        })),
    );

    let setup_parent = base.0["setup-parent.bcs"].clone();
    let parent = base.0["parent.bcs"].clone();
    c.expect(
        "snapshot: parent.bcs replaced by setup-parent.bcs",
        Check::Snapshot,
        repinned(&mutated(&base, "parent.bcs", |b| *b = setup_parent.clone())),
    );
    c.expect(
        "snapshot: final-parent.bcs replaced by parent.bcs",
        Check::Snapshot,
        repinned(&mutated(&base, "final-parent.bcs", |b| *b = parent.clone())),
    );
    c.expect(
        "snapshot: one byte flipped in final-parent.bcs",
        Check::Snapshot,
        repinned(&mutated(&base, "final-parent.bcs", |b| {
            let at = b.len() / 2;
            flip(b, at)
        })),
    );

    c.expect(
        "manifest: final_version altered",
        Check::Manifest,
        repinned(&edit_manifest(&base, |m| m["final_version"] = json!(27))),
    );
    c.expect(
        "manifest: scope renamed",
        Check::Manifest,
        repinned(&edit_manifest(&base, |m| {
            m["scope"] = json!("local-full-state-diagnostic")
        })),
    );
    c.expect(
        "manifest: publisher altered",
        Check::Manifest,
        repinned(&edit_manifest(&base, |m| m["publisher"] = json!("0x1234"))),
    );
    c.expect(
        "manifest: parent_root altered",
        Check::Manifest,
        repinned(&edit_manifest(&base, |m| {
            m["parent_root"] = json!(digest())
        })),
    );
    c.expect(
        "manifest: delayed-field claim altered",
        Check::Manifest,
        repinned(&edit_manifest(&base, |m| {
            m["delayed_field_optimization_enabled"] = json!(true)
        })),
    );
    c.expect(
        "manifest: window roots list one short",
        Check::Manifest,
        repinned(&edit_manifest(&base, |m| {
            m["roots_after"].as_array_mut().expect("roots").pop();
        })),
    );

    let original = base.0["original-features.bcs"].clone();
    c.expect(
        "profile: features.bcs replaced by original-features.bcs",
        Check::Profile,
        repinned(&mutated(&base, "features.bcs", |b| *b = original.clone())),
    );
    c.expect(
        "profile: original-features.bcs altered",
        Check::Profile,
        repinned(&mutated(&base, "original-features.bcs", |b| flip(b, 5))),
    );
    c.expect(
        "profile: gas-v2.bcs altered",
        Check::Profile,
        repinned(&mutated(&base, "gas-v2.bcs", |b| flip(b, 100))),
    );

    let wrong = Policy {
        pins: None,
        observation: Some((positive.observation.len(), digest())),
    };
    c.expect(
        "observation: wrong supplied digest",
        Check::Observation,
        audit(&base, &wrong),
    );
    let short = Policy {
        pins: None,
        observation: Some((
            positive.observation.len() - 1,
            sha3_hex(&positive.observation),
        )),
    };
    c.expect(
        "observation: wrong supplied length",
        Check::Observation,
        audit(&base, &short),
    );

    let swap_events = |edit: &dyn Fn(&mut Vec<ContractEvent>)| {
        edit_list::<TransactionOutput>(&base, "outputs.bcs", |l| {
            let (write_set, mut events, gas, status, aux) = l[13].clone().unpack();
            edit(&mut events);
            l[13] = TransactionOutput::new(write_set, events, gas, status, aux);
        })
    };
    c.expect(
        "event: input amount of the first swap altered",
        Check::Event,
        repinned(&swap_events(&|events| {
            let mut data = events[0].event_data().to_vec();
            data[32] ^= 1;
            events[0] = ContractEvent::new_v2(events[0].type_tag().clone(), data).expect("event");
        })),
    );
    c.expect(
        "event: output move of the first swap missing",
        Check::Event,
        repinned(&swap_events(&|events| {
            events.remove(2);
        })),
    );

    let dir = std::env::temp_dir().join(format!("amm-observation-controls-{}", std::process::id()));
    fs::create_dir(&dir)?;
    let edits: [ByteEdit; 3] = [
        ("truncated", |b| {
            b.pop();
        }),
        ("extended", |b| b.push(0)),
        ("one byte flipped", |b| b[200] ^= 1),
    ];
    for (name, edit) in edits {
        let mut copy = positive.observation.clone();
        edit(&mut copy);
        let candidate = dir.join(format!("candidate-{name}"));
        let output = dir.join(format!("output-{name}"));
        fs::write(&candidate, copy)?;
        c.expect(
            &format!("candidate: {name}"),
            Check::Observation,
            finish(&positive.observation, &output, Some(&candidate)),
        );
        ensure!(!output.exists(), "a rejected candidate left an output file");
    }
    let (equal, written) = (dir.join("candidate-equal"), dir.join("output-equal"));
    fs::write(&equal, &positive.observation)?;
    ensure!(
        finish(&positive.observation, &written, Some(&equal))? == Some(positive.observation.len())
            && fs::read(&written)? == positive.observation,
        "an equal candidate must write the reconstruction"
    );
    println!("ok    candidate: an equal candidate writes the reconstruction; a rejected one writes nothing");
    fs::remove_dir_all(&dir)?;

    let (before, after) = positive.swaps[0].clone();
    let with = |edit: &dyn Fn(&mut Snap)| {
        let mut moved = after.clone();
        edit(&mut moved);
        moved
    };
    let balance_after = |at: usize| u64_value(&after.values[at]);
    let up = with(&|s| s.pool.sqrt_price = before.pool.sqrt_price + 1);
    c.expect(
        "swap: price did not decrease",
        Check::Swap,
        check_swap(&before, &up),
    );
    let pay99 = with(&|s| {
        s.values[3] = bcs::to_bytes(&(u64_value(&before.values[3]) - 99)).expect("encode")
    });
    c.expect(
        "swap: caller pays 99",
        Check::Swap,
        check_swap(&before, &pay99),
    );
    let moved = with(&|s| s.values[0] = vec![0; 32]);
    c.expect(
        "swap: pool address changed",
        Check::Swap,
        check_swap(&before, &moved),
    );
    let dearer = with(&|s| s.pool.sqrt_price += 1);
    check_swap(&before, &dearer)?;
    c.expect(
        "model: price one unit off passes the exporter's assertions, not the formulas",
        Check::Model,
        check_model(&before, &dearer),
    );
    let growth = with(&|s| s.pool.fee_growth_x += 1);
    c.expect(
        "model: fee growth one unit off",
        Check::Model,
        check_model(&before, &growth),
    );
    let shifted = with(&|s| {
        s.values[2] = bcs::to_bytes(&(balance_after(2) + 1)).expect("encode");
        s.values[4] = bcs::to_bytes(&(balance_after(4) - 1)).expect("encode");
    });
    check_swap(&before, &shifted)?;
    c.expect(
        "model: one unit less Y out passes the exporter's assertions, not the formulas",
        Check::Model,
        check_model(&before, &shifted),
    );

    let setup_txs: Vec<SignedTransaction> = decode_list(&base, "setup-transactions.bcs")?;
    let setup_outs: Vec<TransactionOutput> = decode_list(&base, "setup-outputs.bcs")?;
    let txs: Vec<SignedTransaction> = decode_list(&base, "transactions.bcs")?;
    let outs: Vec<TransactionOutput> = decode_list(&base, "outputs.bcs")?;
    let (setup_rows, _) = rows_of(&base, "setup-parent.bcs", SETUP_VERSION)?;
    let (funded_rows, _) = rows_of(&base, "parent.bcs", PARENT_VERSION)?;
    let mut sent = Sent::new();
    let late = apply_step(
        &mut setup_rows.clone(),
        &mut sent,
        &setup_txs[1],
        &setup_outs[1],
        true,
        "control",
        "",
    );
    c.expect(
        "admission: sequence 1 against an account at sequence 0",
        Check::Admission,
        late,
    );
    let unfunded = apply_step(
        &mut funded_rows.clone(),
        &mut sent,
        &txs[0],
        &outs[0],
        false,
        "control",
        "",
    );
    c.expect("admission: first transaction of an account without a resource when default accounts are off", Check::Admission, unfunded);
    let publisher = Actors::new(&txs)?.publisher;
    let (rows, _) = rows_of(&base, "final-parent.bcs", FINAL_VERSION)?;
    let carried = carried_modules(&txs)?;
    let by_name = |name: &str| {
        let found = carried.keys().find(|id| id.name().as_str() == name);
        found.cloned().expect("module was published")
    };
    let (pool_id, other_id) = (by_name("pool"), by_name("swap_math"));
    let mut altered = carried.clone();
    altered.get_mut(&pool_id).expect("module").push(0);
    c.expect(
        "binding: the carried pool differs from the stored pool",
        Check::Binding,
        check_bound(&rows, &publisher, &altered, "control"),
    );
    let mut exchanged = carried.clone();
    exchanged.insert(pool_id.clone(), carried[&other_id].clone());
    c.expect(
        "binding: another carried module in place of the pool",
        Check::Binding,
        check_bound(&rows, &publisher, &exchanged, "control"),
    );
    let mut fewer = carried.clone();
    fewer.remove(&pool_id);
    c.expect(
        "binding: a stored module was never carried",
        Check::Binding,
        check_bound(&rows, &publisher, &fewer, "control"),
    );

    if let Some(stale) = stale {
        let old = Export::read_over(stale, &base)?;
        c.expect(
            "stale profile: parent, features and manifest of the feature-36-on export",
            Check::Profile,
            repinned(&old),
        );
        let mut mixed = base.clone();
        mixed
            .0
            .insert("final-parent.bcs", old.0["final-parent.bcs"].clone());
        c.expect(
            "stale profile: only final-parent.bcs of the feature-36-on export",
            Check::Snapshot,
            repinned(&mixed),
        );
    }
    println!(
        "{} controls rejected by the expected check, {} did not",
        c.passed,
        c.failed.len()
    );
    ensure!(
        c.failed.is_empty(),
        "controls not rejected as expected: {:?}",
        c.failed
    );
    Ok(())
}

fn take_flag(args: &mut Vec<OsString>, name: &str) -> bool {
    let at = args.iter().position(|a| a.to_str() == Some(name));
    at.map(|at| args.remove(at)).is_some()
}
fn take_option(args: &mut Vec<OsString>, name: &str) -> Result<Option<OsString>> {
    let Some(at) = args.iter().position(|a| a.to_str() == Some(name)) else {
        return Ok(None);
    };
    ensure!(at + 1 < args.len(), "{name} needs a value\n{USAGE}");
    let value = args.remove(at + 1);
    args.remove(at);
    Ok(Some(value))
}

fn main() -> Result<()> {
    let mut args: Vec<OsString> = std::env::args_os().skip(1).collect();
    if args.first().is_some_and(|a| a.to_str() == Some("controls")) {
        args.remove(0);
        ensure!((1..=2).contains(&args.len()), "{USAGE}");
        return controls(Path::new(&args[0]), args.get(1).map(Path::new));
    }
    let unpinned = take_flag(&mut args, "--unpinned");
    let candidate = take_option(&mut args, "--candidate")?;
    ensure!(args.len() == 2, "{USAGE}");
    let output = Path::new(&args[1]);
    ensure!(!output.exists(), "{} already exists", output.display());
    let export = Export::read(Path::new(&args[0]))?;
    let policy = if unpinned {
        Policy {
            pins: None,
            observation: None,
        }
    } else {
        let (len, digest) = RETAINED_OBSERVATION;
        Policy {
            pins: Some(retained_pins()),
            observation: Some((len, digest.to_owned())),
        }
    };
    let report = audit(&export, &policy)?;
    let checked = finish(
        &report.observation,
        output,
        candidate.as_deref().map(Path::new),
    )?;
    for line in &report.lines {
        println!("{line}");
    }
    if let Some(len) = checked {
        println!("candidate: {len} bytes, byte for byte equal to the reconstruction; it was read after the reconstruction was complete");
    }
    println!("observation file written: {}", output.display());
    println!("scope: frozen-file reconstruction only; no transaction was re-executed, and no guest, proof, admission, finality or production claim follows");
    Ok(())
}
