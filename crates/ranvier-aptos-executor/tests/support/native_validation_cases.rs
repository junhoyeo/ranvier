// SPDX-License-Identifier: AGPL-3.0-or-later
//! Synthetic-state matrix shared by the native prologue/epilogue research
//! tests. Every case edits the state of a copy of one retained parent snapshot
//! (keys, balances, feature flags) and records what the selected `aptos-vm`
//! did with the retained transactions. Cases never change framework code.
//! Nothing here is a product check, and equal outputs on these cases say
//! nothing about ordered reads or about cases that are not listed.
#![allow(dead_code)]

use anyhow::{anyhow, Context, Result};
use aptos_crypto::HashValue;
use aptos_transaction_simulation::{InMemoryStateStore, SimulationStateStore};
use aptos_types::{
    access_path::Path,
    account_address::{create_derived_object_address, create_resource_address},
    account_config::AccountResource,
    chain_id::ChainId,
    on_chain_config::{CurrentTimeMicroseconds, FeatureFlag, Features},
    state_store::{
        state_key::{inner::StateKeyInner, StateKey},
        state_slot::StateSlot,
        state_storage_usage::StateStorageUsage,
        state_value::StateValue,
        StateViewResult, TStateView,
    },
    transaction::{
        authenticator::TransactionAuthenticator, SignedTransaction, TransactionOutput,
        TransactionStatus,
    },
    vm_status::StatusCode,
};
use move_core_types::{
    account_address::AccountAddress, identifier::Identifier, language_storage::StructTag,
};
use ranvier_aptos_executor::{AptosExecutor, ExecutionSettings, StateSnapshot};
use ranvier_core::Mode;
use std::{collections::BTreeMap, env, fs, path::PathBuf, sync::Mutex};

/// Block-STM worker counts for the parallel runs; the first also runs the
/// serial/parallel comparison.
pub const WORKERS: [usize; 3] = [2, 4, 8];
/// Parallel-only repetitions per worker count, compared with the serial block.
pub const PARALLEL_REPEATS: usize = 4;
/// Transactions per case (the base case keeps the whole retained batch).
pub const CASE_TXNS: usize = 4;

#[derive(Clone)]
pub struct Fixture {
    pub version: u64,
    pub values: StateSnapshot,
    pub txns: Vec<SignedTransaction>,
}

#[derive(serde::Deserialize)]
struct Parent {
    tag: [u8; 8],
    version: u64,
    values: StateSnapshot,
}

pub fn load_fixture() -> Fixture {
    let dir = PathBuf::from(
        env::var_os("RANVIER_CHAIN184_BATCH_DIR").expect("select a retained reference fixture"),
    );
    let read = |name: &str| {
        fs::read(dir.join(name)).unwrap_or_else(|err| panic!("cannot read {name}: {err}"))
    };
    let parent: Parent = bcs::from_bytes(&read("parent.bcs")).unwrap();
    assert_eq!(parent.tag, *b"RVAPAR01");
    let txns: Vec<SignedTransaction> = bcs::from_bytes(&read("transactions.bcs")).unwrap();
    assert!(!txns.is_empty());
    Fixture {
        version: parent.version,
        values: parent.values,
        txns,
    }
}

impl Fixture {
    pub fn sender(&self) -> AccountAddress {
        self.txns[0].sender()
    }

    pub fn payer(&self) -> AccountAddress {
        match self.txns[0].authenticator_ref() {
            TransactionAuthenticator::FeePayer {
                fee_payer_address, ..
            } => *fee_payer_address,
            _ => panic!("the retained fixture is not a fee payer transaction"),
        }
    }

    pub fn max_fee(&self) -> u64 {
        self.txns[0].gas_unit_price() * self.txns[0].max_gas_amount()
    }
}

fn tag(module: &str, name: &str) -> StructTag {
    StructTag {
        address: AccountAddress::ONE,
        module: Identifier::new(module).unwrap(),
        name: Identifier::new(name).unwrap(),
        type_args: vec![],
    }
}

pub fn account_key(address: &AccountAddress) -> StateKey {
    StateKey::resource_typed::<AccountResource>(address).unwrap()
}

fn group_key(address: &AccountAddress) -> StateKey {
    StateKey::resource_group(address, &tag("object", "ObjectGroup"))
}

pub fn primary_store(owner: &AccountAddress) -> AccountAddress {
    create_derived_object_address(*owner, AccountAddress::TEN)
}

pub fn holding_store() -> AccountAddress {
    primary_store(&create_resource_address(
        AccountAddress::ONE,
        b"ranvier fee holding",
    ))
}

fn edit(values: &mut StateSnapshot, key: &StateKey, change: impl FnOnce(&mut Vec<u8>)) {
    let value = values
        .get_mut(key)
        .unwrap_or_else(|| panic!("the retained parent has no {key:?}"));
    let mut bytes = value.bytes().to_vec();
    change(&mut bytes);
    value.set_bytes(bytes.into());
}

/// `0x1::account::Account` bytes for `address`, laid out like an existing
/// account: authentication key, then the sequence number.
fn account_bytes(values: &StateSnapshot, key: &[u8; 32], sequence: u64) -> Vec<u8> {
    let template = values
        .get(&account_key(&AccountAddress::ONE))
        .expect("the retained parent has the framework account");
    let mut bytes = template.bytes().to_vec();
    assert_eq!(bytes[0], 32, "unexpected authentication key length");
    bytes[1..33].copy_from_slice(key);
    bytes[33..41].copy_from_slice(&sequence.to_le_bytes());
    bytes
}

fn put_account(fx: &mut Fixture, address: &AccountAddress, key: [u8; 32], sequence: u64) {
    let bytes = account_bytes(&fx.values, &key, sequence);
    fx.values
        .insert(account_key(address), StateValue::new_legacy(bytes.into()));
}

fn set_balance(fx: &mut Fixture, owner: &AccountAddress, balance: impl FnOnce(u64) -> u64) {
    let key = group_key(&primary_store(owner));
    edit(&mut fx.values, &key, |bytes| {
        let mut group: BTreeMap<StructTag, Vec<u8>> = bcs::from_bytes(bytes).unwrap();
        let store = group
            .get_mut(&tag("fungible_asset", "FungibleStore"))
            .expect("primary store");
        assert_eq!(store.len(), 41);
        let before = u64::from_le_bytes(store[32..40].try_into().unwrap());
        store[32..40].copy_from_slice(&balance(before).to_le_bytes());
        *bytes = bcs::to_bytes(&group).unwrap();
    });
}

fn set_feature(fx: &mut Fixture, flag: FeatureFlag, enabled: bool) {
    let bit = flag as u64;
    let key = StateKey::on_chain_config::<Features>().unwrap();
    edit(&mut fx.values, &key, |bytes| {
        assert!(bytes[0] < 0x80, "unexpected feature vector length");
        let at = 1 + (bit / 8) as usize;
        assert!(at < bytes.len(), "feature outside the stored vector");
        if enabled {
            bytes[at] |= 1 << (bit % 8);
        } else {
            bytes[at] &= !(1 << (bit % 8));
        }
    });
}

pub fn describe(key: &StateKey) -> String {
    match key.inner() {
        StateKeyInner::AccessPath(path) => match path.get_path() {
            Path::Code(id) => format!("module {id}"),
            Path::Resource(tag) => format!(
                "resource {} @{}",
                tag.to_canonical_string(),
                path.address.to_hex_literal()
            ),
            Path::ResourceGroup(tag) => format!(
                "group {} @{}",
                tag.to_canonical_string(),
                path.address.to_hex_literal()
            ),
        },
        other => format!("{other:?}"),
    }
}

/// A state view that records every read that reaches the parent, in order.
pub struct Recording<'a> {
    inner: &'a InMemoryStateStore,
    log: Mutex<Vec<String>>,
}

impl<'a> Recording<'a> {
    pub fn new(inner: &'a InMemoryStateStore) -> Self {
        Self {
            inner,
            log: Mutex::new(vec![]),
        }
    }

    pub fn take(&self) -> Vec<String> {
        std::mem::take(&mut *self.log.lock().unwrap())
    }

    fn note(&self, kind: &str, key: &StateKey) {
        self.log
            .lock()
            .unwrap()
            .push(format!("{kind} {}", describe(key)));
    }
}

impl TStateView for Recording<'_> {
    type Key = StateKey;

    fn get_state_slot(&self, key: &StateKey) -> StateViewResult<StateSlot> {
        self.note("slot", key);
        self.inner.get_state_slot(key)
    }

    fn get_state_value(&self, key: &StateKey) -> StateViewResult<Option<StateValue>> {
        self.note("value", key);
        self.inner.get_state_value(key)
    }

    fn contains_state_value(&self, key: &StateKey) -> StateViewResult<bool> {
        self.note("contains", key);
        self.inner.contains_state_value(key)
    }

    fn get_usage(&self) -> StateViewResult<StateStorageUsage> {
        self.inner.get_usage()
    }

    fn next_version(&self) -> u64 {
        self.inner.next_version()
    }
}

#[derive(Clone, Copy)]
pub enum Expect {
    /// Every transaction is kept (success or a kept abort).
    AllKept,
    /// Every transaction is discarded with this code.
    AllDiscarded(StatusCode),
    /// Every transaction is discarded, whatever the code.
    AllDiscardedAny,
    /// The first transaction is discarded with this code; later ones are not
    /// checked (a later sequence number is rejected before anything else).
    FirstDiscarded(StatusCode),
    /// The first transaction is kept and a later one is discarded.
    KeptThenDiscarded,
    /// No expectation beyond equality across builds.
    Any,
}

#[derive(Clone, Copy)]
pub struct Case {
    pub name: &'static str,
    pub note: &'static str,
    pub expect: Expect,
    /// Edits the parent. Returns `false` when the retained fixture cannot
    /// express the case (recorded as skipped, never as a pass).
    pub mutate: fn(&mut Fixture) -> bool,
}

pub fn cases() -> Vec<Case> {
    vec![
        Case {
            name: "base",
            note: "unmodified retained parent, first transactions",
            expect: Expect::AllKept,
            mutate: |_| true,
        },
        Case {
            name: "base_full_batch",
            note: "unmodified retained parent, every retained transaction",
            expect: Expect::AllKept,
            mutate: |_| true,
        },
        Case {
            name: "sender_materialized",
            note: "sender account exists with the default key and sequence 0 (no lazy creation)",
            expect: Expect::AllKept,
            mutate: |fx| {
                let sender = fx.sender();
                put_account(fx, &sender, sender.into_bytes(), 0);
                true
            },
        },
        Case {
            name: "sender_wrong_key",
            note: "sender account holds a different authentication key",
            expect: Expect::AllDiscarded(StatusCode::INVALID_AUTH_KEY),
            mutate: |fx| {
                let sender = fx.sender();
                put_account(fx, &sender, [0xAA; 32], 0);
                true
            },
        },
        Case {
            name: "payer_wrong_key",
            note: "fee payer account holds a different authentication key",
            expect: Expect::AllDiscardedAny,
            mutate: |fx| {
                let payer = fx.payer();
                put_account(fx, &payer, [0xBB; 32], 0);
                true
            },
        },
        Case {
            name: "sender_sequence_ahead",
            note: "sender account is already at sequence 1",
            expect: Expect::Any,
            mutate: |fx| {
                let sender = fx.sender();
                put_account(fx, &sender, sender.into_bytes(), 1);
                true
            },
        },
        Case {
            name: "sender_account_malformed",
            note: "sender account resource is one byte short",
            expect: Expect::Any,
            mutate: |fx| {
                let sender = fx.sender();
                let mut bytes = account_bytes(&fx.values, &sender.into_bytes(), 0);
                bytes.pop();
                fx.values
                    .insert(account_key(&sender), StateValue::new_legacy(bytes.into()));
                true
            },
        },
        Case {
            name: "time_expired",
            note: "clock is at the first transaction's expiration",
            expect: Expect::AllDiscarded(StatusCode::TRANSACTION_EXPIRED),
            mutate: |fx| {
                let expiry = fx.txns[0].expiration_timestamp_secs();
                let Some(micros) = expiry.checked_mul(1_000_000) else {
                    return false;
                };
                let key = StateKey::on_chain_config::<CurrentTimeMicroseconds>().unwrap();
                edit(&mut fx.values, &key, |bytes| {
                    bytes.copy_from_slice(&micros.to_le_bytes())
                });
                true
            },
        },
        Case {
            name: "chain_id_mismatch",
            note: "chain id resource differs from the signed chain id",
            expect: Expect::AllDiscarded(StatusCode::BAD_CHAIN_ID),
            mutate: |fx| {
                let key = StateKey::on_chain_config::<ChainId>().unwrap();
                edit(&mut fx.values, &key, |bytes| bytes[0] = 1);
                true
            },
        },
        Case {
            name: "payer_balance_zero",
            note: "fee payer store holds nothing",
            expect: Expect::AllDiscardedAny,
            mutate: |fx| {
                let payer = fx.payer();
                set_balance(fx, &payer, |_| 0);
                true
            },
        },
        Case {
            name: "payer_balance_below_max_fee",
            note: "fee payer store holds max fee minus one",
            expect: Expect::FirstDiscarded(StatusCode::INSUFFICIENT_BALANCE_FOR_TRANSACTION_FEE),
            mutate: |fx| {
                let (payer, max_fee) = (fx.payer(), fx.max_fee());
                set_balance(fx, &payer, |_| max_fee - 1);
                true
            },
        },
        Case {
            name: "payer_balance_exactly_max_fee",
            note: "fee payer store holds exactly the first max fee",
            expect: Expect::KeptThenDiscarded,
            mutate: |fx| {
                let (payer, max_fee) = (fx.payer(), fx.max_fee());
                set_balance(fx, &payer, |_| max_fee);
                true
            },
        },
        Case {
            name: "holding_store_absent",
            note: "the fee holding store does not exist yet",
            expect: Expect::Any,
            mutate: |fx| fx.values.remove(&group_key(&holding_store())).is_some(),
        },
        Case {
            name: "feature_fa_store_off",
            note: "OPERATIONS_DEFAULT_TO_FA_APT_STORE cleared",
            expect: Expect::Any,
            mutate: |fx| {
                set_feature(fx, FeatureFlag::OPERATIONS_DEFAULT_TO_FA_APT_STORE, false);
                true
            },
        },
        Case {
            name: "feature_default_account_off",
            note: "DEFAULT_ACCOUNT_RESOURCE cleared: lazy creation only by sponsorship",
            expect: Expect::Any,
            mutate: |fx| {
                set_feature(fx, FeatureFlag::DEFAULT_ACCOUNT_RESOURCE, false);
                true
            },
        },
        Case {
            name: "feature_default_account_and_sponsorship_off",
            note: "neither default accounts nor sponsored creation",
            expect: Expect::AllDiscardedAny,
            mutate: |fx| {
                set_feature(fx, FeatureFlag::DEFAULT_ACCOUNT_RESOURCE, false);
                set_feature(
                    fx,
                    FeatureFlag::SPONSORED_AUTOMATIC_ACCOUNT_V1_CREATION,
                    false,
                );
                true
            },
        },
        Case {
            name: "feature_payload_v2_off",
            note: "TRANSACTION_PAYLOAD_V2 cleared: the unified prologue is not selected",
            expect: Expect::Any,
            mutate: |fx| {
                set_feature(fx, FeatureFlag::TRANSACTION_PAYLOAD_V2, false);
                true
            },
        },
        Case {
            name: "feature_abstraction_off",
            note: "both account abstraction flags cleared",
            expect: Expect::Any,
            mutate: |fx| {
                set_feature(fx, FeatureFlag::ACCOUNT_ABSTRACTION, false);
                set_feature(fx, FeatureFlag::DERIVABLE_ACCOUNT_ABSTRACTION, false);
                true
            },
        },
        Case {
            name: "feature_fee_statement_off",
            note: "EMIT_FEE_STATEMENT cleared",
            expect: Expect::AllKept,
            mutate: |fx| {
                set_feature(fx, FeatureFlag::EMIT_FEE_STATEMENT, false);
                true
            },
        },
    ]
}

#[derive(Default, serde::Serialize)]
pub struct Report {
    pub case: String,
    pub note: String,
    pub skipped: bool,
    pub error: Option<String>,
    pub txns: usize,
    pub statuses: Vec<String>,
    /// SHA3-256 of the BCS of each transaction output (single-transaction blocks).
    pub output_digests: Vec<String>,
    /// SHA3-256 of the BCS of the whole serial block output.
    pub block_digest: String,
    pub chain_equals_block: bool,
    pub parallel_equals_serial: bool,
    /// Reads that reached the parent state view, per single-transaction block.
    pub reads: Vec<Vec<String>>,
    pub violations: Vec<String>,
}

impl Report {
    pub fn require_complete(&self) -> Result<()> {
        anyhow::ensure!(!self.skipped, "{}: case was skipped", self.case);
        if let Some(error) = &self.error {
            anyhow::bail!("{}: {error}", self.case);
        }
        anyhow::ensure!(
            self.violations.is_empty(),
            "{}: {:?}",
            self.case,
            self.violations
        );
        anyhow::ensure!(
            self.txns > 0
                && self.statuses.len() == self.txns
                && self.output_digests.len() == self.txns
                && self.reads.len() == self.txns,
            "{}: incomplete transaction results",
            self.case
        );
        anyhow::ensure!(
            self.parallel_equals_serial && self.chain_equals_block,
            "{}: serial, chained or parallel results differ",
            self.case
        );
        Ok(())
    }
}

fn executor(workers: usize) -> Result<AptosExecutor> {
    AptosExecutor::new_local_sparse_qualification(ExecutionSettings {
        concurrency_level: workers,
        ..ExecutionSettings::default()
    })
}

fn digest<T: serde::Serialize>(value: &T) -> String {
    format!(
        "{:x}",
        HashValue::sha3_256_of(&bcs::to_bytes(value).unwrap())
    )
}

fn check(expect: Expect, outputs: &[TransactionOutput]) -> Option<String> {
    let discarded = |o: &TransactionOutput| matches!(o.status(), TransactionStatus::Discard(_));
    match expect {
        Expect::Any => None,
        Expect::AllKept => outputs
            .iter()
            .position(discarded)
            .map(|i| format!("transaction {i} was discarded: {:?}", outputs[i].status())),
        Expect::AllDiscardedAny => outputs
            .iter()
            .position(|o| !discarded(o))
            .map(|i| format!("transaction {i} was kept: {:?}", outputs[i].status())),
        Expect::AllDiscarded(code) => outputs
            .iter()
            .position(|o| o.status() != &TransactionStatus::Discard(code))
            .map(|i| {
                format!(
                    "transaction {i} is {:?}, expected {code:?}",
                    outputs[i].status()
                )
            }),
        Expect::FirstDiscarded(code) => match outputs.first() {
            Some(output) if output.status() == &TransactionStatus::Discard(code) => None,
            other => Some(format!(
                "first transaction is {:?}, expected {code:?}",
                other.map(|o| o.status())
            )),
        },
        Expect::KeptThenDiscarded => {
            if outputs.first().map_or(true, discarded) {
                Some(format!(
                    "first transaction not kept: {:?}",
                    outputs.first().map(|o| o.status())
                ))
            } else if !outputs.iter().any(discarded) {
                Some("no later transaction was discarded".to_string())
            } else {
                None
            }
        }
    }
}

pub fn run_case(case: &Case, fixture: &Fixture) -> Report {
    let mut report = Report {
        case: case.name.to_string(),
        note: case.note.to_string(),
        ..Report::default()
    };
    let mut fx = fixture.clone();
    if !(case.mutate)(&mut fx) {
        report.skipped = true;
        return report;
    }
    if case.name != "base_full_batch" {
        fx.txns.truncate(CASE_TXNS);
    }
    report.txns = fx.txns.len();
    match execute_case(&fx, case.expect, &mut report) {
        Ok(()) => {}
        Err(error) => report.error = Some(format!("{error:#}")),
    }
    report
}

fn execute_case(fx: &Fixture, expect: Expect, report: &mut Report) -> Result<()> {
    let serial = executor(1)?;
    let parallel = executor(WORKERS[0])?;

    // One transaction per block against the cumulative state: the reads of a
    // block are then attributable to its single transaction.
    let state = InMemoryStateStore::new_with_state_values(fx.values.clone());
    let mut chain = vec![];
    for txn in &fx.txns {
        let view = Recording::new(&state);
        let mut outputs = serial.execute(&view, vec![txn.clone()], Mode::SequentialOnly)?;
        report.reads.push(view.take());
        let output = outputs.pop().context("no output")?;
        state.apply_write_set(output.write_set())?;
        chain.push(output);
    }

    let state = InMemoryStateStore::new_with_state_values(fx.values.clone());
    let block = parallel.execute(&state, fx.txns.clone(), Mode::BothComparison)?;
    for workers in WORKERS {
        let parallel = executor(workers)?;
        for _ in 0..PARALLEL_REPEATS {
            let again = parallel.execute(&state, fx.txns.clone(), Mode::ParallelOnly)?;
            if again != block {
                return Err(anyhow!(
                    "a {workers}-worker run differs from the serial block"
                ));
            }
        }
    }

    report.statuses = block.iter().map(|o| format!("{:?}", o.status())).collect();
    report.output_digests = chain.iter().map(digest).collect();
    report.block_digest = digest(&block);
    report.chain_equals_block = chain == block;
    report.parallel_equals_serial = true;
    if let Some(problem) = check(expect, &block) {
        report.violations.push(problem);
    }
    Ok(())
}
