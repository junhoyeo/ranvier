//! Deterministic reference executor.
//!
//! The executor implements the same state transition rules as the Move payment
//! vault and the Python reference engine, including the analytic gas schedule, so
//! a receipt produced here has the same commitment as a receipt produced by the
//! Python orchestrator. The production worker replaces this engine with the Move
//! VM through the aptos executor crate; the protocol surface stays the same.
//!
//! Analytical gas above `max_gas_per_tx` aborts before applying any effects and
//! reports the cap as gas used. Equality is allowed; zero-gas discards remain
//! discards at cap zero. This reference meter does not bound CPU time or charge fees.

use crate::json::{Json, MAX_SAFE_INTEGER};
use crate::models::{
    digest_of, BlockContext, EventRecord, InputManifest, ModelError, ResultReceipt, StateWrite,
    Transaction, TransactionResult, STATUS_ABORT, STATUS_DISCARD, STATUS_SUCCESS,
};
use crate::state;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

pub const GAS_BASE: i64 = 8;
pub const GAS_PER_WRITE: i64 = 21;
pub const GAS_PER_EVENT: i64 = 13;
pub const GAS_PER_READ: i64 = 5;
pub const GAS_PER_BYTE: i64 = 1;

pub mod abort {
    pub const INVALID_AMOUNT: i64 = 1;
    pub const INSUFFICIENT_FUNDS: i64 = 2;
    pub const SEQUENCE_MISMATCH: i64 = 3;
    pub const UNKNOWN_ACCOUNT: i64 = 4;
    pub const UNKNOWN_TRANSACTION_KIND: i64 = 5;
    pub const OBJECT_UNDERFLOW: i64 = 6;
    pub const PAYLOAD_MALFORMED: i64 = 7;
    pub const TRANSFER_SOURCE_MISMATCH: i64 = 8;
    /// The transaction consumed more than the manifest gas limit allows.
    pub const OUT_OF_GAS: i64 = 9;
    pub const BALANCE_OVERFLOW: i64 = 10;
    pub const SEQUENCE_EXHAUSTED: i64 = 11;

    pub const VAULT_UNKNOWN_CAPABILITY: i64 = 201;
    pub const VAULT_RECIPIENT_NOT_ALLOWED: i64 = 202;
    pub const VAULT_CAPABILITY_EXPIRED: i64 = 203;
    pub const VAULT_BUDGET_EXCEEDED: i64 = 204;
    pub const VAULT_NONCE_REPLAY: i64 = 205;
    pub const VAULT_NONCE_OUT_OF_RANGE: i64 = 206;
    pub const VAULT_CAPABILITY_REVOKED: i64 = 207;
    pub const VAULT_AGENT_MISMATCH: i64 = 208;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    SequentialOnly,
    ParallelOnly,
    BothComparison,
}

impl Mode {
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "sequential_only" => Some(Mode::SequentialOnly),
            "parallel_only" => Some(Mode::ParallelOnly),
            "both_comparison" => Some(Mode::BothComparison),
            _ => None,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Mode::SequentialOnly => "sequential_only",
            Mode::ParallelOnly => "parallel_only",
            Mode::BothComparison => "both_comparison",
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct ExecError {
    pub message: String,
}

impl ExecError {
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

impl fmt::Display for ExecError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}", self.message)
    }
}

impl std::error::Error for ExecError {}

impl From<ModelError> for ExecError {
    fn from(error: ModelError) -> Self {
        ExecError::new(error.message)
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct ExecutionOutcome {
    pub receipt: ResultReceipt,
    pub final_state: Json,
}

/// The keys one transaction read and wrote during sequential execution.
///
/// `reads` and `writes` are sorted and deduplicated, so two traces of the same
/// batch compare byte for byte. A write that deletes a key counts as both a read
/// and a write of that key in the executor, which is the conservative choice for
/// scheduling.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransactionTrace {
    pub index: i64,
    pub reads: Vec<String>,
    pub writes: Vec<String>,
}

impl TransactionTrace {
    /// True when the two transactions may run concurrently.
    ///
    /// A read against a write, a write against a read, and a write against a write
    /// all conflict, hierarchically: a write to an entry also conflicts with reads
    /// under that entry (`crate::state::keys_conflict`). Two pure reads never do.
    pub fn disjoint(&self, other: &TransactionTrace) -> bool {
        let conflicts = |left_reads: &[String],
                         left_writes: &[String],
                         right_reads: &[String],
                         right_writes: &[String]| {
            left_reads.iter().any(|key| {
                right_writes
                    .iter()
                    .any(|candidate| state::keys_conflict(key, candidate))
            }) || left_writes.iter().any(|key| {
                right_reads
                    .iter()
                    .any(|candidate| state::keys_conflict(key, candidate))
            }) || left_writes.iter().any(|key| {
                right_writes
                    .iter()
                    .any(|candidate| state::keys_conflict(key, candidate))
            })
        };
        !conflicts(&self.reads, &self.writes, &other.reads, &other.writes)
    }
}

/// A sequential outcome plus the access trace that produced it.
#[derive(Debug, Clone, PartialEq)]
pub struct TracedOutcome {
    pub outcome: ExecutionOutcome,
    pub traces: Vec<TransactionTrace>,
}

#[derive(Debug, Clone)]
pub struct ReferenceExecutor {
    pub name: String,
    pub version: String,
}

impl Default for ReferenceExecutor {
    fn default() -> Self {
        Self::new("ranvier-reference", "0.1.0")
    }
}

struct Context<'a> {
    manifest: &'a InputManifest,
    block: &'a BlockContext,
}

fn gas(writes: i64, events: i64, reads: i64) -> i64 {
    GAS_BASE + writes * GAS_PER_WRITE + events * GAS_PER_EVENT + reads * GAS_PER_READ
}

fn int_at(payload: &Json, key: &str) -> Option<i64> {
    payload.get(key).and_then(Json::as_i64)
}

fn string_at(payload: &Json, key: &str) -> Option<String> {
    payload
        .get(key)
        .and_then(Json::as_str)
        .map(|text| text.to_string())
}

fn object(pairs: Vec<(&str, Json)>) -> Json {
    let mut map = BTreeMap::new();
    for (key, value) in pairs {
        map.insert(key.to_string(), value);
    }
    Json::Object(map)
}

impl ReferenceExecutor {
    pub fn new(name: impl Into<String>, version: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            version: version.into(),
        }
    }

    pub fn execute(
        &self,
        manifest: &InputManifest,
        state: &Json,
        mode: Mode,
    ) -> Result<ExecutionOutcome, ExecError> {
        self.check_manifest(manifest)?;
        self.check_parent_state(manifest, state)?;
        let sequential = self.run_sequential(manifest, state)?;
        match mode {
            Mode::SequentialOnly => Ok(sequential),
            Mode::ParallelOnly => self.run_optimistic(manifest, state),
            Mode::BothComparison => {
                let parallel = self.run_optimistic(manifest, state)?;
                if sequential.receipt.digest() != parallel.receipt.digest() {
                    return Err(ExecError::new(format!(
                        "both_comparison: sequential and parallel execution produced different receipts ({} vs {})",
                        sequential.receipt.digest(),
                        parallel.receipt.digest()
                    )));
                }
                Ok(sequential)
            }
        }
    }

    fn check_manifest(&self, manifest: &InputManifest) -> Result<(), ExecError> {
        if manifest.vm.name != self.name || manifest.vm.version != self.version {
            return Err(ExecError::new(format!(
                "manifest: the batch is pinned to {} {}, which this executor ({} {}) cannot claim",
                manifest.vm.name, manifest.vm.version, self.name, self.version
            )));
        }
        if !(0..=MAX_SAFE_INTEGER).contains(&manifest.gas_parameters.max_gas_per_tx) {
            return Err(ExecError::new(
                "gas.max_gas_per_tx: outside the canonical unsigned range",
            ));
        }
        Ok(())
    }

    fn check_parent_state(&self, manifest: &InputManifest, state: &Json) -> Result<(), ExecError> {
        check_snapshot_shape(state)?;
        let root = state::state_root(state);
        if root != manifest.parent_state_root {
            return Err(ExecError::new(format!(
                "state: the provided snapshot hashes to {} instead of the manifest parent state root {}",
                root, manifest.parent_state_root
            )));
        }
        Ok(())
    }

    fn run_sequential(
        &self,
        manifest: &InputManifest,
        state: &Json,
    ) -> Result<ExecutionOutcome, ExecError> {
        Ok(self.run_sequential_traced(manifest, state)?.outcome)
    }

    /// Sequential execution that also reports the keys every transaction read.
    ///
    /// The read sets are what a validator needs to check a parallel execution
    /// schedule: two transactions may run in the same wave only when neither reads
    /// or writes a key the other writes. The receipts and every commitment are
    /// identical to [`ReferenceExecutor::execute`] with `sequential_only`, so a
    /// trace never changes what is committed.
    pub fn execute_traced(
        &self,
        manifest: &InputManifest,
        state: &Json,
        mode: Mode,
    ) -> Result<TracedOutcome, ExecError> {
        self.check_manifest(manifest)?;
        self.check_parent_state(manifest, state)?;
        let traced = self.run_sequential_traced(manifest, state)?;
        match mode {
            Mode::SequentialOnly => Ok(traced),
            Mode::ParallelOnly | Mode::BothComparison => {
                let parallel = self.run_optimistic(manifest, state)?;
                if traced.outcome.receipt.digest() != parallel.receipt.digest() {
                    return Err(ExecError::new(format!(
                        "{}: sequential and parallel execution produced different receipts ({} vs {})",
                        mode.as_str(),
                        traced.outcome.receipt.digest(),
                        parallel.receipt.digest()
                    )));
                }
                Ok(traced)
            }
        }
    }

    /// Execute one transaction against a state snapshot, without building a receipt.
    ///
    /// This is the engine a hinted parallel replay uses: a wave member only needs its
    /// own result and access set, and cloning the whole state per member would cost
    /// more than the work. The caller is responsible for passing the state the
    /// transaction must observe, which for a wave is the state the previous waves
    /// produced.
    pub fn execute_single(
        &self,
        manifest: &InputManifest,
        transaction: &Transaction,
        state: &Json,
    ) -> Result<(TransactionResult, TransactionTrace), ExecError> {
        Ok(self.prepare_wave(manifest, state)?(transaction))
    }

    /// Check one immutable wave snapshot and its manifest before sharing it with
    /// workers. The returned runner borrows exactly this snapshot, so it cannot
    /// be reused after a wave's writes are applied.
    pub fn prepare_wave<'a>(
        &'a self,
        manifest: &'a InputManifest,
        state: &'a Json,
    ) -> Result<impl Fn(&Transaction) -> (TransactionResult, TransactionTrace) + Sync + 'a, ExecError>
    {
        self.check_manifest(manifest)?;
        check_snapshot_shape(state)?;
        let context = Context {
            manifest,
            block: &manifest.block_context,
        };
        Ok(move |transaction: &Transaction| {
            let (result, reads) = self.execute_one(&context, transaction, state);
            let trace = TransactionTrace {
                index: result.index,
                reads: reads.into_iter().collect(),
                writes: result
                    .writes
                    .iter()
                    .map(|write| write.key.clone())
                    .collect(),
            };
            (result, trace)
        })
    }

    fn run_sequential_traced(
        &self,
        manifest: &InputManifest,
        state: &Json,
    ) -> Result<TracedOutcome, ExecError> {
        let context = Context {
            manifest,
            block: &manifest.block_context,
        };
        let mut working = state.clone();
        let mut results = Vec::with_capacity(manifest.transactions.len());
        let mut traces = Vec::with_capacity(manifest.transactions.len());
        for transaction in &manifest.transactions {
            let (result, reads) = self.execute_one(&context, transaction, &working);
            traces.push(TransactionTrace {
                index: result.index,
                reads: reads.iter().cloned().collect(),
                writes: result
                    .writes
                    .iter()
                    .map(|write| write.key.clone())
                    .collect(),
            });
            if result.status == STATUS_SUCCESS {
                working = state::apply_writes(&working, &result.writes)?;
            }
            results.push(result);
        }
        let outcome =
            self.build_outcome(manifest, state, working, results, Mode::SequentialOnly)?;
        Ok(TracedOutcome { outcome, traces })
    }

    fn run_optimistic(
        &self,
        manifest: &InputManifest,
        state: &Json,
    ) -> Result<ExecutionOutcome, ExecError> {
        let context = Context {
            manifest,
            block: &manifest.block_context,
        };
        let snapshot = state.clone();
        let count = manifest.transactions.len();
        let mut provisional: Vec<Option<TransactionResult>> = vec![None; count];
        let mut read_sets: Vec<BTreeSet<String>> = vec![BTreeSet::new(); count];
        let mut write_sets: Vec<BTreeSet<String>> = vec![BTreeSet::new(); count];

        for (position, transaction) in manifest.transactions.iter().enumerate() {
            let (result, reads) = self.execute_one(&context, transaction, &snapshot);
            write_sets[position] = result.writes.iter().map(|item| item.key.clone()).collect();
            read_sets[position] = reads;
            provisional[position] = Some(result);
        }

        let mut conflicting: BTreeSet<usize> = provisional
            .iter()
            .enumerate()
            .filter(|(_, result)| {
                result
                    .as_ref()
                    .map(|item| item.status != STATUS_SUCCESS)
                    .unwrap_or(false)
            })
            .map(|(position, _)| position)
            .collect();
        conflicting.extend(conflicts(&provisional, &read_sets, &write_sets));

        let mut working = snapshot.clone();
        let mut results: Vec<TransactionResult> = Vec::with_capacity(count);
        for (position, transaction) in manifest.transactions.iter().enumerate() {
            let result = if conflicting.contains(&position) {
                self.execute_one(&context, transaction, &working).0
            } else {
                provisional[position].clone().ok_or_else(|| {
                    ExecError::new("optimistic execution lost a provisional result")
                })?
            };
            if result.status == STATUS_SUCCESS {
                working = state::apply_writes(&working, &result.writes)?;
            }
            results.push(result);
        }

        let repaired = self.run_sequential(manifest, state)?;
        for (left, right) in results.iter().zip(repaired.receipt.transactions.iter()) {
            if left.to_json() != right.to_json() {
                return Err(ExecError::new(format!(
                    "optimistic execution diverged from sequential at index {}",
                    left.index
                )));
            }
        }
        self.build_outcome(manifest, state, working, results, Mode::ParallelOnly)
    }

    fn build_outcome(
        &self,
        manifest: &InputManifest,
        parent_state: &Json,
        final_state: Json,
        results: Vec<TransactionResult>,
        mode: Mode,
    ) -> Result<ExecutionOutcome, ExecError> {
        let total_gas_used = crate::models::checked_total_gas(&results)?;
        let receipt = ResultReceipt {
            manifest_digest: manifest.digest(),
            parent_state_root: state::state_root(parent_state),
            final_state_root: state::state_root(&final_state),
            worker_name: manifest.vm.name.clone(),
            worker_version: manifest.vm.version.clone(),
            transactions: results,
            total_gas_used,
        };
        receipt.validate()?;
        let _ = mode;
        Ok(ExecutionOutcome {
            receipt,
            final_state,
        })
    }

    /// Execute one transaction under the gas limit the manifest fixes.
    ///
    /// A transaction that would consume more than `max_gas_per_tx` is turned into
    /// an out of gas abort with no writes and no events, and it is charged the
    /// limit. That keeps a batch that overruns its budget from being accepted just
    /// because a miner was willing to spend its own time, and it keeps the abort
    /// deterministic: every executor computes the same gas for the same inputs.
    fn execute_one(
        &self,
        context: &Context<'_>,
        transaction: &Transaction,
        state: &Json,
    ) -> (TransactionResult, BTreeSet<String>) {
        let (result, reads) = self.execute_unmetered(context, transaction, state);
        let limit = context.manifest.gas_parameters.max_gas_per_tx;
        if result.gas_used <= limit {
            return (result, reads);
        }
        (
            TransactionResult {
                index: transaction.index,
                status: STATUS_ABORT.to_string(),
                abort_code: Some(abort::OUT_OF_GAS),
                gas_used: limit.max(0),
                sequence_number: sequence_or_zero(state, &transaction.sender),
                writes: Vec::new(),
                events: Vec::new(),
            },
            reads,
        )
    }

    fn execute_unmetered(
        &self,
        context: &Context<'_>,
        transaction: &Transaction,
        state: &Json,
    ) -> (TransactionResult, BTreeSet<String>) {
        let mut reads: BTreeSet<String> = BTreeSet::new();
        let payload = &transaction.payload;
        let sender = transaction.sender.as_str();
        let kind = payload
            .get("kind")
            .and_then(Json::as_str)
            .unwrap_or_default()
            .to_string();

        if state
            .get("accounts")
            .and_then(|accounts| accounts.get(sender))
            .is_none()
        {
            // The membership check depends on state that balance writes create:
            // `accounts/{sender}` comes into being exactly when a transaction
            // writes `accounts/{sender}/balance`. Recording the read keeps the
            // access trace complete, so a replay schedule cannot place this
            // transaction before the write that changes its outcome.
            reads.insert(state::balance_key(sender));
            return (
                abort_result(transaction, abort::UNKNOWN_ACCOUNT, gas(0, 0, 0), 0),
                reads,
            );
        }

        let current_sequence = state::sequence(state, sender);
        reads.insert(state::sequence_key(sender));
        match current_sequence {
            None => {
                return (
                    discard_result(transaction, abort::SEQUENCE_MISMATCH, 0),
                    reads,
                )
            }
            Some(value) if value != transaction.sequence_number => {
                return (
                    discard_result(transaction, abort::SEQUENCE_MISMATCH, value),
                    reads,
                )
            }
            Some(MAX_SAFE_INTEGER) => {
                return (
                    discard_result(transaction, abort::SEQUENCE_EXHAUSTED, MAX_SAFE_INTEGER),
                    reads,
                )
            }
            Some(_) => {}
        }

        match kind.as_str() {
            "transfer" => self.transfer(context, transaction, state, reads),
            "vault_pay" => self.vault_pay(context, transaction, state, reads),
            "hot_update" => self.hot_update(transaction, state, reads),
            "read" => self.read(transaction, state, reads),
            _ => (
                abort_result(
                    transaction,
                    abort::UNKNOWN_TRANSACTION_KIND,
                    gas(0, 0, 0),
                    sequence_or_zero(state, sender),
                ),
                reads,
            ),
        }
    }

    fn transfer(
        &self,
        _context: &Context<'_>,
        transaction: &Transaction,
        state: &Json,
        mut reads: BTreeSet<String>,
    ) -> (TransactionResult, BTreeSet<String>) {
        let payload = &transaction.payload;
        let sender = transaction.sender.as_str();
        let current = sequence_or_zero(state, sender);
        let source = match payload.get("from") {
            None => sender.to_string(),
            Some(Json::Str(source)) => source.clone(),
            Some(_) => {
                return (
                    abort_result(transaction, abort::PAYLOAD_MALFORMED, gas(0, 0, 0), current),
                    reads,
                )
            }
        };
        let destination = string_at(payload, "to");
        let amount = int_at(payload, "amount");

        let (destination, amount) = match (destination, amount) {
            (Some(destination), Some(amount)) => (destination, amount),
            _ => {
                return (
                    abort_result(transaction, abort::PAYLOAD_MALFORMED, gas(0, 0, 0), current),
                    reads,
                )
            }
        };
        if amount <= 0 {
            return (
                abort_result(transaction, abort::INVALID_AMOUNT, gas(0, 0, 0), current),
                reads,
            );
        }

        reads.insert(state::balance_key(&source));
        reads.insert(state::balance_key(&destination));
        let source_balance = state::balance(state, &source);
        let destination_balance = state::balance(state, &destination);
        let (source_balance, _destination_balance) = match (source_balance, destination_balance) {
            (Some(source_balance), Some(destination_balance)) => {
                (source_balance, destination_balance)
            }
            _ => {
                return (
                    abort_result(transaction, abort::UNKNOWN_ACCOUNT, gas(0, 0, 0), current),
                    reads,
                )
            }
        };
        if source != sender {
            return (
                abort_result(
                    transaction,
                    abort::TRANSFER_SOURCE_MISMATCH,
                    gas(0, 0, 0),
                    current,
                ),
                reads,
            );
        }
        if source_balance < amount {
            return (
                abort_result(
                    transaction,
                    abort::INSUFFICIENT_FUNDS,
                    gas(0, 0, 2),
                    current,
                ),
                reads,
            );
        }

        let Some(mut writes) = balance_writes(
            state,
            &[(source.as_str(), -amount), (destination.as_str(), amount)],
        ) else {
            return (
                abort_result(transaction, abort::BALANCE_OVERFLOW, gas(0, 0, 2), current),
                reads,
            );
        };
        writes.push(StateWrite::put(
            state::sequence_key(sender),
            Json::Int(transaction.sequence_number + 1),
        ));
        let events = vec![EventRecord::new(
            "0x1::coin::TransferEvent",
            object(vec![
                ("from", Json::Str(source)),
                ("to", Json::Str(destination)),
                ("amount", Json::Int(amount)),
            ]),
        )];
        let gas_used = gas(writes.len() as i64, events.len() as i64, reads.len() as i64);
        let result = TransactionResult {
            index: transaction.index,
            status: STATUS_SUCCESS.to_string(),
            abort_code: None,
            gas_used,
            sequence_number: transaction.sequence_number + 1,
            writes,
            events,
        };
        (result, reads)
    }

    fn vault_pay(
        &self,
        context: &Context<'_>,
        transaction: &Transaction,
        state: &Json,
        mut reads: BTreeSet<String>,
    ) -> (TransactionResult, BTreeSet<String>) {
        let payload = &transaction.payload;
        let sender = transaction.sender.as_str();
        let current = sequence_or_zero(state, sender);

        let capability_id = string_at(payload, "capability");
        let recipient = string_at(payload, "to");
        let nonce = int_at(payload, "nonce");
        let amount = int_at(payload, "amount");
        let statement = string_at(payload, "statement").unwrap_or_default();
        let has_statement = payload
            .get("statement")
            .map(|value| value.as_str().is_some())
            .unwrap_or(true);

        let (capability_id, recipient, nonce, amount) =
            match (capability_id, recipient, nonce, amount) {
                (Some(capability_id), Some(recipient), Some(nonce), Some(amount))
                    if has_statement =>
                {
                    (capability_id, recipient, nonce, amount)
                }
                _ => {
                    return (
                        abort_result(transaction, abort::PAYLOAD_MALFORMED, gas(0, 0, 0), current),
                        reads,
                    )
                }
            };
        if amount <= 0 {
            return (
                abort_result(transaction, abort::INVALID_AMOUNT, gas(0, 0, 0), current),
                reads,
            );
        }

        reads.insert(state::capability_key(&capability_id));
        let capability = match state
            .get("capabilities")
            .and_then(|capabilities| capabilities.get(&capability_id))
            .cloned()
        {
            Some(capability) => capability,
            None => {
                return (
                    abort_result(
                        transaction,
                        abort::VAULT_UNKNOWN_CAPABILITY,
                        gas(0, 0, 1),
                        current,
                    ),
                    reads,
                )
            }
        };

        if capability
            .get("agent")
            .and_then(Json::as_str)
            .unwrap_or_default()
            != sender
        {
            return (
                abort_result(
                    transaction,
                    abort::VAULT_AGENT_MISMATCH,
                    gas(0, 0, 1),
                    current,
                ),
                reads,
            );
        }
        if capability
            .get("revoked")
            .and_then(Json::as_bool)
            .unwrap_or(false)
        {
            return (
                abort_result(
                    transaction,
                    abort::VAULT_CAPABILITY_REVOKED,
                    gas(0, 0, 1),
                    current,
                ),
                reads,
            );
        }
        let expires_at = capability
            .get("expires_at")
            .and_then(Json::as_i64)
            .unwrap_or(0);
        if context.block.timestamp_secs > expires_at {
            return (
                abort_result(
                    transaction,
                    abort::VAULT_CAPABILITY_EXPIRED,
                    gas(0, 0, 1),
                    current,
                ),
                reads,
            );
        }

        let nonce_min = capability
            .get("nonce_min")
            .and_then(Json::as_i64)
            .unwrap_or(0);
        let nonce_max = capability
            .get("nonce_max")
            .and_then(Json::as_i64)
            .unwrap_or(0);
        if nonce < nonce_min || nonce >= nonce_max {
            return (
                abort_result(
                    transaction,
                    abort::VAULT_NONCE_OUT_OF_RANGE,
                    gas(0, 0, 1),
                    current,
                ),
                reads,
            );
        }

        reads.insert(format!(
            "{}/nonces/{}",
            state::capability_key(&capability_id),
            nonce
        ));
        let used_nonces: Vec<i64> = capability
            .get("nonces")
            .and_then(Json::as_array)
            .map(|items| items.iter().filter_map(Json::as_i64).collect())
            .unwrap_or_default();
        if used_nonces.contains(&nonce) {
            return (
                abort_result(
                    transaction,
                    abort::VAULT_NONCE_REPLAY,
                    gas(0, 0, 2),
                    current,
                ),
                reads,
            );
        }

        let allowed: Vec<String> = capability
            .get("allowed_recipients")
            .and_then(Json::as_array)
            .map(|items| {
                items
                    .iter()
                    .filter_map(Json::as_str)
                    .map(|text| text.to_string())
                    .collect()
            })
            .unwrap_or_default();
        if !allowed.iter().any(|item| item == &recipient) {
            return (
                abort_result(
                    transaction,
                    abort::VAULT_RECIPIENT_NOT_ALLOWED,
                    gas(0, 0, 1),
                    current,
                ),
                reads,
            );
        }

        let budget_total = capability
            .get("budget_total")
            .and_then(Json::as_i64)
            .unwrap_or(0);
        let budget_spent = capability
            .get("budget_spent")
            .and_then(Json::as_i64)
            .unwrap_or(0);
        if budget_spent + amount > budget_total {
            return (
                abort_result(
                    transaction,
                    abort::VAULT_BUDGET_EXCEEDED,
                    gas(0, 0, 1),
                    current,
                ),
                reads,
            );
        }

        let vault_address = match capability.get("vault").and_then(Json::as_str) {
            Some(address) => address.to_string(),
            None => {
                return (
                    abort_result(
                        transaction,
                        abort::VAULT_UNKNOWN_CAPABILITY,
                        gas(0, 0, 1),
                        current,
                    ),
                    reads,
                )
            }
        };

        reads.insert(state::balance_key(&vault_address));
        reads.insert(state::balance_key(&recipient));
        let vault_balance = state::balance(state, &vault_address);
        let recipient_balance = state::balance(state, &recipient);
        let (vault_balance, _recipient_balance) = match (vault_balance, recipient_balance) {
            (Some(vault_balance), Some(recipient_balance)) => (vault_balance, recipient_balance),
            (None, _) => {
                return (
                    abort_result(
                        transaction,
                        abort::VAULT_UNKNOWN_CAPABILITY,
                        gas(0, 0, 1),
                        current,
                    ),
                    reads,
                )
            }
            (_, None) => {
                return (
                    abort_result(transaction, abort::UNKNOWN_ACCOUNT, gas(0, 0, 2), current),
                    reads,
                )
            }
        };
        if vault_balance < amount {
            return (
                abort_result(
                    transaction,
                    abort::INSUFFICIENT_FUNDS,
                    gas(0, 0, 2),
                    current,
                ),
                reads,
            );
        }

        let new_spent = budget_spent + amount;
        let mut nonces: Vec<i64> = used_nonces;
        nonces.push(nonce);
        nonces.sort_unstable();
        nonces.dedup();

        let mut capability_after = capability.clone();
        if let Some(map) = capability_after.as_object_mut() {
            map.insert("budget_spent".to_string(), Json::Int(new_spent));
            map.insert(
                "nonces".to_string(),
                Json::Array(nonces.iter().map(|value| Json::Int(*value)).collect()),
            );
        }

        let Some(mut writes) = balance_writes(
            state,
            &[
                (vault_address.as_str(), -amount),
                (recipient.as_str(), amount),
            ],
        ) else {
            return (
                abort_result(transaction, abort::BALANCE_OVERFLOW, gas(0, 0, 2), current),
                reads,
            );
        };
        writes.push(StateWrite::put(
            state::capability_key(&capability_id),
            capability_after,
        ));
        writes.push(StateWrite::put(
            state::sequence_key(sender),
            Json::Int(transaction.sequence_number + 1),
        ));
        let owner = capability.get("owner").cloned().unwrap_or(Json::Null);
        let events = vec![EventRecord::new(
            "0xranvier::payment_vault::PaymentExecuted",
            object(vec![
                ("vault", Json::Str(vault_address)),
                ("owner", owner),
                ("capability_id", Json::Str(capability_id)),
                ("agent", Json::Str(sender.to_string())),
                ("nonce", Json::Int(nonce)),
                ("recipient", Json::Str(recipient)),
                ("amount", Json::Int(amount)),
                ("budget_spent", Json::Int(new_spent)),
                ("budget_remaining", Json::Int(budget_total - new_spent)),
                (
                    "statement_digest",
                    Json::Str(digest_of(&object(vec![(
                        "statement",
                        Json::Str(statement),
                    )]))),
                ),
                ("executed_at_secs", Json::Int(context.block.timestamp_secs)),
            ]),
        )];
        let gas_used = gas(writes.len() as i64, events.len() as i64, reads.len() as i64);
        let result = TransactionResult {
            index: transaction.index,
            status: STATUS_SUCCESS.to_string(),
            abort_code: None,
            gas_used,
            sequence_number: transaction.sequence_number + 1,
            writes,
            events,
        };
        (result, reads)
    }

    fn hot_update(
        &self,
        transaction: &Transaction,
        state: &Json,
        mut reads: BTreeSet<String>,
    ) -> (TransactionResult, BTreeSet<String>) {
        let payload = &transaction.payload;
        let sender = transaction.sender.as_str();
        let current = sequence_or_zero(state, sender);
        let object_id = string_at(payload, "object");
        let delta = int_at(payload, "delta");
        let (object_id, delta) = match (object_id, delta) {
            (Some(object_id), Some(delta)) => (object_id, delta),
            _ => {
                return (
                    abort_result(transaction, abort::PAYLOAD_MALFORMED, gas(0, 0, 0), current),
                    reads,
                )
            }
        };

        reads.insert(state::object_key(&object_id));
        let entry = state
            .get("objects")
            .and_then(|objects| objects.get(&object_id));
        let previous = match entry
            .and_then(|item| item.get("value"))
            .and_then(Json::as_i64)
        {
            Some(value) => value,
            None => {
                return (
                    abort_result(transaction, abort::UNKNOWN_ACCOUNT, gas(0, 0, 1), current),
                    reads,
                )
            }
        };
        let updated = previous + delta;
        if updated < 0 {
            return (
                abort_result(transaction, abort::OBJECT_UNDERFLOW, gas(0, 0, 1), current),
                reads,
            );
        }

        let writes = vec![
            StateWrite::put(
                state::object_key(&object_id),
                object(vec![("value", Json::Int(updated))]),
            ),
            StateWrite::put(
                state::sequence_key(sender),
                Json::Int(transaction.sequence_number + 1),
            ),
        ];
        let events = vec![EventRecord::new(
            "0xranvier::state::ObjectUpdated",
            object(vec![
                ("object", Json::Str(object_id)),
                ("previous", Json::Int(previous)),
                ("value", Json::Int(updated)),
                ("writer", Json::Str(sender.to_string())),
            ]),
        )];
        let gas_used = gas(writes.len() as i64, events.len() as i64, reads.len() as i64);
        let result = TransactionResult {
            index: transaction.index,
            status: STATUS_SUCCESS.to_string(),
            abort_code: None,
            gas_used,
            sequence_number: transaction.sequence_number + 1,
            writes,
            events,
        };
        (result, reads)
    }

    fn read(
        &self,
        transaction: &Transaction,
        state: &Json,
        mut reads: BTreeSet<String>,
    ) -> (TransactionResult, BTreeSet<String>) {
        let payload = &transaction.payload;
        let sender = transaction.sender.as_str();
        let current = sequence_or_zero(state, sender);
        let key = string_at(payload, "key").unwrap_or_default();
        if key.is_empty() {
            return (
                abort_result(transaction, abort::PAYLOAD_MALFORMED, gas(0, 0, 0), current),
                reads,
            );
        }

        reads.insert(key.clone());
        let value = lookup(state, &key);
        let writes = vec![StateWrite::put(
            state::sequence_key(sender),
            Json::Int(transaction.sequence_number + 1),
        )];
        let events = vec![EventRecord::new(
            "0xranvier::state::ReadObserved",
            object(vec![
                ("key", Json::Str(key)),
                ("value_digest", Json::Str(digest_of(&value))),
                ("reader", Json::Str(sender.to_string())),
            ]),
        )];
        let gas_used = gas(writes.len() as i64, events.len() as i64, reads.len() as i64);
        let result = TransactionResult {
            index: transaction.index,
            status: STATUS_SUCCESS.to_string(),
            abort_code: None,
            gas_used,
            sequence_number: transaction.sequence_number + 1,
            writes,
            events,
        };
        (result, reads)
    }
}

/// Turn a list of balance deltas into state writes.
///
/// Deltas are accumulated per account before anything is written, so a transfer
/// between one account and itself nets to zero and produces no balance write at
/// all. Writing the source debit and the destination credit independently, as an
/// earlier version did, let the credit overwrite the debit and create funds whenever
/// the two addresses matched. The order of first appearance is preserved so the
/// committed write order matches the reference encoder byte for byte.
fn balance_writes(state: &Json, moves: &[(&str, i64)]) -> Option<Vec<StateWrite>> {
    let mut order: Vec<String> = Vec::new();
    let mut totals: BTreeMap<String, i64> = BTreeMap::new();
    for (address, delta) in moves {
        if !totals.contains_key(*address) {
            order.push((*address).to_string());
        }
        *totals.entry((*address).to_string()).or_insert(0) += *delta;
    }
    let mut writes = Vec::new();
    for address in order {
        let delta = totals.get(&address).copied().unwrap_or(0);
        if delta == 0 {
            continue;
        }
        let base = state::balance(state, &address).unwrap_or(0);
        writes.push(StateWrite::put(
            state::balance_key(&address),
            Json::Int(base.checked_add(delta).filter(|v| *v <= MAX_SAFE_INTEGER)?),
        ));
    }
    Some(writes)
}

fn lookup(state: &Json, key: &str) -> Json {
    let mut cursor = state;
    for part in key.split('/') {
        match cursor.get(part) {
            Some(value) => cursor = value,
            None => return Json::Null,
        }
    }
    cursor.clone()
}

fn check_snapshot_shape(state: &Json) -> Result<(), ExecError> {
    let sections = state
        .as_object()
        .ok_or_else(|| ExecError::new("state: expected an object"))?;
    if let Some(name) = sections
        .keys()
        .find(|k| !state::SECTIONS.contains(&k.as_str()))
    {
        return Err(ExecError::new(format!("state: unknown section {name}")));
    }
    for section in state::SECTIONS {
        if let Some(value) = sections.get(section) {
            let entries = value
                .as_object()
                .ok_or_else(|| ExecError::new(format!("state.{section}: expected an object")))?;
            for (key, entry) in entries {
                if key.contains('/') {
                    return Err(ExecError::new(
                        "state: entry identifiers cannot contain the write path separator '/'",
                    ));
                }
                check_snapshot_entry(section, key, entry)?;
            }
        }
    }
    Ok(())
}

fn check_snapshot_entry(section: &str, key: &str, entry: &Json) -> Result<(), ExecError> {
    let bad = |what: &str| ExecError::new(format!("state.{section}.{key}: {what}"));
    let safe =
        |value: &Json| matches!(value.as_i64(), Some(n) if (0..=MAX_SAFE_INTEGER).contains(&n));
    match section {
        "accounts" => {
            if !entry.get("balance").is_some_and(safe) {
                return Err(bad(
                    "expected an object with a nonnegative safe integer balance",
                ));
            }
        }
        "sequences" => {
            if !safe(entry) {
                return Err(bad("expected an integer in 0..=2^53-1"));
            }
        }
        "capabilities" => {
            let fields = entry.as_object().ok_or_else(|| bad("expected an object"))?;
            for (name, value) in fields {
                let valid = match name.as_str() {
                    "agent" | "vault" => value.as_str().is_some(),
                    "revoked" => value.as_bool().is_some(),
                    "budget_total" | "budget_spent" | "expires_at" | "nonce_min" | "nonce_max" => {
                        safe(value)
                    }
                    "nonces" => value.as_array().is_some_and(|items| items.iter().all(safe)),
                    "allowed_recipients" => value
                        .as_array()
                        .is_some_and(|items| items.iter().all(|item| item.as_str().is_some())),
                    _ => true,
                };
                if !valid {
                    return Err(bad(&format!(
                        "field {name} has an unsupported type or range"
                    )));
                }
            }
        }
        _ => {}
    }
    Ok(())
}

fn sequence_or_zero(state: &Json, address: &str) -> i64 {
    state::sequence(state, address).unwrap_or(0)
}

fn abort_result(
    transaction: &Transaction,
    abort_code: i64,
    gas_used: i64,
    sequence_number: i64,
) -> TransactionResult {
    TransactionResult {
        index: transaction.index,
        status: STATUS_ABORT.to_string(),
        abort_code: Some(abort_code),
        gas_used,
        sequence_number,
        writes: vec![],
        events: vec![],
    }
}

fn discard_result(
    transaction: &Transaction,
    abort_code: i64,
    sequence_number: i64,
) -> TransactionResult {
    TransactionResult {
        index: transaction.index,
        status: STATUS_DISCARD.to_string(),
        abort_code: Some(abort_code),
        gas_used: 0,
        sequence_number,
        writes: vec![],
        events: vec![],
    }
}

fn conflicts(
    provisional: &[Option<TransactionResult>],
    read_sets: &[BTreeSet<String>],
    write_sets: &[BTreeSet<String>],
) -> BTreeSet<usize> {
    let mut conflicting = BTreeSet::new();
    let mut written: BTreeSet<String> = BTreeSet::new();
    for position in 0..provisional.len() {
        if read_sets[position].intersection(&written).next().is_some() {
            conflicting.insert(position);
        }
        if write_sets[position].intersection(&written).next().is_some() {
            conflicting.insert(position);
        }
        written.extend(write_sets[position].iter().cloned());
    }
    conflicting
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::json::parse;

    fn state_fixture() -> Json {
        let text = r#"{
            "accounts": {
                "alice": {"balance": 1000},
                "bob": {"balance": 500},
                "carol": {"balance": 0},
                "vault:alice": {"balance": 400},
                "agent:00": {"balance": 10},
                "agent:01": {"balance": 10}
            },
            "capabilities": {
                "cap:1": {
                    "vault": "vault:alice",
                    "owner": "alice",
                    "agent": "agent:00",
                    "budget_total": 300,
                    "budget_spent": 0,
                    "expires_at": 2000,
                    "nonce_min": 0,
                    "nonce_max": 100,
                    "allowed_recipients": ["bob"],
                    "revoked": false,
                    "nonces": []
                }
            },
            "objects": {"obj:1": {"value": 5}},
            "sequences": {"alice": 0, "bob": 0, "carol": 0, "vault:alice": 0, "agent:00": 0, "agent:01": 0}
        }"#;
        parse(text).unwrap()
    }

    fn manifest_for(state: &Json, payloads: Vec<(&str, i64, Json)>) -> InputManifest {
        let transactions = payloads
            .into_iter()
            .enumerate()
            .map(
                |(position, (sender, sequence_number, payload))| Transaction {
                    index: position as i64,
                    sender: sender.to_string(),
                    sequence_number,
                    payload,
                },
            )
            .collect();
        InputManifest {
            version: 1,
            network_domain: "ranvier-testnet".to_string(),
            epoch: 0,
            round: 0,
            parent_state_root: state::state_root(state),
            gas_parameters: crate::models::GasParameters {
                max_gas_per_tx: 200_000,
                gas_unit_price: 100,
            },
            vm: crate::models::VmDescriptor {
                name: "ranvier-reference".to_string(),
                version: "0.1.0".to_string(),
            },
            policy_module: crate::models::PolicyModuleDescriptor {
                address: "0xranvier".to_string(),
                module: "payment_vault".to_string(),
                version: 1,
            },
            block_context: crate::models::BlockContext {
                height: 1,
                hash: "ab".repeat(32),
                timestamp_secs: 1000,
            },
            transactions,
        }
    }

    fn transfer_payload(to: &str, amount: i64) -> Json {
        object(vec![
            ("kind", Json::Str("transfer".to_string())),
            ("to", Json::Str(to.to_string())),
            ("amount", Json::Int(amount)),
        ])
    }

    fn vault_payload(capability: &str, nonce: i64, to: &str, amount: i64) -> Json {
        object(vec![
            ("kind", Json::Str("vault_pay".to_string())),
            ("capability", Json::Str(capability.to_string())),
            ("nonce", Json::Int(nonce)),
            ("to", Json::Str(to.to_string())),
            ("amount", Json::Int(amount)),
            ("statement", Json::Str("api".to_string())),
        ])
    }

    #[test]
    fn transfer_moves_funds_and_increments_sequence() {
        let state = state_fixture();
        let manifest = manifest_for(&state, vec![("alice", 0, transfer_payload("bob", 100))]);
        let outcome = ReferenceExecutor::default()
            .execute(&manifest, &state, Mode::SequentialOnly)
            .unwrap();
        assert_eq!(state::balance(&outcome.final_state, "alice"), Some(900));
        assert_eq!(state::balance(&outcome.final_state, "bob"), Some(600));
        assert_eq!(state::sequence(&outcome.final_state, "alice"), Some(1));
        assert_eq!(outcome.receipt.transactions[0].status, STATUS_SUCCESS);
        assert_eq!(outcome.receipt.transactions[0].gas_used, 99);
    }

    #[test]
    fn payments_conserve_balances_at_the_canonical_limit() {
        for vault in [false, true] {
            let source = if vault { "vault:alice" } else { "alice" };
            let sender = if vault { "agent:00" } else { source };
            for (recipient, balance, sequence, error) in [
                (source, MAX_SAFE_INTEGER, 0, None),
                (source, 0, 0, Some(abort::INSUFFICIENT_FUNDS)),
                ("bob", MAX_SAFE_INTEGER - 1, 0, None),
                ("bob", MAX_SAFE_INTEGER, 0, Some(abort::BALANCE_OVERFLOW)),
                ("bob", 0, MAX_SAFE_INTEGER, Some(abort::SEQUENCE_EXHAUSTED)),
            ] {
                let mut state = state_fixture();
                state::set_path(
                    &mut state,
                    &["accounts", recipient, "balance"],
                    Json::Int(balance),
                )
                .unwrap();
                state::set_path(&mut state, &["sequences", sender], Json::Int(sequence)).unwrap();
                let payload = if vault {
                    state::set_path(
                        &mut state,
                        &["capabilities", "cap:1", "allowed_recipients"],
                        Json::Array(vec![Json::Str(recipient.into())]),
                    )
                    .unwrap();
                    vault_payload("cap:1", 0, recipient, 1)
                } else {
                    transfer_payload(recipient, 1)
                };
                let manifest = manifest_for(&state, vec![(sender, sequence, payload)]);
                let outcome = ReferenceExecutor::default()
                    .execute(&manifest, &state, Mode::BothComparison)
                    .unwrap();
                let result = &outcome.receipt.transactions[0];
                assert_eq!(result.abort_code, error);
                if error.is_some() {
                    assert!(result.writes.is_empty() && result.events.is_empty());
                    assert_eq!(outcome.final_state, state);
                } else {
                    assert_eq!(result.status, STATUS_SUCCESS);
                    assert_eq!(result.events.len(), 1);
                    assert_eq!(
                        state::sequence(&outcome.final_state, sender),
                        Some(sequence + 1)
                    );
                    if source == recipient {
                        assert_eq!(outcome.final_state.get("accounts"), state.get("accounts"));
                    } else {
                        assert_eq!(
                            state::balance(&outcome.final_state, recipient),
                            Some(MAX_SAFE_INTEGER)
                        );
                        assert_eq!(
                            state::balance(&outcome.final_state, source),
                            state::balance(&state, source).map(|b| b - 1)
                        );
                    }
                    if vault {
                        assert_eq!(
                            state::get_int(
                                &outcome.final_state,
                                &["capabilities", "cap:1", "budget_spent"]
                            ),
                            Some(1)
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn transfer_source_must_be_a_string() {
        let state = state_fixture();
        let mut payload = transfer_payload("bob", 1);
        payload
            .as_object_mut()
            .unwrap()
            .insert("from".into(), Json::Null);
        let manifest = manifest_for(&state, vec![("alice", 0, payload)]);
        let outcome = ReferenceExecutor::default()
            .execute(&manifest, &state, Mode::BothComparison)
            .unwrap();
        assert_eq!(
            outcome.receipt.transactions[0].abort_code,
            Some(abort::PAYLOAD_MALFORMED)
        );
        assert_eq!(outcome.final_state, state);
    }

    #[test]
    fn reference_snapshots_must_be_objects_with_known_section_names() {
        let valid = state_fixture();
        let manifest = manifest_for(&valid, vec![("alice", 0, transfer_payload("bob", 1))]);
        let mut unknown = valid.clone();
        unknown
            .as_object_mut()
            .unwrap()
            .insert("unexpected".into(), Json::object());
        let engine = ReferenceExecutor::default();
        for (state, expected) in [
            (unknown, "unknown section"),
            (Json::Null, "expected an object"),
        ] {
            let error = engine
                .execute(&manifest, &state, Mode::SequentialOnly)
                .unwrap_err();
            assert!(error.to_string().contains(expected), "{error}");
        }
    }

    #[test]
    fn traced_and_prepared_execution_validate_typed_state_before_execution() {
        let engine = ReferenceExecutor::default();
        for invalid in [Json::Bool(false), Json::Int(MAX_SAFE_INTEGER + 1)] {
            let mut state = state_fixture();
            state::set_path(&mut state, &["sequences", "alice"], invalid).unwrap();
            let manifest = manifest_for(&state, vec![("alice", 0, transfer_payload("bob", 1))]);
            let traced = engine
                .execute_traced(&manifest, &state, Mode::SequentialOnly)
                .unwrap_err();
            let prepared = engine
                .prepare_wave(&manifest, &state)
                .err()
                .expect("invalid sequence");
            let single = engine
                .execute_single(&manifest, &manifest.transactions[0], &state)
                .unwrap_err();
            for error in [traced, prepared, single] {
                assert!(
                    error.to_string().contains("state.sequences.alice"),
                    "{error}"
                );
            }
        }
    }

    #[test]
    fn snapshot_entry_ids_must_be_single_path_segments() {
        let mut state = state_fixture();
        state::set_path(
            &mut state,
            &["accounts", "group/member", "balance"],
            Json::Int(0),
        )
        .unwrap();
        let manifest = manifest_for(&state, vec![("alice", 0, transfer_payload("bob", 1))]);
        let error = ReferenceExecutor::default()
            .execute(&manifest, &state, Mode::SequentialOnly)
            .unwrap_err();
        assert!(error.to_string().contains("entry identifiers"));
        assert!(ReferenceExecutor::default()
            .execute_single(&manifest, &manifest.transactions[0], &state)
            .is_err());
        state
            .as_object_mut()
            .unwrap()
            .insert("accounts".into(), Json::Null);
        let manifest = manifest_for(&state, vec![("alice", 0, transfer_payload("bob", 1))]);
        assert!(ReferenceExecutor::default()
            .execute_traced(&manifest, &state, Mode::SequentialOnly)
            .is_err());
    }

    #[test]
    fn reference_gas_cap_is_inclusive() {
        let state = state_fixture();
        let cost = gas(3, 1, 3);
        let mut manifest = manifest_for(&state, vec![("alice", 0, transfer_payload("bob", 1))]);
        for limit in [cost - 1, cost, cost + 1] {
            manifest.gas_parameters.max_gas_per_tx = limit;
            let outcome = ReferenceExecutor::default()
                .execute(&manifest, &state, Mode::BothComparison)
                .unwrap();
            let result = &outcome.receipt.transactions[0];
            assert_eq!(result.gas_used, cost.min(limit));
            assert_eq!(outcome.receipt.total_gas_used, result.gas_used);
            if limit < cost {
                assert_eq!(result.status, STATUS_ABORT);
                assert_eq!(result.abort_code, Some(abort::OUT_OF_GAS));
                assert!(result.writes.is_empty() && result.events.is_empty());
                assert_eq!(result.sequence_number, 0);
                assert_eq!(outcome.final_state, state);
            } else {
                assert_eq!(result.status, STATUS_SUCCESS);
                assert_eq!(state::balance(&outcome.final_state, "bob"), Some(501));
            }
        }
    }

    #[test]
    fn capped_vault_payment_leaves_sequence_and_capability_available() {
        let state = state_fixture();
        let mut manifest = manifest_for(
            &state,
            vec![
                ("agent:00", 0, vault_payload("cap:1", 1, "bob", 1)),
                ("agent:00", 0, transfer_payload("bob", 1)),
            ],
        );
        manifest.gas_parameters.max_gas_per_tx = gas(3, 1, 3);
        let outcome = ReferenceExecutor::default()
            .execute(&manifest, &state, Mode::BothComparison)
            .unwrap();
        let results = &outcome.receipt.transactions;
        assert_eq!(results[0].abort_code, Some(abort::OUT_OF_GAS));
        assert!(results[0].writes.is_empty() && results[0].events.is_empty());
        assert_eq!(results[1].status, STATUS_SUCCESS);
        assert_eq!(results[1].sequence_number, 1);
        assert_eq!(
            outcome.final_state.get("capabilities"),
            state.get("capabilities")
        );
        assert_eq!(
            state::balance(&outcome.final_state, "vault:alice"),
            Some(400)
        );
    }

    #[test]
    fn rejects_invalid_gas_caps_from_programmatic_callers() {
        let state = state_fixture();
        let mut manifest = manifest_for(&state, vec![("alice", 0, transfer_payload("bob", 1))]);
        for limit in [-1, MAX_SAFE_INTEGER + 1] {
            manifest.gas_parameters.max_gas_per_tx = limit;
            let executor = ReferenceExecutor::default();
            assert!(executor
                .execute(&manifest, &state, Mode::SequentialOnly)
                .is_err());
            assert!(executor
                .execute_traced(&manifest, &state, Mode::BothComparison)
                .is_err());
            assert!(executor
                .execute_single(&manifest, &manifest.transactions[0], &state)
                .is_err());
        }
    }

    #[test]
    fn zero_cap_bounds_aborts_and_preserves_zero_cost_discards() {
        let state = state_fixture();
        for (sequence, status, code) in [
            (0, STATUS_ABORT, abort::OUT_OF_GAS),
            (1, STATUS_DISCARD, abort::SEQUENCE_MISMATCH),
        ] {
            let mut manifest = manifest_for(
                &state,
                vec![("alice", sequence, transfer_payload("bob", 0))],
            );
            manifest.gas_parameters.max_gas_per_tx = 0;
            let outcome = ReferenceExecutor::default()
                .execute(&manifest, &state, Mode::BothComparison)
                .unwrap();
            let result = &outcome.receipt.transactions[0];
            assert_eq!(
                (result.status.as_str(), result.abort_code, result.gas_used),
                (status, Some(code), 0)
            );
            assert_eq!(outcome.final_state, state);
        }
    }

    #[test]
    fn insufficient_funds_aborts_without_writes() {
        let state = state_fixture();
        let manifest = manifest_for(&state, vec![("alice", 0, transfer_payload("bob", 10_000))]);
        let outcome = ReferenceExecutor::default()
            .execute(&manifest, &state, Mode::SequentialOnly)
            .unwrap();
        let result = &outcome.receipt.transactions[0];
        assert_eq!(result.status, STATUS_ABORT);
        assert_eq!(result.abort_code, Some(abort::INSUFFICIENT_FUNDS));
        assert!(result.writes.is_empty());
        assert_eq!(state::balance(&outcome.final_state, "alice"), Some(1000));
    }

    #[test]
    fn sequence_mismatch_is_discarded() {
        let state = state_fixture();
        let manifest = manifest_for(&state, vec![("alice", 4, transfer_payload("bob", 10))]);
        let outcome = ReferenceExecutor::default()
            .execute(&manifest, &state, Mode::SequentialOnly)
            .unwrap();
        assert_eq!(outcome.receipt.transactions[0].status, STATUS_DISCARD);
        assert_eq!(outcome.receipt.transactions[0].gas_used, 0);
    }

    #[test]
    fn vault_payment_consumes_budget_and_nonce() {
        let state = state_fixture();
        let manifest = manifest_for(
            &state,
            vec![("agent:00", 0, vault_payload("cap:1", 0, "bob", 100))],
        );
        let outcome = ReferenceExecutor::default()
            .execute(&manifest, &state, Mode::SequentialOnly)
            .unwrap();
        assert_eq!(state::balance(&outcome.final_state, "bob"), Some(600));
        assert_eq!(
            state::balance(&outcome.final_state, "vault:alice"),
            Some(300)
        );
        assert_eq!(
            state::get_int(
                &outcome.final_state,
                &["capabilities", "cap:1", "budget_spent"]
            ),
            Some(100)
        );
        assert_eq!(outcome.receipt.transactions[0].gas_used, 130);
    }

    #[test]
    fn vault_policy_violations_abort_with_expected_codes() {
        let cases = vec![
            (
                "agent:00",
                vault_payload("cap:1", 0, "carol", 10),
                abort::VAULT_RECIPIENT_NOT_ALLOWED,
            ),
            (
                "agent:00",
                vault_payload("cap:1", 0, "bob", 301),
                abort::VAULT_BUDGET_EXCEEDED,
            ),
            (
                "agent:00",
                vault_payload("cap:1", 500, "bob", 10),
                abort::VAULT_NONCE_OUT_OF_RANGE,
            ),
            (
                "agent:01",
                vault_payload("cap:1", 0, "bob", 10),
                abort::VAULT_AGENT_MISMATCH,
            ),
            (
                "agent:00",
                vault_payload("missing", 0, "bob", 10),
                abort::VAULT_UNKNOWN_CAPABILITY,
            ),
        ];
        for (sender, payload, expected) in cases {
            let state = state_fixture();
            let manifest = manifest_for(&state, vec![(sender, 0, payload)]);
            let outcome = ReferenceExecutor::default()
                .execute(&manifest, &state, Mode::SequentialOnly)
                .unwrap();
            assert_eq!(outcome.receipt.transactions[0].abort_code, Some(expected));
        }
    }

    #[test]
    fn expired_capability_is_rejected() {
        let state = state_fixture();
        let mut manifest = manifest_for(
            &state,
            vec![("agent:00", 0, vault_payload("cap:1", 0, "bob", 10))],
        );
        manifest.block_context.timestamp_secs = 5000;
        let outcome = ReferenceExecutor::default()
            .execute(&manifest, &state, Mode::SequentialOnly)
            .unwrap();
        assert_eq!(
            outcome.receipt.transactions[0].abort_code,
            Some(abort::VAULT_CAPABILITY_EXPIRED)
        );
    }

    #[test]
    fn nonce_replay_is_rejected() {
        let state = state_fixture();
        let manifest = manifest_for(
            &state,
            vec![
                ("agent:00", 0, vault_payload("cap:1", 7, "bob", 10)),
                ("agent:00", 1, vault_payload("cap:1", 7, "bob", 10)),
            ],
        );
        let outcome = ReferenceExecutor::default()
            .execute(&manifest, &state, Mode::SequentialOnly)
            .unwrap();
        assert_eq!(
            outcome.receipt.transactions[1].abort_code,
            Some(abort::VAULT_NONCE_REPLAY)
        );
    }

    #[test]
    fn both_comparison_matches_on_contended_batches() {
        let state = state_fixture();
        let manifest = manifest_for(
            &state,
            vec![
                ("agent:00", 0, vault_payload("cap:1", 0, "bob", 150)),
                ("agent:00", 1, vault_payload("cap:1", 1, "bob", 150)),
                ("agent:00", 2, vault_payload("cap:1", 2, "bob", 150)),
            ],
        );
        let executor = ReferenceExecutor::default();
        let sequential = executor
            .execute(&manifest, &state, Mode::SequentialOnly)
            .unwrap();
        let parallel = executor
            .execute(&manifest, &state, Mode::ParallelOnly)
            .unwrap();
        assert_eq!(sequential.receipt.digest(), parallel.receipt.digest());
        let statuses: Vec<&str> = sequential
            .receipt
            .transactions
            .iter()
            .map(|item| item.status.as_str())
            .collect();
        assert_eq!(statuses, vec![STATUS_SUCCESS, STATUS_SUCCESS, STATUS_ABORT]);
        executor
            .execute(&manifest, &state, Mode::BothComparison)
            .unwrap();
    }

    #[test]
    fn an_unknown_account_abort_still_records_the_account_read() {
        // The membership check depends on `accounts/{sender}`, which balance
        // writes create. Keeping the read in the access trace makes the replay
        // schedule see the dependency even when the transaction aborts.
        let state = state_fixture();
        let manifest = manifest_for(&state, vec![("ghost", 0, transfer_payload("bob", 1))]);
        let traced = ReferenceExecutor::default()
            .execute_traced(&manifest, &state, Mode::SequentialOnly)
            .unwrap();
        assert_eq!(traced.outcome.receipt.transactions[0].status, STATUS_ABORT);
        assert_eq!(
            traced.outcome.receipt.transactions[0].abort_code,
            Some(abort::UNKNOWN_ACCOUNT)
        );
        assert!(traced.traces[0]
            .reads
            .contains(&"accounts/ghost/balance".to_string()));
    }

    #[test]
    fn executor_refuses_a_foreign_vm_pin() {
        let state = state_fixture();
        let mut manifest = manifest_for(&state, vec![("alice", 0, transfer_payload("bob", 1))]);
        manifest.vm.version = "9.9.9".to_string();
        let error = ReferenceExecutor::default()
            .execute(&manifest, &state, Mode::SequentialOnly)
            .unwrap_err();
        assert!(error.to_string().contains("cannot claim"));
    }

    #[test]
    fn the_trace_reports_reads_and_writes_per_transaction() {
        let state = state_fixture();
        let manifest = manifest_for(
            &state,
            vec![
                ("alice", 0, transfer_payload("bob", 10)),
                ("carol", 0, transfer_payload("bob", 5)),
            ],
        );
        let traced = ReferenceExecutor::default()
            .execute_traced(&manifest, &state, Mode::SequentialOnly)
            .unwrap();
        assert_eq!(traced.traces.len(), 2);
        assert!(traced.traces[0]
            .reads
            .contains(&"accounts/alice/balance".to_string()));
        assert!(traced.traces[0]
            .writes
            .contains(&"sequences/alice".to_string()));
        assert!(!traced.traces[0]
            .writes
            .contains(&"accounts/carol/balance".to_string()));
        // Both transactions touch the bob balance, so they cannot share a wave.
        assert!(!traced.traces[0].disjoint(&traced.traces[1]));
    }

    #[test]
    fn disjoint_transactions_can_share_a_wave() {
        let state = state_fixture();
        // A transfer and an object update touch disjoint keys.
        let manifest = manifest_for(
            &state,
            vec![
                ("alice", 0, transfer_payload("bob", 10)),
                ("carol", 0, object_payload("obj:1", 3)),
            ],
        );
        let traced = ReferenceExecutor::default()
            .execute_traced(&manifest, &state, Mode::BothComparison)
            .unwrap();
        assert!(traced.traces[0].disjoint(&traced.traces[1]));
        let naive = ReferenceExecutor::default()
            .execute(&manifest, &state, Mode::SequentialOnly)
            .unwrap();
        assert_eq!(traced.outcome.receipt.digest(), naive.receipt.digest());
    }

    fn object_payload(object_id: &str, delta: i64) -> Json {
        object(vec![
            ("kind", Json::Str("hot_update".to_string())),
            ("object", Json::Str(object_id.to_string())),
            ("delta", Json::Int(delta)),
        ])
    }

    #[test]
    fn a_self_transfer_conserves_the_balance() {
        let state = state_fixture();
        let manifest = manifest_for(&state, vec![("alice", 0, transfer_payload("alice", 100))]);
        let outcome = ReferenceExecutor::default()
            .execute(&manifest, &state, Mode::SequentialOnly)
            .unwrap();
        assert_eq!(state::balance(&outcome.final_state, "alice"), Some(1000));
        let result = &outcome.receipt.transactions[0];
        assert_eq!(result.status, STATUS_SUCCESS);
        assert_eq!(result.writes.len(), 1, "only the sequence write remains");
        assert_eq!(result.sequence_number, 1);
        assert_eq!(state::sequence(&outcome.final_state, "alice"), Some(1));
        // base 8, one write 21, one transfer event 13, two reads 10
        assert_eq!(result.gas_used, 52);
    }

    #[test]
    fn a_self_transfer_in_a_batch_conserves_the_balance() {
        let state = state_fixture();
        let manifest = manifest_for(
            &state,
            vec![
                ("alice", 0, transfer_payload("alice", 100)),
                ("alice", 1, transfer_payload("alice", 400)),
            ],
        );
        let outcome = ReferenceExecutor::default()
            .execute(&manifest, &state, Mode::SequentialOnly)
            .unwrap();
        assert_eq!(state::balance(&outcome.final_state, "alice"), Some(1000));
        assert_eq!(state::balance(&outcome.final_state, "bob"), Some(500));
        let parallel = ReferenceExecutor::default()
            .execute(&manifest, &state, Mode::BothComparison)
            .unwrap();
        assert_eq!(parallel.receipt.digest(), outcome.receipt.digest());
    }

    #[test]
    fn a_vault_payment_to_the_vault_itself_conserves_the_balance() {
        let mut state = state_fixture();
        if let Some(capabilities) = state.get("capabilities").and_then(Json::as_object) {
            let mut capability = capabilities.get("cap:1").cloned().unwrap();
            if let Some(map) = capability.as_object_mut() {
                map.insert(
                    "allowed_recipients".to_string(),
                    Json::Array(vec![Json::Str("vault:alice".to_string())]),
                );
            }
            if let Some(root) = state.as_object_mut() {
                if let Some(section) = root.get_mut("capabilities").and_then(Json::as_object_mut) {
                    section.insert("cap:1".to_string(), capability);
                }
            }
        }
        let manifest = manifest_for(
            &state,
            vec![("agent:00", 0, vault_payload("cap:1", 0, "vault:alice", 100))],
        );
        let outcome = ReferenceExecutor::default()
            .execute(&manifest, &state, Mode::SequentialOnly)
            .unwrap();
        assert_eq!(
            state::balance(&outcome.final_state, "vault:alice"),
            Some(400),
            "a payment from the vault to itself moves nothing"
        );
        assert_eq!(state::balance(&outcome.final_state, "bob"), Some(500));
    }

    #[test]
    fn a_transaction_above_the_gas_limit_aborts_out_of_gas() {
        let state = state_fixture();
        let mut manifest = manifest_for(&state, vec![("alice", 0, transfer_payload("bob", 100))]);
        manifest.gas_parameters.max_gas_per_tx = 1;
        let outcome = ReferenceExecutor::default()
            .execute(&manifest, &state, Mode::SequentialOnly)
            .unwrap();
        let result = &outcome.receipt.transactions[0];
        assert_eq!(result.status, STATUS_ABORT);
        assert_eq!(result.abort_code, Some(abort::OUT_OF_GAS));
        assert_eq!(result.gas_used, 1, "charged up to the limit");
        assert!(result.writes.is_empty());
        assert_eq!(state::balance(&outcome.final_state, "alice"), Some(1000));
    }

    #[test]
    fn the_gas_limit_applies_to_the_optimistic_path() {
        let state = state_fixture();
        let mut manifest = manifest_for(
            &state,
            vec![
                ("alice", 0, transfer_payload("bob", 100)),
                ("carol", 0, transfer_payload("bob", 100)),
            ],
        );
        manifest.gas_parameters.max_gas_per_tx = 1;
        let outcome = ReferenceExecutor::default()
            .execute(&manifest, &state, Mode::BothComparison)
            .unwrap();
        for result in &outcome.receipt.transactions {
            assert_eq!(result.status, STATUS_ABORT);
            assert_eq!(result.abort_code, Some(abort::OUT_OF_GAS));
        }
        assert_eq!(state::balance(&outcome.final_state, "bob"), Some(500));
    }

    #[test]
    fn a_gas_limit_above_the_cost_leaves_the_result_untouched() {
        let state = state_fixture();
        let mut manifest = manifest_for(&state, vec![("alice", 0, transfer_payload("bob", 100))]);
        let unlimited = ReferenceExecutor::default()
            .execute(&manifest, &state, Mode::SequentialOnly)
            .unwrap();
        manifest.gas_parameters.max_gas_per_tx = unlimited.receipt.transactions[0].gas_used;
        let limited = ReferenceExecutor::default()
            .execute(&manifest, &state, Mode::SequentialOnly)
            .unwrap();
        assert_eq!(
            limited.receipt.transactions, unlimited.receipt.transactions,
            "a limit at exactly the cost does not change a transaction"
        );
        assert_eq!(
            limited.receipt.final_state_root,
            unlimited.receipt.final_state_root
        );
    }

    #[test]
    fn executor_refuses_a_mismatched_parent_state() {
        let state = state_fixture();
        let manifest = manifest_for(&state, vec![("alice", 0, transfer_payload("bob", 1))]);
        let other = state::empty_state();
        let error = ReferenceExecutor::default()
            .execute(&manifest, &other, Mode::SequentialOnly)
            .unwrap_err();
        assert!(error.to_string().contains("parent state root"));
    }
}
