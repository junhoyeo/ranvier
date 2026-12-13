// SPDX-License-Identifier: AGPL-3.0-or-later
//! Witness-size cells for #309.
//!
//! One signed read of two seeded resources is executed by the generic v3 program
//! in every cell. The cells share the sender, module, sequence number, envelope,
//! parent version and batch count. Only the size of the seeded state differs.
//! The 24 seed transactions alternate between two resources because a single
//! write may not exceed 1 MiB.
//! Every batch, setup included, runs through the production `v3_general` path on
//! the full state, is exported as sparse openings, replayed and compared before
//! it is applied. The measured batch also gets a full-state reference of the
//! 906-byte public values. It is computed without the witness but with the same
//! executor, so it checks the witness path and not the implementation. The
//! retained native tool and the RV64 guest are the other checks.
//!
//! The loaded genesis is checked against the trusted profile (state commitment,
//! version and file hash). The measured read must not write a seeded resource.
//!
//! Usage:
//!   witness_size_cells address
//!   witness_size_cells cell <parent.bcs> <profile.bcs> <package-dir> <new-out-dir> <chunk-bytes> [flags]
//!
//! Flags:
//!   --fit-witness N   resize the last seeded chunk until the measured witness has N bytes
//!   --over-cap        also request the same cell with a witness one byte over the profile cap
//!   --controls        also write omitted and extra opening variants of the measured request
//!
//! `package-dir` is the compiled probe package (`package-metadata.bcs` and
//! `bytecode_modules/witness_probe.mv`). Every key is a public deterministic
//! test seed. Nothing here contacts a node, a chain or a prover.
#[path = "../tests/common/mod.rs"]
mod common;

use anyhow::{bail, ensure, Context, Result};
use aptos_crypto::HashValue;
use aptos_types::{
    account_config::AccountResource,
    state_store::state_key::{inner::StateKeyInner, StateKey},
    transaction::{ExecutionStatus, SignedTransaction, TransactionOutput, TransactionStatus},
};
use common::*;
use move_core_types::{account_address::AccountAddress, language_storage::StructTag};
use ranvier_aptos_executor::{
    apply_outputs,
    authenticated_state::{WitnessRow, WitnessState, MAX_WITNESS_BYTES},
    proving_cost_policy::{evaluate_cost, PolicyError},
    sparse_openings::{self, CaptureLimits, RecordingView},
    state_commitment,
    wire::{
        v3_fees, v3_forced,
        v3_general::{self, Boundary, ContextV3, Envelope, Execution, Request, TrustedProfile},
    },
};
use serde_json::{json, Value};
use std::{collections::BTreeSet, env, fs, io::Write, path::Path, time::Instant};

// Local choices of this diagnostic. None of them is a protocol value or a limit.
/// Public test seed of the one signer.
const SEED: u8 = 0x5c;
/// Funding deposit in rao.
const FUND: u64 = 1_000_000_000;
/// Gas unit price and signed gas budget of every transaction.
const PRICE: u64 = 100;
const MAX_GAS: u64 = 2_000_000;
/// Seed transactions per cell. The count is part of the controlled shape.
const CHUNKS: usize = 24;
const SEEDS_PER_BATCH: usize = 1;
const MODULE: &str = "witness_probe";

/// Context words of the local chain, the same ones `common::Chain` uses.
const CHAIN_WORD: [u8; 32] = [0x18; 32];
const QUEUE: [u8; 20] = [0x42; 20];

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
fn sha3(bytes: &[u8]) -> String {
    hex(HashValue::sha3_256_of(bytes).as_ref())
}

struct Step {
    request: Request,
    execution: Execution,
    /// Public bytes from the full-state path: computed without the witness, same executor.
    cold: Option<Vec<u8>>,
    rows: usize,
    nodes: usize,
}

/// Local chain driver. It repeats `common::Chain` so the measured request can be kept;
/// keep the two in step.
#[derive(Clone)]
struct Driver<'a> {
    parent: Parent,
    profile: &'a TrustedProfile,
    limits: CaptureLimits,
    boundary: Boundary,
    instance: [u8; 32],
    forced_from: [u8; 32],
    forced_acc: [u8; 32],
    height: u64,
    predecessor: [u8; 32],
}

impl<'a> Driver<'a> {
    fn bind(parent: Parent, profile: &'a TrustedProfile, limits: CaptureLimits) -> Result<Self> {
        let mut driver = Self {
            parent,
            profile,
            limits,
            boundary: Boundary::default(),
            instance: [0x99; 32],
            forced_from: [0; 32],
            forced_acc: v3_forced::initial_checkpoint(CHAIN_WORD, QUEUE),
            height: 1,
            predecessor: [0; 32],
        };
        let instance = driver.instance;
        driver.apply(&Envelope::Bind { instance }, false)?;
        Ok(driver)
    }

    fn context(&self) -> Result<ContextV3> {
        Ok(ContextV3 {
            chain_id: CHAIN_WORD,
            vault: [0x24; 20],
            queue: QUEUE,
            instance: self.instance,
            predecessor: self.predecessor,
            height: self.height,
            epoch: 0,
            anchor_block: [0x01; 32],
            forced_from: self.forced_from,
            forced_start_accumulator: self.forced_acc,
            pre_root: *state_commitment(&self.parent.values)?.as_ref(),
            pre_version: self.parent.version,
            old_boundary: self.boundary.clone(),
        })
    }

    /// Full-state execution, openings for what it touched, and the request for the guest.
    fn export(&self, envelope: &Envelope, limits: CaptureLimits) -> Result<(Request, Execution)> {
        let context = self.context()?;
        let bytes = bcs::to_bytes(envelope)?;
        let recording = RecordingView::new(&self.parent);
        let full = v3_general::execute_on_state(&recording, &context, &bytes, 0, self.profile)
            .context("full-view execution")?;
        let root = state_commitment(&self.parent.values)?;
        let witness = sparse_openings::export(
            &self.parent.values,
            root,
            recording.accessed_keys()?,
            &full.outputs,
            limits,
        )?;
        let request = Request {
            context,
            witness_bcs: witness,
            envelope_bcs: bytes,
        };
        Ok((request, full))
    }

    /// The public bytes of the full-state path, run with the real witness length.
    fn cold_public(&self, request: &Request) -> Result<Vec<u8>> {
        let mut cold = v3_general::execute_on_state(
            &self.parent,
            &request.context,
            &request.envelope_bcs,
            request.witness_bcs.len(),
            self.profile,
        )
        .context("cold full-state execution")?;
        let mut after = self.parent.values.clone();
        apply_outputs(&mut after, &cold.outputs);
        cold.transition.post_root = *state_commitment(&after)?.as_ref();
        Ok(cold.transition.bytes())
    }

    fn run(&self, envelope: &Envelope, cold: bool) -> Result<Step> {
        let (request, full) = self.export(envelope, self.limits)?;
        let root = HashValue::new(request.context.pre_root);
        let (rows, nodes) =
            WitnessState::new(root, request.context.pre_version, &request.witness_bcs)?.shape();
        let execution = v3_general::execute(&request, self.profile).context("sparse replay")?;
        ensure!(
            execution.outputs == full.outputs,
            "sparse replay outputs differ"
        );
        let cold = if cold {
            let bytes = self.cold_public(&request)?;
            ensure!(
                bytes == execution.transition.bytes(),
                "cold full-state public bytes differ from the sparse replay"
            );
            Some(bytes)
        } else {
            None
        };
        Ok(Step {
            request,
            execution,
            cold,
            rows,
            nodes,
        })
    }

    fn commit(&mut self, step: &Step) -> Result<()> {
        let t = &step.execution.transition;
        apply_outputs(&mut self.parent.values, &step.execution.outputs);
        self.parent.version = t.post_version;
        ensure!(
            state_commitment(&self.parent.values)?.as_ref() == &t.post_root,
            "sparse post-root differs from the committed state"
        );
        self.boundary = t.new_boundary.clone().into();
        self.forced_from = t.forced_to;
        self.forced_acc = t.forced_acc_to;
        self.predecessor = *HashValue::sha3_256_of(&t.bytes()).as_ref();
        self.height += 1;
        Ok(())
    }

    fn apply(&mut self, envelope: &Envelope, cold: bool) -> Result<Step> {
        let step = self.run(envelope, cold)?;
        self.commit(&step)?;
        Ok(step)
    }

    fn all_kept(step: &Step) -> bool {
        step.execution
            .outputs
            .iter()
            .all(|o| o.status() == &TransactionStatus::Keep(ExecutionStatus::Success))
    }
}

struct Probe {
    owner: Actor,
    module: String,
    gas: Gas,
    /// The profile's signed transaction byte cap for ordinary users.
    max_tx_bytes: usize,
}

impl Probe {
    fn new(max_tx_bytes: usize) -> Self {
        let owner = Actor::from_seed(SEED);
        let module = format!("{}::{MODULE}", owner.address.to_hex_literal());
        Self {
            owner,
            module,
            gas: Gas {
                price: PRICE,
                max: MAX_GAS,
            },
            max_tx_bytes,
        }
    }

    fn publish(&self, package: &Path) -> Result<SignedTransaction> {
        let metadata = fs::read(package.join("package-metadata.bcs"))?;
        let code = fs::read(package.join(format!("bytecode_modules/{MODULE}.mv")))?;
        sign(
            &self.owner,
            0,
            entry(
                "0x1::code",
                "publish_package_txn",
                vec![bcs::to_bytes(&metadata)?, bcs::to_bytes(&vec![code])?],
            )?,
            &self.gas,
            None,
        )
    }

    /// Sequence 1 seeds the left resource, 2 the right one, and so on alternately.
    fn seed(&self, sequence: u64, chunk_bytes: usize) -> Result<SignedTransaction> {
        let function = if sequence % 2 == 1 {
            "seed_left"
        } else {
            "seed_right"
        };
        let transaction = sign(
            &self.owner,
            sequence,
            entry(
                &self.module,
                function,
                vec![bcs::to_bytes(&vec![7u8; chunk_bytes])?],
            )?,
            &self.gas,
            None,
        )?;
        ensure!(
            bcs::to_bytes(&transaction)?.len() <= self.max_tx_bytes,
            "seed transaction exceeds the profile's signed byte cap of {}",
            self.max_tx_bytes
        );
        Ok(transaction)
    }

    /// The measured transaction. It depends only on the shape, never on a chunk size.
    fn read(&self) -> Result<SignedTransaction> {
        sign(
            &self.owner,
            CHUNKS as u64 + 1,
            entry(
                &self.module,
                "read",
                vec![bcs::to_bytes(&self.owner.address)?],
            )?,
            &self.gas,
            None,
        )
    }

    fn blob_key(&self, side: &str) -> Result<StateKey> {
        let tag: StructTag = format!("{0}::Blob<{0}::{side}>", self.module).parse()?;
        StateKey::resource(&self.owner.address, &tag)
    }

    fn blob_keys(&self) -> Result<Vec<StateKey>> {
        Ok(vec![self.blob_key("Left")?, self.blob_key("Right")?])
    }

    /// Seed transactions `first..first + sizes.len()`, one batch.
    fn seed_batch(&self, driver: &mut Driver, first: usize, sizes: &[usize]) -> Result<Step> {
        let txs = sizes
            .iter()
            .enumerate()
            .map(|(i, n)| self.seed((first + i) as u64 + 1, *n))
            .collect::<Result<Vec<_>>>()?;
        let refs: Vec<&SignedTransaction> = txs.iter().collect();
        let step = driver.apply(&users(&refs)?, false)?;
        ensure!(Driver::all_kept(&step), "seed batch {first}: not all kept");
        Ok(step)
    }
}

fn sizes_for(batch: usize, chunk: usize, last: usize) -> Vec<usize> {
    let first = batch * SEEDS_PER_BATCH;
    (first..first + SEEDS_PER_BATCH)
        .map(|i| if i == CHUNKS - 1 { last } else { chunk })
        .collect()
}

/// System issuance has no fee statement; every signed transaction has exactly one.
fn fee_json(output: &TransactionOutput) -> Result<Value> {
    let writes = output.write_set().write_op_iter().count();
    let status = format!("{:?}", output.status());
    if output.try_extract_fee_statement()?.is_none() {
        return Ok(json!({ "fee_statement": false, "writes": writes, "status": status }));
    }
    let fee = v3_fees::unique_statement(output)?;
    Ok(json!({
        "fee_statement": true,
        "gas_used": fee.gas_used(),
        "execution_gas": fee.execution_gas_used(),
        "io_gas": fee.io_gas_used(),
        "storage_fee_octas": fee.storage_fee_used(),
        "storage_fee_refund_octas": fee.storage_fee_refund(),
        "writes": writes,
        "status": status,
    }))
}

fn step_json(name: &str, step: &Step) -> Result<Value> {
    let t = &step.execution.transition;
    Ok(json!({
        "step": name,
        "height": t.height,
        "pre_version": t.pre_version,
        "post_version": t.post_version,
        "kept": t.kept_count,
        "witness_bytes": step.request.witness_bcs.len(),
        "envelope_bytes": step.request.envelope_bcs.len(),
        "proving_cost_total": t.proving_cost_total.to_string(),
        "gas_used_total": t.gas_used_total.to_string(),
        "outputs": step.execution.outputs.iter().map(fee_json).collect::<Result<Vec<_>>>()?,
    }))
}

/// Witness composition: module rows, seeded rows and everything else.
fn composition(witness: &[u8], blob_keys: &[StateKey]) -> Result<Value> {
    let rows: Vec<WitnessRow> = bcs::from_bytes(witness)?;
    let (mut module_rows, mut module_bytes, mut other_rows, mut other_bytes) = (0, 0, 0, 0);
    let mut seeded = vec![];
    for row in &rows {
        let size = bcs::serialized_size(row)?;
        if blob_keys.contains(&row.key) {
            ensure!(row.value.is_some(), "a seeded row is an absence proof");
            seeded.push(json!({
                "row_bytes": size,
                "value_bytes": row.value.as_ref().map_or(0, |v| v.bytes().len()),
            }));
        } else if matches!(row.key.inner(), StateKeyInner::AccessPath(p) if p.try_get_module_id().is_some())
        {
            module_rows += 1;
            module_bytes += size;
        } else {
            other_rows += 1;
            other_bytes += size;
        }
    }
    ensure!(
        seeded.len() == blob_keys.len(),
        "the witness lacks a seeded row"
    );
    Ok(json!({
        "rows": rows.len(),
        "module_rows": module_rows,
        "module_row_bytes": module_bytes,
        "other_rows": other_rows,
        "other_row_bytes": other_bytes,
        "seeded_rows": seeded,
    }))
}

fn write_new(dir: &Path, name: &str, bytes: &[u8]) -> Result<()> {
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(dir.join(name))
        .with_context(|| format!("create {name}"))?;
    file.write_all(bytes)?;
    Ok(())
}

fn rejection(profile: &TrustedProfile, request: &Request) -> Result<String> {
    match v3_general::execute(request, profile) {
        Ok(_) => bail!("expected the native replay to reject this request"),
        Err(error) => Ok(format!("{error:#}")),
    }
}

fn reencode(request: &Request, rows: &[WitnessRow]) -> Result<Request> {
    Ok(Request {
        context: request.context.clone(),
        witness_bcs: bcs::to_bytes(rows)?,
        envelope_bcs: request.envelope_bcs.clone(),
    })
}

/// Omitted and extra opening variants of a valid request, with native rejections.
fn controls(driver: &Driver, probe: &Probe, base: &Request, out: &Path) -> Result<Value> {
    let rows: Vec<WitnessRow> = bcs::from_bytes(&base.witness_bcs)?;
    let present: BTreeSet<StateKey> = rows.iter().map(|r| r.key.clone()).collect();
    let account_key = StateKey::resource_typed::<AccountResource>(&probe.owner.address)?;
    let root = state_commitment(&driver.parent.values)?;
    let one_row = |key: StateKey| -> Result<WitnessRow> {
        let bytes = sparse_openings::export(
            &driver.parent.values,
            root,
            BTreeSet::from([key]),
            &[],
            driver.limits,
        )?;
        let mut rows: Vec<WitnessRow> = bcs::from_bytes(&bytes)?;
        ensure!(rows.len() == 1, "single opening expected");
        Ok(rows.remove(0))
    };
    // A small existing value that the measured transaction never touches.
    let unused = driver
        .parent
        .values
        .iter()
        .filter(|(k, v)| !present.contains(*k) && v.bytes().len() < 256)
        .map(|(k, _)| k.clone())
        .next()
        .context("no unused small key")?;
    let absent_key = StateKey::resource_typed::<AccountResource>(&AccountAddress::new([0xee; 32]))?;
    ensure!(
        !driver.parent.values.contains_key(&absent_key) && !present.contains(&absent_key),
        "absent key is present"
    );
    let without = |drop: &StateKey| -> Vec<WitnessRow> {
        rows.iter().filter(|r| &r.key != drop).cloned().collect()
    };
    let with = |extra: WitnessRow| -> Vec<WitnessRow> {
        let mut all = rows.clone();
        all.push(extra);
        all
    };
    // (name, what changed, text the native rejection must contain, witness rows)
    let variants: Vec<(&str, &str, &str, Vec<WitnessRow>)> = vec![
        (
            "omitted-seeded-row",
            "required read-only opening removed",
            "state witness read was missing",
            without(&probe.blob_key("Left")?),
        ),
        (
            "omitted-sender-account",
            "opening of a written key removed",
            "ordinary discard or discard effects",
            without(&account_key),
        ),
        (
            "extra-existing-key",
            "valid opening of an existing key the transaction never touches",
            "unused witness row",
            with(one_row(unused.clone())?),
        ),
        (
            "extra-absent-key",
            "valid absence proof for a key the transaction never touches",
            "unused witness row",
            with(one_row(absent_key.clone())?),
        ),
    ];
    let mut report = vec![];
    for (name, what, expected, rows) in variants {
        let request = reencode(base, &rows)?;
        let error = rejection(driver.profile, &request)?;
        ensure!(
            error.contains(expected),
            "{name}: native rejection {error:?} does not contain {expected:?}"
        );
        write_new(
            out,
            &format!("request-{name}.bcs"),
            &bcs::to_bytes(&request)?,
        )?;
        report.push(json!({
            "name": name,
            "what": what,
            "witness_bytes": request.witness_bcs.len(),
            "rows": rows.len(),
            "native_error": error,
        }));
    }
    Ok(json!({ "base_rows": rows.len(), "variants": report }))
}

struct Args {
    parent: String,
    profile: String,
    package: String,
    out: String,
    chunk: usize,
    fit: Option<usize>,
    over_cap: bool,
    controls: bool,
}

fn parse(args: &[String]) -> Result<Args> {
    ensure!(
        args.len() >= 5,
        "usage: cell <parent.bcs> <profile.bcs> <package-dir> <new-out-dir> <chunk-bytes> [--fit-witness N] [--over-cap] [--controls]"
    );
    let mut parsed = Args {
        parent: args[0].clone(),
        profile: args[1].clone(),
        package: args[2].clone(),
        out: args[3].clone(),
        chunk: args[4].parse()?,
        fit: None,
        over_cap: false,
        controls: false,
    };
    let mut rest = args[5..].iter();
    while let Some(flag) = rest.next() {
        match flag.as_str() {
            "--fit-witness" => parsed.fit = Some(rest.next().context("missing N")?.parse()?),
            "--over-cap" => parsed.over_cap = true,
            "--controls" => parsed.controls = true,
            other => bail!("unknown flag {other}"),
        }
    }
    ensure!(parsed.chunk > 0, "chunk bytes must be positive");
    Ok(parsed)
}

fn cell(args: Args) -> Result<()> {
    let started = Instant::now();
    let out = Path::new(&args.out);
    ensure!(!out.exists(), "output directory must not exist");
    env::set_var("RANVIER_V3_PARENT", &args.parent);
    env::set_var("RANVIER_V3_PROFILE", &args.profile);
    let profile = load_profile()?;
    let cap = value(&profile.data().spec.witness.max_bytes, "witness cap")? as usize;
    let max_rows = value(&profile.data().spec.witness.max_rows, "witness rows")? as usize;
    ensure!(
        cap <= MAX_WITNESS_BYTES,
        "profile cap above the sparse decoder bound"
    );
    let limits = CaptureLimits {
        max_rows,
        max_bytes: cap,
    };
    ensure!(
        !args.over_cap || args.fit == Some(cap),
        "--over-cap needs --fit-witness equal to the profile cap ({cap})"
    );
    ensure!(
        value(&profile.data().spec.minimum_user_gas_unit_price, "price")? <= PRICE,
        "price below the profile minimum"
    );

    // The generator trusts the profile, so the parent must be the profile's genesis:
    // real state commitment, version and file hash.
    let parent = load_parent()?;
    let spec = &profile.data().spec;
    let genesis_root: [u8; 32] = *state_commitment(&parent.values)?.as_ref();
    let parent_sha3: [u8; 32] = *HashValue::sha3_256_of(&bcs::to_bytes(&parent)?).as_ref();
    ensure!(
        value(&spec.genesis_state_root, "genesis state root")? == genesis_root
            && value(&spec.genesis_version, "genesis version")? == parent.version
            && value(&spec.genesis_profile_id, "genesis profile id")? == parent_sha3,
        "the loaded parent is not the profile's genesis"
    );
    let genesis_json = json!({
        "state_root": hex(&genesis_root),
        "version": parent.version,
        "parent_sha3_256": hex(&parent_sha3),
    });

    let max_tx_bytes = value(&spec.proving_work.max_tx_bytes, "signed byte cap")? as usize;
    let probe = Probe::new(max_tx_bytes);
    let mut driver = Driver::bind(parent, &profile, limits)?;
    let mut setup = vec![];
    let step = driver.deposit_step(&probe)?;
    setup.push(step_json("deposit", &step)?);

    let publish = probe.publish(Path::new(&args.package))?;
    let step = driver.apply(&users(&[&publish])?, false)?;
    ensure!(Driver::all_kept(&step), "publish failed");
    setup.push(step_json("publish", &step)?);

    // Seed batches. The last batch is held back so its final chunk can be resized.
    let batches = CHUNKS / SEEDS_PER_BATCH;
    for batch in 0..batches - 1 {
        let step = probe.seed_batch(
            &mut driver,
            batch * SEEDS_PER_BATCH,
            &sizes_for(batch, args.chunk, args.chunk),
        )?;
        setup.push(step_json(
            &format!(
                "seed {}..{}",
                batch * SEEDS_PER_BATCH,
                (batch + 1) * SEEDS_PER_BATCH
            ),
            &step,
        )?);
    }
    let before_last = driver.clone();
    let read = probe.read()?;
    let read_envelope = users(&[&read])?;
    let last_batch = batches - 1;
    let trial = |last: usize| -> Result<usize> {
        let mut t = before_last.clone();
        probe.seed_batch(
            &mut t,
            last_batch * SEEDS_PER_BATCH,
            &sizes_for(last_batch, args.chunk, last),
        )?;
        let wide = CaptureLimits {
            max_rows,
            max_bytes: MAX_WITNESS_BYTES,
        };
        Ok(t.export(&read_envelope, wide)?.0.witness_bcs.len())
    };
    let mut last = args.chunk;
    if let Some(target) = args.fit {
        // The witness grows by exactly the bytes of the resized chunk, so one
        // correction normally suffices; allow a few rounds for length prefixes.
        let mut fitted = false;
        for _ in 0..4 {
            let length = trial(last)?;
            if length == target {
                fitted = true;
                break;
            }
            let adjusted = last as i64 + target as i64 - length as i64;
            ensure!(adjusted > 0, "cannot reach {target} with one resized chunk");
            last = adjusted as usize;
        }
        ensure!(fitted, "witness fit did not converge");
    }
    let step = probe.seed_batch(
        &mut driver,
        last_batch * SEEDS_PER_BATCH,
        &sizes_for(last_batch, args.chunk, last),
    )?;
    setup.push(step_json(
        &format!("seed {}..{}", last_batch * SEEDS_PER_BATCH, CHUNKS),
        &step,
    )?);

    // Measured batch: one signed read, with the witness-independent full-state reference.
    let pre_parent = bcs::to_bytes(&driver.parent)?;
    let measured_context = driver.context()?;
    let measured = driver.run(&read_envelope, true)?;
    ensure!(Driver::all_kept(&measured), "measured read was not kept");
    ensure!(
        measured.execution.outputs.len() == 1,
        "one measured output expected"
    );
    let public = measured.execution.transition.bytes();
    ensure!(
        measured.cold.as_deref() == Some(&public[..]),
        "cold reference missing"
    );
    if let Some(target) = args.fit {
        ensure!(
            measured.request.witness_bcs.len() == target,
            "the committed cell has {} witness bytes, not the fitted {target}",
            measured.request.witness_bcs.len()
        );
    }
    let blob_keys = probe.blob_keys()?;
    ensure!(
        measured.execution.outputs[0]
            .write_set()
            .write_op_iter()
            .all(|(key, _)| !blob_keys.contains(key)),
        "the measured read wrote a seeded resource"
    );
    let probe_key = StateKey::module_id(&probe.module.parse()?);
    let probe_code = driver
        .parent
        .values
        .get(&probe_key)
        .context("installed probe module missing")?;
    let measured_json = json!({
        "module_sha3": sha3(probe_code.bytes()),
        "signed_sha3": sha3(&bcs::to_bytes(&read)?),
        "signed_bytes": bcs::to_bytes(&read)?.len(),
        "sequence": CHUNKS + 1,
        "envelope_sha3": sha3(&measured.request.envelope_bcs),
        "envelope_bytes": measured.request.envelope_bcs.len(),
        "fee": fee_json(&measured.execution.outputs[0])?,
        "context": {
            "height": measured_context.height,
            "pre_version": measured_context.pre_version,
            "pre_root": hex(&measured_context.pre_root),
            "predecessor": hex(&measured_context.predecessor),
        },
        "witness": {
            "bytes": measured.request.witness_bcs.len(),
            "sha3": sha3(&measured.request.witness_bcs),
            "rows": measured.rows,
            "proof_nodes": measured.nodes,
            "composition": composition(&measured.request.witness_bcs, &blob_keys)?,
        },
        "request_bytes": bcs::to_bytes(&measured.request)?.len(),
        "public_values_sha3": sha3(&public),
        "proving_cost_total": measured.execution.transition.proving_cost_total.to_string(),
        "gas_used_total": measured.execution.transition.gas_used_total.to_string(),
    });

    fs::create_dir(out)?;
    write_new(out, "request.bcs", &bcs::to_bytes(&measured.request)?)?;
    write_new(out, "witness.bcs", &measured.request.witness_bcs)?;
    write_new(out, "envelope.bcs", &measured.request.envelope_bcs)?;
    write_new(out, "public-values.bin", &public)?;
    write_new(
        out,
        "cold-public-values.bin",
        measured.cold.as_ref().unwrap(),
    )?;
    write_new(out, "pre-parent.bcs", &pre_parent)?;
    write_new(
        out,
        "context.json",
        &serde_json::to_vec_pretty(&measured_context)?,
    )?;

    let mut report = json!({
        "cell": Path::new(&args.out).file_name().map(|n| n.to_string_lossy().to_string()),
        "chunks": CHUNKS,
        "seeds_per_batch": SEEDS_PER_BATCH,
        "chunk_bytes": args.chunk,
        "last_chunk_bytes": last,
        "seeded_bytes": (CHUNKS - 1) * args.chunk + last,
        "profile_sha3": sha3(&fs::read(&args.profile)?),
        "genesis": genesis_json,
        "profile_witness_cap": cap,
        "sender": probe.owner.address.to_hex_literal(),
        "module": probe.module,
        "price": PRICE,
        "max_gas": MAX_GAS,
        "measured": measured_json,
        "setup": setup,
    });

    if args.controls {
        report["controls"] = controls(&driver, &probe, &measured.request, out)?;
    }
    if args.over_cap {
        let target = cap + 1;
        let mut t = before_last.clone();
        probe.seed_batch(
            &mut t,
            last_batch * SEEDS_PER_BATCH,
            &sizes_for(last_batch, args.chunk, last + 1),
        )?;
        let wide = CaptureLimits {
            max_rows,
            max_bytes: target,
        };
        let (request, _) = t.export(&read_envelope, wide)?;
        ensure!(
            request.witness_bcs.len() == target,
            "over-cap witness is {} bytes",
            request.witness_bcs.len()
        );
        ensure!(
            request.context.pre_root != measured_context.pre_root,
            "the cap + 1 request must come from a different seeded state"
        );
        // Both local layers must refuse it, each for its own witness-size reason:
        // the spec cap inside `execute`, and the cost policy's witness limit.
        let policy = &spec.proving_work;
        ensure!(
            value(&policy.max_batch_witness_bytes, "policy witness cap")? as usize == cap,
            "the spec and policy witness caps differ"
        );
        ensure!(
            evaluate_cost(policy, cap as u64, 0, &[]).is_ok()
                && evaluate_cost(policy, target as u64, 0, &[]) == Err(PolicyError::LimitExceeded),
            "the cost policy does not stop exactly above the cap"
        );
        let error = rejection(&profile, &request)?;
        ensure!(
            error == "witness cap",
            "unexpected native rejection {error:?}"
        );
        let cold_error = match v3_general::execute_on_state(
            &t.parent,
            &request.context,
            &request.envelope_bcs,
            target,
            &profile,
        ) {
            Ok(_) => bail!("the full-state cost evaluation accepted a witness over the cap"),
            Err(error) => format!("{error:#}"),
        };
        ensure!(
            cold_error == "proving budget: LimitExceeded",
            "unexpected cost rejection {cold_error:?}"
        );
        write_new(out, "request-over-cap.bcs", &bcs::to_bytes(&request)?)?;
        report["over_cap"] = json!({
            "witness_bytes": target,
            "last_chunk_bytes": last + 1,
            "pre_root": hex(&request.context.pre_root),
            "native_error": error,
            "cold_cost_error": cold_error,
        });
    }
    report["elapsed_seconds"] = json!(started.elapsed().as_secs());
    write_new(
        out,
        "cell.json",
        (serde_json::to_string_pretty(&report)? + "\n").as_bytes(),
    )?;
    println!("{}", serde_json::to_string_pretty(&report["measured"])?);
    Ok(())
}

impl Driver<'_> {
    fn deposit_step(&mut self, probe: &Probe) -> Result<Step> {
        let first = self.boundary.deposits_count;
        let envelope = Envelope::Execute {
            forced: vec![],
            deposits: vec![v3_general::DepositRecord {
                receiver: probe.owner.address.into_bytes(),
                refund: [0x77; 32],
                index: first,
                amount: FUND,
            }],
            users: vec![],
        };
        let step = self.apply(&envelope, false)?;
        ensure!(
            fa_balance(&self.parent, probe.owner.address)? == FUND,
            "deposit did not fund the sender"
        );
        Ok(step)
    }
}

fn main() -> Result<()> {
    let args: Vec<String> = env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("address") => {
            println!("{}", Actor::from_seed(SEED).address.to_hex_literal());
            Ok(())
        }
        Some("cell") => cell(parse(&args[1..])?),
        _ => bail!("expected `address` or `cell`"),
    }
}
