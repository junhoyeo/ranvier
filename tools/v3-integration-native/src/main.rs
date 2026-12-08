// SPDX-License-Identifier: AGPL-3.0-or-later
use anyhow::{ensure, Context, Result};
use aptos_crypto::HashValue;
use aptos_types::{
    chain_id::ChainId,
    on_chain_config::{FeatureFlag, Features, GasScheduleV2, OnChainConfig},
    state_store::{
        state_key::StateKey, state_slot::StateSlot, state_storage_usage::StateStorageUsage,
        StateViewResult, TStateView,
    },
};
use move_core_types::{account_address::AccountAddress, language_storage::ModuleId};
use ranvier_aptos_executor::{
    apply_outputs,
    execution_spec::*,
    proving_work_spec::Calibrated,
    sparse_openings::{self, CaptureLimits, RecordingView},
    state_commitment,
    verifier_spec::VerifierConfigV1,
    wire::v3_general::{self, ContextV3, ModulePin, ProfileData, Request, TrustedProfile},
    StateSnapshot,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
};

#[derive(Serialize, Deserialize)]
struct Parent {
    tag: [u8; 8],
    version: u64,
    values: StateSnapshot,
}
impl TStateView for Parent {
    type Key = StateKey;
    fn next_version(&self) -> u64 {
        self.version + 1
    }
    fn get_usage(&self) -> StateViewResult<StateStorageUsage> {
        Ok(StateStorageUsage::Untracked)
    }
    fn get_state_slot(&self, key: &StateKey) -> StateViewResult<StateSlot> {
        Ok(StateSlot::from_db_get(
            self.values.get(key).cloned().map(|v| (self.version, v)),
        ))
    }
}
fn load_parent(path: &Path) -> Result<Parent> {
    let bytes = fs::read(path)?;
    let parent: Parent = bcs::from_bytes(&bytes)?;
    ensure!(
        parent.tag == *b"RVAPAR01" && bcs::to_bytes(&parent)? == bytes,
        "noncanonical parent"
    );
    Ok(parent)
}
fn hash(bytes: &[u8]) -> [u8; 32] {
    *HashValue::sha3_256_of(bytes).as_ref()
}
fn read_profile(path: &Path) -> Result<TrustedProfile> {
    let bytes = fs::read(path)?;
    TrustedProfile::from_bytes_owned(&bytes, &hash(&bytes))
}
fn hex(bytes: &[u8]) -> String {
    ranvier_core::sha256::hex(bytes)
}
fn main() -> Result<()> {
    aptos_logger::Logger::new().init();
    let args: Vec<_> = std::env::args_os().skip(1).map(PathBuf::from).collect();
    match args.first().and_then(|v| v.to_str()) {
        Some("profile") => {
            ensure!(
                args.len() == 4,
                "profile PARENT IMPLEMENTATION_PINS_JSON NEW_DIR"
            );
            build_profile(&args[1], &args[2], &args[3])
        }
        Some("capture") => {
            ensure!(
                args.len() == 6,
                "capture PROFILE PARENT CONTEXT_JSON ENVELOPE NEW_DIR"
            );
            capture(&args[1], &args[2], &args[3], &args[4], &args[5])
        }
        Some("settlement-inputs") => {
            ensure!(args.len() == 4, "settlement-inputs DEPOSIT_RECORD_JSON SIGNED_CASES NEW_DIR");
            let deposit: v3_general::DepositRecord = serde_json::from_slice(&fs::read(&args[1])?)?;
            let read_users = |names: &[&str]| -> Result<Vec<Vec<u8>>> {
                names.iter().map(|name| fs::read(args[2].join(format!("{name}-signed.bcs"))).map_err(Into::into)).collect()
            };
            let first = v3_general::Envelope::Execute {
                forced: vec![], deposits: vec![deposit], users: read_users(&["publish", "open"])?,
            };
            let second = v3_general::Envelope::Execute {
                forced: vec![], deposits: vec![], users: read_users(&["increase", "abort", "refund", "nested-withdraw"])?,
            };
            fs::create_dir(&args[3])?;
            fs::write(args[3].join("first.bcs"), bcs::to_bytes(&first)?)?;
            fs::write(args[3].join("second.bcs"), bcs::to_bytes(&second)?)?;
            Ok(())
        }
        _ => anyhow::bail!("expected profile, capture or settlement-inputs command"),
    }
}

fn build_profile(parent_path: &Path, pins_path: &Path, out: &Path) -> Result<()> {
    use aptos_gas_schedule::{AptosGasParameters, FromOnChainGasSchedule};
    let parent = load_parent(parent_path)?;
    ensure!(parent.version == 0, "expected zero genesis version");
    let accounting = ranvier_aptos_executor::wire::v3_accounting::read(&parent)?;
    accounting.check_boundary(&Default::default(), [1; 32], true)?;
    let root = *state_commitment(&parent.values)?.as_ref();
    let chain = ChainId::fetch_config(&parent).context("chain")?;
    let features = Features::fetch_config(&parent).context("features")?;
    let gas = GasScheduleV2::fetch_config(&parent).context("gas")?;
    let params = AptosGasParameters::from_on_chain_gas_schedule(
        &gas.clone().into_btree_map(),
        gas.feature_version,
    )
    .map_err(|e| anyhow::anyhow!("gas parameters {e}"))?;
    let mut verifier = aptos_vm_environment::prod_configs::aptos_prod_verifier_config(
        gas.feature_version,
        &features,
    );
    verifier.max_function_definitions = Some(2048);
    let mut modules = Vec::new();
    for (key, value) in &parent.values {
        if let aptos_types::state_store::state_key::inner::StateKeyInner::AccessPath(path) =
            key.inner()
        {
            if let Some(id) = path.try_get_module_id() {
                ensure!(
                    !id.name().as_str().to_ascii_lowercase().contains("alpha"),
                    "unexpected Alpha module at genesis"
                );
                modules.push(ModulePin {
                    id,
                    sha3_256: hash(value.bytes()),
                });
            }
        }
    }
    modules.sort_by(|a, b| a.id.cmp(&b.id));
    let module_hash = |id: &str| -> Result<[u8; 32]> {
        let id: ModuleId = id.parse()?;
        Ok(modules
            .iter()
            .find(|m| m.id == id)
            .context("required builtin module")?
            .sha3_256)
    };
    let pins: BTreeMap<String, String> = serde_json::from_slice(&fs::read(pins_path)?)?;
    let pin = |name: &str| -> Result<[u8; 32]> {
        let s = pins.get(name).with_context(|| format!("missing {name}"))?;
        Ok(ranvier_core::sha256::hex_decode(s.trim_start_matches("0x"))
            .map_err(anyhow::Error::msg)?
            .try_into()
            .map_err(|_| anyhow::anyhow!("pin length"))?)
    };
    use Calibrated::Value as v;
    let policy = provisional_proving_cost_policy();
    let spec = ExecutionSpecV1 {
        version: 1,
        execution_mode: v(ExecutionModeV1::SequentialOnly),
        chain_id: v(chain.id()),
        genesis_profile_id: v(hash(&fs::read(parent_path)?)),
        genesis_state_root: v(root),
        genesis_version: v(parent.version),
        vm_implementation_hash: v(pin("vm")?),
        verifier_implementation_hash: v(pin("verifier")?),
        deserializer_implementation_hash: v(pin("deserializer")?),
        native_struct_implementation_hash: v(pin("native")?),
        verifier_config: v(VerifierConfigV1::from_move(&verifier)?),
        features_bcs: v(bcs::to_bytes(&features)?),
        delayed_field_optimization: v(DelayedFieldOptimizationV1::Disabled),
        builtins: BuiltinOverridesV1 {
            enum_option: v(features.is_enabled(FeatureFlag::ENABLE_ENUM_OPTION)),
            framework_for_option: v(features.is_enabled(FeatureFlag::ENABLE_FRAMEWORK_FOR_OPTION)),
            option_effective_sha3: v(module_hash("0x1::option")?),
            mem_effective_sha3: v(module_hash("0x1::mem")?),
        },
        gas_schedule_hash: v(hash(&bcs::to_bytes(&gas)?)),
        fee_policy: v(FeePolicyV1::TransferToHolder),
        minimum_user_gas_unit_price: v(params.vm.txn.min_price_per_gas_unit.into()),
        system_issuance_gas_policy: v(SystemIssuanceGasPolicyV1::ZeroPriceWithoutUserSlotRefunds),
        reserved_addresses: vec![AccountAddress::from_hex_literal("0xa11ce")?.into_bytes()],
        witness: WitnessLimitsV1 {
            max_bytes: v(2_097_152),
            max_rows: v(4096),
            max_reads: v(4096),
            max_writes: v(16384),
            max_proof_nodes: v(65536),
        },
        proving_work: policy,
        data_availability: DataAvailabilitySpecV1 {
            envelope_codec: v(1),
            commitment_algorithm: v(1),
            max_batch_data_bytes: v(1_048_576),
            forced_window_blocks: v(7200),
            escape_inactivity_blocks: v(10000),
            max_forced_tx_bytes: v(4096),
            max_forced_entries_per_block: v(2),
            max_forced_work_per_block: v(750_000_000),
            max_forced_bytes_per_block: v(1_048_576),
            max_forced_outstanding_work: v(750_000_000),
            max_forced_outstanding_bytes: v(1_048_576),
            forced_work_per_tx: v(249_708_326),
            forced_work_per_byte: v(4518),
            forced_fixed_work_overhead: v(1),
            forced_fixed_bytes_overhead: v(1),
            forced_fee_per_work: v(1),
        },
        exit: v(provisional_exit_spec()),
    };
    let data = ProfileData {
        version: 1,
        spec,
        framework_modules: modules,
        bind_work: 85_535_726,
        max_transactions: 1024,
        cold_untracked_storage: true,
    };
    let bytes = bcs::to_bytes(&data)?;
    let digest = hash(&bytes);
    let profile = TrustedProfile::from_bytes_owned(&bytes, &digest)?;
    fs::create_dir(out)?;
    fs::write(out.join("profile.bcs"), &bytes)?;
    fs::write(out.join("profile-sha3.bin"), digest)?;
    fs::write(
        out.join("exit-policy.bcs"),
        bcs::to_bytes(&provisional_exit_spec())?,
    )?;
    fs::write(
        out.join("manifest.json"),
        serde_json::to_vec_pretty(&serde_json::json!({
            "scope":"local integration profile; provisional work coefficients, not production qualification",
            "genesis_root":hex(&root),"genesis_version":parent.version,"profile_sha3":hex(&digest),
            "full_spec_sha3":hex(&profile.spec_hash()),"spec_commitment":hex(&profile.commitment()),"profile":data,
        }))?,
    )?;
    Ok(())
}

fn capture(
    profile_path: &Path,
    parent_path: &Path,
    context_path: &Path,
    envelope_path: &Path,
    out: &Path,
) -> Result<()> {
    let profile = read_profile(profile_path)?;
    let mut parent = load_parent(parent_path)?;
    let context: ContextV3 = serde_json::from_slice(&fs::read(context_path)?)?;
    let root = state_commitment(&parent.values)?;
    ensure!(
        context.pre_root == *root.as_ref() && context.pre_version == parent.version,
        "parent/context mismatch"
    );
    let envelope = fs::read(envelope_path)?;
    let recording = RecordingView::new(&parent);
    let native = v3_general::execute_on_state(&recording, &context, &envelope, 0, &profile)?;
    let witness = sparse_openings::export(
        &parent.values,
        root,
        recording.accessed_keys()?,
        &native.outputs,
        CaptureLimits {
            max_rows: 4096,
            max_bytes: 2_097_152,
        },
    )?;
    let request = Request {
        context,
        witness_bcs: witness,
        envelope_bcs: envelope,
    };
    let actual = v3_general::execute(&request, &profile)?;
    ensure!(
        actual.outputs == native.outputs,
        "sparse/native outputs differ"
    );
    apply_outputs(&mut parent.values, &actual.outputs);
    parent.version = actual.transition.post_version;
    ensure!(
        state_commitment(&parent.values)?.as_ref() == &actual.transition.post_root,
        "sparse/native post-root differs"
    );
    fs::create_dir(out)?;
    fs::write(out.join("request.bcs"), bcs::to_bytes(&request)?)?;
    fs::write(out.join("envelope.bcs"), &request.envelope_bcs)?;
    fs::write(out.join("witness.bcs"), &request.witness_bcs)?;
    fs::write(out.join("public-values.bin"), actual.transition.bytes())?;
    fs::write(out.join("outputs.bcs"), bcs::to_bytes(&actual.outputs)?)?;
    let statuses: Vec<_> = actual.outputs.iter().map(|output| {
        serde_json::json!({
            "status": format!("{:?}", output.status()),
            "gas_used": output.gas_used(),
            "writes": output.write_set().write_op_iter().count(),
            "events": output.events().iter().map(|event| format!("{:?}", event.type_tag())).collect::<Vec<_>>(),
        })
    }).collect();
    fs::write(out.join("execution.json"), serde_json::to_vec_pretty(&statuses)?)?;
    fs::write(out.join("post-parent.bcs"), bcs::to_bytes(&parent)?)?;
    let obligations:Vec<_>=actual.obligations.iter().map(|o|serde_json::json!({
        "instance":hex(&o.instance),"epoch":o.epoch,"height":o.height,"index":o.index,
        "intent":hex(&o.intent),"kind":o.kind as u8,"amount":o.amount,"beneficiary":hex(&o.beneficiary),
    })).collect();
    fs::write(
        out.join("outbox.json"),
        serde_json::to_vec_pretty(&obligations)?,
    )?;
    Ok(())
}
