// SPDX-License-Identifier: AGPL-3.0-or-later
//! Cold-reference fixture for the publication-evidence diagnostic.
//!
//! Binds the pinned genesis parent through the production `v3_general` serial path
//! (`Chain::step`, which also checks sparse replay parity), funds one public
//! synthetic account by a real deposit, then executes a signed publish/upgrade
//! sequence and writes `input.bcs`, `pin.bcs` and `oracle.json` into a new directory.
//!
//! Usage: publication_evidence_fixture <parent.bcs> <profile.bcs> <new-out-dir>
//! Every key is a public deterministic test seed. Nothing here touches a real chain.
#[path = "../tests/common/mod.rs"]
mod common;

use anyhow::{ensure, Context, Result};
use aptos_crypto::HashValue;
use aptos_framework::natives::code::{ModuleMetadata, PackageMetadata, UpgradePolicy};
use aptos_types::{
    state_store::state_key::StateKey,
    transaction::{ExecutionStatus, SignedTransaction, TransactionOutput, TransactionStatus},
    write_set::TransactionWrite,
};
use common::*;
use move_binary_format::file_format::{
    basic_test_module, Bytecode, CodeUnit, FunctionDefinition, FunctionHandle, FunctionHandleIndex,
    IdentifierIndex, ModuleHandleIndex, Signature, SignatureIndex, SignatureToken, Visibility,
};
use move_core_types::{
    account_address::AccountAddress, identifier::Identifier, language_storage::ModuleId,
    vm_status::AbortLocation,
};
use ranvier_aptos_executor::state_commitment;
use serde_json::json;
use std::{env, fs, io::Write, path::PathBuf};

const MODULE: &str = "pub_evidence";
const INIT_ABORT: u64 = 73;
const UPGRADED_ABORT: u64 = 7;
const FUND: u64 = 1_000_000_000;
// Same signed allowance as the existing v3 integration tests; not loosened.
const MAX_GAS: u64 = 200_000;
const SIGNER_SEED: u8 = 0x71;

#[derive(Clone, Copy, PartialEq)]
enum Body {
    AbortingInit,
    Original,
    Upgraded,
}

/// `foo` is a public entry. Original: returns. Upgraded (compatible, same
/// signature): aborts with `UPGRADED_ABORT`, so a call observes the upgrade.
fn module_bytes(sender: AccountAddress, body: Body) -> Vec<u8> {
    let mut module = basic_test_module();
    module.address_identifiers[0] = sender;
    module.identifiers[0] = Identifier::new(MODULE).unwrap();
    module.function_defs[0].visibility = Visibility::Public;
    module.function_defs[0].is_entry = true;
    if body == Body::Upgraded {
        module.function_defs[0].code.as_mut().unwrap().code =
            vec![Bytecode::LdU64(UPGRADED_ABORT), Bytecode::Abort];
    }
    if body == Body::AbortingInit {
        let name = IdentifierIndex(module.identifiers.len() as u16);
        module
            .identifiers
            .push(Identifier::new("init_module").unwrap());
        let params = SignatureIndex(module.signatures.len() as u16);
        module
            .signatures
            .push(Signature(vec![SignatureToken::Reference(Box::new(
                SignatureToken::Signer,
            ))]));
        let handle = FunctionHandleIndex(module.function_handles.len() as u16);
        module.function_handles.push(FunctionHandle {
            module: ModuleHandleIndex(0),
            name,
            parameters: params,
            return_: SignatureIndex(0),
            type_parameters: vec![],
            access_specifiers: None,
            attributes: vec![],
        });
        module.function_defs.push(FunctionDefinition {
            function: handle,
            visibility: Visibility::Private,
            is_entry: false,
            acquires_global_resources: vec![],
            code: Some(CodeUnit {
                locals: SignatureIndex(0),
                code: vec![Bytecode::LdU64(INIT_ABORT), Bytecode::Abort],
            }),
        });
    }
    let mut bytes = vec![];
    module.serialize(&mut bytes).unwrap();
    bytes
}

fn publish_payload(bytes: Vec<u8>) -> Result<aptos_types::transaction::TransactionPayload> {
    let metadata = PackageMetadata {
        name: MODULE.to_owned(),
        upgrade_policy: UpgradePolicy::compat(),
        upgrade_number: 0,
        source_digest: String::new(),
        manifest: vec![],
        modules: vec![ModuleMetadata {
            name: MODULE.to_owned(),
            source: vec![],
            source_map: vec![],
            extension: None,
        }],
        deps: vec![],
        extension: None,
    };
    entry(
        "0x1::code",
        "publish_package_txn",
        vec![
            bcs::to_bytes(&bcs::to_bytes(&metadata)?)?,
            bcs::to_bytes(&vec![bytes])?,
        ],
    )
}

fn hex(h: &[u8]) -> String {
    h.iter().map(|b| format!("{b:02x}")).collect()
}
fn digest<T: serde::Serialize>(v: &T) -> Result<String> {
    Ok(hex(HashValue::sha3_256_of(&bcs::to_bytes(v)?).as_ref()))
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum Expect {
    Abort(u64),
    Success,
}

fn module_writes(output: &TransactionOutput, key: &StateKey) -> Result<(usize, usize)> {
    use aptos_types::state_store::state_key::inner::StateKeyInner;
    let mut puts = 0;
    let mut deletes = 0;
    for (k, op) in output.write_set().write_op_iter() {
        if matches!(k.inner(), StateKeyInner::AccessPath(path) if path.try_get_module_id().is_some())
        {
            ensure!(k == key, "unexpected module written by the cold reference");
            if op.bytes().is_some() {
                puts += 1;
            } else {
                deletes += 1;
            }
        }
    }
    Ok((puts, deletes))
}

fn sha(bytes: &[u8]) -> String {
    hex(HashValue::sha3_256_of(bytes).as_ref())
}

/// Verifier and deserializer identity from the pinned profile, next to the verifier
/// configuration rebuilt natively from the parent's on-chain Features and gas schedule.
fn verifier_report(chain: &Chain) -> Result<serde_json::Value> {
    use aptos_types::on_chain_config::{Features, GasScheduleV2, OnChainConfig};
    use aptos_vm_environment::prod_configs::aptos_prod_verifier_config;
    let spec = &chain.profile.data().spec;
    let profile_config = spec.v3_verifier_config()?;
    let features = Features::fetch_config(&chain.parent).context("Features absent")?;
    let gas = GasScheduleV2::fetch_config(&chain.parent).context("GasScheduleV2 absent")?;
    let mut native = aptos_prod_verifier_config(gas.feature_version, &features);
    native.max_function_definitions = profile_config.max_function_definitions;
    let profile_digest = sha(&bcs::to_bytes(&profile_config)?);
    let native_digest = sha(&bcs::to_bytes(&native)?);
    let deserializer =
        aptos_vm_environment::prod_configs::aptos_prod_deserializer_config(&features);
    Ok(json!({
        "verifier_implementation_hash": hex(&value(&spec.verifier_implementation_hash, "verifier hash")?),
        "deserializer_implementation_hash": hex(&value(&spec.deserializer_implementation_hash, "deserializer hash")?),
        "profile_verifier_config_sha3_256": profile_digest,
        "native_prod_verifier_config_sha3_256": native_digest,
        "native_prod_deserializer_config_sha3_256": sha(&bcs::to_bytes(&deserializer)?),
        "configs_match": profile_digest == native_digest,
        "features_sha3_256": digest(&features)?,
        "gas_feature_version": gas.feature_version,
    }))
}

fn main() -> Result<()> {
    let args: Vec<String> = env::args().skip(1).collect();
    ensure!(
        args.len() == 3,
        "usage: <parent.bcs> <profile.bcs> <new-out-dir>"
    );
    let (parent_path, profile_path, out) = (&args[0], &args[1], PathBuf::from(&args[2]));
    ensure!(!out.exists(), "output directory must not exist");

    env::set_var("RANVIER_V3_PARENT", parent_path);
    env::set_var("RANVIER_V3_PROFILE", profile_path);
    let genesis_bytes = fs::read(parent_path)?;
    let mut chain = Chain::bind(load_parent()?, load_profile()?)?;
    let price = value(
        &chain.profile.data().spec.minimum_user_gas_unit_price,
        "minimum gas price",
    )?;
    let gas = Gas {
        price,
        max: MAX_GAS,
    };

    let signer = Actor::from_seed(SIGNER_SEED);
    chain.deposit(&[signer.address], FUND)?;
    ensure!(
        fa_balance(&chain.parent, signer.address)? == FUND,
        "fund failed"
    );
    // Funding alone creates only the fungible store. A signed transfer at sequence 0
    // initializes the account resource; the publication steps start at sequence 1.
    ensure!(
        sequence_number(&chain.parent, signer.address).is_err(),
        "deposit unexpectedly created the account resource"
    );
    let sink = Actor::from_seed(SIGNER_SEED + 1).address;
    let setup = sign(
        &signer,
        0,
        entry(
            "0x1::aptos_account",
            "transfer",
            vec![bcs::to_bytes(&sink)?, bcs::to_bytes(&1000u64)?],
        )?,
        &gas,
        None,
    )?;
    let setup_exec = chain.step(&users(&[&setup])?).context("setup transfer")?;
    ensure!(
        setup_exec.outputs.len() == 1
            && setup_exec.outputs[0].status() == &TransactionStatus::Keep(ExecutionStatus::Success),
        "setup transfer failed"
    );
    ensure!(
        sequence_number(&chain.parent, signer.address)? == 1,
        "account not initialized"
    );

    // Canonical post-fund parent and its independent pin.
    let parent_bytes = bcs::to_bytes(&chain.parent)?;
    let reparsed: Parent = bcs::from_bytes(&parent_bytes)?;
    ensure!(
        reparsed.tag == *b"RVAPAR01" && bcs::to_bytes(&reparsed)? == parent_bytes,
        "noncanonical post-fund parent"
    );
    let pre_root: [u8; 32] = *state_commitment(&chain.parent.values)?.as_ref();
    let pre_version = chain.parent.version;
    let pin = bcs::to_bytes(&(pre_root, pre_version))?;

    let module_key = StateKey::module(&signer.address, Identifier::new(MODULE)?.as_ident_str());
    let call = || {
        entry_by_id(
            ModuleId::new(signer.address, Identifier::new(MODULE).unwrap()),
            "foo",
        )
    };
    // (name, sequence, payload, expected status, expected module (puts, deletes))
    let plan = [
        (
            "failing_init_module_publish",
            publish_payload(module_bytes(signer.address, Body::AbortingInit))?,
            Expect::Abort(INIT_ABORT),
            (0, 0),
        ),
        (
            "same_id_publish",
            publish_payload(module_bytes(signer.address, Body::Original))?,
            Expect::Success,
            (1, 0),
        ),
        ("call_original", call()?, Expect::Success, (0, 0)),
        (
            "compatible_upgrade",
            publish_payload(module_bytes(signer.address, Body::Upgraded))?,
            Expect::Success,
            (1, 0),
        ),
        (
            "call_upgraded",
            call()?,
            Expect::Abort(UPGRADED_ABORT),
            (0, 0),
        ),
        (
            "call_after_grant_consumed",
            call()?,
            Expect::Abort(UPGRADED_ABORT),
            (0, 0),
        ),
    ];

    let mut signed: Vec<SignedTransaction> = vec![];
    let mut steps = vec![];
    for (seq, (name, payload, expect, writes)) in plan.into_iter().enumerate() {
        let tx = sign(&signer, seq as u64 + 1, payload, &gas, None)?;
        let (pre_r, pre_v) = (
            *state_commitment(&chain.parent.values)?.as_ref(),
            chain.parent.version,
        );
        let old_module = chain
            .parent
            .values
            .get(&module_key)
            .map(|v| v.bytes().to_vec());
        let exec = chain.step(&users(&[&tx])?).with_context(|| name)?;
        ensure!(exec.outputs.len() == 1, "{name}: expected one output");
        let output = &exec.outputs[0];
        match (expect, output.status()) {
            (Expect::Success, TransactionStatus::Keep(ExecutionStatus::Success)) => {}
            (
                Expect::Abort(code),
                TransactionStatus::Keep(ExecutionStatus::MoveAbort {
                    location: AbortLocation::Module(m),
                    code: c,
                    ..
                }),
            ) if *c == code && m.name().as_str() == MODULE && *m.address() == signer.address => {}
            (_, status) => anyhow::bail!("{name}: unexpected status {status:?}"),
        }
        ensure!(
            output.gas_used() > 0 && output.gas_used() <= MAX_GAS,
            "{name}: gas"
        );
        let got = module_writes(output, &module_key)?;
        let module_write = output
            .write_set()
            .write_op_iter()
            .find(|(k, _)| *k == &module_key)
            .map(|(_, op)| op);
        let module_kind = match module_write {
            None => "none",
            Some(op) if op.is_deletion() => "delete",
            Some(op) if op.is_creation() => "create",
            Some(_) => "modify",
        };
        let expected_kind = match (name, got.0) {
            ("same_id_publish", _) => "create",
            ("compatible_upgrade", _) => "modify",
            _ => "none",
        };
        ensure!(
            module_kind == expected_kind,
            "{name}: module write kind {module_kind}"
        );
        let new_module = module_write.and_then(|op| op.bytes().map(|b| b.to_vec()));
        ensure!(
            old_module.is_some() == (seq >= 2),
            "{name}: unexpected pre-state module presence"
        );
        let post_module = chain
            .parent
            .values
            .get(&module_key)
            .map(|v| v.bytes().to_vec());
        ensure!(
            new_module.is_none() || new_module == post_module,
            "{name}: committed module differs from written bytes"
        );
        ensure!(
            new_module.is_some() || old_module == post_module,
            "{name}: module changed without a write"
        );
        ensure!(got == writes, "{name}: module writes {got:?} != {writes:?}");
        ensure!(
            sequence_number(&chain.parent, signer.address)? == seq as u64 + 2,
            "{name}: sequence did not advance"
        );
        let post_root: [u8; 32] = *state_commitment(&chain.parent.values)?.as_ref();
        ensure!(
            post_root == exec.transition.post_root
                && chain.parent.version == exec.transition.post_version
        );
        steps.push(json!({
            "step": name,
            "sequence": seq + 1,
            "txn_digest": digest(&tx)?,
            "output_digest": digest(output)?,
            "status": format!("{:?}", output.status()),
            "gas_used": output.gas_used(),
            "total_write_ops": output.write_set().write_op_iter().count(),
            "module_id": format!("{}::{MODULE}", signer.address.to_hex_literal()),
            "module_write_kind": module_kind,
            "module_old_sha3_256": old_module.as_ref().map(|b| sha(b)),
            "module_written_sha3_256": new_module.as_ref().map(|b| sha(b)),
            "module_written_len": new_module.as_ref().map(|b| b.len()),
            "module_changes": match module_kind {
                "none" => vec![],
                kind => vec![json!({
                    "address": signer.address.to_hex_literal(),
                    "name": MODULE,
                    "change": if kind == "create" { "Create" } else { "Upgrade" },
                    "old_digest": old_module.as_ref().map(|b| sha(b)),
                    "new_digest": new_module.as_ref().map(|b| sha(b)),
                    "len": new_module.as_ref().map(|b| b.len()),
                })],
            },
            "module_puts": got.0,
            "module_deletes": got.1,
            "pre_root": hex(&pre_r),
            "pre_version": pre_v,
            "post_root": hex(&post_root),
            "post_version": chain.parent.version,
        }));
        signed.push(tx);
    }
    // Final module bytes are the upgraded module.
    let final_module = chain
        .parent
        .values
        .get(&module_key)
        .context("module missing after upgrade")?;
    ensure!(final_module.bytes().as_ref() == &module_bytes(signer.address, Body::Upgraded)[..]);

    let signed_bytes: Vec<Vec<u8>> = signed.iter().map(bcs::to_bytes).collect::<Result<_, _>>()?;
    let input = bcs::to_bytes(&(parent_bytes.clone(), signed_bytes))?;
    let verifier = verifier_report(&chain)?;
    let oracle = json!({
        "expected_verifier_digest": verifier["profile_verifier_config_sha3_256"],
        "expected_deserializer_digest": verifier["native_prod_deserializer_config_sha3_256"],
        "verifier": verifier,
        "digest": "sha3_256 over canonical BCS, lower hex",
        "genesis_parent_sha3_256": hex(HashValue::sha3_256_of(&genesis_bytes).as_ref()),
        "profile_sha3_256": hex(HashValue::sha3_256_of(&fs::read(profile_path)?).as_ref()),
        "signer_seed": SIGNER_SEED,
        "signer_address": signer.address.to_hex_literal(),
        "chain_id": CHAIN_ID,
        "gas_unit_price": price,
        "max_gas_amount": MAX_GAS,
        "post_fund_parent_sha3_256": hex(HashValue::sha3_256_of(&parent_bytes).as_ref()),
        "pre_root": hex(&pre_root),
        "pre_version": pre_version,
        "final_module_sha3_256": hex(HashValue::sha3_256_of(final_module.bytes()).as_ref()),
        "post_root": hex(state_commitment(&chain.parent.values)?.as_ref()),
        "post_version": chain.parent.version,
        "steps": steps,
    });

    // Exclusive creation: never overwrite an earlier fixture.
    fs::create_dir(&out).with_context(|| format!("create {}", out.display()))?;
    for (name, bytes) in [
        ("input.bcs", input),
        ("pin.bcs", pin),
        (
            "oracle.json",
            (serde_json::to_string_pretty(&oracle)? + "\n").into_bytes(),
        ),
    ] {
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(out.join(name))?;
        file.write_all(&bytes)?;
    }
    println!("{}", serde_json::to_string_pretty(&oracle)?);
    Ok(())
}

fn entry_by_id(
    id: ModuleId,
    function: &str,
) -> Result<aptos_types::transaction::TransactionPayload> {
    Ok(aptos_types::transaction::TransactionPayload::EntryFunction(
        aptos_types::transaction::EntryFunction::new(
            id,
            Identifier::new(function)?,
            vec![],
            vec![],
        ),
    ))
}
