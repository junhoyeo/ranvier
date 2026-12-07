//! Local synthetic fixture generator. No output is an admitted anchor or L1 evidence.
use anyhow::{ensure, Context, Result};
use aptos_crypto::{hash::CryptoHash, HashValue};
use aptos_scratchpad::{FrozenSparseMerkleTree, SparseMerkleTree};
use aptos_transaction_simulation::Account;
use aptos_types::{
    account_address::create_derived_object_address,
    account_config::{
        AccountResource, FungibleStoreResource, ObjectCoreResource, ObjectGroupResource,
    },
    chain_id::ChainId,
    on_chain_config::{CurrentTimeMicroseconds, OnChainConfig},
    state_store::{
        state_key::{inner::StateKeyInner, StateKey},
        state_slot::StateSlot,
        state_storage_usage::StateStorageUsage,
        StateViewResult, TStateView,
    },
    transaction::{
        EntryFunction, ExecutionStatus, SignedTransaction, TransactionOutput, TransactionStatus,
    },
};
use move_core_types::{
    account_address::AccountAddress,
    identifier::Identifier,
    language_storage::{ModuleId, TypeTag},
    move_resource::MoveStructType,
};
use ranvier_aptos_executor::{
    apply_outputs, state_commitment,
    storage_principal::{live_storage_principal, storage_principal},
    strict_fee_statement,
    tao_system_dispatch::{self, Deposit},
    wire::encode_parent,
    AptosExecutor, ExecutionSettings, StateSnapshot,
};
use ranvier_core::Mode;
use serde::{Deserialize, Serialize};
use std::{env, fs, path::PathBuf};

const GENESIS_BYTES_SHA3: &str = "15e5b2719e5d0f0e10baff0e864b189af0f7d59138ed2dab53a71bb23bb1801c";
const GENESIS_ROOT: &str = "e3e63359eb0bafe2171f1dd77408d83915c538daaca1370f2b99f6d579af6dae";
const FIXTURE_SOURCE_SHA3: &str =
    "f277259465ddc45d944acd8b8c4982b5531de11c84ab4882ced1ef4aad703790";
const FIXTURE_MODULE_SHA3: &str =
    "f4ba4337d0db0949c0e44867ebc3d93edc3bc8fff6a0ab1e06a56dd2d0f5ee50";
const FIXTURE_METADATA_SHA3: &str =
    "0290fe888e1f7f1447aaf78d5197b5625f7ee1ae466cdc014eaafddf083152bd";
const FIXTURE_PUBLISHER: &str =
    "0xad8a90ea7bbda704b0c9e2c8a69d727f9e711d93b9a98968d91cc433f5984042";
const FEE_MODULE_SHA3: &str = "b8afc7e4667acecebc530b89c7e87ea4555b5c1064c9e1386208cd620ee447f3";
const VALIDATION_MODULE_SHA3: &str =
    "3f63ddbd4cb805c6930ce1b028b92edc62725c841448ee777f5d9f50912d5fac";
// Public deterministic test keys and a synthetic instance; never use with real funds.
const TEST_KEY_SEED: [u8; 32] = [71; 32];
// Owner-approved synthetic, nonredeemable diagnostic parameters.
const MINT_PER_ACTOR: u64 = 1_000_000_000;
const GAS_PRICE: u64 = 100;
const MAX_GAS: u64 = 500_000;
const OOG_MAX_GAS: u64 = 100_000;
const EXPIRY_SECONDS: u64 = 4_000_000_000;
const INSTANCE: [u8; 32] = [
    0x88, 0x8a, 0xae, 0x77, 0x82, 0xd1, 0xd3, 0x62, 0x49, 0x50, 0x64, 0xd9, 0xe3, 0x47, 0xb6, 0x7e,
    0xc1, 0x0d, 0x21, 0xcf, 0xfe, 0x8b, 0x5d, 0xef, 0xa8, 0x96, 0x28, 0x6a, 0xb8, 0x5b, 0x9b, 0xdb,
];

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
#[derive(Deserialize)]
struct StorageEscrow {
    reserved: u64,
    earned: u64,
    holder: AccountAddress,
    transfer_ref: AccountAddress,
}

fn diagnostic_min_price(state: &Parent) -> Result<u64> {
    use aptos_types::on_chain_config::{FeatureFlag, Features, GasScheduleV2};
    use aptos_vm_types::storage::space_pricing::DiskSpacePricing;
    let features = Features::fetch_config(state).context("missing features")?;
    for flag in [
        FeatureFlag::STORAGE_DELETION_REFUND,
        FeatureFlag::REFUNDABLE_BYTES,
        FeatureFlag::OPERATIONS_DEFAULT_TO_FA_APT_STORE,
        FeatureFlag::DEFAULT_ACCOUNT_RESOURCE,
    ] {
        ensure!(
            features.is_enabled(flag),
            "required diagnostic feature disabled: {flag:?}"
        );
    }
    for flag in [
        FeatureFlag::AGGREGATOR_V2_DELAYED_FIELDS,
        FeatureFlag::CONCURRENT_FUNGIBLE_ASSETS,
        FeatureFlag::CONCURRENT_FUNGIBLE_BALANCE,
        FeatureFlag::DEFAULT_TO_CONCURRENT_FUNGIBLE_BALANCE,
    ] {
        ensure!(
            !features.is_enabled(flag),
            "unsupported diagnostic feature enabled: {flag:?}"
        );
    }
    let schedule = GasScheduleV2::fetch_config(state).context("missing gas schedule")?;
    ensure!(
        matches!(
            DiskSpacePricing::new(schedule.feature_version, &features),
            DiskSpacePricing::V2
        ),
        "diagnostic storage pricing is not V2"
    );
    let minimum = *schedule
        .into_btree_map()
        .get("txn.min_price_per_gas_unit")
        .context("missing minimum gas price")?;
    ensure!(minimum == 100, "unexpected diagnostic minimum gas price");
    Ok(minimum)
}

fn escrow(state: &Parent) -> Result<(u64, u64)> {
    let key = StateKey::resource(
        &AccountAddress::ONE,
        &"0x1::transaction_fee::StorageEscrow".parse()?,
    )?;
    let value: StorageEscrow =
        bcs::from_bytes(state.values.get(&key).context("escrow missing")?.bytes())?;
    let expected: AccountAddress =
        "0xc81398fedc7dfec9b3f95d08e1a2dbbb75e63c72c14d3e490ae9944b00e8ee6d".parse()?;
    ensure!(
        value.holder == expected && value.transfer_ref == AccountAddress::TEN,
        "wrong secondary holder or transfer-ref metadata"
    );
    Ok((value.reserved, value.earned))
}

fn holder_balance(state: &Parent, holder: AccountAddress) -> Result<u64> {
    let expected: AccountAddress =
        "0xc81398fedc7dfec9b3f95d08e1a2dbbb75e63c72c14d3e490ae9944b00e8ee6d".parse()?;
    ensure!(holder == expected, "wrong secondary holder");
    let key = StateKey::resource_group(&holder, &ObjectGroupResource::struct_tag());
    let group: ObjectGroupResource = bcs::from_bytes(
        state
            .values
            .get(&key)
            .context("secondary object group missing")?
            .bytes(),
    )?;
    let core: ObjectCoreResource = bcs::from_bytes(
        group
            .group
            .get(&ObjectCoreResource::struct_tag())
            .context("holder object core missing")?,
    )?;
    let store: FungibleStoreResource = bcs::from_bytes(
        group
            .group
            .get(&FungibleStoreResource::struct_tag())
            .context("holder store missing")?,
    )?;
    let concurrent = "0x1::fungible_asset::ConcurrentFungibleBalance".parse()?;
    let untransferable = "0x1::object::Untransferable".parse()?;
    ensure!(
        core.owner == AccountAddress::ONE
            && !core.allow_ungated_transfer
            && group.group.contains_key(&untransferable)
            && !group.group.contains_key(&concurrent)
            && store.metadata == AccountAddress::TEN
            && store.frozen,
        "secondary holder authority, metadata or frozen state mismatch"
    );
    Ok(store.balance)
}

fn root(state: &Parent) -> Result<String> {
    Ok(format!("{:x}", state_commitment(&state.values)?))
}
fn apply_checked(
    state: &mut Parent,
    tree: &mut FrozenSparseMerkleTree,
    output: &TransactionOutput,
) -> Result<()> {
    let writes = output
        .write_set()
        .write_op_iter()
        .map(|(key, op)| {
            (
                key.hash(),
                op.as_state_value_opt().map(|value| value.hash()),
            )
        })
        .collect::<Vec<_>>();
    *tree = tree.batch_update(writes.iter(), &())?;
    apply_outputs(&mut state.values, std::slice::from_ref(output));
    ensure!(
        tree.root_hash() == state_commitment(&state.values)?,
        "committed root mismatch"
    );
    state.version = state.version.checked_add(1).context("version overflow")?;
    Ok(())
}
fn view(
    state: &Parent,
    module: &str,
    function: &str,
    types: Vec<TypeTag>,
    args: Vec<Vec<u8>>,
) -> Result<Vec<Vec<u8>>> {
    aptos_vm::AptosVM::execute_view_function(
        state,
        ModuleId::new(AccountAddress::ONE, Identifier::new(module)?),
        Identifier::new(function)?,
        types,
        args,
        2_000_000,
    )
    .values
    .map_err(|e| anyhow::anyhow!("{module}::{function}: {e:?}"))
}
fn balance(state: &Parent, owner: AccountAddress) -> Result<u64> {
    let values = view(
        state,
        "primary_fungible_store",
        "balance",
        vec!["0x1::fungible_asset::Metadata".parse()?],
        vec![bcs::to_bytes(&owner)?, bcs::to_bytes(&AccountAddress::TEN)?],
    )?;
    Ok(bcs::from_bytes(values.first().context("balance missing")?)?)
}
fn supply(state: &Parent) -> Result<u128> {
    let values = view(
        state,
        "coin",
        "supply",
        vec!["0x1::tao_coin::TaoCoin".parse()?],
        vec![],
    )?;
    bcs::from_bytes::<Option<u128>>(values.first().context("supply missing")?)?
        .context("untracked supply")
}
fn account_sequence(state: &Parent, who: &Account) -> Result<u64> {
    let key = StateKey::resource_typed::<AccountResource>(who.address())?;
    match state.values.get(&key) {
        Some(value) => Ok(bcs::from_bytes::<AccountResource>(value.bytes())?.sequence_number()),
        None => {
            ensure!(
                who.auth_key() == who.address().to_vec(),
                "absent account does not match authentication key"
            );
            Ok(0)
        }
    }
}
fn check_module(state: &Parent, name: &str, expected: &str) -> Result<()> {
    let module = ModuleId::new(AccountAddress::ONE, Identifier::new(name)?);
    let value = state
        .values
        .get(&StateKey::module_id(&module))
        .context("missing framework module")?;
    ensure!(
        format!("{:x}", HashValue::sha3_256_of(value.bytes())) == expected,
        "framework module mismatch"
    );
    Ok(())
}
// The generic AptosExecutor does not select the reviewed v3 VM path.
fn require_v3_diagnostic_vm() -> Result<()> {
    anyhow::bail!("v3 diagnostic preview/commit integration is not wired")
}

fn main() -> Result<()> {
    require_v3_diagnostic_vm()?;
    let args = env::args().skip(1).collect::<Vec<_>>();
    ensure!(
        args.len() == 3,
        "usage: v3_refund_fixture GENESIS.bcs MATERIALIZED_FRAMEWORK NEW_OUTPUT"
    );
    let framework = PathBuf::from(&args[1]);
    for (name, expected) in [
        (
            "transaction_fee.move",
            "787c67227677067f7e42510533db3904db05446245aba39bb3b713e68a1e6b58",
        ),
        (
            "transaction_validation.move",
            "2968a92350abef05b78f31b88e844cb1fc2bedfd9036b61b9690d343c3c16311",
        ),
    ] {
        let source = fs::read(framework.join("aptos-framework/sources").join(name))?;
        ensure!(
            format!("{:x}", HashValue::sha3_256_of(&source)) == expected,
            "framework source mismatch: {name}"
        );
    }
    let output_dir = PathBuf::from(&args[2]);
    let mint = MINT_PER_ACTOR;
    let price = GAS_PRICE;
    let max_gas = MAX_GAS;
    let oog_gas = OOG_MAX_GAS;
    let expiry = EXPIRY_SECONDS;
    ensure!(
        u128::from(mint) >= u128::from(price) * u128::from(max_gas.max(oog_gas)),
        "actor funding does not cover gross maximum"
    );
    let bytes = fs::read(&args[0])?;
    ensure!(
        format!("{:x}", HashValue::sha3_256_of(&bytes)) == GENESIS_BYTES_SHA3,
        "unexpected diagnostic genesis bytes"
    );
    let mut state: Parent = bcs::from_bytes(&bytes)?;
    ensure!(
        state.tag == *b"RVAPAR01" && state.version == 0 && bcs::to_bytes(&state)? == bytes,
        "noncanonical diagnostic genesis"
    );
    ensure!(
        root(&state)? == GENESIS_ROOT && ChainId::fetch_config(&state).map(|c| c.id()) == Some(184),
        "wrong diagnostic root or chain"
    );
    let minimum = diagnostic_min_price(&state)?;
    ensure!(price >= minimum, "gas price below diagnostic minimum");
    check_module(&state, "transaction_fee", FEE_MODULE_SHA3)?;
    check_module(&state, "transaction_validation", VALIDATION_MODULE_SHA3)?;
    let timestamp = CurrentTimeMicroseconds::fetch_config(&state).context("missing timestamp")?;
    ensure!(
        expiry > timestamp.microseconds / 1_000_000,
        "expiry is not in the future"
    );
    let holding: AccountAddress =
        "0xc81398fedc7dfec9b3f95d08e1a2dbbb75e63c72c14d3e490ae9944b00e8ee6d".parse()?;
    let primary = create_derived_object_address(holding, AccountAddress::TEN);
    let expected_primary: AccountAddress =
        "0x1df853292f5aa893ea455455b411651cd57243ca21a6efa94dd3e2f25f7c1835".parse()?;
    ensure!(
        primary == expected_primary
            && !state.values.contains_key(&StateKey::resource_group(
                &primary,
                &ObjectGroupResource::struct_tag()
            )),
        "secondary holder's distinct primary must be absent at genesis"
    );
    ensure!(
        escrow(&state)? == (0, 0)
            && live_storage_principal(&state.values) == 0
            && holder_balance(&state, holding)? == 0
            && supply(&state)? == 0,
        "genesis is not zero backed"
    );
    let mut keys = aptos_keygen::KeyGen::from_seed(TEST_KEY_SEED);
    let publisher = Account::new_from_seed(&mut keys);
    ensure!(
        publisher.address().to_hex_literal() == FIXTURE_PUBLISHER,
        "publisher derivation mismatch"
    );
    let creator = Account::new_from_seed(&mut keys);
    let create_sponsor = Account::new_from_seed(&mut keys);
    let delete_sponsor = Account::new_from_seed(&mut keys);
    let actors = [&publisher, &creator, &create_sponsor, &delete_sponsor];
    let expected_actors = [
        "0xad8a90ea7bbda704b0c9e2c8a69d727f9e711d93b9a98968d91cc433f5984042",
        "0xbc32ee337dfdad33665506717850c880865de9d97261bfbe0aea08c2b75c2718",
        "0xdb7884e2a0062826ce0fa2c3ecfdbaaa040498cd29b1e1477cd0df08d80dc685",
        "0x30e143b606fc6845a1f518c2f8b06d20fe58ed63aa547968fe2771aca683ef60",
    ];
    for (actor, expected) in actors.iter().zip(expected_actors) {
        ensure!(
            actor.address().to_hex_literal() == expected,
            "diagnostic actor derivation mismatch"
        );
    }
    let reserved: AccountAddress = "0xa11ce".parse()?;
    let mut addresses = std::collections::BTreeSet::new();
    for actor in actors {
        let address = *actor.address();
        ensure!(
            actor.auth_key() == address.to_vec(),
            "test key does not derive actor address"
        );
        ensure!(
            addresses.insert(address) && !address.is_special() && address != reserved,
            "invalid test actor"
        );
        let store = create_derived_object_address(address, AccountAddress::TEN);
        ensure!(
            !state
                .values
                .contains_key(&StateKey::resource_typed::<AccountResource>(&address)?)
                && !state.values.contains_key(&StateKey::resource_group(
                    &store,
                    &ObjectGroupResource::struct_tag()
                )),
            "actor already exists"
        );
        for key in state.values.keys() {
            if let StateKeyInner::AccessPath(path) = key.inner() {
                ensure!(
                    path.address != address && path.address != store,
                    "actor or store has existing state"
                );
            }
        }
    }
    fs::create_dir(&output_dir)?;
    fs::write(output_dir.join("genesis.bcs"), &bytes)?;
    let empty = SparseMerkleTree::new_empty();
    let leaves = state
        .values
        .iter()
        .map(|(key, value)| (key.hash(), Some(value.hash())))
        .collect::<Vec<_>>();
    let mut tree = empty.freeze(&empty).batch_update(leaves.iter(), &())?;
    ensure!(
        tree.root_hash() == state_commitment(&state.values)?,
        "initial scratchpad root mismatch"
    );
    let mut steps = Vec::new();
    for (index, actor) in actors.into_iter().enumerate() {
        let before = root(&state)?;
        let record = Deposit {
            instance: INSTANCE,
            receiver: *actor.address(),
            refund: *actor.address(),
            index: index as u64,
            rao: mint,
        };
        let out = tao_system_dispatch::dispatch(&state, &record)?;
        ensure!(
            out.status() == &TransactionStatus::Keep(ExecutionStatus::Success),
            "synthetic issuance failed"
        );
        let principal = storage_principal(&state.values, &out);
        ensure!(
            principal.slot.added_rao == 0
                && principal.slot.removed_rao == 0
                && principal.bytes.added_rao == 0
                && principal.bytes.removed_rao == 0,
            "system issuance changed storage principal"
        );
        fs::write(
            output_dir.join(format!("issuance-{index}.output.bcs")),
            bcs::to_bytes(&out)?,
        )?;
        apply_checked(&mut state, &mut tree, &out)?;
        ensure!(
            escrow(&state)? == (0, 0)
                && live_storage_principal(&state.values) == 0
                && holder_balance(&state, holding)? == 0
                && balance(&state, *actor.address())? == mint
                && supply(&state)? == (index as u128 + 1) * u128::from(mint),
            "issuance changed escrow, funding or supply unexpectedly"
        );
        fs::write(
            output_dir.join(format!("issuance-{index}.parent.bcs")),
            encode_parent(state.version, state.values.clone())?,
        )?;
        if index == 1 || index == 3 {
            fs::write(
                output_dir.join(format!("issuance-batch-{}.parent.bcs", index / 2)),
                encode_parent(state.version, state.values.clone())?,
            )?;
        }
        steps.push(serde_json::json!({"kind":"synthetic_issuance","batch":index / 2,"index":index,"receiver":actor.address().to_hex_literal(),"refund":actor.address().to_hex_literal(),"rao":mint,"before_root":before,"after_root":root(&state)?}));
    }
    // The package is adjacent to the caller's isolated materialized framework,
    // ensuring stable relative dependency metadata. Never use a shared checkout.
    let package_dir = framework.join("v3-refund-diagnostic-package");
    fs::create_dir(&package_dir)?;
    fs::create_dir(package_dir.join("sources"))?;
    fs::write(
        package_dir.join("sources/refund_slot.move"),
        include_bytes!("../../../fixtures/v3-storage-refund/sources/refund_slot.move"),
    )?;
    let manifest = format!("[package]\nname = \"V3StorageRefundDiagnostic\"\nversion = \"0.0.0\"\n\n[addresses]\nranvier = \"{}\"\n\n[dependencies]\nRanvierFramework = {{ local = \"../aptos-framework\" }}\n", publisher.address().to_hex_literal());
    fs::write(package_dir.join("Move.toml"), manifest)?;
    let built = aptos_framework::BuiltPackage::build(
        package_dir,
        aptos_framework::BuildOptions {
            skip_fetch_latest_git_deps: true,
            ..Default::default()
        },
    )?;
    let module = ModuleId::new(*publisher.address(), Identifier::new("refund_slot")?);
    let compiled = built.extract_code();
    ensure!(
        compiled.len() == 1
            && built.modules().count() == 1
            && built.modules().next().context("missing module")?.self_id() == module,
        "unexpected compiled fixture modules"
    );
    let module_hash = format!("{:x}", HashValue::sha3_256_of(&compiled[0]));
    ensure!(
        format!(
            "{:x}",
            HashValue::sha3_256_of(include_bytes!(
                "../../../fixtures/v3-storage-refund/sources/refund_slot.move"
            ))
        ) == FIXTURE_SOURCE_SHA3,
        "fixture source differs from independently compiled source"
    );
    ensure!(
        module_hash == FIXTURE_MODULE_SHA3,
        "compiled fixture differs from independently compared bytecode"
    );
    let metadata_bytes = bcs::to_bytes(&built.extract_metadata()?)?;
    ensure!(
        format!("{:x}", HashValue::sha3_256_of(&metadata_bytes)) == FIXTURE_METADATA_SHA3,
        "compiled fixture package metadata differs from compared BCS"
    );
    fs::write(output_dir.join("package-metadata.bcs"), &metadata_bytes)?;
    let publish = EntryFunction::new(
        "0x1::code".parse()?,
        Identifier::new("publish_package_txn")?,
        vec![],
        vec![bcs::to_bytes(&metadata_bytes)?, bcs::to_bytes(&compiled)?],
    );
    let chain = ChainId::new(184);
    let publisher_sequence = account_sequence(&state, &publisher)?;
    ensure!(
        publisher_sequence == 0,
        "publisher initial sequence must be zero"
    );
    let publication = publisher
        .transaction()
        .sequence_number(publisher_sequence)
        .chain_id(chain)
        .ttl(expiry)
        .gas_unit_price(price)
        .max_gas_amount(max_gas)
        .entry_function(publish)
        .fee_payer(create_sponsor.clone())
        .sign_fee_payer();
    publication.verify_signature()?;
    let vm = AptosExecutor::new(ExecutionSettings {
        concurrency_level: 1,
        ..Default::default()
    })?;
    let before = root(&state)?;
    let sponsor_before = balance(&state, *create_sponsor.address())?;
    let holder_before = holder_balance(&state, holding)?;
    let publisher_before = balance(&state, *publisher.address())?;
    let supply_before = supply(&state)?;
    let result = vm.execute(&state, vec![publication.clone()], Mode::SequentialOnly)?;
    ensure!(
        result.len() == 1
            && result[0].status() == &TransactionStatus::Keep(ExecutionStatus::Success),
        "signed publication failed: {:?}",
        result.first().map(|x| x.status())
    );
    let fee = strict_fee_statement::extract(&result[0])?;
    ensure!(fee.gas_used() > 0, "publication gas is zero");
    let principal = storage_principal(&state.values, &result[0]);
    let added = principal.slot.added_rao + principal.bytes.added_rao;
    let removed = principal.slot.removed_rao + principal.bytes.removed_rao;
    let gross = u128::from(fee.gas_used()) * u128::from(price);
    let (e0, earned0) = escrow(&state)?;
    ensure!(
        removed <= u128::from(e0)
            && added <= gross
            && removed == u128::from(fee.storage_fee_refund()),
        "publication principal mismatch"
    );
    fs::write(
        output_dir.join("publish.signed.bcs"),
        bcs::to_bytes(&publication)?,
    )?;
    fs::write(
        output_dir.join("publish.output.bcs"),
        bcs::to_bytes(&result[0])?,
    )?;
    apply_checked(&mut state, &mut tree, &result[0])?;
    let (e1, earned1) = escrow(&state)?;
    ensure!(
        u128::from(e1) == u128::from(e0) - removed + added
            && u128::from(earned1) == u128::from(earned0) + gross - added
            && u128::from(e1) == live_storage_principal(&state.values),
        "publication escrow invariant failed; patched VM required"
    );
    let holder_after = holder_balance(&state, holding)?;
    let sponsor_after = balance(&state, *create_sponsor.address())?;
    ensure!(
        gross <= u128::from(u64::MAX) && removed <= u128::from(u64::MAX),
        "fee exceeds u64"
    );
    let net = gross as i128 - removed as i128;
    ensure!(
        u128::from(holder_after) + removed == u128::from(holder_before) + gross
            && i128::from(sponsor_before) - i128::from(sponsor_after) == net
            && balance(&state, *publisher.address())? == publisher_before
            && supply(&state)? == supply_before
            && u128::from(holder_after) == u128::from(e1) + u128::from(earned1),
        "publication transfer, supply or holding mismatch"
    );
    let installed = state
        .values
        .get(&StateKey::module_id(&module))
        .context("published module missing")?;
    ensure!(
        installed.bytes().as_ref() == compiled[0].as_slice(),
        "published bytecode differs from compiled source"
    );
    steps.push(serde_json::json!({"kind":"signed_publication","before_root":before,"after_root":root(&state)?,"gross":gross.to_string(),"deposit":added.to_string(),"refund":removed.to_string()}));
    let parent = encode_parent(state.version, state.values.clone())?;
    let parent_sha = format!("{:x}", HashValue::sha3_256_of(&parent));
    let parent_root = root(&state)?;
    fs::write(output_dir.join("parent.bcs"), &parent)?;
    fs::write(output_dir.join("refund_slot.mv"), &compiled[0])?;
    let seq = account_sequence(&state, &creator)?;
    ensure!(seq == 0, "creator initial sequence must be zero");
    let make = |offset: u64,
                name: &str,
                args: Vec<Vec<u8>>,
                sponsor: &Account,
                limit: u64|
     -> Result<SignedTransaction> {
        let entry = EntryFunction::new(module.clone(), Identifier::new(name)?, vec![], args);
        let tx = creator
            .transaction()
            .sequence_number(seq.checked_add(offset).context("sequence overflow")?)
            .chain_id(chain)
            .ttl(expiry)
            .gas_unit_price(price)
            .max_gas_amount(limit)
            .entry_function(entry)
            .fee_payer(sponsor.clone())
            .sign_fee_payer();
        tx.verify_signature()?;
        Ok(tx)
    };
    let payload = bcs::to_bytes(&vec![0x5au8; 4096])?;
    for (name, tx) in [
        (
            "create.bcs",
            make(0, "create", vec![payload.clone()], &create_sponsor, max_gas)?,
        ),
        (
            "delete.bcs",
            make(1, "remove", vec![], &delete_sponsor, max_gas)?,
        ),
        (
            "recreate.bcs",
            make(2, "create", vec![payload], &create_sponsor, max_gas)?,
        ),
        (
            "abort.bcs",
            make(3, "abort_after_write", vec![], &create_sponsor, max_gas)?,
        ),
        (
            "oog.bcs",
            make(
                4,
                "exhaust_gas_after_write",
                vec![bcs::to_bytes(&u64::MAX)?],
                &create_sponsor,
                oog_gas,
            )?,
        ),
        (
            "oog_control.bcs",
            make(
                4,
                "exhaust_gas_after_write",
                vec![bcs::to_bytes(&0u64)?],
                &create_sponsor,
                oog_gas,
            )?,
        ),
    ] {
        fs::write(output_dir.join(name), bcs::to_bytes(&tx)?)?;
    }
    let report = serde_json::json!({"qualification":"local diagnostic only; not an admitted anchor, proof or funded profile", "genesis_sha3":GENESIS_BYTES_SHA3,"genesis_root":GENESIS_ROOT,"framework_fee_sha3":FEE_MODULE_SHA3,"framework_validation_sha3":VALIDATION_MODULE_SHA3,"fixture_source_sha3":format!("{:x}", HashValue::sha3_256_of(include_bytes!("../../../fixtures/v3-storage-refund/sources/refund_slot.move"))),"fixture_module":format!("{}::refund_slot", publisher.address().to_hex_literal()),"fixture_module_sha3":module_hash,"parent_sha3":parent_sha,"parent_root":parent_root,"mint_per_actor":mint,"gas_price":price,"max_gas":max_gas,"oog_max_gas":oog_gas,"expiry":expiry,"steps":steps});
    fs::write(
        output_dir.join("diagnostic-manifest.json"),
        serde_json::to_vec_pretty(&report)?,
    )?;
    println!("{}", serde_json::to_string_pretty(&report)?);
    Ok(())
}
