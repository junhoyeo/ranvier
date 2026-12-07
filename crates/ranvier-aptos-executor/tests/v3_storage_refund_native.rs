//! Fixture-driven local diagnostics, not admission or proof. The caller must pin
//! the complete parent and fixture module; this test does not authenticate them.
use anyhow::{ensure, Context, Result};
use aptos_crypto::{hash::CryptoHash, HashValue};
use aptos_scratchpad::SparseMerkleTree;
use aptos_transaction_simulation::Account;
use aptos_types::{
    account_address::create_derived_object_address,
    account_config::{
        AccountResource, FungibleStoreResource, ObjectCoreResource, ObjectGroupResource,
    },
    chain_id::ChainId,
    on_chain_config::OnChainConfig,
    state_store::{
        state_key::StateKey, state_slot::StateSlot, state_storage_usage::StateStorageUsage,
        StateViewResult, TStateView,
    },
    transaction::{
        authenticator::{AccountAuthenticator, TransactionAuthenticator},
        ExecutionStatus, SignedTransaction, TransactionPayload, TransactionStatus,
    },
};
use move_core_types::{
    account_address::AccountAddress,
    identifier::Identifier,
    language_storage::{ModuleId, StructTag, TypeTag},
    move_resource::MoveStructType,
    vm_status::AbortLocation,
};
use ranvier_aptos_executor::{
    apply_outputs, state_commitment,
    storage_principal::{live_storage_principal, storage_principal},
    strict_fee_statement,
    tao_system_dispatch::{self, Deposit},
    AptosExecutor, ExecutionSettings, StateSnapshot,
};
use ranvier_core::Mode;
use serde::{Deserialize, Serialize};
use std::{env, fs, path::Path};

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
fn fa_balance(state: &Parent, owner: AccountAddress) -> Result<u64> {
    let values = view(
        state,
        "primary_fungible_store",
        "balance",
        vec!["0x1::fungible_asset::Metadata".parse()?],
        vec![bcs::to_bytes(&owner)?, bcs::to_bytes(&AccountAddress::TEN)?],
    )?;
    Ok(bcs::from_bytes(values.first().context("missing balance")?)?)
}
fn supply(state: &Parent) -> Result<(u128, u128, u128)> {
    let read = |module, function, types, args| -> Result<u128> {
        let values = view(state, module, function, types, args)?;
        bcs::from_bytes::<Option<u128>>(values.first().context("missing supply")?)?
            .context("supply unavailable")
    };
    let tao: TypeTag = "0x1::tao_coin::TaoCoin".parse()?;
    Ok((
        read("coin", "supply", vec![tao.clone()], vec![])?,
        read("coin", "coin_supply", vec![tao], vec![])?,
        read(
            "fungible_asset",
            "supply",
            vec!["0x1::fungible_asset::Metadata".parse()?],
            vec![bcs::to_bytes(&AccountAddress::TEN)?],
        )?,
    ))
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

fn read_signed(dir: &Path, name: &str) -> Result<SignedTransaction> {
    let bytes = fs::read(dir.join(name))?;
    let tx: SignedTransaction = bcs::from_bytes(&bytes)?;
    ensure!(bcs::to_bytes(&tx)? == bytes, "noncanonical transaction");
    tx.verify_signature()?;
    Ok(tx)
}

const FIXTURE_SOURCE_SHA3: &str =
    "f277259465ddc45d944acd8b8c4982b5531de11c84ab4882ced1ef4aad703790";
const FIXTURE_MODULE_SHA3: &str =
    "f4ba4337d0db0949c0e44867ebc3d93edc3bc8fff6a0ab1e06a56dd2d0f5ee50";
const FIXTURE_METADATA_SHA3: &str =
    "0290fe888e1f7f1447aaf78d5197b5625f7ee1ae466cdc014eaafddf083152bd";
const FIXTURE_PUBLISHER: &str =
    "0xad8a90ea7bbda704b0c9e2c8a69d727f9e711d93b9a98968d91cc433f5984042";
const DIAGNOSTIC_GENESIS_SHA3: &str =
    "15e5b2719e5d0f0e10baff0e864b189af0f7d59138ed2dab53a71bb23bb1801c";
const DIAGNOSTIC_GENESIS_ROOT: &str =
    "e3e63359eb0bafe2171f1dd77408d83915c538daaca1370f2b99f6d579af6dae";
const MINT_PER_ACTOR: u64 = 1_000_000_000;
const GAS_PRICE: u64 = 100;
const MAX_GAS: u64 = 500_000;
const OOG_MAX_GAS: u64 = 100_000;
const EXPIRY_SECONDS: u64 = 4_000_000_000;
const INSTANCE: [u8; 32] = [
    0x88, 0x8a, 0xae, 0x77, 0x82, 0xd1, 0xd3, 0x62, 0x49, 0x50, 0x64, 0xd9, 0xe3, 0x47, 0xb6, 0x7e,
    0xc1, 0x0d, 0x21, 0xcf, 0xfe, 0x8b, 0x5d, 0xef, 0xa8, 0x96, 0x28, 0x6a, 0xb8, 0x5b, 0x9b, 0xdb,
];

/// Replay the two fixed synthetic issuance batches from the diagnostic genesis.
/// A caller-provided manifest is never an authority for records or state.
fn replay_fixture_setup(
    dir: &Path,
    expected_parent: &[u8],
) -> Result<(
    AccountAddress,
    AccountAddress,
    AccountAddress,
    AccountAddress,
)> {
    let bytes = fs::read(dir.join("genesis.bcs"))?;
    ensure!(
        format!("{:x}", HashValue::sha3_256_of(&bytes)) == DIAGNOSTIC_GENESIS_SHA3,
        "unexpected genesis"
    );
    let mut state: Parent = bcs::from_bytes(&bytes)?;
    ensure!(
        state.tag == *b"RVAPAR01" && state.version == 0 && bcs::to_bytes(&state)? == bytes,
        "invalid genesis"
    );
    ensure!(
        format!("{:x}", state_commitment(&state.values)?) == DIAGNOSTIC_GENESIS_ROOT,
        "genesis root mismatch"
    );
    let holding: AccountAddress =
        "0xc81398fedc7dfec9b3f95d08e1a2dbbb75e63c72c14d3e490ae9944b00e8ee6d".parse()?;
    let holder_primary = create_derived_object_address(holding, AccountAddress::TEN);
    let expected_primary: AccountAddress =
        "0x1df853292f5aa893ea455455b411651cd57243ca21a6efa94dd3e2f25f7c1835".parse()?;
    ensure!(
        holder_primary == expected_primary
            && !state.values.contains_key(&StateKey::resource_group(
                &holder_primary,
                &ObjectGroupResource::struct_tag()
            )),
        "secondary holder's distinct primary must be absent at genesis"
    );
    ensure!(
        escrow(&state)? == (0, 0)
            && live_storage_principal(&state.values) == 0
            && holder_balance(&state, holding)? == 0
            && supply(&state)? == (0, 0, 0),
        "genesis escrow or supply mismatch"
    );
    let amount = MINT_PER_ACTOR;
    let mut keys = aptos_keygen::KeyGen::from_seed([71; 32]);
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
    let empty = SparseMerkleTree::new_empty();
    let leaves = state
        .values
        .iter()
        .map(|(key, value)| (key.hash(), Some(value.hash())))
        .collect::<Vec<_>>();
    let mut tree = empty.freeze(&empty).batch_update(leaves.iter(), &())?;
    for (index, actor) in actors.into_iter().enumerate() {
        let address = *actor.address();
        let store = create_derived_object_address(address, AccountAddress::TEN);
        ensure!(
            !state
                .values
                .contains_key(&StateKey::resource_typed::<AccountResource>(&address)?)
                && !state.values.contains_key(&StateKey::resource_group(
                    &store,
                    &ObjectGroupResource::struct_tag()
                )),
            "actor not fresh"
        );
        let record = Deposit {
            instance: INSTANCE,
            receiver: address,
            refund: address,
            index: index as u64,
            rao: amount,
        };
        let output = tao_system_dispatch::dispatch(&state, &record)?;
        ensure!(
            output.status() == &TransactionStatus::Keep(ExecutionStatus::Success)
                && bcs::to_bytes(&output)?
                    == fs::read(dir.join(format!("issuance-{index}.output.bcs")))?,
            "issuance replay mismatch"
        );
        let changes = storage_principal(&state.values, &output);
        ensure!(
            changes.slot.added_rao == 0
                && changes.slot.removed_rao == 0
                && changes.bytes.added_rao == 0
                && changes.bytes.removed_rao == 0,
            "issuance changed principal"
        );
        let writes = output
            .write_set()
            .write_op_iter()
            .map(|(key, op)| (key.hash(), op.as_state_value_opt().map(|v| v.hash())))
            .collect::<Vec<_>>();
        tree = tree.batch_update(writes.iter(), &())?;
        apply_outputs(&mut state.values, &[output]);
        ensure!(
            tree.root_hash() == state_commitment(&state.values)?
                && escrow(&state)? == (0, 0)
                && live_storage_principal(&state.values) == 0
                && fa_balance(&state, address)? == amount
                && holder_balance(&state, holding)? == 0
                && supply(&state)?
                    == (
                        (index as u128 + 1) * u128::from(amount),
                        0,
                        (index as u128 + 1) * u128::from(amount)
                    ),
            "issuance root, escrow, balance or supply mismatch"
        );
        state.version = state.version.checked_add(1).context("version overflow")?;
        if index == 1 || index == 3 {
            ensure!(
                ranvier_aptos_executor::wire::encode_parent(state.version, state.values.clone())?
                    == fs::read(dir.join(format!("issuance-batch-{}.parent.bcs", index / 2)))?,
                "issuance batch successor mismatch"
            );
        }
    }
    let publish = read_signed(dir, "publish.signed.bcs")?;
    ensure!(
        publish.sender() == *publisher.address()
            && publish.authenticator_ref().fee_payer_address() == Some(*create_sponsor.address())
            && publish.chain_id().id() == 184
            && publish.sequence_number() == 0,
        "publication actor, chain or sequence mismatch"
    );
    ensure!(
        matches!(publish.authenticator_ref(), TransactionAuthenticator::FeePayer {
        sender: AccountAuthenticator::Ed25519 { .. },
        fee_payer_signer: AccountAuthenticator::Ed25519 { .. },
        secondary_signer_addresses, secondary_signers, ..
    } if secondary_signer_addresses.is_empty() && secondary_signers.is_empty()),
        "unsupported publication authenticator"
    );
    let TransactionPayload::EntryFunction(entry) = publish.payload() else {
        anyhow::bail!("expected publication entry")
    };
    ensure!(
        entry.module() == &"0x1::code".parse::<ModuleId>()?
            && entry.function().as_str() == "publish_package_txn"
            && entry.ty_args().is_empty()
            && entry.args().len() == 2,
        "unexpected publication"
    );
    let metadata_bytes: Vec<u8> = bcs::from_bytes(&entry.args()[0])?;
    let metadata: aptos_framework::natives::code::PackageMetadata =
        bcs::from_bytes(&metadata_bytes)?;
    ensure!(
        bcs::to_bytes(&metadata)? == metadata_bytes
            && format!("{:x}", HashValue::sha3_256_of(&metadata_bytes)) == FIXTURE_METADATA_SHA3
            && metadata_bytes == fs::read(dir.join("package-metadata.bcs"))?
            && metadata.name == "V3StorageRefundDiagnostic"
            && metadata.modules.len() == 1
            && metadata.modules[0].name == "refund_slot",
        "unexpected publication metadata"
    );
    let modules: Vec<Vec<u8>> = bcs::from_bytes(&entry.args()[1])?;
    ensure!(
        modules.len() == 1
            && modules[0] == fs::read(dir.join("refund_slot.mv"))?
            && format!("{:x}", HashValue::sha3_256_of(&modules[0])) == FIXTURE_MODULE_SHA3,
        "unexpected publication bytecode"
    );
    let vm = AptosExecutor::new(ExecutionSettings {
        concurrency_level: 1,
        ..Default::default()
    })?;
    let price = publish.gas_unit_price();
    ensure!(
        price == GAS_PRICE
            && price >= diagnostic_min_price(&state)?
            && publish.max_gas_amount() == MAX_GAS
            && publish.expiration_timestamp_secs() == EXPIRY_SECONDS,
        "publication gas or expiry differs from fixed diagnostic parameters"
    );
    let (reserve_before, earned_before) = escrow(&state)?;
    let holder_before = holder_balance(&state, holding)?;
    let payer_before = fa_balance(&state, *create_sponsor.address())?;
    let publisher_before = fa_balance(&state, *publisher.address())?;
    let supply_before = supply(&state)?;
    let output = vm.execute(&state, vec![publish], Mode::SequentialOnly)?;
    ensure!(
        output.len() == 1
            && output[0].status() == &TransactionStatus::Keep(ExecutionStatus::Success)
            && bcs::to_bytes(&output[0])? == fs::read(dir.join("publish.output.bcs"))?,
        "publication replay mismatch"
    );
    let fee = strict_fee_statement::extract(&output[0])?;
    ensure!(fee.gas_used() > 0, "zero publication gas");
    let delta = storage_principal(&state.values, &output[0]);
    let deposited = delta.slot.added_rao + delta.bytes.added_rao;
    let refunded = delta.slot.removed_rao + delta.bytes.removed_rao;
    let gross = u128::from(fee.gas_used()) * u128::from(price);
    ensure!(
        gross <= u128::from(u64::MAX)
            && deposited <= gross
            && refunded <= u128::from(reserve_before)
            && refunded == u128::from(fee.storage_fee_refund()),
        "invalid publication fee"
    );
    let writes = output[0]
        .write_set()
        .write_op_iter()
        .map(|(key, op)| (key.hash(), op.as_state_value_opt().map(|v| v.hash())))
        .collect::<Vec<_>>();
    tree = tree.batch_update(writes.iter(), &())?;
    apply_outputs(&mut state.values, &output);
    ensure!(
        tree.root_hash() == state_commitment(&state.values)?,
        "publication root mismatch"
    );
    state.version = state.version.checked_add(1).context("version overflow")?;
    let (reserve_after, earned_after) = escrow(&state)?;
    let holder_after = holder_balance(&state, holding)?;
    let payer_after = fa_balance(&state, *create_sponsor.address())?;
    let net = gross as i128 - refunded as i128;
    ensure!(
        u128::from(reserve_after) == u128::from(reserve_before) - refunded + deposited
            && u128::from(earned_after) == u128::from(earned_before) + gross - deposited
            && u128::from(reserve_after) == live_storage_principal(&state.values)
            && u128::from(holder_after) == u128::from(reserve_after) + u128::from(earned_after)
            && u128::from(holder_after) + refunded == u128::from(holder_before) + gross
            && i128::from(payer_before) - i128::from(payer_after) == net
            && fa_balance(&state, *publisher.address())? == publisher_before
            && supply(&state)? == supply_before,
        "publication escrow, transfer or supply mismatch"
    );
    ensure!(
        ranvier_aptos_executor::wire::encode_parent(state.version, state.values)?
            == expected_parent,
        "supplied parent is not the replayed diagnostic successor"
    );
    Ok((
        *publisher.address(),
        *creator.address(),
        *create_sponsor.address(),
        *delete_sponsor.address(),
    ))
}

// Prevent accidental execution through the generic legacy AptosExecutor.
fn require_v3_diagnostic_vm() -> Result<()> {
    anyhow::bail!("v3 diagnostic preview/commit integration is not wired")
}

#[test]
#[ignore = "requires separately pinned synthetic v3 parent, fixture module and six signed transactions"]
fn signed_sponsored_refund_rollback_and_live_principal() -> Result<()> {
    require_v3_diagnostic_vm()?;
    let dir = env::var("RANVIER_ESCROW_TEST_FIXTURE")?;
    let dir = Path::new(&dir);
    let parent_bytes = fs::read(dir.join("parent.bcs"))?;
    let (publisher, expected_creator, expected_create_sponsor, expected_delete_sponsor) =
        replay_fixture_setup(dir, &parent_bytes)?;
    ensure!(
        format!("{:x}", HashValue::sha3_256_of(&parent_bytes))
            == env::var("RANVIER_ESCROW_PARENT_SHA3")?,
        "parent byte digest mismatch"
    );
    let mut state: Parent = bcs::from_bytes(&parent_bytes)?;
    ensure!(
        state.tag == *b"RVAPAR01"
            && state.version.checked_add(6).is_some()
            && bcs::to_bytes(&state)? == parent_bytes,
        "invalid parent"
    );
    ensure!(
        format!("{:x}", state_commitment(&state.values)?)
            == env::var("RANVIER_ESCROW_PARENT_ROOT")?,
        "parent state root mismatch"
    );
    ensure!(
        ChainId::fetch_config(&state).map(|c| c.id()) == Some(184),
        "wrong diagnostic chain"
    );
    let minimum = diagnostic_min_price(&state)?;
    let module: ModuleId = env::var("RANVIER_ESCROW_FIXTURE_MODULE")?.parse()?;
    let reserved_publisher: AccountAddress = "0xa11ce".parse()?;
    ensure!(
        module.name().as_str() == "refund_slot"
            && *module.address() == publisher
            && !module.address().is_special()
            && *module.address() != reserved_publisher,
        "invalid fixture publisher"
    );
    let module_key = StateKey::module_id(&module);
    let module_bytes = state
        .values
        .get(&module_key)
        .context("fixture module missing")?
        .bytes();
    ensure!(
        format!(
            "{:x}",
            HashValue::sha3_256_of(include_bytes!(
                "../../../fixtures/v3-storage-refund/sources/refund_slot.move"
            ))
        ) == FIXTURE_SOURCE_SHA3,
        "fixture source differs from compared source"
    );
    ensure!(
        format!("{:x}", HashValue::sha3_256_of(module_bytes)) == FIXTURE_MODULE_SHA3
            && module_bytes.as_ref() == fs::read(dir.join("refund_slot.mv"))?.as_slice(),
        "installed fixture bytecode mismatch"
    );
    let txs = [
        "create.bcs",
        "delete.bcs",
        "recreate.bcs",
        "abort.bcs",
        "oog.bcs",
    ]
    .map(|name| read_signed(dir, name))
    .into_iter()
    .collect::<Result<Vec<_>>>()?;
    ensure!(
        txs[0].sequence_number() == 0,
        "creator initial sequence must be zero"
    );
    let sender = txs[0].sender();
    let create_payer = txs[0]
        .authenticator_ref()
        .fee_payer_address()
        .context("creation sponsor missing")?;
    let delete_payer = txs[1]
        .authenticator_ref()
        .fee_payer_address()
        .context("deletion sponsor missing")?;
    ensure!(
        sender == expected_creator
            && create_payer == expected_create_sponsor
            && delete_payer == expected_delete_sponsor,
        "signed actors differ from deterministic setup actors"
    );
    ensure!(
        sender != create_payer && sender != delete_payer && create_payer != delete_payer,
        "creator, creation sponsor and deletion sponsor must differ"
    );
    let oog_control = read_signed(dir, "oog_control.bcs")?;
    let oog = &txs[4];
    ensure!(
        oog_control.sender() == oog.sender()
            && oog_control.authenticator_ref().fee_payer_address()
                == oog.authenticator_ref().fee_payer_address()
            && oog_control.chain_id() == oog.chain_id()
            && oog_control.sequence_number() == oog.sequence_number()
            && oog_control.gas_unit_price() == oog.gas_unit_price()
            && oog_control.max_gas_amount() == oog.max_gas_amount()
            && oog_control.expiration_timestamp_secs() == oog.expiration_timestamp_secs()
            && bcs::to_bytes(&oog_control)?.len() == bcs::to_bytes(oog)?.len(),
        "OOG control differs in transaction metadata"
    );
    ensure!(
        matches!(oog_control.authenticator_ref(), TransactionAuthenticator::FeePayer {
        sender: AccountAuthenticator::Ed25519 { .. },
        fee_payer_signer: AccountAuthenticator::Ed25519 { .. },
        secondary_signer_addresses, secondary_signers, ..
    } if secondary_signer_addresses.is_empty() && secondary_signers.is_empty()),
        "unsupported OOG control authenticator"
    );
    let (
        TransactionPayload::EntryFunction(control_entry),
        TransactionPayload::EntryFunction(oog_entry),
    ) = (oog_control.payload(), oog.payload())
    else {
        anyhow::bail!("OOG payloads must be entry functions")
    };
    ensure!(
        control_entry.module() == &module
            && control_entry.module() == oog_entry.module()
            && control_entry.function().as_str() == "exhaust_gas_after_write"
            && control_entry.function() == oog_entry.function()
            && control_entry.ty_args() == oog_entry.ty_args()
            && control_entry.args().len() == 1
            && oog_entry.args().len() == 1
            && bcs::from_bytes::<u64>(&control_entry.args()[0])? == 0
            && bcs::from_bytes::<u64>(&oog_entry.args()[0])? == u64::MAX,
        "invalid OOG control payload"
    );
    let names = [
        "create",
        "remove",
        "create",
        "abort_after_write",
        "exhaust_gas_after_write",
    ];
    for (i, tx) in txs.iter().enumerate() {
        ensure!(tx.sender() == sender, "sender mismatch");
        let payer = tx
            .authenticator_ref()
            .fee_payer_address()
            .context("sponsor missing")?;
        ensure!(
            payer
                == if i == 1 {
                    expected_delete_sponsor
                } else {
                    expected_create_sponsor
                },
            "unexpected sponsor for fixture step"
        );
        ensure!(
            matches!(tx.authenticator_ref(), TransactionAuthenticator::FeePayer {
            sender: AccountAuthenticator::Ed25519 { .. },
            fee_payer_signer: AccountAuthenticator::Ed25519 { .. },
            secondary_signer_addresses, secondary_signers, ..
        } if secondary_signer_addresses.is_empty() && secondary_signers.is_empty()),
            "unsupported authenticator"
        );
        ensure!(
            tx.chain_id().id() == 184
                && tx.gas_unit_price() == GAS_PRICE
                && tx.gas_unit_price() >= minimum
                && tx.max_gas_amount() == if i == 4 { OOG_MAX_GAS } else { MAX_GAS }
                && tx.expiration_timestamp_secs() == EXPIRY_SECONDS,
            "invalid transaction domain, gas or expiry"
        );
        ensure!(
            tx.sequence_number()
                == txs[0]
                    .sequence_number()
                    .checked_add(i as u64)
                    .context("sequence overflow")?,
            "sequence mismatch"
        );
        let TransactionPayload::EntryFunction(entry) = tx.payload() else {
            anyhow::bail!("expected entry function")
        };
        ensure!(
            entry.module() == &module
                && entry.function().as_str() == names[i]
                && entry.ty_args().is_empty(),
            "unexpected fixture call"
        );
        let expected_args = match i {
            0 | 2 => vec![bcs::to_bytes(&vec![0x5au8; 4096])?],
            1 | 3 => vec![],
            4 => vec![bcs::to_bytes(&u64::MAX)?],
            _ => unreachable!(),
        };
        ensure!(
            entry.args() == expected_args.as_slice(),
            "unexpected fixture arguments"
        );
    }
    let slot = StateKey::resource(
        &sender,
        &StructTag {
            address: *module.address(),
            module: module.name().to_owned(),
            name: Identifier::new("Slot")?,
            type_args: vec![],
        },
    )?;
    ensure!(
        !state.values.contains_key(&slot),
        "fixture slot already exists"
    );
    let holding: AccountAddress =
        "0xc81398fedc7dfec9b3f95d08e1a2dbbb75e63c72c14d3e490ae9944b00e8ee6d".parse()?;
    let executor = AptosExecutor::new(ExecutionSettings {
        concurrency_level: 1,
        ..Default::default()
    })?;
    let total_supply = supply(&state)?;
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
    let account_key = StateKey::resource_typed::<AccountResource>(&sender)?;
    let escrow_key = StateKey::resource(
        &AccountAddress::ONE,
        &"0x1::transaction_fee::StorageEscrow".parse()?,
    )?;
    let first_sequence = txs[0].sequence_number();
    for (i, tx) in txs.into_iter().enumerate() {
        let payer = tx
            .authenticator_ref()
            .fee_payer_address()
            .context("sponsor missing")?;
        let creation_sponsor_before = fa_balance(&state, create_payer)?;
        let (old_reserved, old_earned) = escrow(&state)?;
        ensure!(
            u128::from(old_reserved) == live_storage_principal(&state.values),
            "initial untracked principal"
        );
        let h0 = holder_balance(&state, holding)?;
        let p0 = fa_balance(&state, payer)?;
        let s0 = fa_balance(&state, sender)?;
        ensure!(
            u128::from(h0) == u128::from(old_reserved) + u128::from(old_earned),
            "unbacked holding"
        );
        let old_slot = state.values.get(&slot).cloned();
        if i == 4 {
            let control =
                executor.execute(&state, vec![oog_control.clone()], Mode::SequentialOnly)?;
            ensure!(
                control.len() == 1
                    && control[0].status() == &TransactionStatus::Keep(ExecutionStatus::Success),
                "same-budget OOG control did not succeed"
            );
            let mut control_state = state.values.clone();
            apply_outputs(&mut control_state, &control);
            let before = old_slot
                .as_ref()
                .context("OOG control parent slot missing")?;
            let after = control_state
                .get(&slot)
                .context("OOG control deleted slot")?;
            let mut expected: Vec<u8> = bcs::from_bytes(before.bytes())?;
            expected.push(1);
            let actual: Vec<u8> = bcs::from_bytes(after.bytes())?;
            ensure!(
                actual == expected,
                "OOG control did not append the expected byte"
            );
        }
        let out = executor.execute(&state, vec![tx.clone()], Mode::SequentialOnly)?;
        ensure!(out.len() == 1, "unexpected output count");
        match i {
            0..=2 => ensure!(
                out[0].status() == &TransactionStatus::Keep(ExecutionStatus::Success),
                "expected success: {:?}",
                out[0].status()
            ),
            3 => ensure!(
                matches!(
                    out[0].status(),
                    TransactionStatus::Keep(ExecutionStatus::MoveAbort {
                        location: AbortLocation::Module(location), code: 17, ..
                    }) if location == &module
                ),
                "expected fixture abort: {:?}",
                out[0].status()
            ),
            4 => ensure!(
                matches!(
                    out[0].status(),
                    TransactionStatus::Keep(ExecutionStatus::OutOfGas)
                ),
                "expected OOG: {:?}",
                out[0].status()
            ),
            _ => unreachable!(),
        }
        if i >= 3 {
            let group = |owner| {
                StateKey::resource_group(
                    &create_derived_object_address(owner, AccountAddress::TEN),
                    &ObjectGroupResource::struct_tag(),
                )
            };
            let allowed = [
                account_key.clone(),
                escrow_key.clone(),
                StateKey::resource_group(&holding, &ObjectGroupResource::struct_tag()),
                group(payer),
            ];
            let principal = |value: Option<&aptos_types::state_store::state_value::StateValue>| {
                value.map(|v| (v.metadata().slot_deposit(), v.metadata().bytes_deposit()))
            };
            for (key, op) in out[0].write_set().write_op_iter() {
                ensure!(allowed.contains(key), "unexpected abort/OOG write: {key:?}");
                ensure!(
                    principal(state.values.get(key)) == principal(op.as_state_value_opt()),
                    "abort/OOG changed principal for key: {key:?}"
                );
            }
        }
        let change = storage_principal(&state.values, &out[0]);
        let deposit = change.slot.added_rao + change.bytes.added_rao;
        let refund = change.slot.removed_rao + change.bytes.removed_rao;
        if i >= 3 {
            ensure!(
                deposit == 0 && refund == 0,
                "abort/OOG principal must remain unchanged"
            );
        }
        let fee = strict_fee_statement::extract(&out[0])?;
        ensure!(fee.gas_used() > 0, "paid transaction used zero gas");
        ensure!(
            fee.gas_used() == out[0].gas_used() && u128::from(fee.storage_fee_refund()) == refund,
            "refund/fee mismatch"
        );
        let gross = u128::from(fee.gas_used()) * u128::from(tx.gas_unit_price());
        ensure!(
            gross <= u128::from(u64::MAX),
            "gross exceeds Move fee range"
        );
        ensure!(
            refund <= u128::from(old_reserved) && deposit <= gross,
            "unfunded settlement"
        );
        if i == 1 {
            let metadata = old_slot
                .as_ref()
                .context("deleted slot missing")?
                .metadata();
            let slot_deposit =
                u128::from(metadata.slot_deposit()) + u128::from(metadata.bytes_deposit());
            ensure!(
                slot_deposit > gross && refund >= slot_deposit,
                "slot must supply an excess refund"
            );
        }
        let writes = out[0]
            .write_set()
            .write_op_iter()
            .map(|(key, op)| {
                (
                    key.hash(),
                    op.as_state_value_opt().map(|value| value.hash()),
                )
            })
            .collect::<Vec<_>>();
        tree = tree.batch_update(writes.iter(), &())?;
        apply_outputs(&mut state.values, &out);
        ensure!(
            tree.root_hash() == state_commitment(&state.values)?,
            "committed root mismatch"
        );
        state.version = state.version.checked_add(1).context("version overflow")?;
        let account: AccountResource = bcs::from_bytes(
            state
                .values
                .get(&account_key)
                .context("sender account missing")?
                .bytes(),
        )?;
        ensure!(
            account.sequence_number()
                == first_sequence
                    .checked_add(i as u64 + 1)
                    .context("sequence overflow")?,
            "wrong committed sequence"
        );
        let (new_reserved, new_earned) = escrow(&state)?;
        ensure!(
            u128::from(new_reserved) == u128::from(old_reserved) - refund + deposit,
            "reserve mismatch"
        );
        ensure!(
            u128::from(new_earned) == u128::from(old_earned) + gross - deposit,
            "earned mismatch"
        );
        ensure!(
            u128::from(new_reserved) == live_storage_principal(&state.values),
            "untracked final principal"
        );
        let h1 = holder_balance(&state, holding)?;
        let p1 = fa_balance(&state, payer)?;
        ensure!(
            u128::from(h1) == u128::from(new_reserved) + u128::from(new_earned),
            "holding allocation mismatch"
        );
        ensure!(
            u128::from(h1) + refund == u128::from(h0) + gross,
            "holding delta mismatch"
        );
        ensure!(
            i128::from(p0) - i128::from(p1) == gross as i128 - refund as i128,
            "sponsor delta mismatch"
        );
        ensure!(
            fa_balance(&state, sender)? == s0 && supply(&state)? == total_supply,
            "sender or supply changed"
        );
        if i == 1 {
            ensure!(
                fa_balance(&state, create_payer)? == creation_sponsor_before,
                "deletion refund changed creation sponsor balance"
            );
        }
        match i {
            0 | 2 => {
                let value = state.values.get(&slot).context("missing created slot")?;
                ensure!(
                    value.metadata().slot_deposit() > 0 || value.metadata().bytes_deposit() > 0,
                    "created slot has no principal"
                );
            }
            1 => ensure!(!state.values.contains_key(&slot), "slot was not deleted"),
            _ => ensure!(
                state.values.get(&slot) == old_slot.as_ref(),
                "aborted user slot write survived"
            ),
        }
    }
    Ok(())
}
