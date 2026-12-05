//! Restricted offline chain-83 Alpha transition. Not an authenticated head or proof.
use super::*;
use anyhow::bail;
use aptos_types::transaction::{
    authenticator::{AccountAuthenticator, TransactionAuthenticator},
    TransactionPayload,
};
use move_core_types::{
    account_address::AccountAddress, identifier::Identifier, language_storage::ModuleId,
};

/// These pins must come from a trusted verifier/accepted predecessor, not from the witness.
/// This type deliberately does not manufacture a program VK or accepted-chain identity.
#[derive(Clone)]
pub struct TrustedPins {
    pub parent_version: u64,
    pub parent_root: HashValue,
    pub framework_digest: String,
    pub owner: AccountAddress,
    pub agent: AccountAddress,
    pub payer: AccountAddress,
    pub provider: AccountAddress,
    pub fee_holding: AccountAddress,
    pub fixture_module_sha3: HashValue,
    pub vault_module_sha3: HashValue,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct PaymentState {
    pub vault: u64,
    pub grant_remaining: u64,
    pub receipts: u64,
    pub nonce0_used: bool,
    pub nonce1_used: bool,
    pub provider_balance: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct Supply {
    pub total: Option<u128>,
    pub coin: Option<u128>,
    pub fungible: Option<u128>,
}

#[derive(serde::Serialize)]
pub struct Fee {
    pub gas_used: u64,
    pub gas_unit_price: u64,
    pub storage_fee: u64,
    pub storage_refund: u64,
    pub fee_transfer: u128,
    pub non_storage_fee: u128,
    pub principal: crate::storage_principal::StoragePrincipal,
}

/// Outputs and state are computed locally, never read from host-supplied receipts.
pub struct Observation {
    pub parent_root: HashValue,
    pub final_root: HashValue,
    pub final_version: u64,
    pub signed_bcs: Vec<u8>,
    pub outputs_bcs: Vec<u8>,
    pub final_parent_bcs: Vec<u8>,
    pub fees: Vec<Fee>,
    pub payment_states: Vec<PaymentState>,
    /// Exact, ordered Alpha effect rows derived from VM outputs and state.
    pub alpha_effects: Vec<ranvier_core::alpha_effects::PaymentEffect>,
    pub tao_supply: Vec<Supply>,
    /// Tracked Alpha total, if its pinned Move supply view returns one.
    pub alpha_total_supply: Vec<Option<u128>>,
    pub payer_balances: Vec<u64>,
    pub holding_balances: Vec<u64>,
}

#[derive(serde::Deserialize)]
struct Vault {
    owner: AccountAddress,
    custody: u64,
    capabilities: AccountAddress,
    next_id: u64,
    receipts: u64,
}
#[derive(serde::Deserialize)]
struct Capability {
    id: u64,
    owner: AccountAddress,
    agent: AccountAddress,
    total: u64,
    spent: u64,
    expiry: u64,
    min: u64,
    max: u64,
    recipients: Vec<AccountAddress>,
    revoked: bool,
    nonces: AccountAddress,
}
#[derive(serde::Deserialize)]
struct PaymentEvent {
    id: u64,
    owner: AccountAddress,
    agent: AccountAddress,
    nonce: u64,
    recipient: AccountAddress,
    amount: u64,
    spent: u64,
    remaining: u64,
    statement: Vec<u8>,
    _time: u64,
}
fn typed_grant(
    state: &StateSnapshot,
    pins: &TrustedPins,
    observed: &PaymentState,
) -> Result<Capability> {
    use aptos_types::state_store::table::TableHandle;
    let tag = format!(
        "{}::payment_vault::Vault<{}::fixture_alpha::Alpha>",
        pins.owner.to_hex_literal(),
        pins.owner.to_hex_literal()
    )
    .parse()?;
    let read = |key: &StateKey| -> Result<&[u8]> {
        Ok(state
            .get(key)
            .context("required Alpha state absent")?
            .bytes())
    };
    let vault: Vault = bcs::from_bytes(read(&StateKey::resource(&pins.owner, &tag)?)?)?;
    let cap: Capability = bcs::from_bytes(read(&StateKey::table_item(
        &TableHandle(vault.capabilities),
        pins.agent.as_ref(),
    ))?)?;
    ensure!(
        vault.owner == pins.owner
            && vault.custody == observed.vault
            && vault.receipts == observed.receipts
            && vault.next_id > cap.id
            && cap.owner == pins.owner
            && cap.agent == pins.agent
            && cap.total.checked_sub(cap.spent) == Some(observed.grant_remaining)
            && cap.recipients.contains(&pins.provider)
            && !cap.revoked
            && cap.min == 0
            && cap.max >= 2,
        "typed grant mismatch"
    );
    // Expiry and nonce table identity are bound by the typed BCS value and pinned program.
    let _ = (cap.expiry, cap.nonces);
    Ok(cap)
}

fn view<T: serde::de::DeserializeOwned>(
    state: &Parent,
    module: ModuleId,
    name: &str,
    types: Vec<move_core_types::language_storage::TypeTag>,
    args: Vec<Vec<u8>>,
) -> Result<T> {
    let values = aptos_vm::AptosVM::execute_view_function(
        state,
        module,
        Identifier::new(name)?,
        types,
        args,
        2_000_000,
    )
    .values
    .map_err(|e| anyhow::anyhow!("view {name}: {e:?}"))?;
    ensure!(values.len() == 1, "unexpected view result count");
    Ok(bcs::from_bytes(&values[0])?)
}

fn payment_state(state: &Parent, pins: &TrustedPins) -> Result<PaymentState> {
    let values = aptos_vm::AptosVM::execute_view_function(
        state,
        ModuleId::new(pins.owner, Identifier::new("fixture_alpha")?),
        Identifier::new("payment_state")?,
        vec![],
        vec![
            bcs::to_bytes(&pins.owner)?,
            bcs::to_bytes(&pins.agent)?,
            bcs::to_bytes(&pins.provider)?,
        ],
        2_000_000,
    )
    .values
    .map_err(|e| anyhow::anyhow!("payment_state: {e:?}"))?;
    ensure!(values.len() == 6, "payment_state count");
    Ok(PaymentState {
        vault: bcs::from_bytes(&values[0])?,
        grant_remaining: bcs::from_bytes(&values[1])?,
        receipts: bcs::from_bytes(&values[2])?,
        nonce0_used: bcs::from_bytes(&values[3])?,
        nonce1_used: bcs::from_bytes(&values[4])?,
        provider_balance: bcs::from_bytes(&values[5])?,
    })
}

fn supply(state: &Parent) -> Result<Supply> {
    let coin: move_core_types::language_storage::TypeTag = "0x1::tao_coin::TaoCoin".parse()?;
    let metadata = "0x1::fungible_asset::Metadata".parse()?;
    let module = ModuleId::new(AccountAddress::ONE, Identifier::new("coin")?);
    let total: Option<u128> = view(state, module.clone(), "supply", vec![coin.clone()], vec![])?;
    let coin: Option<u128> = view(state, module, "coin_supply", vec![coin], vec![])?;
    let fungible: Option<u128> = view(
        state,
        ModuleId::new(AccountAddress::ONE, Identifier::new("fungible_asset")?),
        "supply",
        vec![metadata],
        vec![bcs::to_bytes(&AccountAddress::TEN)?],
    )?;
    if let (Some(t), Some(c), Some(f)) = (total, coin, fungible) {
        ensure!(c.checked_add(f) == Some(t), "supply mismatch");
    }
    Ok(Supply {
        total,
        coin,
        fungible,
    })
}

fn alpha_supply(state: &Parent, owner: AccountAddress) -> Result<Option<u128>> {
    let asset = format!("{}::fixture_alpha::Alpha", owner.to_hex_literal()).parse()?;
    view(
        state,
        ModuleId::new(AccountAddress::ONE, Identifier::new("coin")?),
        "supply",
        vec![asset],
        vec![],
    )
}

fn balance(state: &Parent, address: AccountAddress) -> Result<u64> {
    view(
        state,
        ModuleId::new(AccountAddress::ONE, Identifier::new("coin")?),
        "balance",
        vec!["0x1::tao_coin::TaoCoin".parse()?],
        vec![bcs::to_bytes(&address)?],
    )
}

pub fn execute(parent_bytes: &[u8], signed_bcs: &[u8], pins: &TrustedPins) -> Result<Observation> {
    execute_for_chain(parent_bytes, signed_bcs, pins, 83)
}

pub(super) fn execute_for_chain(
    parent_bytes: &[u8],
    signed_bcs: &[u8],
    pins: &TrustedPins,
    expected_chain: u8,
) -> Result<Observation> {
    let parent: Parent = bcs::from_bytes(parent_bytes).context("invalid parent")?;
    ensure!(
        parent.tag == PARENT_V1
            && parent.version == pins.parent_version
            && parent.version < u64::MAX,
        "parent identity"
    );
    ensure!(
        bcs::to_bytes(&parent)? == parent_bytes,
        "noncanonical parent"
    );
    let root = state_commitment(&parent.values)?;
    ensure!(root == pins.parent_root, "parent root mismatch");
    let chain = ChainId::fetch_config(&parent).context("missing chain")?;
    ensure!(
        chain.id() == expected_chain,
        "wrong offline qualification chain"
    );
    ensure!(
        crate::profile::framework_digest(&parent.values)? == pins.framework_digest,
        "framework mismatch"
    );
    let mut module_ids = Vec::new();
    for (name, hash) in [
        ("fixture_alpha", pins.fixture_module_sha3),
        ("payment_vault", pins.vault_module_sha3),
    ] {
        let id = ModuleId::new(pins.owner, Identifier::new(name)?);
        let value = parent
            .values
            .get(&StateKey::module_id(&id))
            .context("module missing")?;
        ensure!(
            HashValue::sha3_256_of(value.bytes()) == hash,
            "module mismatch"
        );
        module_ids.push(id);
    }
    let txns: Vec<SignedTransaction> =
        bcs::from_bytes(signed_bcs).context("invalid signed batch")?;
    ensure!(
        bcs::to_bytes(&txns)? == signed_bcs && txns.len() == 2,
        "expected two canonical signed transactions"
    );
    for (index, tx) in txns.iter().enumerate() {
        ensure!(
            tx.chain_id() == chain && tx.sender() == pins.agent,
            "sender or chain mismatch"
        );
        match tx.authenticator_ref() {
            TransactionAuthenticator::FeePayer {
                sender: AccountAuthenticator::Ed25519 { .. },
                secondary_signer_addresses,
                secondary_signers,
                fee_payer_signer: AccountAuthenticator::Ed25519 { .. },
                fee_payer_address,
                ..
            } if secondary_signer_addresses.is_empty()
                && secondary_signers.is_empty()
                && *fee_payer_address == pins.payer =>
            {
                ()
            }
            _ => bail!("unsupported authenticator"),
        }
        let TransactionPayload::EntryFunction(entry) = tx.payload() else {
            bail!("unsupported payload")
        };
        ensure!(
            entry.module() == &module_ids[0]
                && entry.function().as_str() == "pay"
                && entry.ty_args().is_empty()
                && entry.args().len() == 4,
            "unsupported entry"
        );
        let owner: AccountAddress = bcs::from_bytes(&entry.args()[0])?;
        let nonce: u64 = bcs::from_bytes(&entry.args()[1])?;
        let provider: AccountAddress = bcs::from_bytes(&entry.args()[2])?;
        let amount: u64 = bcs::from_bytes(&entry.args()[3])?;
        ensure!(
            owner == pins.owner && provider == pins.provider && nonce == index as u64 && amount > 0,
            "unsupported payment arguments"
        );
        if index > 0 {
            ensure!(
                txns[0].sequence_number().checked_add(1) == Some(tx.sequence_number()),
                "signed order mismatch"
            );
        }
        tx.verify_signature().context("invalid signature")?;
    }
    let executor = AptosExecutor::new(ExecutionSettings {
        concurrency_level: 1,
        ..Default::default()
    })?;
    let outputs = executor.execute(&parent, txns.clone(), Mode::SequentialOnly)?;
    ensure!(outputs.len() == 2, "VM output count");
    ensure!(
        matches!(
            outputs[0].status(),
            TransactionStatus::Keep(ExecutionStatus::Success)
        ),
        "first transaction not successful"
    );
    ensure!(
        matches!(outputs[1].status(), TransactionStatus::Keep(ExecutionStatus::MoveAbort { location, code: 204, .. }) if location == &move_core_types::vm_status::AbortLocation::Module(module_ids[1].clone())),
        "second transaction not expected kept abort"
    );
    let mut state = parent.values.clone();
    let mut fees = Vec::new();
    let mut alpha_effects = Vec::new();
    let mut payment_states = vec![payment_state(&parent, pins)?];
    let mut tao_supply = vec![supply(&parent)?];
    let mut alpha_total_supply = vec![alpha_supply(&parent, pins.owner)?];
    let mut payer_balances = vec![balance(&parent, pins.payer)?];
    let mut holding_balances = vec![balance(&parent, pins.fee_holding)?];
    let alpha_type: move_core_types::language_storage::TypeTag =
        format!("{}::fixture_alpha::Alpha", pins.owner.to_hex_literal()).parse()?;
    let alpha_metadata: Option<AccountAddress> = view(
        &parent,
        ModuleId::new(AccountAddress::ONE, Identifier::new("coin")?),
        "paired_metadata",
        vec![alpha_type.clone()],
        vec![],
    )?;
    let alpha_metadata = alpha_metadata.context("Alpha metadata absent")?;
    for (index, (tx, output)) in txns.iter().zip(&outputs).enumerate() {
        let before = typed_grant(&state, pins, &payment_states[index])?;
        let event_type: move_core_types::language_storage::TypeTag = format!(
            "{}::payment_vault::PaymentExecuted",
            pins.owner.to_hex_literal()
        )
        .parse()?;
        let events: Vec<_> = output
            .events()
            .iter()
            .filter(|event| event.type_tag() == &event_type)
            .collect();
        let fee_event: move_core_types::language_storage::TypeTag =
            "0x1::transaction_fee::FeeStatement".parse()?;
        let deposit_event: move_core_types::language_storage::TypeTag =
            "0x1::fungible_asset::Deposit".parse()?;
        let withdraw_event: move_core_types::language_storage::TypeTag =
            "0x1::fungible_asset::Withdraw".parse()?;
        let offset = if index == 0 { 2 } else { 0 };
        ensure!(
            output.events().len() == offset + 3
                && output.events()[offset].type_tag() == &withdraw_event
                && output.events()[offset + 1].type_tag() == &deposit_event
                && output.events()[offset + 2].type_tag() == &fee_event,
            "unsupported fee events"
        );
        if index == 0 {
            ensure!(
                events.len() == 1
                    && output.events()[0].type_tag() == &deposit_event
                    && output.events()[1].type_tag() == &event_type,
                "unsupported success events"
            );
            let event: PaymentEvent = bcs::from_bytes(events[0].event_data())?;
            let TransactionPayload::EntryFunction(entry) = tx.payload() else {
                unreachable!()
            };
            let amount: u64 = bcs::from_bytes(&entry.args()[3])?;
            let deposit: (AccountAddress, u64) = bcs::from_bytes(output.events()[0].event_data())?;
            ensure!(
                deposit
                    == (
                        aptos_types::account_address::create_derived_object_address(
                            pins.provider,
                            alpha_metadata
                        ),
                        amount
                    ),
                "Alpha deposit mismatch"
            );
            ensure!(
                event.id == before.id
                    && event.owner == pins.owner
                    && event.agent == pins.agent
                    && event.nonce == 0
                    && event.recipient == pins.provider
                    && event.amount == amount
                    && event.statement == b"service"
                    && before.spent.checked_add(amount) == Some(event.spent)
                    && before.total.checked_sub(event.spent) == Some(event.remaining),
                "typed payment event mismatch"
            );
        } else {
            ensure!(events.is_empty(), "unsupported kept-abort events");
        }
        ensure!(!output.has_new_epoch_event(), "epoch change unsupported");
        let fee = output
            .try_extract_fee_statement()?
            .context("missing fee statement")?;
        ensure!(fee.gas_used() == output.gas_used(), "gas mismatch");
        let principal = crate::storage_principal::storage_principal(&state, output);
        ensure!(
            fee.storage_fee_refund() == 0
                && principal.slot.removed_rao == 0
                && principal.bytes.removed_rao == 0,
            "refund attribution unsupported"
        );
        let added = principal
            .slot
            .added_rao
            .checked_add(principal.bytes.added_rao)
            .context("principal overflow")?;
        ensure!(
            added == u128::from(fee.storage_fee_used()),
            "storage principal mismatch"
        );
        let transfer = u128::from(fee.gas_used()) * u128::from(tx.gas_unit_price());
        let transfer_u64 = u64::try_from(transfer).context("fee transfer overflow")?;
        let withdraw: (AccountAddress, u64) =
            bcs::from_bytes(output.events()[offset].event_data())?;
        let deposit: (AccountAddress, u64) =
            bcs::from_bytes(output.events()[offset + 1].event_data())?;
        ensure!(
            withdraw
                == (
                    aptos_types::account_address::create_derived_object_address(
                        pins.payer,
                        AccountAddress::TEN
                    ),
                    transfer_u64
                )
                && deposit
                    == (
                        aptos_types::account_address::create_derived_object_address(
                            pins.fee_holding,
                            AccountAddress::TEN
                        ),
                        transfer_u64
                    ),
            "fee transfer event mismatch"
        );
        let non_storage = transfer.checked_sub(added).context("storage exceeds fee")?;
        fees.push(Fee {
            gas_used: fee.gas_used(),
            gas_unit_price: tx.gas_unit_price(),
            storage_fee: fee.storage_fee_used(),
            storage_refund: fee.storage_fee_refund(),
            fee_transfer: transfer,
            non_storage_fee: non_storage,
            principal,
        });
        apply_outputs(&mut state, std::slice::from_ref(output));
        let current = Parent {
            tag: PARENT_V1,
            version: parent.version,
            values: state.clone(),
        };
        payment_states.push(payment_state(&current, pins)?);
        let after = typed_grant(&state, pins, &payment_states[index + 1])?;
        ensure!(
            before.id == after.id
                && before.owner == after.owner
                && before.agent == after.agent
                && before.total == after.total
                && before.expiry == after.expiry
                && before.min == after.min
                && before.max == after.max
                && before.recipients == after.recipients
                && before.revoked == after.revoked
                && before.nonces == after.nonces,
            "grant identity changed"
        );
        let TransactionPayload::EntryFunction(entry) = tx.payload() else {
            unreachable!()
        };
        let nonce: u64 = bcs::from_bytes(&entry.args()[1])?;
        let requested: u64 = bcs::from_bytes(&entry.args()[3])?;
        let state_row = |s: &PaymentState| ranvier_core::alpha_effects::PaymentState {
            vault: s.vault,
            grant_remaining: s.grant_remaining,
            receipts: s.receipts,
            nonce0_used: s.nonce0_used,
            nonce1_used: s.nonce1_used,
            payee_balance: s.provider_balance,
        };
        alpha_effects.push(ranvier_core::alpha_effects::PaymentEffect {
            signed_sha3: *HashValue::sha3_256_of(&bcs::to_bytes(tx)?).as_ref(),
            asset_type_bcs_sha3: *HashValue::sha3_256_of(&bcs::to_bytes(&alpha_type)?).as_ref(),
            metadata: alpha_metadata.into_bytes(),
            fixture_module_sha3: *pins.fixture_module_sha3.as_ref(),
            vault_module_sha3: *pins.vault_module_sha3.as_ref(),
            owner: pins.owner.into_bytes(),
            agent: pins.agent.into_bytes(),
            sponsor: pins.payer.into_bytes(),
            payee: pins.provider.into_bytes(),
            sequence: tx.sequence_number(),
            nonce,
            requested,
            paid: if index == 0 { requested } else { 0 },
            grant_id: before.id,
            grant_total: before.total,
            status: index as u8,
            abort_code: if index == 0 { 0 } else { 204 },
            before: state_row(&payment_states[index]),
            after: state_row(&payment_states[index + 1]),
        });
        tao_supply.push(supply(&current)?);
        alpha_total_supply.push(alpha_supply(&current, pins.owner)?);
        payer_balances.push(balance(&current, pins.payer)?);
        holding_balances.push(balance(&current, pins.fee_holding)?);
        let net_fee = i128::from(fee.gas_used()) * i128::from(tx.gas_unit_price())
            - i128::from(fee.storage_fee_refund());
        let n = payer_balances.len();
        ensure!(
            i128::from(payer_balances[n - 2]) - i128::from(payer_balances[n - 1]) == net_fee,
            "payer balance mismatch"
        );
        ensure!(
            i128::from(holding_balances[n - 1]) - i128::from(holding_balances[n - 2]) == net_fee,
            "fee holding mismatch"
        );
        ensure!(
            tao_supply[n - 1].total.is_some()
                && tao_supply[n - 1].total == tao_supply[n - 2].total
                && tao_supply[n - 1].coin == tao_supply[n - 2].coin
                && tao_supply[n - 1].fungible == tao_supply[n - 2].fungible,
            "TAO supply not conserved"
        );
    }
    let requested: u64 = match txns[0].payload() {
        TransactionPayload::EntryFunction(e) => bcs::from_bytes(&e.args()[3])?,
        _ => unreachable!(),
    };
    let before = &payment_states[0];
    let after = &payment_states[1];
    ensure!(
        !before.nonce0_used
            && before.vault.checked_sub(requested) == Some(after.vault)
            && before.grant_remaining.checked_sub(requested) == Some(after.grant_remaining)
            && before.receipts.checked_add(1) == Some(after.receipts)
            && after.nonce0_used
            && before.nonce1_used == after.nonce1_used
            && before.provider_balance.checked_add(requested) == Some(after.provider_balance),
        "success Alpha effect mismatch"
    );
    ensure!(
        payment_states[1] == payment_states[2],
        "kept abort changed Alpha state"
    );
    ensure!(
        crate::profile::framework_digest(&state)? == pins.framework_digest,
        "framework changed"
    );
    for (id, expected) in module_ids
        .iter()
        .zip([pins.fixture_module_sha3, pins.vault_module_sha3])
    {
        let value = state
            .get(&StateKey::module_id(id))
            .context("post module missing")?;
        ensure!(
            HashValue::sha3_256_of(value.bytes()) == expected,
            "post module changed"
        );
    }
    let final_root = state_commitment(&state)?;
    let final_version = parent.version.checked_add(2).context("version overflow")?;
    Ok(Observation {
        parent_root: root,
        final_root,
        final_version,
        signed_bcs: signed_bcs.to_vec(),
        outputs_bcs: bcs::to_bytes(&outputs)?,
        final_parent_bcs: encode_parent(final_version, state)?,
        fees,
        payment_states,
        alpha_effects,
        tao_supply,
        alpha_total_supply,
        payer_balances,
        holding_balances,
    })
}
