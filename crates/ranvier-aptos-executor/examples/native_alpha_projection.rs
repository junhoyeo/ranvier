//! Fixture-specific native projection diagnostic; never a proof or a settlement API.
use anyhow::{anyhow, bail, ensure, Context, Result};
use aptos_crypto::HashValue;
use aptos_transaction_simulation::InMemoryStateStore;
use aptos_types::{
    state_store::{state_key::StateKey, table::TableHandle},
    transaction::{
        ExecutionStatus, SignedTransaction, TransactionOutput, TransactionPayload,
        TransactionStatus,
    },
};
use aptos_vm::AptosVM;
use move_core_types::{
    account_address::AccountAddress,
    identifier::Identifier,
    language_storage::{ModuleId, StructTag, TypeTag},
};
use ranvier_aptos_executor::{apply_outputs, state_commitment, wire, StateSnapshot};
use ranvier_core::alpha_effects::{self, PaymentEffect, PaymentState};
use serde::{Deserialize, Serialize};
use std::{env, fs};

#[derive(Serialize, Deserialize)]
struct Batch {
    tag: [u8; 8],
    spec: String,
    chain: u8,
    version: u64,
    root: [u8; 32],
    txs: Vec<Vec<u8>>,
}
#[derive(Deserialize)]
struct Vault {
    owner: AccountAddress,
    custody: u64,
    capabilities: AccountAddress,
    next_id: u64,
    receipts: u64,
}
#[derive(Deserialize)]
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
#[derive(Deserialize)]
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
fn digest(b: &[u8]) -> String {
    format!("{:x}", HashValue::sha3_256_of(b))
}
fn get<'a>(state: &'a StateSnapshot, key: &StateKey) -> Result<&'a [u8]> {
    Ok(state.get(key).context("required state key absent")?.bytes())
}
fn metadata(state: &StateSnapshot, asset: TypeTag) -> Result<AccountAddress> {
    let state = InMemoryStateStore::new_with_state_values(state.clone());
    let module = ModuleId::new(AccountAddress::ONE, Identifier::new("coin")?);
    let values = AptosVM::execute_view_function(
        &state,
        module,
        Identifier::new("paired_metadata")?,
        vec![asset],
        vec![],
        2_000_000,
    )
    .values
    .map_err(|e| anyhow!("paired_metadata: {e:?}"))?;
    ensure!(values.len() == 1, "metadata result count");
    bcs::from_bytes::<Option<AccountAddress>>(&values[0])?.context("no paired metadata")
}
fn hash32(hex: &str) -> Result<[u8; 32]> {
    Ok(*HashValue::from_hex(hex)?.as_ref())
}
fn payment_state(s: (u64, u64, u64, bool, bool, u64)) -> PaymentState {
    PaymentState {
        vault: s.0,
        grant_remaining: s.1,
        receipts: s.2,
        nonce0_used: s.3,
        nonce1_used: s.4,
        payee_balance: s.5,
    }
}
fn app(
    state: &StateSnapshot,
    owner: AccountAddress,
    agent: AccountAddress,
    payee: AccountAddress,
) -> Result<(u64, u64, u64, bool, bool, u64)> {
    let state = InMemoryStateStore::new_with_state_values(state.clone());
    let module = ModuleId::new(owner, Identifier::new("fixture_alpha")?);
    let args = vec![
        bcs::to_bytes(&owner)?,
        bcs::to_bytes(&agent)?,
        bcs::to_bytes(&payee)?,
    ];
    let values = AptosVM::execute_view_function(
        &state,
        module,
        Identifier::new("payment_state")?,
        vec![],
        args,
        2_000_000,
    )
    .values
    .map_err(|e| anyhow!("payment_state: {e:?}"))?;
    ensure!(values.len() == 6, "invalid payment_state count");
    Ok((
        bcs::from_bytes(&values[0])?,
        bcs::from_bytes(&values[1])?,
        bcs::from_bytes(&values[2])?,
        bcs::from_bytes(&values[3])?,
        bcs::from_bytes(&values[4])?,
        bcs::from_bytes(&values[5])?,
    ))
}
fn vault_and_cap(
    state: &StateSnapshot,
    owner: AccountAddress,
    agent: AccountAddress,
    nonce: u64,
) -> Result<(Vault, Capability, Option<u64>)> {
    let tag: StructTag = "0xa11ce::payment_vault::Vault<0xa11ce::fixture_alpha::Alpha>".parse()?;
    let vault: Vault = bcs::from_bytes(get(state, &StateKey::resource(&owner, &tag)?)?)?;
    let cap: Capability = bcs::from_bytes(get(
        state,
        &StateKey::table_item(&TableHandle(vault.capabilities), agent.as_ref()),
    )?)?;
    let nonce_key = StateKey::table_item(&TableHandle(cap.nonces), &bcs::to_bytes(&nonce)?);
    let used = state
        .get(&nonce_key)
        .map(|v| bcs::from_bytes(v.bytes()))
        .transpose()?;
    Ok((vault, cap, used))
}
fn main() -> Result<()> {
    let args: Vec<_> = env::args().skip(1).collect();
    let [parent_path, batch_path, expected_root, expected_outputs_path, instance, epoch, height] =
        args.as_slice()
    else {
        bail!("usage: native_alpha_projection PARENT BATCH EXPECTED_ROOT OUTPUTS INSTANCE_HEX EPOCH HEIGHT");
    };
    let instance = hash32(instance)?;
    let epoch: u64 = epoch.parse()?;
    let height: u64 = height.parse()?;
    let parent = fs::read(parent_path)?;
    let bytes = fs::read(batch_path)?;
    let snap = wire::decode_snapshot(&parent)?;
    ensure!(snap.root == *expected_root, "parent root mismatch");
    let spec = snap.test_tao.context("not test TaoCoin")?;
    let batch: Batch = bcs::from_bytes(&bytes)?;
    ensure!(
        bcs::to_bytes(&batch)? == bytes
            && batch.tag == *b"RVRBAT01"
            && batch.spec == spec.execution_spec_id
            && batch.version == snap.version
            && batch.chain == snap.chain_id
            && batch.root.as_slice() == HashValue::from_hex(expected_root)?.as_ref(),
        "batch anchor mismatch"
    );
    let txs = batch
        .txs
        .iter()
        .map(|b| {
            let tx: SignedTransaction = bcs::from_bytes(b)?;
            ensure!(bcs::to_bytes(&tx)? == *b, "noncanonical signed transaction");
            tx.verify_signature()?;
            Ok(tx)
        })
        .collect::<Result<Vec<_>>>()?;
    let result = wire::execute_serial_transition(&parent, &bytes)?;
    ensure!(
        result.outputs_bcs == fs::read(expected_outputs_path)?,
        "native output mismatch"
    );
    let outputs: Vec<TransactionOutput> = bcs::from_bytes(&result.outputs_bcs)?;
    ensure!(
        outputs.len() == txs.len() && !outputs.is_empty(),
        "output count mismatch"
    );
    let mut state = snap
        .entries
        .into_iter()
        .map(|(k, v)| Ok((bcs::from_bytes(&k)?, bcs::from_bytes(&v)?)))
        .collect::<Result<StateSnapshot>>()?;
    let owner: AccountAddress = "0xa11ce".parse()?;
    for (module, expected) in [
        (
            "fixture_alpha",
            "929748b22199ebe18284ee73947e831ab99a20fc460b70db8b29780626d88a8c",
        ),
        (
            "payment_vault",
            "a86fa4ce207070ba114100ec552ecfa5d0676e82dd53dc16d6d6aba2e04d20ea",
        ),
    ] {
        let id = ModuleId::new(owner, Identifier::new(module)?);
        ensure!(
            digest(get(&state, &StateKey::module_id(&id))?) == expected,
            "unqualified module"
        );
    }
    let asset: TypeTag = "0xa11ce::fixture_alpha::Alpha".parse()?;
    let event_type: TypeTag = "0xa11ce::payment_vault::PaymentExecuted".parse()?;
    let deposit_type: TypeTag = "0x1::fungible_asset::Deposit".parse()?;
    let fee_type: TypeTag = "0x1::transaction_fee::FeeStatement".parse()?;
    let meta = metadata(&state, asset.clone())?;
    let mut projected = Vec::new();
    let mut effects = Vec::new();
    for (index, (tx, out)) in txs.iter().zip(&outputs).enumerate() {
        ensure!(tx.sender() != owner, "unsupported sender");
        let payer = tx
            .authenticator_ref()
            .fee_payer_address()
            .context("not a fee-payer tx")?;
        let entry = match tx.payload() {
            TransactionPayload::EntryFunction(e) => e,
            _ => bail!("unsupported payload"),
        };
        ensure!(
            entry.module() == &ModuleId::new(owner, Identifier::new("fixture_alpha")?)
                && entry.function().as_str() == "pay"
                && entry.ty_args().is_empty()
                && entry.args().len() == 4,
            "unsupported entry function"
        );
        let arg_owner: AccountAddress = bcs::from_bytes(&entry.args()[0])?;
        let nonce: u64 = bcs::from_bytes(&entry.args()[1])?;
        let payee: AccountAddress = bcs::from_bytes(&entry.args()[2])?;
        let requested: u64 = bcs::from_bytes(&entry.args()[3])?;
        ensure!(
            arg_owner == owner && nonce <= 1 && requested > 0,
            "unsupported fixture arguments"
        );
        let agent = tx.sender();
        let before = app(&state, owner, agent, payee)?;
        let (bv, bc, bn) = vault_and_cap(&state, owner, agent, nonce)?;
        ensure!(
            bv.owner == owner
                && bc.owner == owner
                && bc.agent == agent
                && bc.total.checked_sub(bc.spent) == Some(before.1)
                && bv.custody == before.0
                && bv.receipts == before.2
                && bc.recipients.contains(&payee)
                && !bc.revoked
                && bc.min <= nonce
                && nonce < bc.max,
            "unexpected pre-state"
        );
        let events = out
            .events()
            .iter()
            .filter(|e| e.type_tag() == &event_type)
            .collect::<Vec<_>>();
        let paid = match out.status() {
            TransactionStatus::Keep(ExecutionStatus::Success) => {
                ensure!(
                    events.len() == 1
                        && out.events().len() == 3
                        && out.events()[0].type_tag() == &deposit_type
                        && out.events()[1].type_tag() == &event_type
                        && out.events()[2].type_tag() == &fee_type,
                    "unsupported success event set"
                );
                let deposit: (AccountAddress, u64) = bcs::from_bytes(out.events()[0].event_data())?;
                let expected_store =
                    aptos_types::account_address::create_derived_object_address(payee, meta);
                ensure!(
                    deposit == (expected_store, requested),
                    "wrong typed Alpha deposit"
                );
                let e: PaymentEvent = bcs::from_bytes(events[0].event_data())?;
                ensure!(
                    e.id == bc.id
                        && e.owner == owner
                        && e.agent == agent
                        && e.nonce == nonce
                        && e.recipient == payee
                        && e.amount == requested
                        && e.statement == b"service"
                        && bc.spent.checked_add(requested) == Some(e.spent)
                        && bc.total.checked_sub(e.spent) == Some(e.remaining),
                    "event mismatch"
                );
                requested
            }
            TransactionStatus::Keep(ExecutionStatus::MoveAbort { location, code, .. }) => {
                ensure!(
                    *code == 204
                        && location
                            == &move_core_types::vm_status::AbortLocation::Module(ModuleId::new(
                                owner,
                                Identifier::new("payment_vault")?
                            ))
                        && events.is_empty()
                        && out.events().len() == 1
                        && out.events()[0].type_tag() == &fee_type,
                    "unsupported abort"
                );
                0
            }
            _ => bail!("unsupported status"),
        };
        apply_outputs(&mut state, std::slice::from_ref(out));
        let after = app(&state, owner, agent, payee)?;
        let (av, ac, an) = vault_and_cap(&state, owner, agent, nonce)?;
        ensure!(
            av.owner == owner
                && av.custody == after.0
                && av.receipts == after.2
                && bc.id == ac.id
                && bc.total == ac.total
                && bc.owner == ac.owner
                && bc.agent == ac.agent
                && bc.expiry == ac.expiry
                && bc.min == ac.min
                && bc.max == ac.max
                && bc.recipients == ac.recipients
                && bc.revoked == ac.revoked
                && bc.nonces == ac.nonces
                && bv.capabilities == av.capabilities
                && bv.next_id == av.next_id,
            "state identity changed"
        );
        ensure!(
            before.0.checked_sub(paid) == Some(after.0)
                && before.1.checked_sub(paid) == Some(after.1)
                && before.5.checked_add(paid) == Some(after.5)
                && bc.spent.checked_add(paid) == Some(ac.spent)
                && before.2.checked_add(u64::from(paid > 0)) == Some(after.2),
            "payment conservation mismatch"
        );
        if paid > 0 {
            ensure!(bn != Some(bc.id) && an == Some(bc.id), "nonce not consumed");
            if nonce == 0 {
                ensure!(
                    !before.3 && after.3 && before.4 == after.4,
                    "wrong nonce state"
                );
            } else {
                ensure!(
                    !before.4 && after.4 && before.3 == after.3,
                    "wrong nonce state"
                );
            }
        } else {
            ensure!(bn == an && before == after, "abort changed Alpha state");
        }
        ensure!(
            metadata(&state, asset.clone())? == meta,
            "paired metadata changed"
        );
        let status = if paid > 0 { 0 } else { 1 };
        effects.push(PaymentEffect {
            signed_sha3: hash32(&digest(&batch.txs[index]))?,
            asset_type_bcs_sha3: hash32(&digest(&bcs::to_bytes(&asset)?))?,
            metadata: meta.into_bytes(),
            fixture_module_sha3: hash32(
                "929748b22199ebe18284ee73947e831ab99a20fc460b70db8b29780626d88a8c",
            )?,
            vault_module_sha3: hash32(
                "a86fa4ce207070ba114100ec552ecfa5d0676e82dd53dc16d6d6aba2e04d20ea",
            )?,
            owner: owner.into_bytes(),
            agent: agent.into_bytes(),
            sponsor: payer.into_bytes(),
            payee: payee.into_bytes(),
            sequence: tx.sequence_number(),
            nonce,
            requested,
            paid,
            grant_id: bc.id,
            grant_total: bc.total,
            status,
            abort_code: if status == 0 { 0 } else { 204 },
            before: payment_state(before),
            after: payment_state(after),
        });
        projected.push(serde_json::json!({"index":index,"signed_sha3":digest(&batch.txs[index]),"asset_bcs_sha3":digest(&bcs::to_bytes(&asset)?),"owner":owner.to_hex_literal(),"agent":agent.to_hex_literal(),"sponsor":payer.to_hex_literal(),"payee":payee.to_hex_literal(),"sequence":tx.sequence_number(),"nonce":nonce,"requested":requested,"paid":paid,"grant":bc.id,"grant_total":bc.total,"status":status,"abort_code":if status==0 {0} else {204},"before":before,"after":after}));
    }
    ensure!(
        format!("{:x}", state_commitment(&state)?) == result.final_root,
        "post root mismatch"
    );
    let commitment = alpha_effects::digest(
        &instance,
        epoch,
        height,
        &hash32(&result.batch_digest)?,
        &hash32(&result.outputs_digest)?,
        &hash32(&result.parent_root)?,
        &hash32(&result.final_root)?,
        &effects,
    );
    println!(
        "{}",
        serde_json::json!({"instance":ranvier_core::sha256::hex(&instance),"epoch":epoch,"height":height,"alpha_effects":ranvier_core::sha256::hex(&commitment),"metadata":meta.to_hex_literal(),"batch_sha3":result.batch_digest,"outputs_sha3":result.outputs_digest,"pre_root":result.parent_root,"post_root":result.final_root,"effects":projected})
    );
    Ok(())
}
