//! Local-only signed withdrawal probe. The parent must be independently pinned.
use anyhow::{ensure, Context, Result};
use aptos_crypto::{
    ed25519::{Ed25519PrivateKey, Ed25519PublicKey},
    HashValue,
};
use aptos_transaction_simulation::{Account, InMemoryStateStore, SimulationStateStore};
use aptos_types::{
    account_address::create_resource_address,
    account_config::AccountResource,
    transaction::{EntryFunction, ExecutionStatus, TransactionStatus},
};
use move_core_types::{
    account_address::AccountAddress,
    identifier::Identifier,
    language_storage::{ModuleId, TypeTag},
};
use ranvier_aptos_executor::{AptosExecutor, ExecutionSettings, StateSnapshot};
use ranvier_core::Mode;
use std::{fs, path::Path};

#[derive(serde::Deserialize)]
struct Parent {
    tag: [u8; 8],
    version: u64,
    values: StateSnapshot,
}
#[derive(serde::Deserialize)]
struct WithdrawalRequested {
    sender: AccountAddress,
    nonce: u64,
    amount: u64,
    beneficiary: Vec<u8>,
}

fn account(path: &Path) -> Result<Account> {
    let bytes = fs::read(path)?;
    let private = Ed25519PrivateKey::try_from(bytes.as_slice())
        .map_err(|_| anyhow::anyhow!("invalid private test key"))?;
    let public = Ed25519PublicKey::from(&private);
    Ok(Account::with_keypair(private, public))
}

fn main() -> Result<()> {
    aptos_logger::Logger::new().init();
    let args: Vec<_> = std::env::args().skip(1).collect();
    ensure!(
        args.len() == 5,
        "usage: parent.bcs expected-parent-sha3 sender.key sponsor.key new-output-dir"
    );
    let bytes = fs::read(&args[0])?;
    ensure!(
        format!("{:x}", HashValue::sha3_256_of(&bytes)) == args[1],
        "parent SHA3 mismatch"
    );
    let parent: Parent = bcs::from_bytes(&bytes)?;
    ensure!(parent.tag == *b"RVAPAR01", "wrong parent format");
    println!(
        "local parent version={} root={:x}",
        parent.version,
        ranvier_aptos_executor::state_commitment(&parent.values)?
    );
    ensure!(
        ranvier_aptos_executor::profile::framework_digest(&parent.values)?
            == "1f6d96bafcb1d187fd16239cfe130f5cd7f3743cef08a96c89d65f6f6f91bebf",
        "wrong local framework identity"
    );
    let state = InMemoryStateStore::new_with_state_values(parent.values);
    let sender = account(Path::new(&args[2]))?;
    let sponsor = account(Path::new(&args[3]))?;
    ensure!(
        sender.address().to_hex_literal()
            == "0x76aaf2a5d183ad4395350f5e5c36908947caacea260d384e9348b9656419e554"
            && sponsor.address().to_hex_literal()
                == "0x9c385f8b49554d39896d49f162459554c20cc1bf64a609d7333d77bbaf54d3c6",
        "private signer does not match retained local 498 record"
    );
    let chain = state.get_chain_id()?;
    ensure!(chain.id() == 83, "unexpected local chain ID");
    let sender_sequence = state
        .get_resource::<AccountResource>(*sender.address())?
        .map_or(0, |account| account.sequence_number());
    let view =
        |module: &str, fun: &str, types: Vec<TypeTag>, params: Vec<Vec<u8>>| -> Result<Vec<u8>> {
            let result = aptos_vm::AptosVM::execute_view_function(
                &state,
                ModuleId::new(AccountAddress::ONE, Identifier::new(module)?),
                Identifier::new(fun)?,
                types,
                params,
                2_000_000,
            )
            .values
            .map_err(|e| anyhow::anyhow!("view {module}::{fun}: {e:?}"))?;
            ensure!(result.len() == 1, "unexpected view return count");
            Ok(result[0].clone())
        };
    let tao: TypeTag = "0x1::tao_coin::TaoCoin".parse()?;
    let metadata: TypeTag = "0x1::fungible_asset::Metadata".parse()?;
    let supply = |fun: &str| -> Result<u128> {
        bcs::from_bytes::<Option<u128>>(&view("coin", fun, vec![tao.clone()], vec![])?)?
            .context("supply untracked")
    };
    let fa_supply = || -> Result<u128> {
        bcs::from_bytes::<Option<u128>>(&view(
            "fungible_asset",
            "supply",
            vec![metadata.clone()],
            vec![bcs::to_bytes(&AccountAddress::TEN)?],
        )?)?
        .context("FA supply untracked")
    };
    let balance = |address: AccountAddress| -> Result<u64> {
        Ok(bcs::from_bytes(&view(
            "coin",
            "balance",
            vec![tao.clone()],
            vec![bcs::to_bytes(&address)?],
        )?)?)
    };
    let holder = create_resource_address(AccountAddress::ONE, b"ranvier fee holding");
    let (supply0, coin0, fa0, user0, sponsor0, holder0) = (
        supply("supply")?,
        supply("coin_supply")?,
        fa_supply()?,
        balance(*sender.address())?,
        balance(*sponsor.address())?,
        balance(holder)?,
    );
    let count: u64 = bcs::from_bytes(&view("tao_deposit", "next_index", vec![], vec![])?)?;
    let cumulative: u128 =
        bcs::from_bytes(&view("tao_deposit", "cumulative_rao", vec![], vec![])?)?;
    let prefix: Vec<u8> = bcs::from_bytes(&view("tao_deposit", "prefix_digest", vec![], vec![])?)?;
    ensure!(
        ranvier_core::sha256::hex(&prefix)
            == "c2e312bac85759202426d13beabfdaac042bec83fc9619b53c59c2a64c65e8ec",
        "local deposit prefix mismatch"
    );
    ensure!(
        count == 2
            && cumulative == 1_000_100_000
            && supply0 == cumulative
            && supply0 == coin0 + fa0
            && user0 >= 40_000
            && sponsor0 > 0,
        "unexpected provisional deposit prefix or balances"
    );
    let beneficiary = vec![1u8; 32];
    let payload = EntryFunction::new(
        "0x1::tao_withdraw".parse()?,
        Identifier::new("withdraw")?,
        vec![],
        vec![
            bcs::to_bytes(&0u64)?,
            bcs::to_bytes(&40_000u64)?,
            bcs::to_bytes(&beneficiary)?,
        ],
    );
    let tx = sender
        .transaction()
        .sequence_number(sender_sequence)
        .chain_id(chain)
        .gas_unit_price(100)
        .fee_payer(sponsor.clone())
        .entry_function(payload)
        .sign_fee_payer();
    ensure!(
        tx.authenticator_ref().fee_payer_address() == Some(*sponsor.address()),
        "wrong sponsor"
    );
    let executor = AptosExecutor::new(ExecutionSettings {
        concurrency_level: 1,
        ..Default::default()
    })?;
    let outputs = executor.execute(&state, vec![tx.clone()], Mode::SequentialOnly)?;
    ensure!(
        outputs.len() == 1
            && outputs[0].status() == &TransactionStatus::Keep(ExecutionStatus::Success),
        "withdrawal status: {:?}",
        outputs[0].status()
    );
    let event_type: TypeTag = "0x1::tao_withdraw::WithdrawalRequested".parse()?;
    let events: Vec<_> = outputs[0]
        .events()
        .iter()
        .filter(|e| e.type_tag() == &event_type)
        .collect();
    ensure!(events.len() == 1, "expected exactly one withdrawal event");
    let event: WithdrawalRequested = bcs::from_bytes(events[0].event_data())?;
    ensure!(
        event.sender == *sender.address()
            && event.nonce == 0
            && event.amount == 40_000
            && event.beneficiary == beneficiary,
        "withdrawal event mismatch"
    );
    let fee = outputs[0]
        .try_extract_fee_statement()?
        .context("missing fee statement")?;
    state.apply_write_set(outputs[0].write_set())?;
    let (supply1, coin1, fa1, user1, sponsor1, holder1) = (
        supply("supply")?,
        supply("coin_supply")?,
        fa_supply()?,
        balance(*sender.address())?,
        balance(*sponsor.address())?,
        balance(holder)?,
    );
    let net_fee = fee
        .gas_used()
        .checked_mul(tx.gas_unit_price())
        .context("fee overflow")?
        .checked_sub(fee.storage_fee_refund())
        .context("net fee refund")?;
    ensure!(
        supply0 - supply1 == 40_000 && supply1 == coin1 + fa1 && user0 - user1 == 40_000,
        "withdrawal conservation failure"
    );
    ensure!(
        sponsor0 - sponsor1 == net_fee && holder1 - holder0 == net_fee,
        "sponsor/holding fee mismatch"
    );
    let mut request = b"ranvier/tao-withdrawal/request/v1\0".to_vec();
    request.extend_from_slice(event.sender.as_ref());
    request.extend_from_slice(&event.nonce.to_be_bytes());
    request.extend_from_slice(&event.amount.to_be_bytes());
    request.extend_from_slice(&event.beneficiary);
    let request_digest = ranvier_core::sha256::sha256(&request);
    let instance: AccountAddress =
        "0x888aae7782d1d362495064d9e347b67ec10d21cffe8b5defa896286ab85b9bdb".parse()?;
    let mut intent_preimage = b"ranvier/tao-intent/withdrawal/v1\0".to_vec();
    intent_preimage.extend_from_slice(instance.as_ref());
    intent_preimage.extend_from_slice(&request_digest);
    let intent = ranvier_core::sha256::sha256(&intent_preimage);
    let out = Path::new(&args[4]);
    fs::create_dir(out)?;
    fs::write(
        out.join("parent.bcs"),
        ranvier_aptos_executor::wire::encode_parent(parent.version + 1, state.to_btree_map())?,
    )?;
    fs::write(out.join("transaction.bcs"), bcs::to_bytes(&tx)?)?;
    fs::write(out.join("output.bcs"), bcs::to_bytes(&outputs[0])?)?;
    fs::write(out.join("outputs.bcs"), bcs::to_bytes(&outputs)?)?;
    fs::write(
        out.join("transactions.bcs"),
        bcs::to_bytes(&vec![tx.clone()])?,
    )?;
    fs::write(out.join("event.bcs"), events[0].event_data())?;
    println!(
        "withdrawal post-state root={:x}",
        ranvier_aptos_executor::state_commitment(&state.to_btree_map())?
    );
    println!(
        "LOCAL ONLY request_digest={} intent={} (not a proof)",
        ranvier_core::sha256::hex(&request_digest),
        ranvier_core::sha256::hex(&intent)
    );
    println!("LOCAL ONLY: coin={coin0}->{coin1}, fa={fa0}->{fa1}, total={supply0}->{supply1}, sender={user0}->{user1}, sponsor={sponsor0}->{sponsor1}, holding={holder0}->{holder1}, gas={} price={} refund={} net_fee={net_fee}", fee.gas_used(), tx.gas_unit_price(), fee.storage_fee_refund());
    let replay_payload = EntryFunction::new(
        "0x1::tao_withdraw".parse()?,
        Identifier::new("withdraw")?,
        vec![],
        vec![
            bcs::to_bytes(&0u64)?,
            bcs::to_bytes(&40_000u64)?,
            bcs::to_bytes(&beneficiary)?,
        ],
    );
    let replay = sender
        .transaction()
        .sequence_number(sender_sequence + 1)
        .chain_id(chain)
        .gas_unit_price(100)
        .fee_payer(sponsor.clone())
        .entry_function(replay_payload)
        .sign_fee_payer();
    let replay_output = executor.execute(&state, vec![replay.clone()], Mode::SequentialOnly)?;
    ensure!(
        replay_output.len() == 1
            && matches!(
                replay_output[0].status(),
                TransactionStatus::Keep(ExecutionStatus::MoveAbort { code: 4, .. })
            ),
        "replay status: {:?}",
        replay_output[0].status()
    );
    ensure!(
        replay_output[0]
            .events()
            .iter()
            .all(|e| e.type_tag() != &event_type),
        "replay emitted withdrawal event"
    );
    let replay_fee = replay_output[0]
        .try_extract_fee_statement()?
        .context("missing replay fee statement")?;
    state.apply_write_set(replay_output[0].write_set())?;
    let net_replay_fee = replay_fee
        .gas_used()
        .checked_mul(replay.gas_unit_price())
        .context("replay fee overflow")?
        .checked_sub(replay_fee.storage_fee_refund())
        .context("replay net refund")?;
    ensure!(
        supply("supply")? == supply1
            && supply("coin_supply")? == coin1
            && fa_supply()? == fa1
            && balance(*sender.address())? == user1
            && sponsor1 - balance(*sponsor.address())? == net_replay_fee
            && balance(holder)? - holder1 == net_replay_fee,
        "replay changed supply or fee holding mismatch"
    );
    fs::write(out.join("replay-transaction.bcs"), bcs::to_bytes(&replay)?)?;
    fs::write(
        out.join("replay-output.bcs"),
        bcs::to_bytes(&replay_output[0])?,
    )?;
    fs::write(
        out.join("replay-parent.bcs"),
        ranvier_aptos_executor::wire::encode_parent(parent.version + 2, state.to_btree_map())?,
    )?;
    println!("LOCAL ONLY replay rejected code=4; supply unchanged; net fee={net_replay_fee}");
    Ok(())
}
