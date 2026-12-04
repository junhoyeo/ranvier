//! Local experimental replay; input deposits are not authenticated L1 finality.
use anyhow::{ensure, Context, Result};
use aptos_crypto::{ed25519::Ed25519PrivateKey, HashValue, PrivateKey};
use aptos_transaction_simulation::Account;
use aptos_types::{
    chain_id::ChainId,
    on_chain_config::OnChainConfig,
    state_store::{
        state_key::StateKey, state_slot::StateSlot, state_storage_usage::StateStorageUsage,
        StateViewResult, TStateView,
    },
    transaction::{EntryFunction, ExecutionStatus, TransactionStatus},
};
use move_core_types::{
    account_address::AccountAddress,
    identifier::Identifier,
    language_storage::{ModuleId, TypeTag},
};
use ranvier_aptos_executor::{
    apply_outputs, state_commitment, AptosExecutor, ExecutionSettings, StateSnapshot,
};
use ranvier_core::Mode;
use std::{env, fs};

#[derive(serde::Serialize, serde::Deserialize)]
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
    fn get_state_slot(&self, key: &Self::Key) -> StateViewResult<StateSlot> {
        Ok(StateSlot::from_db_get(
            self.values.get(key).cloned().map(|v| (self.version, v)),
        ))
    }
}
fn account(path: &str) -> Result<Account> {
    let bytes = fs::read(path)?;
    let private = Ed25519PrivateKey::try_from(bytes.as_slice())
        .map_err(|_| anyhow::anyhow!("invalid local fixture key"))?;
    let public = private.public_key();
    Ok(Account::with_keypair(private, public))
}
fn view(
    state: &Parent,
    module: &str,
    fun: &str,
    types: Vec<TypeTag>,
    args: Vec<Vec<u8>>,
) -> Result<Vec<Vec<u8>>> {
    aptos_vm::AptosVM::execute_view_function(
        state,
        ModuleId::new(AccountAddress::ONE, Identifier::new(module)?),
        Identifier::new(fun)?,
        types,
        args,
        2_000_000,
    )
    .values
    .map_err(|e| anyhow::anyhow!("{module}::{fun}: {e:?}"))
}
fn balance(state: &Parent, owner: AccountAddress) -> Result<u64> {
    let tao: TypeTag = "0x1::tao_coin::TaoCoin".parse()?;
    Ok(bcs::from_bytes(
        &view(
            state,
            "coin",
            "balance",
            vec![tao],
            vec![bcs::to_bytes(&owner)?],
        )?[0],
    )?)
}
fn supply(state: &Parent) -> Result<(u128, u128, u128)> {
    let tao: TypeTag = "0x1::tao_coin::TaoCoin".parse()?;
    let metadata: TypeTag = "0x1::fungible_asset::Metadata".parse()?;
    let decode = |v: Vec<Vec<u8>>| -> Result<u128> {
        bcs::from_bytes::<Option<u128>>(&v[0])?.context("supply absent")
    };
    Ok((
        decode(view(state, "coin", "supply", vec![tao.clone()], vec![])?)?,
        decode(view(state, "coin", "coin_supply", vec![tao], vec![])?)?,
        decode(view(
            state,
            "fungible_asset",
            "supply",
            vec![metadata],
            vec![bcs::to_bytes(&AccountAddress::TEN)?],
        )?)?,
    ))
}
fn main() -> Result<()> {
    let args: Vec<_> = env::args().skip(1).collect();
    ensure!(
        args.len() == 5,
        "usage: fee_candidate_sponsored PARENT.bcs PARENT_SHA3 SENDER_KEY SPONSOR_KEY NEW_OUTPUT_DIR"
    );
    let out_dir = std::path::Path::new(&args[4]);
    fs::create_dir(out_dir)?;
    let bytes = fs::read(&args[0])?;
    ensure!(
        format!("{:x}", HashValue::sha3_256_of(&bytes)) == args[1],
        "parent digest mismatch"
    );
    let mut state: Parent = bcs::from_bytes(&bytes)?;
    ensure!(
        state.tag == *b"RVAPAR01" && bcs::to_bytes(&state)? == bytes,
        "noncanonical parent"
    );
    let chain = ChainId::fetch_config(&state).context("missing chain ID")?;
    ensure!(chain.id() >= 83, "unexpected candidate chain ID");
    let sender = account(&args[2])?;
    let sponsor = account(&args[3])?;
    let expected_sender: AccountAddress =
        "0x76aaf2a5d183ad4395350f5e5c36908947caacea260d384e9348b9656419e554".parse()?;
    let expected_sponsor: AccountAddress =
        "0x9c385f8b49554d39896d49f162459554c20cc1bf64a609d7333d77bbaf54d3c6".parse()?;
    ensure!(
        *sender.address() == expected_sender && *sponsor.address() == expected_sponsor,
        "fixture identity mismatch"
    );
    let holding: AccountAddress =
        "0x14732031863ebd5cb0da03c2d7225bba2aa6b854a6eb338c75596fd2ebba676d".parse()?;
    let initial_supply = supply(&state)?;
    ensure!(
        balance(&state, *sender.address())? == 100_000
            && balance(&state, *sponsor.address())? == 1_000_000_000
            && initial_supply == (1_000_100_000, 0, 1_000_100_000),
        "not expected post-deposit parent"
    );
    let vm = AptosExecutor::new(ExecutionSettings {
        concurrency_level: 2,
        ..Default::default()
    })?;
    let make = |seq, amount| {
        let entry = EntryFunction::new(
            "0x1::aptos_account".parse().unwrap(),
            Identifier::new("transfer").unwrap(),
            vec![],
            vec![
                bcs::to_bytes(sender.address()).unwrap(),
                bcs::to_bytes(&amount).unwrap(),
            ],
        );
        sender
            .transaction()
            .sequence_number(seq)
            .chain_id(chain)
            .gas_unit_price(100)
            .entry_function(entry)
            .fee_payer(sponsor.clone())
            .sign_fee_payer()
    };
    for (seq, amount) in [(0u64, 0u64), (1, 100_001)] {
        let txn = make(seq, amount);
        txn.verify_signature()?;
        ensure!(
            txn.authenticator_ref().fee_payer_address() == Some(*sponsor.address()),
            "wrong sponsor"
        );
        let payer_before = balance(&state, *sponsor.address())?;
        let sender_before = balance(&state, *sender.address())?;
        let holding_before = balance(&state, holding)?;
        use aptos_vm::VMValidator;
        use aptos_vm_types::module_and_script_storage::AsAptosCodeStorage;
        let environment = aptos_vm_environment::environment::AptosEnvironment::new(&state);
        let validator = aptos_vm::AptosVM::new(&environment, &state);
        let modules = state.as_aptos_code_storage(&environment);
        let validation = validator.validate_transaction(txn.clone(), &state, &modules);
        ensure!(
            validation.status().is_none(),
            "signature/prologue validation failed: {:?}",
            validation.status()
        );
        let metadata: TypeTag = "0x1::fungible_asset::Metadata".parse()?;
        let exists: bool = bcs::from_bytes(
            &view(
                &state,
                "primary_fungible_store",
                "primary_store_exists",
                vec![metadata],
                vec![
                    bcs::to_bytes(&holding)?,
                    bcs::to_bytes(&AccountAddress::TEN)?,
                ],
            )?[0],
        )?;
        println!("seq={seq} native_admission=accepted holding_primary_store_exists={exists}");
        fs::write(
            out_dir.join(format!("parent-before-{seq}.bcs")),
            ranvier_aptos_executor::wire::encode_parent(state.version, state.values.clone())?,
        )?;
        let output = vm
            .execute(&state, vec![txn.clone()], Mode::BothComparison)?
            .remove(0);
        fs::write(
            out_dir.join(format!("transaction-{seq}.bcs")),
            bcs::to_bytes(&txn)?,
        )?;
        fs::write(
            out_dir.join(format!("output-{seq}.bcs")),
            bcs::to_bytes(&output)?,
        )?;
        if matches!(output.status(), TransactionStatus::Discard(_)) {
            use aptos_types::transaction::{
                signature_verified_transaction::SignatureVerifiedTransaction, AuxiliaryInfo,
                PersistedAuxiliaryInfo, Transaction,
            };
            use aptos_vm::{data_cache::AsMoveResolver, AptosVM};
            use aptos_vm_environment::environment::AptosEnvironment;
            use aptos_vm_logging::log_schema::AdapterLogSchema;
            use aptos_vm_types::module_and_script_storage::AsAptosCodeStorage;
            let env = AptosEnvironment::new(&state);
            let aptos_vm = AptosVM::new(&env, &state);
            let resolver = state.as_move_resolver();
            let code = state.as_aptos_code_storage(&env);
            // Diagnostic-only isolated payload session. Never commit these writes.
            use aptos_vm::move_vm_ext::SessionId;
            use move_core_types::ident_str;
            use move_vm_runtime::module_traversal::{TraversalContext, TraversalStorage};
            use move_vm_types::gas::UnmeteredGasMeter;
            let mut payload_session = aptos_vm.new_session(&resolver, SessionId::Void, None);
            let payload_result = payload_session.execute_function_bypass_visibility(
                &"0x1::aptos_account".parse()?,
                ident_str!("transfer"),
                vec![],
                vec![
                    move_core_types::value::MoveValue::Signer(*sender.address())
                        .simple_serialize()
                        .context("signer serialization")?,
                    bcs::to_bytes(sender.address())?,
                    bcs::to_bytes(&amount)?,
                ],
                &mut UnmeteredGasMeter,
                &mut TraversalContext::new(&TraversalStorage::new()),
                &code,
            );
            eprintln!("isolated payload diagnostic={payload_result:?}");
            let verified =
                SignatureVerifiedTransaction::from(Transaction::UserTransaction(txn.clone()));
            let aux = AuxiliaryInfo::new(
                PersistedAuxiliaryInfo::V1 {
                    transaction_index: 0,
                },
                None,
            );
            let (status, _) = aptos_vm
                .execute_single_transaction(
                    &verified,
                    &resolver,
                    &code,
                    &AdapterLogSchema::new(state.id(), 0),
                    &aux,
                )
                .map_err(|e| anyhow::anyhow!("direct VM error: {e:?}"))?;
            eprintln!("direct VM status={status:?}");
        }
        match (seq, output.status()) {
            (0, TransactionStatus::Keep(ExecutionStatus::Success)) => (),
            (1, TransactionStatus::Keep(ExecutionStatus::MoveAbort { .. })) => (),
            _ => anyhow::bail!("unexpected transaction status: {:?}", output.status()),
        }
        let fee = output
            .try_extract_fee_statement()?
            .context("missing native FeeStatement")?;
        ensure!(
            fee.gas_used() == output.gas_used() && fee.storage_fee_refund() == 0,
            "unsupported or inconsistent fee"
        );
        let gross = fee
            .gas_used()
            .checked_mul(txn.gas_unit_price())
            .context("fee overflow")?;
        apply_outputs(&mut state.values, std::slice::from_ref(&output));
        state.version += 1;
        let payer_after = balance(&state, *sponsor.address())?;
        let holding_after = balance(&state, holding)?;
        ensure!(
            gross > 0
                && payer_before.checked_sub(payer_after) == Some(gross)
                && holding_after.checked_sub(holding_before) == Some(gross),
            "fee transfer mismatch"
        );
        ensure!(
            balance(&state, *sender.address())? == sender_before
                && supply(&state)? == initial_supply,
            "sender or supply changed"
        );
        println!("seq={seq} status={:?} gas={} price={} gross={} storage_charge={} refund={} payer={payer_before}->{payer_after} holding={holding_before}->{holding_after} sender={} supply={:?} root={:x}", output.status(), fee.gas_used(), txn.gas_unit_price(), gross, fee.storage_fee_used(), fee.storage_fee_refund(), sender_before, initial_supply, state_commitment(&state.values)?);
    }
    // The same signers must not be able to invoke the private system-only mint function.
    let cursor = |s: &Parent| -> Result<Vec<Vec<Vec<u8>>>> {
        ["next_index", "cumulative_rao", "prefix_digest"]
            .into_iter()
            .map(|fun| view(s, "tao_deposit", fun, vec![], vec![]))
            .collect()
    };
    let sequence = |s: &Parent| -> Result<u64> {
        Ok(bcs::from_bytes(
            &view(
                s,
                "account",
                "get_sequence_number",
                vec![],
                vec![bcs::to_bytes(sender.address())?],
            )?[0],
        )?)
    };
    let before_cursor = cursor(&state)?;
    let before_seq = sequence(&state)?;
    ensure!(before_seq == 2, "unexpected sender sequence after controls");
    let before_payer = balance(&state, *sponsor.address())?;
    let before_holding = balance(&state, holding)?;
    let before_sender = balance(&state, *sender.address())?;
    let refund: AccountAddress =
        "0xa02a00e549cb104f710d3fe6f2f83e91524d2a40c4ed831658a120883077f9a9".parse()?;
    let entry = EntryFunction::new(
        "0x1::tao_deposit".parse()?,
        Identifier::new("consume")?,
        vec![],
        vec![
            bcs::to_bytes(sender.address())?,
            bcs::to_bytes(&refund)?,
            bcs::to_bytes(&2u64)?,
            bcs::to_bytes(&1u64)?,
        ],
    );
    let txn = sender
        .transaction()
        .sequence_number(before_seq)
        .chain_id(chain)
        .gas_unit_price(100)
        .entry_function(entry)
        .fee_payer(sponsor.clone())
        .sign_fee_payer();
    txn.verify_signature()?;
    ensure!(
        txn.authenticator_ref().fee_payer_address() == Some(*sponsor.address()),
        "wrong negative-control sponsor"
    );
    fs::write(
        out_dir.join("parent-before-private.bcs"),
        ranvier_aptos_executor::wire::encode_parent(state.version, state.values.clone())?,
    )?;
    let output = vm
        .execute(&state, vec![txn.clone()], Mode::BothComparison)?
        .remove(0);
    fs::write(
        out_dir.join("transaction-private.bcs"),
        bcs::to_bytes(&txn)?,
    )?;
    fs::write(out_dir.join("output-private.bcs"), bcs::to_bytes(&output)?)?;
    ensure!(
        matches!(
            output.status(),
            TransactionStatus::Keep(ExecutionStatus::MiscellaneousError(Some(
                move_core_types::vm_status::StatusCode::EXECUTE_ENTRY_FUNCTION_CALLED_ON_NON_ENTRY_FUNCTION
            )))
        ),
        "unexpected private-function result: {:?}", output.status()
    );
    let status = format!("{:?}", output.status());
    let fee = output.try_extract_fee_statement()?;
    if matches!(output.status(), TransactionStatus::Discard(_)) {
        ensure!(
            output.write_set().write_op_iter().count() == 0 && output.gas_used() == 0,
            "discard changed state or consumed gas"
        );
    }
    apply_outputs(&mut state.values, std::slice::from_ref(&output));
    state.version += 1;
    let charged = before_payer
        .checked_sub(balance(&state, *sponsor.address())?)
        .context("negative control credited payer")?;
    let received = balance(&state, holding)?
        .checked_sub(before_holding)
        .context("holding shrank")?;
    ensure!(
        charged == received,
        "negative control fee transfer mismatch"
    );
    if let Some(fee) = fee {
        ensure!(
            fee.storage_fee_refund() == 0
                && fee.gas_used().checked_mul(txn.gas_unit_price()) == Some(charged),
            "negative control fee statement mismatch"
        );
    } else {
        ensure!(charged == 0, "charged without FeeStatement");
    }
    ensure!(
        cursor(&state)? == before_cursor
            && supply(&state)? == initial_supply
            && balance(&state, *sender.address())? == before_sender,
        "private call modified issuance state"
    );
    let after_seq = sequence(&state)?;
    if matches!(output.status(), TransactionStatus::Discard(_)) {
        ensure!(after_seq == before_seq, "discard advanced sequence");
    }
    fs::write(
        out_dir.join("parent-after-private.bcs"),
        ranvier_aptos_executor::wire::encode_parent(state.version, state.values.clone())?,
    )?;
    println!("private signed control status={status} gas={} charged={charged} sender_sequence={before_seq}->{after_seq} cursor_unchanged=true supply_unchanged=true", output.gas_used());
    Ok(())
}
