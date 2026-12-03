//! Three isolated local runs of the same signed payment on native VM state.
use super::{sequence, tao, tao_genesis};
use anyhow::{ensure, Context, Result};
use aptos_transaction_simulation::{Account, InMemoryStateStore, SimulationStateStore};
use aptos_types::{
    account_config::RotationProofChallenge,
    transaction::{
        EntryFunction, ExecutionStatus, SignedTransaction, TransactionOutput, TransactionStatus,
    },
};
use ed25519_dalek::{Keypair, PublicKey, SecretKey, Signer};
use move_core_types::{
    account_address::AccountAddress, identifier::Identifier, language_storage::TypeTag,
    vm_status::StatusCode,
};
use ranvier_aptos_executor::{
    profile::{encode_test_tao_batch, test_tao_spec},
    state_commitment,
    wire::encode_parent,
    AptosExecutor,
};
use ranvier_core::Mode;
use serde_json::json;
use std::{fs, path::Path};

fn single(
    vm: &AptosExecutor,
    state: &InMemoryStateStore,
    tx: &SignedTransaction,
) -> Result<TransactionOutput> {
    tx.verify_signature()?;
    let outputs = vm.execute(state, vec![tx.clone()], Mode::SequentialOnly)?;
    let parallel = vm.execute(state, vec![tx.clone()], Mode::ParallelOnly)?;
    ensure!(
        outputs.len() == 1 && bcs::to_bytes(&outputs)? == bcs::to_bytes(&parallel)?,
        "native outputs disagree"
    );
    Ok(outputs.into_iter().next().unwrap())
}
fn setup(vm: &AptosExecutor, state: &InMemoryStateStore, tx: SignedTransaction) -> Result<()> {
    let output = single(vm, state, &tx)?;
    ensure!(
        output.status() == &TransactionStatus::Keep(ExecutionStatus::Success),
        "setup failed: {:?}",
        output.status()
    );
    state.apply_write_set(output.write_set())?;
    Ok(())
}

pub fn qualify(
    baseline: &InMemoryStateStore,
    vm: &AptosExecutor,
    export: &Path,
    mut version: u64,
) -> Result<()> {
    let dir = export.join("admission");
    fs::create_dir(&dir)?;
    let fork = |s: &InMemoryStateStore| InMemoryStateStore::new_with_state_values(s.to_btree_map());
    let state = fork(baseline);
    let (owner, sponsor, agent, provider) = tao_genesis::actors();
    let alpha: TypeTag = "0xa11ce::fixture_alpha::Alpha".parse()?;
    let entry = |module: &str, name: &str, types, args| -> Result<_> {
        Ok(EntryFunction::new(
            module.parse()?,
            Identifier::new(name)?,
            types,
            args,
        ))
    };
    let chain = state.get_chain_id()?;
    let sign = |s: &InMemoryStateStore, who: &Account, payload| -> Result<_> {
        let b = who
            .transaction()
            .sequence_number(sequence(s, who)?)
            .chain_id(chain)
            .gas_unit_price(100)
            .entry_function(payload);
        Ok(if who.address() == sponsor.address() {
            b.sign()
        } else {
            b.fee_payer(sponsor.clone()).sign_fee_payer()
        })
    };
    let transfer = |ty, to: &Account, amount: u64| {
        entry(
            "0x1::aptos_account",
            "transfer_coins",
            vec![ty],
            vec![bcs::to_bytes(to.address())?, bcs::to_bytes(&amount)?],
        )
    };
    let vault = "0xa11ce::payment_vault";
    // The baseline provider returns the 17 Alpha it received. The agent keeps
    // five in its wallet and puts twelve in a new vault under its own address.
    for (who, payload) in [
        (&provider, transfer(alpha.clone(), &agent, 17)?),
        (
            &agent,
            entry(vault, "create_vault", vec![alpha.clone()], vec![])?,
        ),
        (
            &agent,
            entry(
                vault,
                "fund_vault",
                vec![alpha.clone()],
                vec![bcs::to_bytes(agent.address())?, bcs::to_bytes(&12u64)?],
            )?,
        ),
        (
            &agent,
            entry(
                vault,
                "issue_capability",
                vec![alpha.clone()],
                vec![
                    bcs::to_bytes(agent.address())?,
                    bcs::to_bytes(&12u64)?,
                    bcs::to_bytes(&u64::MAX)?,
                    bcs::to_bytes(&0u64)?,
                    bcs::to_bytes(&2u64)?,
                    bcs::to_bytes(&vec![provider.address()])?,
                ],
            )?,
        ),
    ] {
        setup(vm, &state, sign(&state, who, payload)?)?;
        version += 1;
    }
    let tx = sign(
        &state,
        &agent,
        entry(
            "0xa11ce::fixture_alpha",
            "pay",
            vec![],
            vec![
                bcs::to_bytes(agent.address())?,
                bcs::to_bytes(&0u64)?,
                bcs::to_bytes(provider.address())?,
                bcs::to_bytes(&7u64)?,
            ],
        )?,
    )?;
    ensure!(
        tx.sender() == *agent.address()
            && tx.authenticator_ref().fee_payer_address() == Some(*sponsor.address())
    );
    fs::write(dir.join("payment.signed.bcs"), bcs::to_bytes(&tx)?)?;
    let holdings = |s: &InMemoryStateStore| -> Result<Vec<u64>> {
        let mut out = Vec::new();
        for (module, func, who) in [
            ("0x1::coin", "balance", &owner),
            ("0x1::coin", "balance", &agent),
            ("0x1::coin", "balance", &provider),
            ("0x1::coin", "balance", &sponsor),
            (vault, "vault_balance", &owner),
            (vault, "vault_balance", &agent),
        ] {
            let values = aptos_vm::AptosVM::execute_view_function(
                s,
                module.parse()?,
                Identifier::new(func)?,
                vec![alpha.clone()],
                vec![bcs::to_bytes(who.address())?],
                2_000_000,
            )
            .values
            .map_err(|e| anyhow::anyhow!("{func}: {e:?}"))?;
            out.push(bcs::from_bytes(&values[0])?);
        }
        Ok(out)
    };
    let mut records = Vec::new();
    for (name, discard) in [
        ("funded", None),
        (
            "low_balance",
            Some(StatusCode::INSUFFICIENT_BALANCE_FOR_TRANSACTION_FEE),
        ),
        ("rotated_key", Some(StatusCode::INVALID_AUTH_KEY)),
    ] {
        let branch = fork(&state);
        if name == "low_balance" {
            let amount = tao(&branch, &sponsor)?
                .checked_sub(1_000_000)
                .context("sponsor already underfunded")?;
            setup(
                vm,
                &branch,
                sign(
                    &branch,
                    &sponsor,
                    transfer("0x1::tao_coin::TaoCoin".parse()?, &owner, amount)?,
                )?,
            )?;
            ensure!(tao(&branch, &sponsor)? < tx.max_gas_amount() * tx.gas_unit_price());
        } else if name == "rotated_key" {
            // Normal account key rotation, signed by both local fixture keys.
            // The payment bytes are unchanged; no invalid signatures are made.
            let keypair = |seed: &[u8]| -> Result<Keypair> {
                let secret = SecretKey::from_bytes(seed)?;
                Ok(Keypair {
                    public: PublicKey::from(&secret),
                    secret,
                })
            };
            let current = keypair(&sponsor.privkey.to_bytes())?;
            let next = keypair(&[160u8; 32])?;
            let pk = next.public.to_bytes().to_vec();
            let proof = bcs::to_bytes(&RotationProofChallenge {
                account_address: AccountAddress::ONE,
                module_name: "account".into(),
                struct_name: "RotationProofChallenge".into(),
                sequence_number: sequence(&branch, &sponsor)?,
                originator: *sponsor.address(),
                current_auth_key: AccountAddress::from_bytes(sponsor.auth_key())?,
                new_public_key: pk.clone(),
            })?;
            let rotate = entry(
                "0x1::account",
                "rotate_authentication_key",
                vec![],
                vec![
                    bcs::to_bytes(&0u8)?,
                    bcs::to_bytes(&sponsor.pubkey.to_bytes())?,
                    bcs::to_bytes(&0u8)?,
                    bcs::to_bytes(&pk)?,
                    bcs::to_bytes(&current.sign(&proof).to_bytes().to_vec())?,
                    bcs::to_bytes(&next.sign(&proof).to_bytes().to_vec())?,
                ],
            )?;
            setup(vm, &branch, sign(&branch, &sponsor, rotate)?)?;
        }
        let before = branch.to_btree_map();
        let alpha_before = holdings(&branch)?;
        let gas_before = tao(&branch, &sponsor)?;
        let agent_before = tao(&branch, &agent)?;
        let seq_before = [sequence(&branch, &agent)?, sequence(&branch, &sponsor)?];
        ensure!(alpha_before == [0, 5, 0, 0, 83, 12] && agent_before == 0);
        let output = single(vm, &branch, &tx)?;
        branch.apply_write_set(output.write_set())?;
        let after = branch.to_btree_map();
        let alpha_after = holdings(&branch)?;
        let gas_after = tao(&branch, &sponsor)?;
        let seq_after = [sequence(&branch, &agent)?, sequence(&branch, &sponsor)?];
        let fee = output.try_extract_fee_statement()?;
        let agent_after = tao(&branch, &agent)?;
        ensure!(agent_after == 0);
        if let Some(code) = discard {
            ensure!(
                output.status() == &TransactionStatus::Discard(code),
                "{name}: {:?}",
                output.status()
            );
            ensure!(
                output.write_set().write_op_iter().next().is_none()
                    && output.events().is_empty()
                    && output.gas_used() == 0
                    && fee.is_none()
            );
            ensure!(
                after == before
                    && seq_after == seq_before
                    && gas_after == gas_before
                    && alpha_after == alpha_before
            );
        } else {
            ensure!(output.status() == &TransactionStatus::Keep(ExecutionStatus::Success));
            let fee = fee.context("missing sponsor charge")?;
            ensure!(
                fee.gas_used() == output.gas_used()
                    && gas_before > gas_after
                    && gas_before - gas_after
                        == fee.gas_used() * tx.gas_unit_price() - fee.storage_fee_refund()
            );
            ensure!(
                alpha_after == [0, 5, 7, 0, 83, 5]
                    && seq_after == [seq_before[0] + 1, seq_before[1]]
            );
        }
        let root = state_commitment(&before)?;
        let after_root = state_commitment(&after)?;
        let parent_version = version + u64::from(discard.is_some()); // branch setup transaction
        fs::write(
            dir.join(format!("{name}.batch.bcs")),
            encode_test_tao_batch(
                &test_tao_spec(&before)?,
                parent_version,
                root,
                std::slice::from_ref(&tx),
            )?,
        )?;
        fs::write(
            dir.join(format!("{name}.parent.bcs")),
            encode_parent(parent_version, before)?,
        )?;
        fs::write(
            dir.join(format!("{name}.outputs.bcs")),
            bcs::to_bytes(std::slice::from_ref(&output))?,
        )?;
        if discard.is_none() {
            fs::write(
                dir.join("funded.post.bcs"),
                encode_parent(parent_version + 1, after)?,
            )?;
        }
        records.push(json!({
            "case": name, "status": format!("{:?}",output.status()),
            "parent_version": parent_version, "root_before":format!("{root:x}"), "root_after":format!("{after_root:x}"),
            "alpha_before":alpha_before, "alpha_after":alpha_after,
            "agent_rao_before":agent_before, "agent_rao_after":agent_after,
            "sponsor_rao_before":gas_before, "sponsor_rao_after":gas_after,
            "sequences_before":seq_before, "sequences_after":seq_after,
            "gas_used":output.gas_used(), "writes":output.write_set().write_op_iter().count(), "events":output.events().len()
        }));
    }
    let report = json!({
        "alpha_order":["owner_wallet","agent_wallet","provider_wallet","sponsor_wallet","owner_vault","agent_vault"],
        "sequence_order":["agent","sponsor"], "max_gas":tx.max_gas_amount(), "price_rao":tx.gas_unit_price(), "cases":records
    });
    fs::write(
        dir.join("readback.json"),
        serde_json::to_vec_pretty(&report)?,
    )?;
    Ok(())
}
