// SPDX-License-Identifier: AGPL-3.0-or-later
//! Batched settlement prototype tests. The in-process unit tests live in
//! `wire::chain184_batch`; these integration tests run the full batch replay
//! over a captured sparse witness when the local fixture directory is
//! provided through `RANVIER_CHAIN184_BATCH_DIR` (produced by
//! `chain184_batch_fixture` + `chain184_batch_replay`), and otherwise skip
//! with an explicit message. Nothing here is proof-eligible or L1 authority.
#[path = "../examples/support/batch_lineage.rs"]
mod batch_lineage;
use anyhow::{Context, Result};
use aptos_types::transaction::{SignedTransaction, TransactionOutput, TransactionStatus};
use move_core_types::{identifier::Identifier, language_storage::ModuleId};
use ranvier_aptos_executor::{
    authenticated_state::WitnessState,
    state_commitment,
    wire::{chain184_batch, chain83_alpha::TrustedPins},
    StateSnapshot,
};
use std::{env, path::Path};

#[derive(serde::Deserialize)]
struct Parent {
    tag: [u8; 8],
    version: u64,
    values: StateSnapshot,
}

fn load_dir() -> Option<String> {
    let dir = env::var("RANVIER_CHAIN184_BATCH_DIR").ok()?;
    for name in [
        "parent.bcs",
        "transactions.bcs",
        "outputs.bcs",
        "poststate.bcs",
        "witness.bcs",
    ] {
        if !Path::new(&dir).join(name).exists() {
            panic!("RANVIER_CHAIN184_BATCH_DIR is missing {name}");
        }
    }
    Some(dir)
}

fn pins_from(parent: &Parent, txns: &[SignedTransaction]) -> Result<TrustedPins> {
    let first = txns.first().context("empty batch")?;
    let args = match first.payload() {
        aptos_types::transaction::TransactionPayload::EntryFunction(entry) => entry.clone(),
        other => anyhow::bail!("unsupported payload: {other:?}"),
    };
    let owner: move_core_types::account_address::AccountAddress = bcs::from_bytes(&args.args()[0])?;
    let provider: move_core_types::account_address::AccountAddress =
        bcs::from_bytes(&args.args()[2])?;
    let root = state_commitment(&parent.values)?;
    let module_hash = |name: &str| -> Result<aptos_crypto::HashValue> {
        let key = aptos_types::state_store::state_key::StateKey::module_id(&ModuleId::new(
            owner,
            Identifier::new(name)?,
        ));
        Ok(aptos_crypto::HashValue::sha3_256_of(
            parent
                .values
                .get(&key)
                .with_context(|| format!("module {name} absent"))?
                .bytes(),
        ))
    };
    Ok(TrustedPins {
        parent_version: parent.version,
        parent_root: root,
        framework_digest: ranvier_aptos_executor::profile::framework_digest(&parent.values)?,
        owner,
        agent: first.sender(),
        payer: first
            .authenticator_ref()
            .fee_payer_address()
            .context("missing payer")?,
        provider,
        fee_holding: aptos_types::account_address::create_resource_address(
            move_core_types::account_address::AccountAddress::ONE,
            b"ranvier fee holding",
        ),
        fixture_module_sha3: module_hash("fixture_alpha")?,
        vault_module_sha3: module_hash("payment_vault")?,
    })
}

#[test]
fn batch_replay_matches_full_state_reference_with_mid_batch_abort() {
    let Some(dir) = load_dir() else {
        eprintln!("skipping: RANVIER_CHAIN184_BATCH_DIR not set");
        return;
    };
    let dir = Path::new(&dir);
    let parent: Parent =
        bcs::from_bytes(&std::fs::read(dir.join("parent.bcs")).unwrap()).expect("parent BCS");
    assert_eq!(parent.tag, *b"RVAPAR01");
    let txns: Vec<SignedTransaction> =
        bcs::from_bytes(&std::fs::read(dir.join("transactions.bcs")).unwrap())
            .expect("transactions BCS");
    let expected_outputs = std::fs::read(dir.join("outputs.bcs")).unwrap();
    let poststate: Parent =
        bcs::from_bytes(&std::fs::read(dir.join("poststate.bcs")).unwrap()).expect("poststate BCS");
    let witness_bytes = std::fs::read(dir.join("witness.bcs")).unwrap();
    let pins = pins_from(&parent, &txns).expect("pins");
    let root = state_commitment(&parent.values).unwrap();
    let witness = WitnessState::new(root, parent.version, &witness_bytes).expect("witness");
    let signed_bcs = bcs::to_bytes(&txns).unwrap();
    let context = chain184_batch::BatchContext {
        instance: [
            0x88, 0x8a, 0xae, 0x77, 0x82, 0xd1, 0xd3, 0x62, 0x49, 0x50, 0x64, 0xd9, 0xe3, 0x47,
            0xb6, 0x7e, 0xc1, 0x0d, 0x21, 0xcf, 0xfe, 0x8b, 0x5d, 0xef, 0xa8, 0x96, 0x28, 0x6a,
            0xb8, 0x5b, 0x9b, 0xdb,
        ],
        epoch: 0,
        height: 0,
    };
    let observation = batch_lineage::execute_batch(&witness, &signed_bcs, &pins, &context)
        .expect("batch replay over sparse witness");
    // One witness, one VM: outputs byte-equal to the full-state reference.
    assert_eq!(observation.outputs_bcs, expected_outputs);
    assert_eq!(
        observation.final_root,
        state_commitment(&poststate.values).unwrap()
    );
    assert_eq!(observation.final_version, poststate.version);
    assert_eq!(observation.statuses.len(), txns.len());
    assert_eq!(observation.fees.len(), txns.len());
    assert_eq!(observation.payment_states.len(), txns.len() + 1);
    assert_eq!(observation.tx_roots.len(), txns.len());
    witness.ensure_no_extra().expect("witness closure");
    // A failing transaction is recorded with its fee and never aborts the
    // batch: at least one kept abort must exist, carry a nonzero fee, and be
    // followed by successful payments.
    let outputs: Vec<TransactionOutput> = bcs::from_bytes(&observation.outputs_bcs).unwrap();
    let mut abort_positions = Vec::new();
    for (index, status) in observation.statuses.iter().enumerate() {
        match status {
            chain184_batch::BatchTxStatus::Success => {}
            chain184_batch::BatchTxStatus::KeptAbort { code } => {
                assert_eq!(*code, 204, "expected budget-exceeded abort");
                abort_positions.push(index);
                assert!(
                    observation.fees[index].fee_transfer > 0,
                    "kept abort recorded without a fee"
                );
                assert_eq!(
                    observation.alpha_effects[index].paid, 0,
                    "abort row must not pay"
                );
                assert_eq!(observation.alpha_effects[index].abort_code, 204);
                // The abort did not change application state.
                assert_eq!(
                    observation.payment_states[index],
                    observation.payment_states[index + 1],
                    "kept abort changed Alpha state"
                );
                assert!(matches!(
                    outputs[index].status(),
                    TransactionStatus::Keep(aptos_types::transaction::ExecutionStatus::MoveAbort {
                        code: 204,
                        ..
                    })
                ));
            }
        }
    }
    assert!(
        !abort_positions.is_empty(),
        "fixture must contain a kept abort"
    );
    let last_abort = *abort_positions.last().unwrap();
    assert!(
        last_abort + 1 < txns.len(),
        "no successful payment after the mid-batch abort"
    );
    // The batch fee totals aggregate every transaction, aborts included.
    let inflow: u128 = observation.fees.iter().map(|f| f.fee_transfer).sum();
    assert_eq!(inflow, observation.holding_inflow_rao);
    let principal: u128 = observation
        .fees
        .iter()
        .map(|f| f.principal.slot.added_rao + f.principal.bytes.added_rao)
        .sum();
    assert_eq!(principal, observation.new_refundable_principal_rao);
    assert_eq!(
        observation.holding_inflow_rao - observation.new_refundable_principal_rao,
        observation.non_storage_remainder_rao
    );
    // Withdrawal obligations: when the fixture carries the appended
    // withdrawal, the outbox must be non-empty, bind the withdrawn amount,
    // and the supply observation must show the decrease.
    if let Some(withdrawal) = &observation.withdrawal {
        assert_eq!(observation.outbox_count, 1);
        assert_ne!(observation.outbox_root, [0u8; 32]);
        assert!(withdrawal.obligation.bytes().is_some());
        assert!(withdrawal.amount > 0);
        assert_eq!(observation.withdrawn_rao, u128::from(withdrawal.amount));
        let before_total = observation
            .tao_supply
            .first()
            .and_then(|s| s.total)
            .expect("pre supply");
        let after_total = observation
            .tao_supply
            .last()
            .and_then(|s| s.total)
            .expect("post supply");
        assert_eq!(before_total - after_total, u128::from(withdrawal.amount));
        // The withdrawal did not touch the payment state rows.
        let index = withdrawal.index;
        assert_eq!(
            observation.payment_states[index],
            observation.payment_states[index + 1],
            "withdrawal changed Alpha state"
        );
    } else {
        assert_eq!(observation.outbox_count, 0);
        assert_eq!(
            observation.outbox_root,
            ranvier_core::tao_statement::EMPTY_OUTBOX_ROOT
        );
        assert_eq!(observation.withdrawn_rao, 0);
    }
    let expects_withdrawal = matches!(
        txns.last().map(SignedTransaction::payload),
        Some(aptos_types::transaction::TransactionPayload::EntryFunction(entry))
            if entry.module() == &"0x1::tao_withdraw".parse::<ModuleId>().unwrap()
                && entry.function().as_str() == "withdraw"
    );
    assert_eq!(observation.withdrawal.is_some(), expects_withdrawal);
    if expects_withdrawal {
        // A transaction ordinal is not an outbox position. Payments precede the
        // withdrawal, but its singleton outbox proof must use leaf index zero.
        let withdrawal = observation.withdrawal.as_ref().expect("missing withdrawal");
        assert!(withdrawal.index > 0, "payments must precede the withdrawal");
        assert_eq!(withdrawal.index, txns.len() - 1);
        assert_eq!(withdrawal.obligation.index, 0);
        let proof = ranvier_core::tao_statement::inclusion_for(&[withdrawal.obligation], 0)
            .expect("singleton inclusion proof");
        assert!(ranvier_core::tao_statement::verify_inclusion(
            &observation.outbox_root,
            observation.outbox_count,
            &withdrawal.obligation,
            &proof,
        ));
        let mut misindexed = withdrawal.obligation;
        misindexed.index = withdrawal.index as u64;
        assert!(!ranvier_core::tao_statement::verify_inclusion(
            &observation.outbox_root,
            observation.outbox_count,
            &misindexed,
            &proof,
        ));

        // This profile has no multi-withdrawal outbox; reject a second request.
        let mut two_withdrawals = txns.clone();
        two_withdrawals.push(txns[withdrawal.index].clone());
        let error = batch_lineage::execute_batch(
            &witness,
            &bcs::to_bytes(&two_withdrawals).unwrap(),
            &pins,
            &context,
        )
        .err()
        .expect("two withdrawals must be rejected");
        assert_eq!(error.to_string(), "multiple withdrawals unsupported");
    }

    // Negative controls: a reordered batch and a tampered signature reject.
    let mut reordered = txns.clone();
    reordered.swap(0, 1);
    assert!(batch_lineage::execute_batch(
        &witness,
        &bcs::to_bytes(&reordered).unwrap(),
        &pins,
        &context
    )
    .is_err());
    let mut tampered = signed_bcs.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 1;
    let signature_error = batch_lineage::execute_batch(&witness, &tampered, &pins, &context)
        .err()
        .expect("tampered signature must be rejected");
    assert_eq!(signature_error.to_string(), "invalid signature");
}
