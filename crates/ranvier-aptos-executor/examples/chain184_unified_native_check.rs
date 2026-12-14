// SPDX-License-Identifier: AGPL-3.0-or-later
//! Compare draft unified output against a native TEST-profile fixture.
//! Synthetic publications and provisional deposits; not L1 authority or a proof.
use anyhow::{ensure, Context as _, Result};
use aptos_crypto::HashValue;
use aptos_transaction_simulation::InMemoryStateStore;
use aptos_types::{
    on_chain_config::{CurrentTimeMicroseconds, OnChainConfig},
    transaction::SignedTransaction,
};
use ranvier_aptos_executor::{
    state_commitment,
    wire::{
        chain184_settlement::{BoundaryInput, Context, Publication},
        chain184_unified,
    },
    StateSnapshot,
};
use ranvier_core::{
    sha256::sha256,
    tao_deposit_witness::DepositWitness,
    tao_statement::{verify_inclusion, Inclusion},
};
use serde::{Deserialize, Serialize};
use std::{env, fs, path::Path};

#[derive(Serialize, Deserialize)]
struct Parent {
    tag: [u8; 8],
    version: u64,
    values: StateSnapshot,
}
fn fixed(n: u64) -> [u8; 32] {
    let mut b = [0u8; 32];
    b[24..].copy_from_slice(&n.to_be_bytes());
    b
}
fn boundary(w: &DepositWitness, old: bool) -> BoundaryInput {
    let p = if old { w.old } else { w.end };
    BoundaryInput {
        deposits_count: p.count,
        deposits_digest: p.digest,
        deposits_cumulative: p.cumulative_rao,
        supply: if old { 0 } else { p.cumulative_rao },
        issued_withdrawals: 0,
        issued_deposit_refunds: 0,
        fee_account_transferred: 0,
        escrow_deposited: 0,
        escrow_refunded: 0,
    }
}
#[allow(clippy::too_many_arguments)] // one argument per unified-context field
fn context(
    w: &DepositWitness,
    input: &[u8],
    old: bool,
    root: [u8; 32],
    version: u64,
    predecessor: [u8; 32],
    height: u64,
    timestamp: u64,
    count: u64,
) -> chain184_unified::UnifiedContext {
    chain184_unified::UnifiedContext {
        vault_native_account: [8; 32],
        statement: Context {
            vkey: [7; 32],
            predecessor,
            height,
            epoch: 7,
            mode: 0,
            pre_root: root,
            pre_version: version,
            old: boundary(w, old),
            publication: Publication {
                chain_id: fixed(42),
                inbox: [5; 20],
                ordered_inputs: *HashValue::sha3_256_of(input).as_ref(),
                input_count: count,
                predecessor,
                epoch: 7,
                mode: 0,
                visible_count: 2,
                eligible_count: 2,
                height: fixed(20),
                timestamp: fixed(timestamp),
                cutoff: fixed(18),
            },
        },
    }
}
fn main() -> Result<()> {
    let args: Vec<_> = env::args_os().skip(1).collect();
    let [deposit_path, issuance_witness_path, batch_dir, batch_witness_path, payment_witness_path, export_dir, timestamp_arg] =
        args.as_slice()
    else {
        anyhow::bail!("usage: chain184_unified_native_check DEPOSIT_INPUT ISSUANCE_WITNESS BATCH_DIR BATCH_WITNESS PAYMENT_WITNESS NEW_EXPORT_DIR PUBLICATION_TIMESTAMP_SECS")
    };
    let input = fs::read(deposit_path)?;
    let issuance_witness = fs::read(issuance_witness_path)?;
    let w = DepositWitness::decode(&input)
        .map_err(|e| anyhow::anyhow!("invalid deposit witness: {e:?}"))?;
    let dir = Path::new(batch_dir);
    let signed = fs::read(dir.join("transactions.bcs"))?;
    let batch_witness = fs::read(batch_witness_path)?;
    let parent: Parent = bcs::from_bytes(&fs::read(dir.join("parent.bcs"))?)?;
    let post: Parent = bcs::from_bytes(&fs::read(dir.join("poststate.bcs"))?)?;
    let outputs = fs::read(dir.join("outputs.bcs"))?;
    let issuance = ranvier_aptos_executor::wire::sparse_deposit_transition::execute_chain184_prepared_deposits_sparse(&input,&issuance_witness)?;
    let root = *state_commitment(&parent.values)?.as_ref();
    ensure!(
        root == issuance.post_state_root && parent.version == issuance.post_version,
        "lineage mismatch"
    );
    let state = InMemoryStateStore::new_with_state_values(parent.values.clone());
    let clock = CurrentTimeMicroseconds::fetch_config(&state).context("no clock")?;
    let timestamp: u64 = timestamp_arg
        .to_str()
        .context("timestamp not UTF-8")?
        .parse()?;
    ensure!(
        u128::from(clock.microseconds) <= u128::from(timestamp) * 1_000_000,
        "publication timestamp precedes Move clock"
    );
    let a = chain184_unified::execute_issuance(
        &input,
        &issuance_witness,
        context(
            &w,
            &input,
            true,
            w.pre_state_root,
            0,
            [0; 32],
            1,
            timestamp,
            2,
        ),
    )?;
    let predecessor = sha256(&a);
    let b = chain184_unified::execute_signed(
        &batch_witness,
        &signed,
        context(
            &w,
            &signed,
            false,
            root,
            parent.version,
            predecessor,
            2,
            timestamp,
            2,
        ),
    )?;
    ensure!(a.len() == 873 && b.public.len() == 873, "wrong public size");
    ensure!(
        b.statement.post_state_root == *state_commitment(&post.values)?.as_ref()
            && b.statement.post_version == post.version
            && b.statement.outputs == *HashValue::sha3_256_of(&outputs).as_ref(),
        "native parity mismatch"
    );
    let leaf = b.withdrawal.context("missing withdrawal")?;
    ensure!(
        leaf.index == 0
            && leaf.amount == 40_000
            && b.statement.outbox_count == 1
            && verify_inclusion(
                &b.statement.outbox_root,
                1,
                &leaf,
                &Inclusion {
                    count: 1,
                    index: 0,
                    siblings: vec![]
                }
            ),
        "invalid withdrawal inclusion"
    );
    let payment_signed = fs::read(dir.join("payment-only-transactions.bcs"))?;
    let payment_witness = fs::read(payment_witness_path)?;
    let payment = chain184_unified::execute_signed(
        &payment_witness,
        &payment_signed,
        context(
            &w,
            &payment_signed,
            false,
            root,
            parent.version,
            predecessor,
            2,
            timestamp,
            1,
        ),
    )?;
    let payment_post: Parent = bcs::from_bytes(&fs::read(dir.join("payment-only-poststate.bcs"))?)?;
    let payment_outputs = fs::read(dir.join("payment-only-outputs.bcs"))?;
    ensure!(
        payment.statement.outbox_count == 0
            && payment.statement.outbox_root == [0; 32]
            && payment.withdrawal.is_none()
            && payment.statement.post_state_root
                == *state_commitment(&payment_post.values)?.as_ref()
            && payment.statement.outputs == *HashValue::sha3_256_of(&payment_outputs).as_ref(),
        "payment-only outbox or native parity mismatch"
    );
    let signed_txns: Vec<SignedTransaction> = bcs::from_bytes(&signed)?;
    let expired_at = signed_txns
        .iter()
        .map(|tx| tx.expiration_timestamp_secs())
        .min()
        .context("empty signed vector")?;
    let mut expired = context(
        &w,
        &signed,
        false,
        root,
        parent.version,
        predecessor,
        2,
        timestamp,
        2,
    );
    expired.statement.publication.timestamp = fixed(expired_at);
    let error = chain184_unified::execute_signed(&batch_witness, &signed, expired)
        .err()
        .context("expired transaction accepted")?;
    ensure!(
        format!("{error:#}").contains("expired signed transaction"),
        "wrong expiry guard: {error:#}"
    );
    let mut wrong = context(
        &w,
        &signed,
        false,
        root,
        parent.version,
        predecessor,
        2,
        timestamp,
        2,
    );
    wrong.statement.publication.ordered_inputs[0] ^= 1;
    ensure!(
        chain184_unified::execute_signed(&batch_witness, &signed, wrong).is_err(),
        "wrong ordered input accepted"
    );
    let mut wrong = context(
        &w,
        &signed,
        false,
        root,
        parent.version,
        predecessor,
        2,
        timestamp,
        2,
    );
    wrong.statement.pre_root[0] ^= 1;
    ensure!(
        chain184_unified::execute_signed(&batch_witness, &signed, wrong).is_err(),
        "wrong parent root accepted"
    );
    let mut wrong = context(
        &w,
        &signed,
        false,
        root,
        parent.version,
        predecessor,
        2,
        timestamp,
        2,
    );
    wrong.statement.old.deposits_digest[0] ^= 1;
    ensure!(
        chain184_unified::execute_signed(&batch_witness, &signed, wrong).is_err(),
        "wrong prefix accepted"
    );
    let mut wrong = context(
        &w,
        &signed,
        false,
        root,
        parent.version,
        predecessor,
        2,
        timestamp,
        2,
    );
    wrong.statement.vkey[0] ^= 1;
    let changed = chain184_unified::execute_signed(&batch_witness, &signed, wrong)?;
    ensure!(
        changed.public != b.public,
        "vkey did not bind public values"
    );
    let mut wrong = context(
        &w,
        &signed,
        false,
        root,
        parent.version,
        predecessor,
        2,
        timestamp,
        2,
    );
    wrong.statement.publication.visible_count += 1;
    wrong.statement.publication.eligible_count += 1;
    let error = chain184_unified::execute_signed(&batch_witness, &signed, wrong)
        .err()
        .context("later eligible deposit accepted")?;
    ensure!(
        format!("{error:#}").contains("later deposits unsupported by closed TEST profile"),
        "later-deposit control did not reach compatibility guard: {error:#}"
    );
    let mut wrong = context(
        &w,
        &signed,
        false,
        root,
        parent.version,
        predecessor,
        2,
        timestamp,
        2,
    );
    wrong.vault_native_account = leaf.beneficiary;
    let error = chain184_unified::execute_signed(&batch_witness, &signed, wrong)
        .err()
        .context("vault-self beneficiary accepted")?;
    ensure!(
        format!("{error:#}").contains("withdrawal beneficiary is vault account"),
        "self-beneficiary control did not reach recipient guard: {error:#}"
    );
    let mut rows: Vec<ranvier_aptos_executor::authenticated_state::WitnessRow> =
        bcs::from_bytes(&batch_witness)?;
    let owner: move_core_types::account_address::AccountAddress =
        "0x76aaf2a5d183ad4395350f5e5c36908947caacea260d384e9348b9656419e554".parse()?;
    let module = aptos_types::state_store::state_key::StateKey::module(
        &owner,
        move_core_types::ident_str!("fixture_alpha"),
    );
    rows.iter_mut()
        .find(|row| row.key == module)
        .context("module witness missing")?
        .value = None;
    ensure!(
        chain184_unified::execute_signed(
            &bcs::to_bytes(&rows)?,
            &signed,
            context(
                &w,
                &signed,
                false,
                root,
                parent.version,
                predecessor,
                2,
                timestamp,
                2
            )
        )
        .is_err(),
        "altered module opening accepted"
    );
    for name in [
        "upgrade-transaction.bcs",
        "type-swapped-withdrawal.bcs",
        "disallowed-entry.bcs",
    ] {
        let tx: SignedTransaction = bcs::from_bytes(&fs::read(dir.join(name))?)?;
        tx.clone().verify_signature()?;
        let bad = bcs::to_bytes(&vec![tx])?;
        let error = chain184_unified::execute_signed(
            &batch_witness,
            &bad,
            context(
                &w,
                &bad,
                false,
                root,
                parent.version,
                predecessor,
                2,
                timestamp,
                1,
            ),
        )
        .err()
        .context("invalid control accepted")?;
        let expected = if name == "upgrade-transaction.bcs" {
            "unsupported replay protector or wrong sender sequence"
        } else if name == "type-swapped-withdrawal.bcs" {
            "unsupported withdrawal entry"
        } else {
            "unsupported entry"
        };
        ensure!(
            format!("{error:#}").contains(expected),
            "control did not reach expected transaction guard: {error:#}"
        );
    }
    // Synthetic-only interpreter inputs and independently computed references.
    // This vkey is a placeholder; a real deployment uses the exact ELF vkey.
    fs::create_dir(export_dir)?;
    let export = Path::new(export_dir);
    fs::write(
        export.join("issuance-context.bcs"),
        bcs::to_bytes(&context(
            &w,
            &input,
            true,
            w.pre_state_root,
            0,
            [0; 32],
            1,
            timestamp,
            2,
        ))?,
    )?;
    fs::write(
        export.join("signed-context.bcs"),
        bcs::to_bytes(&context(
            &w,
            &signed,
            false,
            root,
            parent.version,
            predecessor,
            2,
            timestamp,
            2,
        ))?,
    )?;
    fs::write(
        export.join("payment-context.bcs"),
        bcs::to_bytes(&context(
            &w,
            &payment_signed,
            false,
            root,
            parent.version,
            predecessor,
            2,
            timestamp,
            1,
        ))?,
    )?;
    fs::write(export.join("issuance-expected-public.bin"), &a)?;
    fs::write(export.join("signed-expected-public.bin"), &b.public)?;
    fs::write(export.join("payment-expected-public.bin"), &payment.public)?;
    println!("native parity, empty payment outbox, and signed upgrade/type-swap rejection passed; A={} B={} withdrawal={}",
        ranvier_core::sha256::hex(&sha256(&a)),ranvier_core::sha256::hex(&sha256(&b.public)),leaf.amount);
    Ok(())
}
