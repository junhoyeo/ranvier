//! Key-free re-execution of the local chain184 v9 withdrawal and nonce replay.
//! No proof, network submission, settlement authority or signer is involved.
use anyhow::{ensure, Context, Result};
use aptos_crypto::HashValue;
use aptos_types::on_chain_config::{CurrentTimeMicroseconds, OnChainConfig};
use aptos_types::transaction::{
    authenticator::{AccountAuthenticator, TransactionAuthenticator},
    ReplayProtector, TransactionPayload,
};
use aptos_types::transaction::{
    ExecutionStatus, SignedTransaction, TransactionOutput, TransactionStatus,
};
use move_core_types::{
    account_address::AccountAddress,
    identifier::Identifier,
    language_storage::{ModuleId, TypeTag},
};
use ranvier_aptos_executor::{
    apply_outputs, state_commitment, wire::encode_parent, AptosExecutor, ExecutionSettings,
    StateSnapshot,
};
use ranvier_core::Mode;
use ranvier_core::{
    sha256::{hex, sha256},
    tao_statement::{outbox_root, withdrawal_intent, Kind, Obligation},
};
use std::{fs, path::PathBuf};
#[derive(serde::Serialize, serde::Deserialize)]
struct Parent {
    tag: [u8; 8],
    version: u64,
    values: StateSnapshot,
}
impl aptos_types::state_store::TStateView for Parent {
    type Key = aptos_types::state_store::state_key::StateKey;
    fn next_version(&self) -> u64 {
        self.version + 1
    }
    fn get_usage(
        &self,
    ) -> aptos_types::state_store::StateViewResult<
        aptos_types::state_store::state_storage_usage::StateStorageUsage,
    > {
        Ok(aptos_types::state_store::state_storage_usage::StateStorageUsage::Untracked)
    }
    fn get_state_slot(
        &self,
        key: &Self::Key,
    ) -> aptos_types::state_store::StateViewResult<aptos_types::state_store::state_slot::StateSlot>
    {
        Ok(
            aptos_types::state_store::state_slot::StateSlot::from_db_get(
                self.values
                    .get(key)
                    .cloned()
                    .map(|value| (self.version, value)),
            ),
        )
    }
}
#[derive(serde::Deserialize)]
struct WithdrawalRequested {
    sender: AccountAddress,
    nonce: u64,
    amount: u64,
    beneficiary: Vec<u8>,
}

#[derive(serde::Deserialize)]
struct Consumed {
    instance: Vec<u8>,
    next_index: u64,
    cumulative_rao: u128,
    prefix_digest: Vec<u8>,
}

fn check_consumed(state: &Parent, expected_prefix: &str) -> Result<()> {
    let key = aptos_types::state_store::state_key::StateKey::resource(
        &AccountAddress::ONE,
        &"0x1::tao_deposit::Consumed".parse()?,
    )?;
    let value = state
        .values
        .get(&key)
        .context("missing consumed resource")?;
    let consumed: Consumed = bcs::from_bytes(value.bytes())?;
    ensure!(
        hex(&consumed.instance)
            == "888aae7782d1d362495064d9e347b67ec10d21cffe8b5defa896286ab85b9bdb"
            && consumed.next_index == 2
            && consumed.cumulative_rao == 1_000_100_000
            && hex(&consumed.prefix_digest) == expected_prefix,
        "wrong local consumed prefix"
    );
    Ok(())
}

fn supply(state: &Parent) -> Result<u128> {
    fn view<T: serde::de::DeserializeOwned>(
        state: &Parent,
        module: &str,
        function: &str,
        types: Vec<TypeTag>,
        args: Vec<Vec<u8>>,
    ) -> Result<T> {
        let values = aptos_vm::AptosVM::execute_view_function(
            state,
            ModuleId::new(AccountAddress::ONE, Identifier::new(module)?),
            Identifier::new(function)?,
            types,
            args,
            2_000_000,
        )
        .values
        .map_err(|e| anyhow::anyhow!("view {module}::{function}: {e:?}"))?;
        ensure!(values.len() == 1, "unexpected supply view count");
        Ok(bcs::from_bytes(&values[0])?)
    }
    let tao: TypeTag = "0x1::tao_coin::TaoCoin".parse()?;
    let total: Option<u128> = view(state, "coin", "supply", vec![tao.clone()], vec![])?;
    let coin: Option<u128> = view(state, "coin", "coin_supply", vec![tao], vec![])?;
    let fa: Option<u128> = view(
        state,
        "fungible_asset",
        "supply",
        vec!["0x1::fungible_asset::Metadata".parse()?],
        vec![bcs::to_bytes(&AccountAddress::TEN)?],
    )?;
    let (total, coin, fa) = (
        total.context("untracked total supply")?,
        coin.context("untracked coin supply")?,
        fa.context("untracked FA supply")?,
    );
    ensure!(
        coin.checked_add(fa) == Some(total),
        "supply components differ"
    );
    Ok(total)
}

fn main() -> Result<()> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let [profile, directory, publication_seconds, epoch, height] = args.as_slice() else {
        anyhow::bail!(
            "usage: chain184_linear_receipt_replay PROFILE CORPUS PUBLICATION_SECONDS EPOCH HEIGHT"
        )
    };
    let (parent_hash, parent_root, v10_root, v11_root, prefix) = match profile.as_str() {
        "historical" => (
            "8b24395a6053205cdcd22a3d4a9f23fcf9a1ddaa2856d99144542679292fd445",
            "a36f4934f8ab5cd6b7b6a95949bfef05fe5d65e0fa5be331d1b63f1730d5dab1",
            "6314e27a1a5c5e08450311ffe15c041c952021a9e60f311c29105f944bc9bba4",
            "c14f754416a0e64927603cfe191227dff9d9444b3a646dd18811ace426ab6838",
            "72e29d38cc95870de36e7a8963855ff90fe7ac851e8f5608724871d3c78bbd71",
        ),
        "fresh178" => (
            "228d3ca9261fddc0e8835a12ceecf01e3f02a493463506902b1ec7b5149bc7f1",
            "daa0838b18d63747e86c7f5e9c60fd0e4e95c5fe1013b7365679b570da057c7d",
            "5f5378b75da3fcf82e7777e3a5e9c0244869a2bdf2ad7aeac8c799a4856bf58d",
            "d46ad369ff885545ac63935c98e0962262a26750f620e54886848dd981786c12",
            "c2e312bac85759202426d13beabfdaac042bec83fc9619b53c59c2a64c65e8ec",
        ),
        _ => anyhow::bail!("unknown local lineage"),
    };
    let directory = PathBuf::from(directory);
    let publication_seconds: u64 = publication_seconds.parse()?;
    let epoch: u64 = epoch.parse()?;
    let height: u64 = height.parse()?;
    let parent_bytes = fs::read(directory.join("v9-parent.bcs"))?;
    ensure!(
        format!("{:x}", HashValue::sha3_256_of(&parent_bytes)) == parent_hash,
        "wrong v9 parent"
    );
    let mut parent: Parent = bcs::from_bytes(&parent_bytes)?;
    ensure!(
        parent.tag == *b"RVAPAR01"
            && parent.version == 9
            && bcs::to_bytes(&parent)? == parent_bytes
            && format!("{:x}", state_commitment(&parent.values)?) == parent_root,
        "untrusted v9 parent"
    );
    check_consumed(&parent, prefix)?;
    let mut facts = Vec::new();
    let vm = AptosExecutor::new(ExecutionSettings {
        concurrency_level: 1,
        ..Default::default()
    })?;
    for (step, tx_file, outputs_file, next_file, tx_digest, output_digest, next_root) in [
        (
            0,
            "withdraw-transaction.bcs",
            "withdraw-outputs.bcs",
            "v10-parent.bcs",
            "c177f128dff3a80269c9eecd87d3e5db4cc3d3ab2340efd8cf47bf9023197562",
            "09b2bc8949bcee0dabdf7e3b647ce5a4306f45226247815fb665fa1bf1fc8f2e",
            v10_root,
        ),
        (
            1,
            "replay-transaction.bcs",
            "replay-outputs.bcs",
            "v11-parent.bcs",
            "026b507ef75fb62b1566025b6701a90899e8de292a39f33f8a05b26414ce6681",
            "81b7120a672f726996d9f4b26b0bd09b27fea413cdbd948881dead188fcd071d",
            v11_root,
        ),
    ] {
        let tx_bytes = fs::read(directory.join(tx_file))?;
        ensure!(
            format!("{:x}", HashValue::sha3_256_of(&tx_bytes)) == tx_digest,
            "wrong signed input"
        );
        let tx: SignedTransaction = bcs::from_bytes(&tx_bytes)?;
        ensure!(
            bcs::to_bytes(&tx)? == tx_bytes && tx.chain_id().id() == 184,
            "invalid signed input"
        );
        tx.verify_signature()?;
        ensure!(
            matches!(tx.replay_protector(), ReplayProtector::SequenceNumber(n) if n == 4 + step),
            "wrong account sequence mode"
        );
        match tx.authenticator_ref() {
            TransactionAuthenticator::FeePayer {
                sender: AccountAuthenticator::Ed25519 { .. },
                secondary_signer_addresses,
                secondary_signers,
                fee_payer_signer: AccountAuthenticator::Ed25519 { .. },
                ..
            } if secondary_signer_addresses.is_empty() && secondary_signers.is_empty() => (),
            _ => anyhow::bail!("unsupported authenticator"),
        }
        let clock =
            CurrentTimeMicroseconds::fetch_config(&parent).context("missing parent clock")?;
        ensure!(
            u128::from(clock.microseconds) <= u128::from(publication_seconds) * 1_000_000,
            "parent clock after publication"
        );
        ensure!(
            tx.expiration_timestamp_secs() > publication_seconds,
            "transaction expired at publication"
        );
        let TransactionPayload::EntryFunction(entry) = tx.payload() else {
            anyhow::bail!("not an entry function")
        };
        ensure!(
            entry.module() == &"0x1::tao_withdraw".parse::<ModuleId>()?
                && entry.function().as_str() == "withdraw"
                && entry.ty_args().is_empty()
                && entry.args().len() == 3,
            "wrong withdrawal payload"
        );
        let nonce: u64 = bcs::from_bytes(&entry.args()[0])?;
        let amount: u64 = bcs::from_bytes(&entry.args()[1])?;
        let recipient: Vec<u8> = bcs::from_bytes(&entry.args()[2])?;
        ensure!(
            amount > 0 && recipient.len() == 32,
            "invalid withdrawal request"
        );
        let sender = tx.sender();
        let before_supply = supply(&parent)?;
        let expected_bytes = fs::read(directory.join(outputs_file))?;
        ensure!(
            format!("{:x}", HashValue::sha3_256_of(&expected_bytes)) == output_digest,
            "wrong retained outputs"
        );
        let expected: Vec<TransactionOutput> = bcs::from_bytes(&expected_bytes)?;
        let got = vm.execute(&parent, vec![tx], Mode::SequentialOnly)?;
        ensure!(got == expected && got.len() == 1, "complete output differs");
        if step == 0 {
            ensure!(
                got[0].status() == &TransactionStatus::Keep(ExecutionStatus::Success),
                "withdrawal failed"
            )
        } else {
            ensure!(
                matches!(got[0].status(),TransactionStatus::Keep(ExecutionStatus::MoveAbort {location,code:4,..}) if location == &move_core_types::vm_status::AbortLocation::Module("0x1::tao_withdraw".parse()?)),
                "replay not rejected"
            )
        }
        let clock_key = aptos_types::state_store::state_key::StateKey::on_chain_config::<
            CurrentTimeMicroseconds,
        >()?;
        ensure!(
            got[0]
                .write_set()
                .write_op_iter()
                .all(|(key, _)| key != &clock_key),
            "clock changed during execution"
        );
        let event_type: TypeTag = "0x1::tao_withdraw::WithdrawalRequested".parse()?;
        let events: Vec<_> = got[0]
            .events()
            .iter()
            .filter(|e| e.type_tag() == &event_type)
            .collect();
        let event = if step == 0 {
            ensure!(events.len() == 1, "expected exactly one withdrawal event");
            let event: WithdrawalRequested = bcs::from_bytes(events[0].event_data())?;
            ensure!(
                event.sender == sender
                    && event.nonce == nonce
                    && event.amount == amount
                    && event.beneficiary == recipient,
                "signed payload and event differ"
            );
            Some(event)
        } else {
            ensure!(events.is_empty(), "replay emitted withdrawal");
            None
        };
        apply_outputs(&mut parent.values, &got);
        parent.version = parent
            .version
            .checked_add(1)
            .ok_or_else(|| anyhow::anyhow!("version exhausted"))?;
        let after_supply = supply(&parent)?;
        check_consumed(&parent, prefix)?;
        ensure!(
            format!("{:x}", state_commitment(&parent.values)?) == next_root
                && encode_parent(parent.version, parent.values.clone())?
                    == fs::read(directory.join(next_file))?,
            "poststate mismatch"
        );
        let (outbox_count, outbox, request_hash, intent_hash) = if let Some(event) = event {
            ensure!(
                before_supply.checked_sub(after_supply) == Some(u128::from(event.amount)),
                "burn amount differs from request"
            );
            let mut request = b"ranvier/tao-withdrawal/request/v1\0".to_vec();
            request.extend_from_slice(event.sender.as_ref());
            request.extend_from_slice(&event.nonce.to_be_bytes());
            request.extend_from_slice(&event.amount.to_be_bytes());
            request.extend_from_slice(&event.beneficiary);
            let request = sha256(&request);
            ensure!(
                hex(&request) == "5bdc85eaf951d74a2c2d1c58c31490bcd5f92d9e400b41ee466c3e11d51156dc",
                "independent request reference differs"
            );
            let instance = *HashValue::from_hex(
                "888aae7782d1d362495064d9e347b67ec10d21cffe8b5defa896286ab85b9bdb",
            )?
            .as_ref();
            let intent = withdrawal_intent(&instance, &request);
            ensure!(
                hex(&intent) == "7c226e9fd31b7818f7aec69e97123a3f3b25b1e9029488c9ac8424ed8138290c",
                "independent intent reference differs"
            );
            let leaf = Obligation {
                instance,
                epoch,
                height,
                index: 0,
                intent,
                kind: Kind::Withdrawal,
                amount: event.amount,
                beneficiary: event
                    .beneficiary
                    .try_into()
                    .map_err(|_| anyhow::anyhow!("beneficiary length"))?,
            };
            let root = outbox_root(&[leaf]).context("invalid withdrawal leaf")?;
            (1, hex(&root), Some(hex(&request)), Some(hex(&intent)))
        } else {
            ensure!(before_supply == after_supply, "replay changed supply");
            (
                0,
                hex(&outbox_root(&[]).context("empty outbox")?),
                None,
                None,
            )
        };
        facts.push(serde_json::json!({
            "pre_version": parent.version - 1, "post_version": parent.version,
            "pre_root": if step == 0 { parent_root } else { v10_root },
            "post_root": next_root, "signed_tx_sha3": tx_digest, "outputs_sha3": output_digest,
            "supply_before_rao": before_supply.to_string(), "supply_after_rao": after_supply.to_string(),
            "signed_sender": hex(sender.as_ref()), "signed_nonce": nonce,
            "signed_amount_rao": amount, "signed_beneficiary": hex(&recipient),
            "outbox_count": outbox_count, "outbox_root": outbox,
            "request_digest": request_hash, "withdrawal_intent": intent_hash,
        }));
    }
    println!(
        "{}",
        serde_json::to_string_pretty(&serde_json::json!({
            "scope": "local native qualification only; not an authenticated head, publication or proof",
            "profile": profile, "parent_sha3": parent_hash, "consumed_count": 2,
            "consumed_cumulative_rao": "1000100000", "consumed_digest": prefix,
            "test_publication_seconds": publication_seconds, "test_epoch": epoch, "burn_height": height,
            "windows": facts,
        }))?
    );
    Ok(())
}
