//! Local qualification only. Caller-supplied records are NOT authenticated settlement.
//! Never wire this adapter to a network or L1 payout without guest verification of
//! independently stored eligible historical records and a new transition domain.
use anyhow::{ensure, Result};
use aptos_crypto::HashValue;
use aptos_types::{
    fee_statement::FeeStatement,
    state_store::StateView,
    transaction::{ExecutionStatus, TransactionOutput, TransactionStatus},
};
use aptos_vm::{data_cache::AsMoveResolver, move_vm_ext::SessionId, AptosVM};
use aptos_vm_environment::environment::AptosEnvironment;
use aptos_vm_types::{
    module_and_script_storage::AsAptosCodeStorage, module_write_set::ModuleWriteSet,
    output::VMOutput,
};
use move_core_types::{account_address::AccountAddress, ident_str};
use move_vm_runtime::module_traversal::{TraversalContext, TraversalStorage};
use move_vm_types::gas::UnmeteredGasMeter;

/// One observed record. This struct does not prove eligibility or finality.
#[derive(Clone, Copy)]
pub(crate) struct Deposit {
    pub(crate) instance: [u8; 32],
    pub(crate) receiver: AccountAddress,
    pub(crate) refund: AccountAddress,
    pub(crate) index: u64,
    pub(crate) rao: u64,
}

/// Mirrors the pinned Aptos validator system transaction output path, with a
/// fixed private Move function and no signer. A distinct session id is derived
/// from the domain and the record, never from a user transaction.
pub(crate) fn dispatch(state: &impl StateView, record: &Deposit) -> Result<TransactionOutput> {
    let env = AptosEnvironment::new(state);
    let vm = AptosVM::new(&env, state);
    let resolver = state.as_move_resolver();
    let modules = state.as_aptos_code_storage(&env);
    let mut preimage = b"ranvier/local-tao-system-dispatch/v1\0".to_vec();
    preimage.extend_from_slice(&record.instance);
    preimage.extend_from_slice(record.receiver.as_ref());
    preimage.extend_from_slice(record.refund.as_ref());
    preimage.extend_from_slice(&record.index.to_be_bytes());
    preimage.extend_from_slice(&record.rao.to_be_bytes());
    let id = SessionId::ValidatorTxn {
        script_hash: HashValue::sha3_256_of(&preimage).to_vec(),
    };
    let mut session = vm.new_session(&resolver, id, None);
    let args = vec![
        bcs::to_bytes(&record.receiver)?,
        bcs::to_bytes(&record.refund)?,
        bcs::to_bytes(&record.index)?,
        bcs::to_bytes(&record.rao)?,
    ];
    let result = session.execute_function_bypass_visibility(
        &"0x1::tao_deposit".parse()?,
        ident_str!("consume"),
        vec![],
        args,
        &mut UnmeteredGasMeter,
        &mut TraversalContext::new(&TraversalStorage::new()),
        &modules,
    )?;
    ensure!(
        result.return_values.is_empty() && result.mutable_reference_outputs.is_empty(),
        "unexpected Move return values"
    );
    let cfg = &env
        .storage_gas_params()
        .as_ref()
        .map_err(|e| anyhow::anyhow!("storage gas parameters: {e}"))?
        .change_set_configs;
    let changes = session.finish(cfg, &modules)?;
    println!("system session changes: v1_deltas={} v1_writes={} resource_writes={} delayed_fields={} events={}", changes.aggregator_v1_delta_set().len(), changes.aggregator_v1_write_set().len(), changes.resource_write_set().len(), changes.delayed_field_change_set().len(), changes.events().len());
    // Aptos VMOutput::try_materialize does not resolve V2 delayed fields.
    // Fail closed until the block executor's delayed-field path is integrated.
    ensure!(
        changes.delayed_field_change_set().is_empty(),
        "delayed fields require block executor materialization: {:?}",
        changes.delayed_field_change_set()
    );
    let output = VMOutput::new(
        changes,
        ModuleWriteSet::empty(),
        FeeStatement::zero(),
        TransactionStatus::Keep(ExecutionStatus::Success),
    );
    output
        .try_materialize_into_transaction_output(state)
        .map_err(|e| anyhow::anyhow!("materialization: {e}"))
}

/// Require the exact Move abort, not merely any failed VM or materialization call.
pub(crate) fn expect_not_contiguous(result: Result<TransactionOutput>) -> Result<()> {
    use move_binary_format::errors::{Location, VMError};
    use move_core_types::vm_status::StatusCode;
    let error = result
        .err()
        .ok_or_else(|| anyhow::anyhow!("out-of-order deposit accepted"))?;
    let vm = error
        .downcast_ref::<VMError>()
        .ok_or_else(|| anyhow::anyhow!("non-Move rejection: {error:#}"))?;
    ensure!(
        vm.major_status() == StatusCode::ABORTED
            && vm.sub_status() == Some(3)
            && matches!(vm.location(), Location::Module(id) if id == &"0x1::tao_deposit".parse()?),
        "unexpected rejection: {vm:?}"
    );
    Ok(())
}

#[derive(serde::Serialize, serde::Deserialize)]
pub(crate) struct Parent {
    pub(crate) tag: [u8; 8],
    pub(crate) version: u64,
    pub(crate) values: ranvier_aptos_executor::StateSnapshot,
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
                self.values.get(key).cloned().map(|v| (self.version, v)),
            ),
        )
    }
}

// Independently measured local candidates only. Neither identity authenticates L1.
fn decode_candidate(bytes: &[u8]) -> Result<Parent> {
    use aptos_types::{chain_id::ChainId, on_chain_config::OnChainConfig};
    let parent: Parent = bcs::from_bytes(bytes)?;
    ensure!(
        parent.tag == *b"RVAPAR01" && parent.version == 0,
        "wrong parent tag or version"
    );
    ensure!(
        bcs::to_bytes(&parent)? == bytes,
        "noncanonical parent bytes or ordering"
    );
    let chain = ChainId::fetch_config(&parent).map(|id| id.id());
    let (root, framework, bytes_hash) = match chain {
        Some(80) => (
            "9858a14fa10e89806b01bf5bf4e93a6b3e2d998a4f3e97b7fc1ee3251c6266a4",
            "6620f16cd80e00d7eee0d2b2141aea54ddf20dbde389eb4feb0cfb9711265d72",
            "49de5e4d6d63eaf9808f324e71fc47022ed9d4ffc72aa5f8945924f2812275d9",
        ),
        Some(81) => (
            "de4258cccb64ded61e3fed458a80c1371e653046468eabd499b45e3b45be3c54",
            "d17e61ec20e448df6ba1a51702a4d7060a01ac0a6f445a85e7dc2af02591fbe6",
            "0374b7e1394a0fb6b487f772b8b45087b8e962d387b12bbd40ca5d785e16bf30",
        ),
        _ => anyhow::bail!("wrong candidate chain ID"),
    };
    ensure!(
        format!(
            "{:x}",
            ranvier_aptos_executor::state_commitment(&parent.values)?
        ) == root,
        "wrong candidate state root"
    );
    ensure!(
        ranvier_aptos_executor::profile::framework_digest(&parent.values)? == framework,
        "wrong framework identity"
    );
    ensure!(
        format!("{:x}", HashValue::sha3_256_of(bytes)) == bytes_hash,
        "wrong parent byte identity"
    );
    Ok(parent)
}

fn main() -> Result<()> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    ensure!(
        (1..=2).contains(&args.len()),
        "usage: system_dispatch_qualification PINNED_PARENT.bcs [NEW_OUTPUT_DIR]"
    );
    let path = &args[0];
    let mut parent = decode_candidate(&std::fs::read(path)?)?;
    ensure!(
        parent
            .values
            .contains_key(&aptos_types::state_store::state_key::StateKey::module(
                &AccountAddress::ONE,
                ident_str!("tao_deposit")
            )),
        "reserved deposit module not present in pinned candidate"
    );
    let evidence: serde_json::Value = serde_json::from_str(include_str!(
        "../../../docs/evidence/tao-forwarded-inbox-498.json"
    ))?;
    let instance: AccountAddress = evidence["instance"].as_str().unwrap().parse()?;
    let refund: AccountAddress = evidence["refund"].as_str().unwrap().parse()?;
    let receiver = AccountAddress::new([0x22; 32]);
    use ranvier_core::tao_deposits::{DepositPrefix, TaoDeposit};
    let view = |state: &Parent,
                module: &str,
                function: &str,
                types: Vec<move_core_types::language_storage::TypeTag>,
                args: Vec<Vec<u8>>|
     -> Result<Vec<Vec<u8>>> {
        use move_core_types::{identifier::Identifier, language_storage::ModuleId};
        AptosVM::execute_view_function(
            state,
            ModuleId::new(AccountAddress::ONE, Identifier::new(module)?),
            Identifier::new(function)?,
            types,
            args,
            2_000_000,
        )
        .values
        .map_err(|e| anyhow::anyhow!("{module}::{function}: {e:?}"))
    };
    let tao: move_core_types::language_storage::TypeTag = "0x1::tao_coin::TaoCoin".parse()?;
    let read_supply = |state: &Parent| -> Result<u128> {
        let v = view(state, "coin", "supply", vec![tao.clone()], vec![])?;
        bcs::from_bytes::<Option<u128>>(&v[0])?.ok_or_else(|| anyhow::anyhow!("missing supply"))
    };
    let read_coin_supply = |state: &Parent| -> Result<u128> {
        let v = view(state, "coin", "coin_supply", vec![tao.clone()], vec![])?;
        bcs::from_bytes::<Option<u128>>(&v[0])?
            .ok_or_else(|| anyhow::anyhow!("missing coin supply"))
    };
    let read_balance = |state: &Parent| -> Result<u64> {
        let v = view(
            state,
            "coin",
            "balance",
            vec![tao.clone()],
            vec![bcs::to_bytes(&receiver)?],
        )?;
        Ok(bcs::from_bytes(&v[0])?)
    };
    let metadata: move_core_types::language_storage::TypeTag =
        "0x1::fungible_asset::Metadata".parse()?;
    let read_fa_supply = |state: &Parent| -> Result<u128> {
        let v = view(
            state,
            "fungible_asset",
            "supply",
            vec![metadata.clone()],
            vec![bcs::to_bytes(&AccountAddress::TEN)?],
        )?;
        bcs::from_bytes::<Option<u128>>(&v[0])?.ok_or_else(|| anyhow::anyhow!("missing FA supply"))
    };
    let read_fa_balance = |state: &Parent| -> Result<u64> {
        let v = view(
            state,
            "primary_fungible_store",
            "balance",
            vec![metadata.clone()],
            vec![
                bcs::to_bytes(&receiver)?,
                bcs::to_bytes(&AccountAddress::TEN)?,
            ],
        )?;
        Ok(bcs::from_bytes(&v[0])?)
    };
    ensure!(
        read_supply(&parent)? == 0
            && read_coin_supply(&parent)? == 0
            && read_balance(&parent)? == 0
            && read_fa_supply(&parent)? == 0
            && read_fa_balance(&parent)? == 0,
        "genesis must be zero supply and balance"
    );
    println!("genesis coin_supply={} combined_supply={} fa_supply={} receiver_coin_balance={} receiver_fa_balance={}", read_coin_supply(&parent)?, read_supply(&parent)?, read_fa_supply(&parent)?, read_balance(&parent)?, read_fa_balance(&parent)?);
    let mut prefix = DepositPrefix::default();
    let mut deposits = Vec::new();
    let mut outputs = Vec::new();
    for row in evidence["transactions"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|row| row["label"] == "append exact deposit")
    {
        ensure!(row["status"] == "0x1", "deposit not successful");
        let observed = |key: &str| -> Result<DepositPrefix> {
            let p = &row[key];
            Ok(DepositPrefix {
                count: p[0].as_u64().unwrap(),
                digest: p[1][0]
                    .as_str()
                    .unwrap()
                    .parse::<AccountAddress>()?
                    .into_bytes(),
                cumulative_rao: p[1][1].as_u64().unwrap().into(),
            })
        };
        ensure!(observed("before")? == prefix, "observed start mismatch");
        let value = row["input_value"].as_u64().unwrap();
        ensure!(value % 1_000_000_000 == 0, "inexact conversion");
        let deposit = TaoDeposit {
            move_receiver: receiver.into_bytes(),
            native_refund_account: refund.into_bytes(),
            amount_rao: value / 1_000_000_000,
        };
        let next = prefix
            .append(&instance.into_bytes(), &deposit)
            .ok_or_else(|| anyhow::anyhow!("invalid prefix"))?;
        ensure!(next == observed("after")?, "observed end mismatch");
        let record = Deposit {
            instance: instance.into_bytes(),
            receiver,
            refund,
            index: prefix.count,
            rao: deposit.amount_rao,
        };
        // Gap, unregistered recipient and replay must not change the parent.
        let gap = Deposit {
            index: record.index + 1,
            ..record
        };
        expect_not_contiguous(dispatch(&parent, &gap))?;
        let wrong_receiver = TaoDeposit {
            move_receiver: [0x23; 32],
            ..deposit
        };
        ensure!(
            prefix.append(&instance.into_bytes(), &wrong_receiver) != Some(next),
            "changed recipient unexpectedly matches observed endpoint"
        );
        let output = dispatch(&parent, &record)?;
        println!(
            "materialized output: status={:?} writes={} events={} gas_used={}",
            output.status(),
            output.write_set().write_op_iter().count(),
            output.events().len(),
            output.gas_used()
        );
        ranvier_aptos_executor::apply_outputs(&mut parent.values, std::slice::from_ref(&output));
        outputs.push(output);
        parent.version += 1;
        expect_not_contiguous(dispatch(&parent, &record))?;
        ensure!(
            read_supply(&parent)? == next.cumulative_rao
                && u128::from(read_balance(&parent)?) == next.cumulative_rao
                && read_fa_supply(&parent)? == next.cumulative_rao
                && u128::from(read_fa_balance(&parent)?) == next.cumulative_rao,
            "mint conservation mismatch"
        );
        let idx = view(&parent, "tao_deposit", "next_index", vec![], vec![])?;
        let total = view(&parent, "tao_deposit", "cumulative_rao", vec![], vec![])?;
        let digest = view(&parent, "tao_deposit", "prefix_digest", vec![], vec![])?;
        ensure!(
            bcs::from_bytes::<u64>(&idx[0])? == next.count
                && bcs::from_bytes::<u128>(&total[0])? == next.cumulative_rao
                && bcs::from_bytes::<Vec<u8>>(&digest[0])? == next.digest,
            "Move cursor mismatch"
        );
        println!("observed and Move endpoint: count={} digest={} cumulative_rao={} coin_supply={} combined_supply={} fa_supply={} receiver_coin_balance={} receiver_fa_balance={}", next.count, ranvier_core::sha256::hex(&next.digest), next.cumulative_rao, read_coin_supply(&parent)?, read_supply(&parent)?, read_fa_supply(&parent)?, read_balance(&parent)?, read_fa_balance(&parent)?);
        deposits.push(deposit);
        prefix = next;
    }
    ensure!(deposits.len() == 2, "expected two observed deposits");
    let middle = DepositPrefix::default()
        .append(&instance.into_bytes(), &deposits[0])
        .unwrap();
    ensure!(
        middle.verifies_suffix(&instance.into_bytes(), &deposits[1..], prefix),
        "suffix mismatch"
    );
    println!(
        "local non-authoritative candidate root: {:x}",
        ranvier_aptos_executor::state_commitment(&parent.values)?
    );
    if let Some(out) = args.get(1) {
        std::fs::create_dir(out)?;
        std::fs::write(
            std::path::Path::new(out).join("parent.bcs"),
            ranvier_aptos_executor::wire::encode_parent(parent.version, parent.values)?,
        )?;
        std::fs::write(
            std::path::Path::new(out).join("outputs.bcs"),
            bcs::to_bytes(&outputs)?,
        )?;
    }
    Ok(())
}
