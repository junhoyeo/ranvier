// SPDX-License-Identifier: AGPL-3.0-or-later
//! Draft private TEST-profile unified publication derivation. Not proof eligible.
//! Guest dispatch and finalized-inbox construction remain unqualified.
use super::{
    chain184_settlement::{publication_id, Context},
    sparse_deposit_transition,
};
use anyhow::{ensure, Result};
use aptos_crypto::HashValue;
use ranvier_core::{
    alpha_effects,
    sha256::sha256,
    tao_statement::{sp1_groth16_v61, Statement, TaoBoundary},
};

// A distinct local draft identity; never reuse the old payment-only spec for
// the deposit-input encoding. It is not a reviewed or deployed policy.
const SPEC_DOMAIN: &[u8] = b"ranvier/local-unified-chain184/deposit-and-signed/v1\0";
const GENESIS: &str = "ae5c3b85624286b0b7718cb9a92311f3089f451ea1d4df94f9a7b0bd6b0447e7";
const FRAMEWORK: &str = "1f6d96bafcb1d187fd16239cfe130f5cd7f3743cef08a96c89d65f6f6f91bebf";
const ALPHA_MODULE: &str = "636a4b6dc78035598db6a98826057fc1320d229d004c188377867ddd22f21a21";
const VAULT_MODULE: &str = "5f3aa2f0b053318889ae756074a252a6ec2f019a7506ec3ba26c635dfd21f6fb";

fn fixed_digest(value: &str) -> Result<[u8; 32]> {
    Ok(*HashValue::from_hex(value)?.as_ref())
}
/// The vault account is authenticated by the vault's immutable ExecutionSpec,
/// which deployment derives from the actual predicted address and 0x80c map.
#[derive(serde::Serialize, serde::Deserialize)]
pub struct UnifiedContext {
    pub statement: Context,
    pub vault_native_account: [u8; 32],
}

/// Draft identity binds the prepared root, module set and mapped vault account.
pub fn execution_spec(vault_native_account: &[u8; 32]) -> Result<[u8; 32]> {
    ensure!(*vault_native_account != [0; 32], "zero vault account");
    let mut encoded = SPEC_DOMAIN.to_vec();
    for value in [GENESIS, FRAMEWORK, ALPHA_MODULE, VAULT_MODULE] {
        encoded.extend(fixed_digest(value)?);
    }
    encoded.extend(vault_native_account);
    Ok(sha256(&encoded))
}
const PUBLIC_DOMAIN: &[u8] = b"ranvier/tao-proof/publication/v2\0";

/// Derive a genesis deposit-only statement. The vault authenticates the
/// publication, predecessor, old/new prefix and context upon submission;
/// this function itself is neither L1 finality nor authority evidence.
pub fn execute_issuance(input: &[u8], witness: &[u8], context: UnifiedContext) -> Result<Vec<u8>> {
    let UnifiedContext {
        statement: c,
        vault_native_account,
    } = context;
    let spec = execution_spec(&vault_native_account)?;
    let values =
        sparse_deposit_transition::execute_chain184_prepared_deposits_sparse(input, witness)?;
    let ordered = *HashValue::sha3_256_of(input).as_ref();
    let old: TaoBoundary = c.old.into();
    let p = &c.publication;
    let count = values.end.count;
    ensure!(
        old.is_genesis()
            && c.pre_root == values.pre_state_root
            && c.pre_version == values.pre_version
            && c.height == 1
            && c.predecessor == [0; 32]
            && c.mode == 0
            && p.mode == c.mode
            && p.epoch == c.epoch
            && p.predecessor == c.predecessor
            && p.ordered_inputs == ordered
            && count == 2
            && p.input_count == count
            && p.eligible_count == count
            && p.visible_count == count,
        "issuance context mismatch"
    );
    let mut new = old;
    new.deposits_count = values.end.count;
    new.deposits_digest = values.end.digest;
    new.deposits_cumulative = values.end.cumulative_rao;
    new.supply = values.post_total_supply;
    let alpha = alpha_effects::digest(
        &values.instance,
        c.epoch,
        c.height,
        &ordered,
        &values.outputs_sha3,
        &values.pre_state_root,
        &values.post_state_root,
        &[],
    );
    let mut statement = Statement {
        instance: values.instance,
        vkey: c.vkey,
        proof_system: sp1_groth16_v61(),
        execution_spec: spec,
        fee_policy: *HashValue::from_hex(super::chain184_envelope::FEE_POLICY)?.as_ref(),
        predecessor: c.predecessor,
        height: c.height,
        epoch: c.epoch,
        mode: c.mode,
        input_count: count,
        kept_count: count,
        ordered_inputs: ordered,
        outputs: values.outputs_sha3,
        tao_effects: [0; 32],
        alpha_effects: alpha,
        pre_state_root: values.pre_state_root,
        pre_version: values.pre_version,
        post_state_root: values.post_state_root,
        post_version: values.post_version,
        old,
        new,
        outbox_count: 0,
        outbox_root: [0; 32],
    };
    statement.tao_effects = statement.tao_effects_digest();
    let mut public = PUBLIC_DOMAIN.to_vec();
    public.extend_from_slice(&publication_id(p, &values.instance));
    public.extend_from_slice(&statement.bytes());
    Ok(public)
}

/// Native draft result; only `public` is committed in the guest. The leaf is
/// returned for construction of a claim after L1 proof acceptance.
pub struct SignedResult {
    pub public: Vec<u8>,
    pub statement: Statement,
    pub withdrawal: Option<ranvier_core::tao_statement::Obligation>,
}

/// Derive a signed TEST-profile continuation. Contract admission authenticates
/// the predecessor root/version and old boundary; the guest fixes all module,
/// chain, actor, gas and feature pins instead of taking them from the caller.
pub fn execute_signed(
    witness_bytes: &[u8],
    signed: &[u8],
    context: UnifiedContext,
) -> Result<SignedResult> {
    use super::chain83_alpha::TrustedPins;
    use crate::authenticated_state::WitnessState;
    use anyhow::Context as _;
    use aptos_types::{
        on_chain_config::{
            CurrentTimeMicroseconds, FeatureFlag, Features, GasScheduleV2, OnChainConfig,
        },
        state_store::{state_key::StateKey, TStateView},
        transaction::SignedTransaction,
    };
    use move_core_types::account_address::AccountAddress;

    let UnifiedContext {
        statement: c,
        vault_native_account,
    } = context;
    let spec = execution_spec(&vault_native_account)?;
    let root = HashValue::from_slice(c.pre_root)?;
    let witness = WitnessState::new(root, c.pre_version, witness_bytes)?;
    let txs: Vec<SignedTransaction> = bcs::from_bytes(signed)?;
    ensure!(
        !txs.is_empty() && txs.len() <= 2 && bcs::to_bytes(&txs)? == signed,
        "invalid signed vector"
    );
    let ordered = *HashValue::sha3_256_of(signed).as_ref();
    let p = &c.publication;
    ensure!(
        c.height == 2
            && c.predecessor != [0; 32]
            && c.mode == 0
            && p.ordered_inputs == ordered
            && p.input_count == txs.len() as u64
            && p.predecessor == c.predecessor
            && p.epoch == c.epoch
            && p.mode == c.mode
            && p.visible_count >= p.eligible_count,
        "signed publication mismatch"
    );
    let feature_key = StateKey::on_chain_config::<Features>()?;
    let gas_key = StateKey::on_chain_config::<GasScheduleV2>()?;
    let features = witness
        .get_state_value(&feature_key)?
        .context("missing features")?;
    let gas = witness
        .get_state_value(&gas_key)?
        .context("missing gas schedule")?;
    ensure!(
        HashValue::sha3_256_of(features.bytes())
            == HashValue::from_hex(
                "20573a13d25d9d4c14a5123bc441a26d0601c645220abe422000a555c0d6b316"
            )?
            && HashValue::sha3_256_of(gas.bytes())
                == HashValue::from_hex(
                    "55ac7ee133effe7a0072e93301aee3be5a1adc6b0ee778b5ae8f838434219bbc"
                )?
            && !Features::fetch_config(&witness)
                .context("invalid features")?
                .is_enabled(FeatureFlag::AGGREGATOR_V2_DELAYED_FIELDS),
        "wrong execution profile"
    );
    ensure!(
        p.timestamp[..24].iter().all(|b| *b == 0),
        "timestamp out of range"
    );
    let stamp = u64::from_be_bytes(p.timestamp[24..].try_into()?);
    let clock = CurrentTimeMicroseconds::fetch_config(&witness).context("missing clock")?;
    ensure!(
        u128::from(clock.microseconds) <= u128::from(stamp) * 1_000_000
            && txs.iter().all(|tx| tx.expiration_timestamp_secs() > stamp),
        "expired signed transaction"
    );
    let instance =
        fixed_digest("888aae7782d1d362495064d9e347b67ec10d21cffe8b5defa896286ab85b9bdb")?;
    let prefix = super::deposit_transition::move_prefix(&witness, &instance)?;
    let old: TaoBoundary = c.old.into();
    ensure!(
        old.deposits_count == prefix.count
            && old.deposits_digest == prefix.digest
            && old.deposits_cumulative == prefix.cumulative_rao
            && old.escrow_refunded <= old.escrow_deposited,
        "old boundary mismatch"
    );
    ensure!(
        p.visible_count == old.deposits_count && p.eligible_count == old.deposits_count,
        "later deposits unsupported by closed TEST profile"
    );
    let pins = TrustedPins {
        parent_version: c.pre_version,
        parent_root: root,
        framework_digest: FRAMEWORK.to_owned(),
        owner: "0x76aaf2a5d183ad4395350f5e5c36908947caacea260d384e9348b9656419e554"
            .parse::<AccountAddress>()?,
        agent: "0x248a89f0f79a4fd6ed52f3e499ac714ad914f527f1dfa0b8796f7d32074a7b83".parse()?,
        payer: "0x9c385f8b49554d39896d49f162459554c20cc1bf64a609d7333d77bbaf54d3c6".parse()?,
        provider: "0x39d9a7a255787180cb5622312c506b265b7ca3d08d6591d61859736e67cbbb68".parse()?,
        fee_holding: "0x14732031863ebd5cb0da03c2d7225bba2aa6b854a6eb338c75596fd2ebba676d"
            .parse()?,
        fixture_module_sha3: HashValue::from_hex(ALPHA_MODULE)?,
        vault_module_sha3: HashValue::from_hex(VAULT_MODULE)?,
    };
    let observation = super::chain184_batch::execute_batch(
        &witness,
        signed,
        &pins,
        &super::chain184_batch::BatchContext {
            instance,
            epoch: c.epoch,
            height: c.height,
        },
    )?;
    ensure!(
        observation
            .capability_expirations
            .iter()
            .all(|expiry| *expiry >= stamp),
        "expired capability"
    );
    ensure!(
        observation.alpha_total_supply.iter().all(Option::is_none),
        "unexpected TESTALPHA supply representation"
    );
    ensure!(
        observation
            .withdrawal
            .as_ref()
            .is_none_or(|w| w.beneficiary != vault_native_account),
        "withdrawal beneficiary is vault account"
    );
    let before = observation
        .tao_supply
        .first()
        .context("missing pre supply")?
        .total
        .context("untracked pre supply")?;
    let after = observation
        .tao_supply
        .last()
        .context("missing post supply")?
        .total
        .context("untracked post supply")?;
    ensure!(
        before == old.supply && before.checked_sub(observation.withdrawn_rao) == Some(after),
        "signed supply mismatch"
    );
    let count = u64::try_from(observation.statuses.len())?;
    ensure!(
        c.pre_version.checked_add(count) == Some(observation.final_version),
        "signed version mismatch"
    );
    let mut new = old;
    new.supply = after;
    new.issued_withdrawals = old
        .issued_withdrawals
        .checked_add(observation.withdrawn_rao)
        .context("withdrawal overflow")?;
    new.fee_account_transferred = old
        .fee_account_transferred
        .checked_add(observation.holding_inflow_rao)
        .context("fee overflow")?;
    let output = *HashValue::sha3_256_of(&observation.outputs_bcs).as_ref();
    let post_root = *observation.final_root.as_ref();
    let alpha = alpha_effects::digest(
        &instance,
        c.epoch,
        c.height,
        &ordered,
        &output,
        &c.pre_root,
        &post_root,
        &observation.alpha_effects,
    );
    let mut statement = Statement {
        instance,
        vkey: c.vkey,
        proof_system: sp1_groth16_v61(),
        execution_spec: spec,
        fee_policy: fixed_digest(super::chain184_envelope::FEE_POLICY)?,
        predecessor: c.predecessor,
        height: c.height,
        epoch: c.epoch,
        mode: c.mode,
        input_count: count,
        kept_count: count,
        ordered_inputs: ordered,
        outputs: output,
        tao_effects: [0; 32],
        alpha_effects: alpha,
        pre_state_root: c.pre_root,
        pre_version: c.pre_version,
        post_state_root: post_root,
        post_version: observation.final_version,
        old,
        new,
        outbox_count: observation.outbox_count,
        outbox_root: observation.outbox_root,
    };
    statement.tao_effects = statement.tao_effects_digest();
    let mut public = PUBLIC_DOMAIN.to_vec();
    public.extend_from_slice(&publication_id(p, &instance));
    public.extend_from_slice(&statement.bytes());
    witness.ensure_no_extra()?;
    Ok(SignedResult {
        public,
        statement,
        withdrawal: observation.withdrawal.map(|w| w.obligation),
    })
}

#[cfg(test)]
mod tests {
    use super::super::chain184_settlement::{BoundaryInput, Publication};
    use super::*;
    use ranvier_core::tao_deposit_witness::DepositWitness;

    fn context(input: &[u8]) -> UnifiedContext {
        let w = DepositWitness::decode(input).unwrap();
        UnifiedContext {
            vault_native_account: [8; 32],
            statement: Context {
                vkey: [7; 32],
                predecessor: [0; 32],
                height: 1,
                epoch: 7,
                mode: 0,
                pre_root: w.pre_state_root,
                pre_version: 0,
                old: BoundaryInput {
                    deposits_count: 0,
                    deposits_digest: [0; 32],
                    deposits_cumulative: 0,
                    supply: 0,
                    issued_withdrawals: 0,
                    issued_deposit_refunds: 0,
                    fee_account_transferred: 0,
                    escrow_deposited: 0,
                    escrow_refunded: 0,
                },
                publication: Publication {
                    chain_id: [4; 32],
                    inbox: [5; 20],
                    ordered_inputs: *HashValue::sha3_256_of(input).as_ref(),
                    input_count: 2,
                    predecessor: [0; 32],
                    epoch: 7,
                    mode: 0,
                    visible_count: 2,
                    eligible_count: 2,
                    height: [0; 32],
                    timestamp: [0; 32],
                    cutoff: [0; 32],
                },
            },
        }
    }

    #[test]
    fn issuance_publication_and_context_mutations() {
        // Issuance also loads Move modules into the process-wide verifier cache.
        let _guard = crate::VERIFIER_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let input =
            include_bytes!("../../../../fixtures/chain184-prepared-issuance/deposit-input.bcs");
        let witness =
            include_bytes!("../../../../fixtures/chain184-prepared-issuance/sparse-openings.bcs");
        let public = execute_issuance(input, witness, context(input)).unwrap();
        assert_eq!(public.len(), 873);
        assert!(public.starts_with(PUBLIC_DOMAIN));
        let mut c = context(input);
        c.statement.predecessor[0] = 1;
        assert!(execute_issuance(input, witness, c).is_err());
        let mut c = context(input);
        c.statement.old.supply = 1;
        assert!(execute_issuance(input, witness, c).is_err());
        let mut c = context(input);
        c.statement.publication.ordered_inputs[0] ^= 1;
        assert!(execute_issuance(input, witness, c).is_err());
        let mut c = context(input);
        c.statement.publication.inbox[0] ^= 1;
        assert_ne!(execute_issuance(input, witness, c).unwrap(), public);
        let mut c = context(input);
        c.statement.vkey[0] ^= 1;
        assert_ne!(execute_issuance(input, witness, c).unwrap(), public);
        let mut c = context(input);
        c.vault_native_account[0] ^= 1;
        assert_ne!(execute_issuance(input, witness, c).unwrap(), public);
        let mut c = context(input);
        c.vault_native_account = [0; 32];
        assert!(execute_issuance(input, witness, c).is_err());
    }
}
