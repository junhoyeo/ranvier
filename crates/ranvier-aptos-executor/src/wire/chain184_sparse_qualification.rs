//! SOURCE-ONLY sparse qualification v2: not built, tested, proof-eligible or L1 authority.
use super::chain184_sparse_alpha::{self, SparseObservation};
use super::chain83_alpha::TrustedPins;
use super::*;
use crate::authenticated_state::{CumulativeOverlay, WitnessState};
use aptos_types::{
    on_chain_config::{FeatureFlag, Features, GasScheduleV2},
    state_store::state_key::inner::StateKeyInner,
};
use move_core_types::account_address::AccountAddress;
use ranvier_core::sha256::Sha256;
pub const DOMAIN: &[u8] = b"ranvier/qualification/chain184/signed-payment-execution/v2\0";
pub struct SparseProjection {
    pub transition: SparseObservation,
    pub signed_vector_sha3: HashValue,
    pub native_outputs_sha3: HashValue,
    pub new_withdrawal_obligations: u64,
    pub new_withdrawal_rao: u128,
    pub new_refundable_principal_rao: u128,
    pub holding_inflow_rao: u128,
    pub non_storage_remainder_rao: u128,
    pub consumed_next_index: u64,
    pub consumed_cumulative_rao: u128,
    pub consumed_prefix_digest: Vec<u8>,
}
const FACTS_DOMAIN: &[u8] = b"ranvier/chain184-native-facts/v3\0";

#[derive(serde::Deserialize)]
struct Consumed {
    instance: Vec<u8>,
    next_index: u64,
    cumulative_rao: u128,
    prefix_digest: Vec<u8>,
}
fn hash(s: &str) -> Result<HashValue> {
    Ok(HashValue::from_hex(s)?)
}
fn update64(h: &mut Sha256, n: u64) {
    h.update(&n.to_be_bytes());
}
fn update128(h: &mut Sha256, n: u128) {
    h.update(&n.to_be_bytes());
}
fn option(h: &mut Sha256, n: Option<u128>) {
    match n {
        None => h.update(&[0]),
        Some(v) => {
            h.update(&[1]);
            update128(h, v)
        }
    }
}

/// Append #176 native facts and the canonical #135 effect rows. Fixed fixture
/// counts make the number of payment states, balances and supply observations
/// unambiguous. This encoding is not a #123 statement.
fn append_facts(h: &mut Sha256, x: &SparseProjection) -> Result<()> {
    let t = &x.transition;
    ensure!(
        t.fees.len() == 2
            && t.payment_states.len() == 3
            && t.tao_supply.len() == 3
            && t.payer_balances.len() == 3
            && t.holding_balances.len() == 3
            && t.alpha_total_supply.len() == 3
            && t.alpha_effects.len() == 2,
        "unexpected qualification observation counts"
    );
    h.update(FACTS_DOMAIN);
    for v in [
        x.signed_vector_sha3,
        x.native_outputs_sha3,
        t.parent_root,
        t.final_root,
    ] {
        h.update(v.as_ref());
    }
    update64(h, 7);
    update64(h, t.final_version);
    update64(h, u64::try_from(t.fees.len())?);
    for f in &t.fees {
        for v in [
            f.gas_used,
            f.gas_unit_price,
            f.storage_fee,
            f.storage_refund,
        ] {
            update64(h, v)
        }
        for v in [
            f.fee_transfer,
            f.non_storage_fee,
            f.principal.slot.added_rao,
            f.principal.slot.removed_rao,
            f.principal.bytes.added_rao,
            f.principal.bytes.removed_rao,
        ] {
            update128(h, v)
        }
    }
    for s in &t.payment_states {
        for v in [s.vault, s.grant_remaining, s.receipts] {
            update64(h, v)
        }
        h.update(&[u8::from(s.nonce0_used), u8::from(s.nonce1_used)]);
        update64(h, s.provider_balance);
    }
    for s in &t.tao_supply {
        for v in [s.total, s.coin, s.fungible] {
            option(h, v)
        }
    }
    for a in [&t.payer_balances, &t.holding_balances] {
        for v in a {
            update64(h, *v)
        }
    }
    update64(h, x.new_withdrawal_obligations);
    update128(h, x.new_withdrawal_rao);
    ensure!(
        x.new_withdrawal_obligations == 0 && x.new_withdrawal_rao == 0,
        "unsupported outbox"
    );
    h.update(&ranvier_core::tao_statement::outbox_root(&[]).context("empty outbox")?);
    for v in [
        x.new_refundable_principal_rao,
        x.holding_inflow_rao,
        x.non_storage_remainder_rao,
    ] {
        update128(h, v)
    }
    for v in &t.alpha_total_supply {
        option(h, *v)
    }
    update64(h, u64::try_from(t.alpha_effects.len())?);
    for e in &t.alpha_effects {
        e.append(h)
    }
    Ok(())
}

/// Authenticate the witness against the fixed v7 root and derive v2 public
/// values from real signed VM execution; no host-provided expected values.
/// Caller must bind the trusted root/profile at acceptance. The module digest
/// is intentionally absent; its profile is an external inductive assumption.
pub fn execute(witness_bytes: &[u8], signed_bcs: &[u8]) -> Result<Vec<u8>> {
    ensure!(signed_bcs.len() == 871, "wrong signed fixture length");
    let root = hash("d717761674bf55571bc33ac6bf20976512becd91fdb4055eca4da95e7d4714d0")?;
    let witness = WitnessState::new(root, 7, witness_bytes)?;
    execute_on_witness(&witness, signed_bcs)
}

/// Local exporter may inspect the witness's tracked missing/accessed keys after
/// failure. This still requires the exact root and rejects any unused opening.
pub fn execute_on_witness(witness: &WitnessState, signed_bcs: &[u8]) -> Result<Vec<u8>> {
    qualification_bytes(&derive_on_witness(witness, signed_bcs)?)
}

/// Executes once and returns the authenticated observations used by both codecs.
pub fn derive_on_witness(witness: &WitnessState, signed_bcs: &[u8]) -> Result<SparseProjection> {
    let root = hash("d717761674bf55571bc33ac6bf20976512becd91fdb4055eca4da95e7d4714d0")?;
    ensure!(
        witness.root() == root && witness.version() == 7 && signed_bcs.len() == 871,
        "wrong pinned context"
    );
    let chain = ChainId::fetch_config(witness).context("missing chain")?;
    ensure!(chain.id() == 184, "wrong chain184");
    let feature_key = StateKey::on_chain_config::<Features>()?;
    let gas_key = StateKey::on_chain_config::<GasScheduleV2>()?;
    let clock_key = StateKey::on_chain_config::<CurrentTimeMicroseconds>()?;
    let features = hash("20573a13d25d9d4c14a5123bc441a26d0601c645220abe422000a555c0d6b316")?;
    let gas = hash("55ac7ee133effe7a0072e93301aee3be5a1adc6b0ee778b5ae8f838434219bbc")?;
    let before_features = witness
        .get_state_value(&feature_key)?
        .context("features absent")?;
    let before_gas = witness.get_state_value(&gas_key)?.context("gas absent")?;
    ensure!(
        HashValue::sha3_256_of(before_features.bytes()) == features
            && HashValue::sha3_256_of(before_gas.bytes()) == gas,
        "wrong profile state"
    );
    let feature_config = Features::fetch_config(witness).context("invalid feature config")?;
    ensure!(
        !feature_config.is_enabled(FeatureFlag::AGGREGATOR_V2_DELAYED_FIELDS),
        "feature 36 enabled"
    );
    let cursor_key =
        StateKey::resource(&AccountAddress::ONE, &"0x1::tao_deposit::Consumed".parse()?)?;
    let before_cursor = witness
        .get_state_value(&cursor_key)?
        .context("local instance absent")?;
    let c: Consumed = bcs::from_bytes(before_cursor.bytes())?;
    let instance = hash("888aae7782d1d362495064d9e347b67ec10d21cffe8b5defa896286ab85b9bdb")?;
    ensure!(
        c.instance.as_slice() == instance.as_ref() && c.prefix_digest.len() == 32,
        "wrong local instance"
    );
    ensure!(
        HashValue::sha3_256_of(signed_bcs)
            == hash("6991b647291b5f9ea6718eb83dc2c71ba6ab9a761d4cb544afead8cfa82fb872")?,
        "wrong signed vector"
    );
    let framework = hash("1f6d96bafcb1d187fd16239cfe130f5cd7f3743cef08a96c89d65f6f6f91bebf")?;
    let fixture = hash("5b2fb4a7f29f6e1c555d2c2263a588fa2f9fb8253ceff288b8a49412d129149f")?;
    let vault = hash("5f3aa2f0b053318889ae756074a252a6ec2f019a7506ec3ba26c635dfd21f6fb")?;
    let holding: AccountAddress =
        "0x14732031863ebd5cb0da03c2d7225bba2aa6b854a6eb338c75596fd2ebba676d".parse()?;
    let pins = TrustedPins {
        parent_version: 7,
        parent_root: root,
        framework_digest: format!("{framework:x}"),
        owner: "0x76aaf2a5d183ad4395350f5e5c36908947caacea260d384e9348b9656419e554".parse()?,
        agent: "0x248a89f0f79a4fd6ed52f3e499ac714ad914f527f1dfa0b8796f7d32074a7b83".parse()?,
        payer: "0x9c385f8b49554d39896d49f162459554c20cc1bf64a609d7333d77bbaf54d3c6".parse()?,
        provider: "0x39d9a7a255787180cb5622312c506b265b7ca3d08d6591d61859736e67cbbb68".parse()?,
        fee_holding: holding,
        fixture_module_sha3: fixture,
        vault_module_sha3: vault,
    };
    // Diagnostic only: the fixed parent state authenticates these exact
    // feature/gas inputs, but prior module verification remains an explicit
    // assumption until the audited genesis/spec chain is established.
    #[cfg(any(test, all(target_os = "zkvm", target_arch = "riscv64")))]
    let transition = {
        let gas_config: GasScheduleV2 = bcs::from_bytes(before_gas.bytes())?;
        let verifier_config = move_vm_runtime::VerifierIdentity::new(
            aptos_vm_environment::prod_configs::aptos_prod_verifier_config(
                gas_config.feature_version,
                &feature_config,
            ),
            aptos_vm_environment::prod_configs::aptos_prod_deserializer_config(&feature_config),
        );
        chain184_sparse_alpha::execute_assuming_verified_parent(
            witness,
            signed_bcs,
            &pins,
            verifier_config,
        )?
    };
    #[cfg(not(any(test, all(target_os = "zkvm", target_arch = "riscv64"))))]
    let transition = chain184_sparse_alpha::execute(witness, signed_bcs, &pins)?;
    let outputs: Vec<TransactionOutput> = bcs::from_bytes(&transition.outputs_bcs)?;
    ensure!(
        outputs.len() == 2
            && outputs
                .iter()
                .all(|o| matches!(o.status(), TransactionStatus::Keep(_))),
        "unsupported outputs"
    );
    let mut overlay = CumulativeOverlay::new(witness);
    for output in &outputs {
        super::general_user_output::check_user_output(&overlay, output, &[])?;
        for (k, _) in output.write_set().write_op_iter() {
            ensure!(
                k != &feature_key && k != &gas_key && k != &cursor_key && k != &clock_key,
                "profile, cursor or clock write"
            );
            if let StateKeyInner::AccessPath(path) = k.inner() {
                ensure!(path.try_get_module_id().is_none(), "module write");
            }
        }
        overlay.apply(output)?;
    }
    for (k, before) in [
        (&feature_key, &before_features),
        (&gas_key, &before_gas),
        (&cursor_key, &before_cursor),
    ] {
        let after = overlay
            .get_state_value(k)?
            .context("post profile value absent")?;
        ensure!(
            bcs::to_bytes(&after)? == bcs::to_bytes(before)?,
            "profile changed"
        );
    }
    let mut prev = None;
    for observation in &transition.tao_supply {
        let total = observation.total.context("untracked full supply")?;
        let coin = observation.coin.context("untracked coin supply")?;
        let fa = observation.fungible.context("untracked FA supply")?;
        ensure!(coin.checked_add(fa) == Some(total), "invalid supply");
        let current = (total, coin, fa);
        if let Some(p) = prev {
            ensure!(current == p, "supply changed")
        }
        prev = Some(current);
    }
    ensure!(
        transition.tao_supply.len() == 3,
        "wrong supply observations"
    );
    let mut principal = 0u128;
    let mut inflow = 0u128;
    for fee in &transition.fees {
        principal = principal
            .checked_add(fee.principal.slot.added_rao)
            .and_then(|v| v.checked_add(fee.principal.bytes.added_rao))
            .context("principal overflow")?;
        inflow = inflow
            .checked_add(fee.fee_transfer)
            .context("inflow overflow")?;
    }
    let remainder = inflow
        .checked_sub(principal)
        .context("principal exceeds inflow")?;
    let projection = SparseProjection {
        signed_vector_sha3: HashValue::sha3_256_of(&transition.signed_bcs),
        native_outputs_sha3: HashValue::sha3_256_of(&transition.outputs_bcs),
        transition,
        new_withdrawal_obligations: 0,
        new_withdrawal_rao: 0,
        new_refundable_principal_rao: principal,
        holding_inflow_rao: inflow,
        non_storage_remainder_rao: remainder,
        consumed_next_index: c.next_index,
        consumed_cumulative_rao: c.cumulative_rao,
        consumed_prefix_digest: c.prefix_digest,
    };
    witness.ensure_no_extra()?;
    Ok(projection)
}

/// Re-encode the original qualification digest from the same typed projection.
pub fn qualification_bytes(projection: &SparseProjection) -> Result<Vec<u8>> {
    let instance = hash("888aae7782d1d362495064d9e347b67ec10d21cffe8b5defa896286ab85b9bdb")?;
    let framework = hash("1f6d96bafcb1d187fd16239cfe130f5cd7f3743cef08a96c89d65f6f6f91bebf")?;
    let features = hash("20573a13d25d9d4c14a5123bc441a26d0601c645220abe422000a555c0d6b316")?;
    let gas = hash("55ac7ee133effe7a0072e93301aee3be5a1adc6b0ee778b5ae8f838434219bbc")?;
    let fixture = hash("5b2fb4a7f29f6e1c555d2c2263a588fa2f9fb8253ceff288b8a49412d129149f")?;
    let vault = hash("5f3aa2f0b053318889ae756074a252a6ec2f019a7506ec3ba26c635dfd21f6fb")?;
    let holding: AccountAddress =
        "0x14732031863ebd5cb0da03c2d7225bba2aa6b854a6eb338c75596fd2ebba676d".parse()?;
    let mut h = Sha256::new();
    h.update(DOMAIN);
    h.update(instance.as_ref());
    h.update(&[184]);
    // External verifier pins the root→framework profile as the induction base.
    // No witness-supplied all-module digest is echoed into this v2 body.
    for v in [framework, features, gas, fixture, vault] {
        h.update(v.as_ref())
    }
    h.update(holding.as_ref());
    update64(&mut h, 2);
    update64(&mut h, u64::try_from(projection.transition.fees.len())?);
    append_facts(&mut h, projection)?;
    let mut public = DOMAIN.to_vec();
    public.extend_from_slice(&h.finish());
    Ok(public)
}
