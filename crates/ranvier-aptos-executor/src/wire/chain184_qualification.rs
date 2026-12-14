//! Local, fixture-pinned execution qualification; not #123 or L1 authority.
use super::*;
use super::{
    chain184_alpha::{self, Chain184Pins, Projection},
    chain83_alpha::TrustedPins,
    chain83_local,
};
use aptos_types::{
    on_chain_config::{Features, GasScheduleV2},
    state_store::state_key::inner::StateKeyInner,
};
use move_core_types::account_address::AccountAddress;
use ranvier_core::sha256::Sha256;

/// Distinct from all funded settlement and publication domains.
pub const DOMAIN: &[u8] = b"ranvier/qualification/chain184/signed-payment-execution/v1\0";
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
fn append_facts(h: &mut Sha256, x: &Projection) -> Result<()> {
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

fn reject_output_writes(
    parent: &Parent,
    outputs: &[TransactionOutput],
    feature_key: &StateKey,
    gas_key: &StateKey,
    cursor_key: &StateKey,
) -> Result<()> {
    let mut guard_state = Parent {
        tag: parent.tag,
        version: parent.version,
        values: parent.values.clone(),
    };
    for output in outputs {
        super::general_user_output::check_user_output(&guard_state, output, &[])?;
        for (key, _) in output.write_set().write_op_iter() {
            ensure!(
                key != feature_key && key != gas_key && key != cursor_key,
                "config or deposit cursor write unsupported"
            );
            if let StateKeyInner::AccessPath(path) = key.inner() {
                ensure!(
                    path.try_get_module_id().is_none(),
                    "module write unsupported"
                );
            }
        }
        apply_outputs(&mut guard_state.values, std::slice::from_ref(output));
    }
    Ok(())
}

/// Execute the pinned local fixture and return the domain plus SHA-256 digest.
/// Parent and signed inputs are the only witness records. All returned facts
/// are recomputed here; external acceptance, historical deposits, VK and #123
/// predecessor are intentionally absent.
pub fn execute(parent_bytes: &[u8], signed_bcs: &[u8]) -> Result<Vec<u8>> {
    // These caps are exact sizes of this pinned local fixture, not protocol limits.
    ensure!(
        parent_bytes.len() == 590_752 && signed_bcs.len() == 871,
        "wrong fixture input sizes"
    );
    let parent: Parent = bcs::from_bytes(parent_bytes).context("invalid parent")?;
    ensure!(
        parent.tag == PARENT_V1 && bcs::to_bytes(&parent)? == parent_bytes,
        "noncanonical parent"
    );
    let key = StateKey::resource(&AccountAddress::ONE, &"0x1::tao_deposit::Consumed".parse()?)?;
    let c: Consumed = bcs::from_bytes(
        parent
            .values
            .get(&key)
            .context("missing local instance")?
            .bytes(),
    )?;
    let instance = hash("888aae7782d1d362495064d9e347b67ec10d21cffe8b5defa896286ab85b9bdb")?;
    ensure!(
        c.instance.as_slice() == instance.as_ref() && c.prefix_digest.len() == 32,
        "wrong local consumed instance"
    );
    // This is a local state consistency check, not proof of historical deposits.
    let _ = (c.next_index, c.cumulative_rao);
    ensure!(
        HashValue::sha3_256_of(signed_bcs)
            == hash("6991b647291b5f9ea6718eb83dc2c71ba6ab9a761d4cb544afead8cfa82fb872")?,
        "wrong pinned signed vector"
    );
    let framework = hash("1f6d96bafcb1d187fd16239cfe130f5cd7f3743cef08a96c89d65f6f6f91bebf")?;
    let features = hash("20573a13d25d9d4c14a5123bc441a26d0601c645220abe422000a555c0d6b316")?;
    let gas = hash("55ac7ee133effe7a0072e93301aee3be5a1adc6b0ee778b5ae8f838434219bbc")?;
    let fixture = hash("5b2fb4a7f29f6e1c555d2c2263a588fa2f9fb8253ceff288b8a49412d129149f")?;
    let vault = hash("5f3aa2f0b053318889ae756074a252a6ec2f019a7506ec3ba26c635dfd21f6fb")?;
    let holding: AccountAddress =
        "0x14732031863ebd5cb0da03c2d7225bba2aa6b854a6eb338c75596fd2ebba676d".parse()?;
    let pins = Chain184Pins {
        genesis_root: hash("6b850daede54a69fbaeb15739c1c332183fb6769b53e003fd10be876a963ee26")?,
        parent: TrustedPins {
            parent_version: 7,
            parent_root: hash("9b6b22ed7cb0a9b4e423a27b9638139062747834ce159d64df923ffbbaf85917")?,
            framework_digest: format!("{framework:x}"),
            owner: "0x76aaf2a5d183ad4395350f5e5c36908947caacea260d384e9348b9656419e554".parse()?,
            agent: "0x248a89f0f79a4fd6ed52f3e499ac714ad914f527f1dfa0b8796f7d32074a7b83".parse()?,
            payer: "0x9c385f8b49554d39896d49f162459554c20cc1bf64a609d7333d77bbaf54d3c6".parse()?,
            provider: "0x39d9a7a255787180cb5622312c506b265b7ca3d08d6591d61859736e67cbbb68"
                .parse()?,
            fee_holding: holding,
            fixture_module_sha3: fixture,
            vault_module_sha3: vault,
        },
    };
    let projection = chain184_alpha::execute(parent_bytes, signed_bcs, &pins)?;
    let post: Parent = bcs::from_bytes(&projection.transition.final_parent_bcs)?;
    ensure!(
        post.tag == PARENT_V1
            && post.version == 9
            && bcs::to_bytes(&post)? == projection.transition.final_parent_bcs
            && state_commitment(&post.values)? == projection.transition.final_root,
        "bad resulting parent"
    );
    let feature_key = StateKey::on_chain_config::<Features>()?;
    let gas_key = StateKey::on_chain_config::<GasScheduleV2>()?;
    for k in [&feature_key, &gas_key, &key] {
        ensure!(
            bcs::to_bytes(&parent.values.get(k))? == bcs::to_bytes(&post.values.get(k))?,
            "profile changed"
        );
    }
    let before_modules = chain83_local::module_bytecode_digest(&parent.values)?;
    ensure!(
        chain83_local::module_bytecode_digest(&post.values)? == before_modules,
        "module set changed"
    );
    // Check each native output, not just the final diff: transient code/config
    // mutation is outside this restricted local qualification.
    let outputs: Vec<TransactionOutput> = bcs::from_bytes(&projection.transition.outputs_bcs)?;
    ensure!(
        outputs.len() == 2
            && outputs
                .iter()
                .all(|o| matches!(o.status(), TransactionStatus::Keep(_))),
        "unsupported outputs"
    );
    reject_output_writes(&parent, &outputs, &feature_key, &gas_key, &key)?;
    let mut previous_supply = None;
    for observation in &projection.transition.tao_supply {
        let total = observation.total.context("untracked full TAO supply")?;
        let coin = observation.coin.context("untracked TAO Coin supply")?;
        let fungible = observation.fungible.context("untracked TAO FA supply")?;
        ensure!(
            coin.checked_add(fungible) == Some(total),
            "inconsistent full TAO supply"
        );
        let current = (total, coin, fungible);
        if let Some(previous) = previous_supply {
            ensure!(current == previous, "TAO supply changed");
        }
        previous_supply = Some(current);
    }
    ensure!(
        projection.transition.tao_supply.len() == 3,
        "wrong supply observation count"
    );
    let all_modules = HashValue::from_hex(&before_modules)?;
    let mut h = Sha256::new();
    h.update(DOMAIN);
    h.update(instance.as_ref());
    h.update(&[184]);
    for v in [framework, features, gas, fixture, vault, all_modules] {
        h.update(v.as_ref())
    }
    h.update(holding.as_ref());
    update64(&mut h, 2);
    update64(&mut h, u64::try_from(outputs.len())?);
    append_facts(&mut h, &projection)?;
    let digest = h.finish();
    let mut public = DOMAIN.to_vec();
    public.extend_from_slice(&digest);
    Ok(public)
}

#[cfg(test)]
mod output_guard_tests {
    use super::*;
    use aptos_types::write_set::{WriteOp, WriteSetMut};

    #[test]
    fn transient_clock_write_is_rejected_before_restore() {
        let mut parent = Parent {
            tag: PARENT_V1,
            version: 0,
            values: Default::default(),
        };
        let clock = StateKey::on_chain_config::<CurrentTimeMicroseconds>().unwrap();
        parent.values.insert(
            clock.clone(),
            aptos_types::state_store::state_value::StateValue::new_legacy(vec![0].into()),
        );
        let feature = StateKey::on_chain_config::<Features>().unwrap();
        let gas = StateKey::on_chain_config::<GasScheduleV2>().unwrap();
        let cursor = StateKey::resource(
            &AccountAddress::ONE,
            &"0x1::tao_deposit::Consumed".parse().unwrap(),
        )
        .unwrap();
        let write = |value| {
            TransactionOutput::new_success_with_write_set(
                WriteSetMut::new(vec![(
                    clock.clone(),
                    WriteOp::legacy_modification(vec![value].into()),
                )])
                .freeze()
                .unwrap(),
            )
        };
        assert!(
            reject_output_writes(&parent, &[write(1), write(0)], &feature, &gas, &cursor).is_err()
        );
        assert!(reject_output_writes(&parent, &[], &feature, &gas, &cursor).is_ok());
    }
}
