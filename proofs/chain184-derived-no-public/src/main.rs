//! Non-authorizing chain184 derived-payment diagnostic; no public output.
#![no_main]
sp1_zkvm::entrypoint!(main);
use aptos_crypto::HashValue;
use ranvier_aptos_executor::wire::{
    chain184_alpha::{self, Chain184Pins, Projection},
    chain83_alpha::TrustedPins,
};
fn hash(s: &str) -> HashValue {
    HashValue::from_hex(s).expect("fixed hash")
}
fn be64(out: &mut Vec<u8>, n: u64) {
    out.extend_from_slice(&n.to_be_bytes())
}
fn be128(out: &mut Vec<u8>, n: u128) {
    out.extend_from_slice(&n.to_be_bytes())
}
fn optional(out: &mut Vec<u8>, value: Option<u128>) {
    match value {
        None => out.push(0),
        Some(v) => {
            out.push(1);
            be128(out, v)
        }
    }
}
fn effect_row(e: &ranvier_core::alpha_effects::PaymentEffect) -> Vec<u8> {
    let mut out = Vec::new();
    for value in [
        &e.signed_sha3,
        &e.asset_type_bcs_sha3,
        &e.metadata,
        &e.fixture_module_sha3,
        &e.vault_module_sha3,
        &e.owner,
        &e.agent,
        &e.sponsor,
        &e.payee,
    ] {
        out.extend_from_slice(value);
    }
    for value in [
        e.sequence,
        e.nonce,
        e.requested,
        e.paid,
        e.grant_id,
        e.grant_total,
    ] {
        out.extend_from_slice(&value.to_be_bytes());
    }
    out.push(e.status);
    out.extend_from_slice(&e.abort_code.to_be_bytes());
    for state in [e.before, e.after] {
        for value in [state.vault, state.grant_remaining, state.receipts] {
            out.extend_from_slice(&value.to_be_bytes());
        }
        out.push(u8::from(state.nonce0_used));
        out.push(u8::from(state.nonce1_used));
        out.extend_from_slice(&state.payee_balance.to_be_bytes());
    }
    out
}

/// Diagnostic-only byte layout; not #123 or a public statement.
fn facts(x: &Projection) -> Vec<u8> {
    let t = &x.transition;
    let mut b = b"ranvier/chain184-native-facts/v3\0".to_vec();
    for h in [
        x.signed_vector_sha3,
        x.native_outputs_sha3,
        t.parent_root,
        t.final_root,
    ] {
        b.extend_from_slice(h.as_ref());
    }
    be64(&mut b, 7);
    be64(&mut b, t.final_version);
    be64(&mut b, t.fees.len() as u64);
    for f in &t.fees {
        for n in [
            f.gas_used,
            f.gas_unit_price,
            f.storage_fee,
            f.storage_refund,
        ] {
            be64(&mut b, n)
        }
        for n in [
            f.fee_transfer,
            f.non_storage_fee,
            f.principal.slot.added_rao,
            f.principal.slot.removed_rao,
            f.principal.bytes.added_rao,
            f.principal.bytes.removed_rao,
        ] {
            be128(&mut b, n)
        }
    }
    for s in &t.payment_states {
        for n in [s.vault, s.grant_remaining, s.receipts] {
            be64(&mut b, n)
        }
        b.push(u8::from(s.nonce0_used));
        b.push(u8::from(s.nonce1_used));
        be64(&mut b, s.provider_balance);
    }
    for s in &t.tao_supply {
        for n in [s.total, s.coin, s.fungible] {
            optional(&mut b, n)
        }
    }
    for v in [&t.payer_balances, &t.holding_balances] {
        for n in v {
            be64(&mut b, *n)
        }
    }
    be64(&mut b, x.new_withdrawal_obligations);
    be128(&mut b, x.new_withdrawal_rao);
    assert_eq!(
        x.new_withdrawal_obligations, 0,
        "nonempty outbox unsupported"
    );
    b.extend_from_slice(&ranvier_core::tao_statement::outbox_root(&[]).expect("empty outbox"));
    for n in [
        x.new_refundable_principal_rao,
        x.holding_inflow_rao,
        x.non_storage_remainder_rao,
    ] {
        be128(&mut b, n)
    }
    for n in &t.alpha_total_supply {
        optional(&mut b, *n)
    }
    be64(&mut b, t.alpha_effects.len() as u64);
    for e in &t.alpha_effects {
        b.extend_from_slice(&effect_row(e))
    }
    b
}
pub fn main() {
    let parent = sp1_zkvm::io::read_vec();
    let signed = sp1_zkvm::io::read_vec();
    let expected_outputs = sp1_zkvm::io::read_vec();
    let expected_post = sp1_zkvm::io::read_vec();
    let expected_facts = sp1_zkvm::io::read_vec();
    let pins = Chain184Pins {
        genesis_root: hash("6b850daede54a69fbaeb15739c1c332183fb6769b53e003fd10be876a963ee26"),
        parent: TrustedPins {
            parent_version: 7,
            parent_root: hash("9b6b22ed7cb0a9b4e423a27b9638139062747834ce159d64df923ffbbaf85917"),
            framework_digest: "1f6d96bafcb1d187fd16239cfe130f5cd7f3743cef08a96c89d65f6f6f91bebf"
                .into(),
            owner: "0x76aaf2a5d183ad4395350f5e5c36908947caacea260d384e9348b9656419e554"
                .parse()
                .unwrap(),
            agent: "0x248a89f0f79a4fd6ed52f3e499ac714ad914f527f1dfa0b8796f7d32074a7b83"
                .parse()
                .unwrap(),
            payer: "0x9c385f8b49554d39896d49f162459554c20cc1bf64a609d7333d77bbaf54d3c6"
                .parse()
                .unwrap(),
            provider: "0x39d9a7a255787180cb5622312c506b265b7ca3d08d6591d61859736e67cbbb68"
                .parse()
                .unwrap(),
            fee_holding: "0x14732031863ebd5cb0da03c2d7225bba2aa6b854a6eb338c75596fd2ebba676d"
                .parse()
                .unwrap(),
            fixture_module_sha3: hash(
                "5b2fb4a7f29f6e1c555d2c2263a588fa2f9fb8253ceff288b8a49412d129149f",
            ),
            vault_module_sha3: hash(
                "5f3aa2f0b053318889ae756074a252a6ec2f019a7506ec3ba26c635dfd21f6fb",
            ),
        },
    };
    let result = chain184_alpha::execute(&parent, &signed, &pins).expect("chain184 projection");
    assert_eq!(
        result.transition.outputs_bcs, expected_outputs,
        "native output mismatch"
    );
    assert_eq!(
        result.transition.final_parent_bcs, expected_post,
        "native poststate mismatch"
    );
    assert_eq!(
        result.transition.final_root,
        hash("a36f4934f8ab5cd6b7b6a95949bfef05fe5d65e0fa5be331d1b63f1730d5dab1")
    );
    assert_eq!(
        facts(&result),
        expected_facts,
        "independent native facts mismatch"
    );
    eprintln!(
        "DIAGNOSTIC ONLY chain184 derived fees Alpha supply holding and empty outbox matched"
    );
    panic!("NO-PUBLIC-OUTPUT chain184 derived diagnostic must never succeed");
}
