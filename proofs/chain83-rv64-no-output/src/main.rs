//! Scratch-only diagnostic. Never use this ELF or its outputs for proving.
#![no_main]
sp1_zkvm::entrypoint!(main);
use aptos_crypto::HashValue;
use ranvier_aptos_executor::wire::{
    chain83_alpha::TrustedPins,
    chain83_alpha_envelope::{self, EffectsContext},
    chain83_local::{self, LocalBatchAnchor},
};
fn h(s: &str) -> HashValue {
    HashValue::from_hex(s).expect("fixed hex")
}
pub fn main() {
    let parent = sp1_zkvm::io::read_vec();
    let envelope = sp1_zkvm::io::read_vec();
    let expected_outputs = sp1_zkvm::io::read_vec();
    let expected_post = sp1_zkvm::io::read_vec();
    let root = h("8e8c7a4f42c3aaeb36bf2a13677845422836a2d075e57802d48d43da30fad57c");
    let anchor = LocalBatchAnchor {
        execution_spec_id: chain83_local::CHAIN83_LOCAL_EXECUTION_SPEC_ID.into(),
        chain_id: 83,
        parent_version: 7,
        parent_root: *root.as_ref(),
        input_count: 2,
        ordered_inputs: *h("75bf86f6558aea4de735c4e1af94147db62173f190b82576734111d278af102e")
            .as_ref(),
    };
    let pins = TrustedPins {
        parent_version: 7,
        parent_root: root,
        framework_digest: chain83_local::CHAIN83_LOCAL_FRAMEWORK_DIGEST.into(),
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
        fixture_module_sha3: h("5b2fb4a7f29f6e1c555d2c2263a588fa2f9fb8253ceff288b8a49412d129149f"),
        vault_module_sha3: h("5f3aa2f0b053318889ae756074a252a6ec2f019a7506ec3ba26c635dfd21f6fb"),
    };
    // Illustrative context only. No predecessor or VK is supplied.
    let context = EffectsContext {
        instance: *h("888aae7782d1d362495064d9e347b67ec10d21cffe8b5defa896286ab85b9bdb").as_ref(),
        epoch: 0,
        height: 1,
    };
    let result = chain83_alpha_envelope::execute(&parent, &envelope, &anchor, &pins, &context)
        .expect("chain83 native projection");
    assert_eq!(
        result.transition.outputs_bcs, expected_outputs,
        "complete native output mismatch"
    );
    assert_eq!(
        result.transition.final_parent_bcs, expected_post,
        "complete native poststate mismatch"
    );
    assert_eq!(result.transition.final_version, 9);
    assert_eq!(
        result.transition.final_root,
        h("4f55acbfa2b1dd186832341099cc6fd947d4b884847402dba3b935deac66aac9")
    );
    assert_eq!(
        result.alpha_effects,
        *h("6531f60cb883ffd670b50fc6f39b72530d317dc9836fb80035337f90c26a4585").as_ref()
    );
    eprintln!(
        "DIAGNOSTIC ONLY chain83 full outputs, poststate and illustrative Alpha digest matched"
    );
    // Mandatory hard stop: the fixed delayed-field start is not a sound namespace.
    // This entrypoint never commits or exposes public values, regardless of outcome.
    panic!("NO-PUBLIC-OUTPUT single-start diagnostic must never succeed");
}
