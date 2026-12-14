// SPDX-License-Identifier: AGPL-3.0-or-later
//! SOURCE-ONLY local reference: run the full sparse payment derivation on the
//! pinned witness and print every observation the direct-read replacement must
//! reproduce, plus the qualification digest.
use anyhow::Result;
use aptos_crypto::HashValue;
use ranvier_aptos_executor::{
    authenticated_state::WitnessState,
    wire::{chain184_envelope, chain184_sparse_qualification},
};
use std::fs;

fn main() -> Result<()> {
    let witness_path = std::env::args().nth(1).expect("witness path");
    let envelope_path = std::env::args().nth(2).expect("envelope path");
    let root =
        HashValue::from_hex("d717761674bf55571bc33ac6bf20976512becd91fdb4055eca4da95e7d4714d0")?;
    let bytes = fs::read(witness_path)?;
    let envelope = fs::read(envelope_path)?;
    let witness = WitnessState::new(root, 7, &bytes)?;
    let ordered = HashValue::sha3_256_of(&envelope);
    let signed = chain184_envelope::open_payment_sparse(&witness, &envelope, ordered)?;
    let projection = chain184_sparse_qualification::derive_on_witness(&witness, &signed)?;
    let misses = move_vm_runtime::take_verified_module_cache_misses();
    eprintln!("bytecode verifier cache misses: {}", misses.len());
    let t = &projection.transition;
    for (i, s) in t.payment_states.iter().enumerate() {
        println!("payment_state[{i}] = {s:?}");
    }
    for (i, s) in t.tao_supply.iter().enumerate() {
        println!("tao_supply[{i}] = {s:?}");
    }
    for (i, a) in t.alpha_total_supply.iter().enumerate() {
        println!("alpha_total_supply[{i}] = {a:?}");
    }
    println!("payer_balances = {:?}", t.payer_balances);
    println!("holding_balances = {:?}", t.holding_balances);
    println!("capability_expirations = {:?}", t.capability_expirations);
    println!("final_root = {:x}", t.final_root);
    let public = chain184_sparse_qualification::qualification_bytes(&projection)?;
    println!(
        "qualification_len = {} sha3 = {:x}",
        public.len(),
        HashValue::sha3_256_of(&public)
    );
    Ok(())
}
