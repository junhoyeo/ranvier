// SPDX-License-Identifier: AGPL-3.0-or-later
//! SOURCE ONLY: not built, tested, sized, or proof eligible.
//! Batched settlement cycle-measurement guest: N signed chain-184 payments
//! over ONE sparse witness with ONE VM/module cache. Reads the witness, the
//! canonical signed vector and a BCS pins input; executes the batch through
//! `wire::chain184_batch::execute_batch`; commits the batch public values.
#![no_main]
#[cfg(all(target_os = "zkvm", target_arch = "riscv64"))]
core::arch::global_asm!(include_str!("../../chain184-settlement-draft/src/memcmp.s"));
sp1_zkvm::entrypoint!(main);

use aptos_crypto::HashValue;
use move_core_types::account_address::AccountAddress;
use ranvier_aptos_executor::{
    authenticated_state::WitnessState,
    wire::{chain184_batch, chain83_alpha::TrustedPins},
};

pub fn main() {
    let witness_bytes = sp1_zkvm::io::read_vec();
    let signed_bcs = sp1_zkvm::io::read_vec();
    let pins_bytes = sp1_zkvm::io::read_vec();
    assert!(
        witness_bytes.len() <= 8 * 1024 * 1024
            && !signed_bcs.is_empty()
            && signed_bcs.len() <= 4 * 1024 * 1024
            && pins_bytes.len() <= 1024,
        "oversized or invalid inputs"
    );
    let pins: GuestPins = bcs::from_bytes(&pins_bytes).expect("invalid pins BCS");
    let parent_root = HashValue::from_slice(&pins.parent_root).expect("root");
    let witness =
        WitnessState::new(parent_root, pins.parent_version, &witness_bytes).expect("witness");
    let context = chain184_batch::BatchContext {
        instance: pins.instance,
        epoch: pins.epoch,
        height: pins.height,
    };
    // Measurement-only assumption: the authenticated parent modules have
    // already been verified under this effective config. The caller-supplied
    // root and identity do not establish that provenance.
    let identity = witness.diagnostic_verifier_identity().expect("verifier config");
    let observation = chain184_batch::execute_batch_assuming_verified_parent(
        &witness, &signed_bcs, &pins.trusted(), &context, identity,
    ).expect("batch");
    witness.ensure_no_extra().expect("unused witness row");
    let outputs_sha3 = *HashValue::sha3_256_of(&observation.outputs_bcs).as_ref();
    let count = observation.statuses.len() as u64;
    let kept = u64::try_from(count).expect("count");
    let mut public = b"ranvier/chain184-batch-draft/v1\0".to_vec();
    public.extend_from_slice(&pins.parent_root);
    public.extend_from_slice(observation.final_root.as_ref());
    public.extend_from_slice(&observation.final_version.to_be_bytes());
    public.extend_from_slice(&count.to_be_bytes());
    public.extend_from_slice(&kept.to_be_bytes());
    public.extend_from_slice(&observation.holding_inflow_rao.to_be_bytes());
    public.extend_from_slice(&observation.new_refundable_principal_rao.to_be_bytes());
    public.extend_from_slice(&observation.non_storage_remainder_rao.to_be_bytes());
    public.extend_from_slice(&outputs_sha3);
    public.extend_from_slice(&observation.outbox_count.to_be_bytes());
    public.extend_from_slice(&observation.outbox_root);
    public.extend_from_slice(&observation.withdrawn_rao.to_be_bytes());
    sp1_zkvm::io::commit_slice(&public);
}

/// Local-only lineage pins. A qualified guest takes these from contract-checked
/// context inputs; this draft accepts them as an input solely for cycle
/// measurement over locally generated lineages.
#[derive(serde::Deserialize)]
pub struct GuestPins {
    pub parent_root: [u8; 32],
    pub parent_version: u64,
    pub owner: [u8; 32],
    pub agent: [u8; 32],
    pub payer: [u8; 32],
    pub provider: [u8; 32],
    pub fee_holding: [u8; 32],
    pub fixture_module_sha3: [u8; 32],
    pub vault_module_sha3: [u8; 32],
    pub instance: [u8; 32],
    pub epoch: u64,
    pub height: u64,
}
impl GuestPins {
    fn trusted(&self) -> TrustedPins {
        TrustedPins {
            parent_version: self.parent_version,
            parent_root: HashValue::from_slice(&self.parent_root).expect("root"),
            framework_digest: String::new(),
            owner: AccountAddress::from_bytes(&self.owner).expect("owner"),
            agent: AccountAddress::from_bytes(&self.agent).expect("agent"),
            payer: AccountAddress::from_bytes(&self.payer).expect("payer"),
            provider: AccountAddress::from_bytes(&self.provider).expect("provider"),
            fee_holding: AccountAddress::from_bytes(&self.fee_holding).expect("holding"),
            fixture_module_sha3: HashValue::from_slice(&self.fixture_module_sha3).expect("fixture"),
            vault_module_sha3: HashValue::from_slice(&self.vault_module_sha3).expect("vault"),
        }
    }
}
