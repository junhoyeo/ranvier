// SPDX-License-Identifier: AGPL-3.0-or-later
//! Draft unified-publication issuance derivation. Not an authorized program.
//! The signed/setup continuation and guest dispatcher are not implemented.
use super::{chain184_settlement::{Context, publication_id}, sparse_deposit_transition};
use anyhow::{ensure, Result};
use aptos_crypto::HashValue;
use ranvier_core::{alpha_effects, sha256::sha256, tao_statement::{Statement, TaoBoundary, sp1_groth16_v61}};

// A distinct local draft identity; never reuse the old payment-only spec for
// the deposit-input encoding. It is not a reviewed or deployed policy.
const SPEC_DOMAIN: &[u8] = b"ranvier/local-unified-chain184/deposit-and-signed/v1\0";
const PUBLIC_DOMAIN: &[u8] = b"ranvier/tao-proof/publication/v2\0";

/// Derive a genesis deposit-only statement. The vault authenticates the
/// publication, predecessor, old/new prefix and context upon submission;
/// this function itself is neither L1 finality nor authority evidence.
pub fn execute_issuance(input: &[u8], witness: &[u8], c: Context) -> Result<Vec<u8>> {
    let values = sparse_deposit_transition::execute_chain184_genesis_deposits_sparse(input, witness)?;
    let ordered = *HashValue::sha3_256_of(input).as_ref();
    let old: TaoBoundary = c.old.into();
    let p = &c.publication;
    let count = values.end.count;
    ensure!(old.is_genesis() && c.pre_root == values.pre_state_root
        && c.pre_version == values.pre_version && c.height == 1 && c.predecessor == [0; 32]
        && c.mode == 0 && p.mode == c.mode && p.epoch == c.epoch
        && p.predecessor == c.predecessor && p.ordered_inputs == ordered
        && p.input_count == count && p.eligible_count >= count
        && p.visible_count >= p.eligible_count, "issuance context mismatch");
    let mut new = old;
    new.deposits_count = values.end.count;
    new.deposits_digest = values.end.digest;
    new.deposits_cumulative = values.end.cumulative_rao;
    new.supply = values.post_total_supply;
    let alpha = alpha_effects::digest(&values.instance, c.epoch, c.height,
        &ordered, &values.outputs_sha3, &values.pre_state_root, &values.post_state_root, &[]);
    let mut statement = Statement {
        instance: values.instance, vkey: c.vkey, proof_system: sp1_groth16_v61(),
        execution_spec: sha256(SPEC_DOMAIN),
        fee_policy: *HashValue::from_hex(super::chain184_envelope::FEE_POLICY)?.as_ref(),
        predecessor: c.predecessor, height: c.height, epoch: c.epoch, mode: c.mode,
        input_count: count, kept_count: count, ordered_inputs: ordered, outputs: values.outputs_sha3,
        tao_effects: [0; 32], alpha_effects: alpha,
        pre_state_root: values.pre_state_root, pre_version: values.pre_version,
        post_state_root: values.post_state_root, post_version: values.post_version,
        old, new, outbox_count: 0, outbox_root: [0; 32],
    };
    statement.tao_effects = statement.tao_effects_digest();
    let mut public = PUBLIC_DOMAIN.to_vec();
    public.extend_from_slice(&publication_id(p, &values.instance));
    public.extend_from_slice(&statement.bytes());
    Ok(public)
}

#[cfg(test)]
mod tests {
    use super::*;
    use super::super::chain184_settlement::{BoundaryInput, Publication};
    use ranvier_core::tao_deposit_witness::DepositWitness;

    fn context(input: &[u8]) -> Context {
        let w = DepositWitness::decode(input).unwrap();
        Context {
            vkey: [7; 32], predecessor: [0; 32], height: 1, epoch: 7, mode: 0,
            pre_root: w.pre_state_root, pre_version: 0,
            old: BoundaryInput { deposits_count: 0, deposits_digest: [0; 32],
                deposits_cumulative: 0, supply: 0, issued_withdrawals: 0,
                issued_deposit_refunds: 0, fee_account_transferred: 0,
                escrow_deposited: 0, escrow_refunded: 0 },
            publication: Publication { chain_id: [4; 32], inbox: [5; 20],
                ordered_inputs: *HashValue::sha3_256_of(input).as_ref(), input_count: 2,
                predecessor: [0; 32], epoch: 7, mode: 0, visible_count: 2, eligible_count: 2,
                height: [0; 32], timestamp: [0; 32], cutoff: [0; 32] },
        }
    }

    #[test]
    fn issuance_publication_and_context_mutations() {
        let input = include_bytes!("../../../../fixtures/chain184-fresh-issuance-sparse/deposit-input.bcs");
        let witness = include_bytes!("../../../../fixtures/chain184-fresh-issuance-sparse/sparse-openings.bcs");
        let public = execute_issuance(input, witness, context(input)).unwrap();
        assert_eq!(public.len(), 873);
        assert!(public.starts_with(PUBLIC_DOMAIN));
        let mut c = context(input); c.predecessor[0] = 1;
        assert!(execute_issuance(input, witness, c).is_err());
        let mut c = context(input); c.old.supply = 1;
        assert!(execute_issuance(input, witness, c).is_err());
        let mut c = context(input); c.publication.ordered_inputs[0] ^= 1;
        assert!(execute_issuance(input, witness, c).is_err());
        let mut c = context(input); c.publication.inbox[0] ^= 1;
        assert_ne!(execute_issuance(input, witness, c).unwrap(), public);
        let mut c = context(input); c.vkey[0] ^= 1;
        assert_ne!(execute_issuance(input, witness, c).unwrap(), public);
    }
}
