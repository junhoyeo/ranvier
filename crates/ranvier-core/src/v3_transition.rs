// SPDX-License-Identifier: AGPL-3.0-or-later
//! Proposed v3 public-values codec. Encoding alone is not proof authority.
use crate::{sha256::sha256, tao_statement::TaoBoundary};

pub const DOMAIN: &[u8] = b"ranvier/v3/transition/v1\0";
pub const ENCODED_LEN: usize = 906;

/// U256 values are already 32-byte big-endian integers; addresses are raw H160.
#[derive(Clone, Debug)]
pub struct Transition {
    pub chain_id: [u8; 32],
    pub vault: [u8; 20],
    pub queue: [u8; 20],
    pub instance: [u8; 32],
    pub execution_spec_digest: [u8; 32],
    pub predecessor: [u8; 32],
    pub height: u64,
    pub epoch: u64,
    pub mode: u8,
    pub pre_root: [u8; 32],
    pub pre_version: u64,
    pub post_root: [u8; 32],
    pub post_version: u64,
    pub input_count: u64,
    pub kept_count: u64,
    pub outputs_sha3_256: [u8; 32],
    pub da_commitment: [u8; 32],
    pub forced_from: [u8; 32],
    pub forced_to: [u8; 32],
    pub anchor_block: [u8; 32],
    pub forced_acc_to: [u8; 32],
    pub old_boundary: TaoBoundary,
    pub new_boundary: TaoBoundary,
    pub outbox_count: u64,
    pub outbox_root: [u8; 32],
    pub alpha_effects: [u8; 32],
    pub gas_used_total: u128,
    pub proving_cost_total: u128,
}

impl Transition {
    /// No field is validated or authenticated by serialization.
    pub fn bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(ENCODED_LEN);
        out.extend(DOMAIN);
        out.extend(self.chain_id);
        out.extend(self.vault);
        out.extend(self.queue);
        out.extend(self.instance);
        out.extend(self.execution_spec_digest);
        out.extend(self.predecessor);
        out.extend(self.height.to_be_bytes());
        out.extend(self.epoch.to_be_bytes());
        out.push(self.mode);
        out.extend(self.pre_root);
        out.extend(self.pre_version.to_be_bytes());
        out.extend(self.post_root);
        out.extend(self.post_version.to_be_bytes());
        out.extend(self.input_count.to_be_bytes());
        out.extend(self.kept_count.to_be_bytes());
        out.extend(self.outputs_sha3_256);
        out.extend(self.da_commitment);
        out.extend(self.forced_from);
        out.extend(self.forced_to);
        out.extend(self.anchor_block);
        out.extend(self.forced_acc_to);
        self.old_boundary.append(&mut out);
        self.new_boundary.append(&mut out);
        out.extend(self.outbox_count.to_be_bytes());
        out.extend(self.outbox_root);
        out.extend(self.alpha_effects);
        out.extend(self.gas_used_total.to_be_bytes());
        out.extend(self.proving_cost_total.to_be_bytes());
        out
    }

    /// Proposed candidate head ID; no admission or verification is implied.
    pub fn digest(&self) -> [u8; 32] {
        sha256(&self.bytes())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn u64r(b: u8) -> u64 {
        u64::from_be_bytes([b; 8])
    }
    fn u128r(b: u8) -> u128 {
        u128::from_be_bytes([b; 16])
    }
    fn boundary(b: u8) -> TaoBoundary {
        TaoBoundary {
            deposits_count: u64r(b),
            deposits_digest: [b + 1; 32],
            deposits_cumulative: u128r(b + 2),
            supply: u128r(b + 3),
            issued_withdrawals: u128r(b + 4),
            issued_deposit_refunds: u128r(b + 5),
            fee_account_transferred: u128r(b + 6),
            escrow_deposited: u128r(b + 7),
            escrow_refunded: u128r(b + 8),
        }
    }
    fn fixture() -> Transition {
        Transition {
            chain_id: [0x01; 32],
            vault: [0x02; 20],
            queue: [0x03; 20],
            instance: [0x04; 32],
            execution_spec_digest: [0x05; 32],
            predecessor: [0x06; 32],
            height: u64r(0x07),
            epoch: u64r(0x08),
            mode: 0x09,
            pre_root: [0x0a; 32],
            pre_version: u64r(0x0b),
            post_root: [0x0c; 32],
            post_version: u64r(0x0d),
            input_count: u64r(0x0e),
            kept_count: u64r(0x0f),
            outputs_sha3_256: [0x10; 32],
            da_commitment: [0x1a; 32],
            forced_from: [0x1b; 32],
            forced_to: [0x1c; 32],
            anchor_block: [0x1d; 32],
            forced_acc_to: [0x1e; 32],
            old_boundary: boundary(0x11),
            new_boundary: boundary(0x21),
            outbox_count: u64r(0x2a),
            outbox_root: [0x2b; 32],
            alpha_effects: [0x2c; 32],
            gas_used_total: u128r(0x2d),
            proving_cost_total: u128r(0x2e),
        }
    }

    #[test]
    fn python_vector_and_digest_match() {
        let t = fixture();
        let expected =
            include_bytes!("../../../contracts/tao-proof/test/vectors/v3-transition.bin");
        assert_eq!(t.bytes().len(), ENCODED_LEN);
        assert_eq!(t.bytes().as_slice(), expected);
        assert_eq!(
            crate::sha256::hex(&t.digest()),
            "2e3b0cfe430c19e922e06173c8241ee8611add7c588c13758899eca9d3a1634c"
        );
        let mut changed = t.clone();
        changed.proving_cost_total ^= 1;
        assert_ne!(changed.digest(), t.digest());
    }
}
