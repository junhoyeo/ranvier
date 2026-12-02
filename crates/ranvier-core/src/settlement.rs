//! Candidate statement encoding, NOT a proof verifier or a canonical head store.
//! This namespace is deliberately separate from validator checkpoint commitments.

use crate::sha256::{sha256, Sha256};

pub type Digest = [u8; 32];

pub struct Domain {
    pub genesis_hash: Digest,
    pub chain_id: [u8; 32], // EVM uint256, big-endian
    pub inbox: [u8; 20],
    pub settlement: [u8; 20],
    pub vault: [u8; 20],
    pub netuid: u16,
    pub subnet_registration: u64,
    pub program_vkey: Digest,
}

impl Domain {
    pub fn digest(&self) -> Digest {
        let mut h = Sha256::new();
        h.update(b"ranvier/rollup-domain/v1\0");
        h.update(&self.genesis_hash);
        h.update(&self.chain_id);
        h.update(&self.inbox);
        h.update(&self.settlement);
        h.update(&self.vault);
        h.update(&self.netuid.to_be_bytes());
        h.update(&self.subnet_registration.to_be_bytes());
        h.update(&self.program_vkey);
        h.finish()
    }
}

pub struct Withdrawal {
    pub intent_id: Digest,
    pub hotkey: [u8; 32],
    pub beneficiary: [u8; 32],
    pub gross_rao: u64,
    pub fee_rao: u64,
}

/// Commits to the whole ordered list. Does not validate payment authorization.
pub fn withdrawals_hash(domain: &Digest, height: u64, withdrawals: &[Withdrawal]) -> Digest {
    let mut h = Sha256::new();
    h.update(b"ranvier/withdrawals/v1\0");
    h.update(domain);
    h.update(&height.to_be_bytes());
    h.update(&(withdrawals.len() as u64).to_be_bytes());
    for w in withdrawals {
        h.update(&w.intent_id);
        h.update(&w.hotkey);
        h.update(&w.beneficiary);
        h.update(&w.gross_rao.to_be_bytes());
        h.update(&w.fee_rao.to_be_bytes());
    }
    h.finish()
}

pub struct Transition {
    pub height: u64,
    pub predecessor: Digest,
    pub pre_state: Digest,
    pub post_state: Digest,
    pub deposit_count: u64,
    pub deposits_hash: Digest,
    pub withdrawal_count: u64,
    pub withdrawals_hash: Digest,
}

impl Transition {
    /// Public values a *future* pinned guest would need to derive, not merely echo.
    pub fn public_values(&self, domain: &Domain, batch_data: &[u8]) -> Vec<u8> {
        let mut out = Vec::from(&b"ranvier/transition/v1\0"[..]);
        out.extend(domain.digest());
        out.extend(self.height.to_be_bytes());
        out.extend(self.predecessor);
        out.extend(self.pre_state);
        out.extend(self.post_state);
        out.extend(self.deposit_count.to_be_bytes());
        out.extend(self.deposits_hash);
        out.extend(sha256(batch_data));
        out.extend(self.withdrawal_count.to_be_bytes());
        out.extend(self.withdrawals_hash);
        out
    }

    /// Necessary continuity checks only. Read the trusted inputs from an
    /// independently verified finalized head, never from another announcement.
    pub fn extends_head(
        &self,
        height: u64,
        id: Digest,
        state: Digest,
        deposit_prefix: (u64, Digest),
    ) -> bool {
        height.checked_add(1) == Some(self.height)
            && self.predecessor == id
            && self.pre_state == state
            && (self.deposit_count > deposit_prefix.0
                || (self.deposit_count == deposit_prefix.0
                    && self.deposits_hash == deposit_prefix.1))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sha256::hex;

    #[test]
    fn matches_evm_statement_vector() {
        let mut chain_id = [0; 32];
        chain_id[30..].copy_from_slice(&964_u16.to_be_bytes());
        let domain = Domain {
            genesis_hash: [1; 32],
            chain_id,
            inbox: [2; 20],
            settlement: [3; 20],
            vault: [4; 20],
            netuid: 42,
            subnet_registration: 99,
            program_vkey: [5; 32],
        };
        let withdrawal = Withdrawal {
            intent_id: [6; 32],
            hotkey: [7; 32],
            beneficiary: [8; 32],
            gross_rao: 1_100_000,
            fee_rao: 100_000,
        };
        let withdrawals_hash = withdrawals_hash(&domain.digest(), 7, &[withdrawal]);
        assert_eq!(
            hex(&domain.digest()),
            "065b3a87f583dcb20b817c48a6be3455f308774dfda79084b71785290976771b"
        );
        assert_eq!(
            hex(&withdrawals_hash),
            "796b76332826d2ff4df455e3976497bcb531693e270f6c2bd509fc589d5ac453"
        );
        let t = Transition {
            height: 7,
            predecessor: [9; 32],
            pre_state: [10; 32],
            post_state: [11; 32],
            deposit_count: 12,
            deposits_hash: [13; 32],
            withdrawal_count: 1,
            withdrawals_hash,
        };
        assert_eq!(
            hex(&sha256(&t.public_values(&domain, b"ordered batch"))),
            "90db277d6b70c1a6c775025e4708fe6e7d0aae3812411d94abddf1523d89e88c"
        );
        assert!(t.extends_head(6, [9; 32], [10; 32], (12, [13; 32])));
        assert!(!t.extends_head(6, [9; 32], [10; 32], (12, [0; 32])));
        assert!(!t.extends_head(5, [9; 32], [10; 32], (12, [13; 32])));
        assert!(!t.extends_head(6, [0; 32], [10; 32], (12, [13; 32])));
        assert!(!t.extends_head(6, [9; 32], [0; 32], (12, [13; 32])));
        assert!(!t.extends_head(6, [9; 32], [10; 32], (13, [13; 32])));
    }
}
