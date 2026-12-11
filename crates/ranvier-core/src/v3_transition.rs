// SPDX-License-Identifier: AGPL-3.0-or-later
//! Proposed v3 public-values codec. Encoding alone is not proof authority.
use crate::{sha256::sha256, tao_statement::TaoBoundary};

pub const DOMAIN: &[u8] = b"ranvier/v3/transition/v1\0";
pub const ENCODED_LEN: usize = 906;

/// U256 values are already 32-byte big-endian integers; addresses are raw H160.
#[derive(Clone, Debug, PartialEq, Eq)]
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

/// Failure to decode the fixed-width v3 public values.
///
/// This is deliberately a structural decoder. It fixes the complete byte
/// representation, including the NUL-terminated domain and exact length, but
/// does not turn a decoded value into an admissible transition. In particular,
/// semantic rules such as the allowed mode set belong to the profile that uses
/// the transition. The aggregate diagnostic profile applies those rules in
/// `v3_aggregate`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DecodeError {
    InvalidLength { expected: usize, actual: usize },
    InvalidDomain,
}

impl std::fmt::Display for DecodeError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidLength { expected, actual } => {
                write!(
                    formatter,
                    "invalid v3 transition length: expected {expected}, got {actual}"
                )
            }
            Self::InvalidDomain => write!(formatter, "invalid v3 transition domain"),
        }
    }
}

impl std::error::Error for DecodeError {}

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

    /// Decode exactly one canonical v3 transition public-values payload.
    ///
    /// The encoder has no variable-width fields, so accepting a prefix or
    /// suffix would admit a different proof-public-values byte string. Reject
    /// both before decoding fields. This method intentionally leaves semantic
    /// admission to its caller; e.g. the cross-language codec vectors exercise
    /// arbitrary mode bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, DecodeError> {
        if bytes.len() != ENCODED_LEN {
            return Err(DecodeError::InvalidLength {
                expected: ENCODED_LEN,
                actual: bytes.len(),
            });
        }
        if !bytes.starts_with(DOMAIN) {
            return Err(DecodeError::InvalidDomain);
        }

        let mut reader = Reader {
            bytes,
            offset: DOMAIN.len(),
        };
        let transition = Self {
            chain_id: reader.array(),
            vault: reader.array(),
            queue: reader.array(),
            instance: reader.array(),
            execution_spec_digest: reader.array(),
            predecessor: reader.array(),
            height: reader.u64(),
            epoch: reader.u64(),
            mode: reader.byte(),
            pre_root: reader.array(),
            pre_version: reader.u64(),
            post_root: reader.array(),
            post_version: reader.u64(),
            input_count: reader.u64(),
            kept_count: reader.u64(),
            outputs_sha3_256: reader.array(),
            da_commitment: reader.array(),
            forced_from: reader.array(),
            forced_to: reader.array(),
            anchor_block: reader.array(),
            forced_acc_to: reader.array(),
            old_boundary: reader.boundary(),
            new_boundary: reader.boundary(),
            outbox_count: reader.u64(),
            outbox_root: reader.array(),
            alpha_effects: reader.array(),
            gas_used_total: reader.u128(),
            proving_cost_total: reader.u128(),
        };
        debug_assert_eq!(reader.offset, ENCODED_LEN);
        Ok(transition)
    }

    /// Proposed candidate head ID; no admission or verification is implied.
    pub fn digest(&self) -> [u8; 32] {
        sha256(&self.bytes())
    }
}

struct Reader<'a> {
    bytes: &'a [u8],
    offset: usize,
}

impl Reader<'_> {
    fn array<const N: usize>(&mut self) -> [u8; N] {
        let end = self.offset + N;
        let value = self.bytes[self.offset..end]
            .try_into()
            .expect("v3 transition length was checked before decoding");
        self.offset = end;
        value
    }

    fn byte(&mut self) -> u8 {
        self.array::<1>()[0]
    }

    fn u64(&mut self) -> u64 {
        u64::from_be_bytes(self.array())
    }

    fn u128(&mut self) -> u128 {
        u128::from_be_bytes(self.array())
    }

    fn boundary(&mut self) -> TaoBoundary {
        TaoBoundary {
            deposits_count: self.u64(),
            deposits_digest: self.array(),
            deposits_cumulative: self.u128(),
            supply: self.u128(),
            issued_withdrawals: self.u128(),
            issued_deposit_refunds: self.u128(),
            fee_account_transferred: self.u128(),
            escrow_deposited: self.u128(),
            escrow_refunded: self.u128(),
        }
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

    fn pattern<const N: usize>(seed: usize) -> [u8; N] {
        std::array::from_fn(|i| ((seed * 29 + i * 17) & 0xff) as u8)
    }
    fn patterned_boundary(seed: usize) -> TaoBoundary {
        TaoBoundary {
            deposits_count: u64::from_be_bytes(pattern(seed)),
            deposits_digest: pattern(seed + 1),
            deposits_cumulative: u128::from_be_bytes(pattern(seed + 2)),
            supply: u128::from_be_bytes(pattern(seed + 3)),
            issued_withdrawals: u128::from_be_bytes(pattern(seed + 4)),
            issued_deposit_refunds: u128::from_be_bytes(pattern(seed + 5)),
            fee_account_transferred: u128::from_be_bytes(pattern(seed + 6)),
            escrow_deposited: u128::from_be_bytes(pattern(seed + 7)),
            escrow_refunded: u128::from_be_bytes(pattern(seed + 8)),
        }
    }
    #[test]
    fn asymmetric_width_and_byte_order_vector() {
        let t = Transition {
            chain_id: pattern(0),
            vault: pattern(1),
            queue: pattern(2),
            instance: pattern(3),
            execution_spec_digest: pattern(4),
            predecessor: pattern(5),
            height: u64::from_be_bytes(pattern(6)),
            epoch: u64::from_be_bytes(pattern(7)),
            mode: pattern::<1>(8)[0],
            pre_root: pattern(9),
            pre_version: u64::from_be_bytes(pattern(10)),
            post_root: pattern(11),
            post_version: u64::from_be_bytes(pattern(12)),
            input_count: u64::from_be_bytes(pattern(13)),
            kept_count: u64::from_be_bytes(pattern(14)),
            outputs_sha3_256: pattern(15),
            da_commitment: pattern(16),
            forced_from: pattern(17),
            forced_to: pattern(18),
            anchor_block: pattern(19),
            forced_acc_to: pattern(20),
            old_boundary: patterned_boundary(21),
            new_boundary: patterned_boundary(30),
            outbox_count: u64::from_be_bytes(pattern(39)),
            outbox_root: pattern(40),
            alpha_effects: pattern(41),
            gas_used_total: u128::from_be_bytes(pattern(42)),
            proving_cost_total: u128::from_be_bytes(pattern(43)),
        };
        let expected = include_bytes!(
            "../../../contracts/tao-proof/test/vectors/v3-transition-asymmetric.bin"
        );
        assert_eq!(t.bytes().as_slice(), expected);
        assert_eq!(
            crate::sha256::hex(&t.digest()),
            "fcc1f3b685d17306af455a142a820f525965ad86b26b419f29263d7273c11f62"
        );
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

    #[test]
    fn decodes_reencodes_and_hashes_both_external_vectors() {
        for (bytes, expected_digest) in [
            (
                include_bytes!("../../../contracts/tao-proof/test/vectors/v3-transition.bin")
                    as &[u8],
                "2e3b0cfe430c19e922e06173c8241ee8611add7c588c13758899eca9d3a1634c",
            ),
            (
                include_bytes!(
                    "../../../contracts/tao-proof/test/vectors/v3-transition-asymmetric.bin"
                ) as &[u8],
                "fcc1f3b685d17306af455a142a820f525965ad86b26b419f29263d7273c11f62",
            ),
        ] {
            let decoded = Transition::from_bytes(bytes).expect("external vector decodes");
            assert_eq!(decoded.bytes(), bytes);
            assert_eq!(crate::sha256::hex(&decoded.digest()), expected_digest);
        }
    }

    #[test]
    fn decoder_rejects_every_truncation_suffix_and_bad_domain() {
        let bytes = fixture().bytes();
        for length in 0..ENCODED_LEN {
            assert_eq!(
                Transition::from_bytes(&bytes[..length]),
                Err(DecodeError::InvalidLength {
                    expected: ENCODED_LEN,
                    actual: length,
                }),
                "truncation at {length} bytes"
            );
        }

        let mut suffixed = bytes.clone();
        suffixed.extend(DOMAIN);
        assert_eq!(
            Transition::from_bytes(&suffixed),
            Err(DecodeError::InvalidLength {
                expected: ENCODED_LEN,
                actual: ENCODED_LEN + DOMAIN.len(),
            })
        );

        let mut bad_domain = bytes;
        bad_domain[DOMAIN.len() - 1] = 1;
        assert_eq!(
            Transition::from_bytes(&bad_domain),
            Err(DecodeError::InvalidDomain)
        );
    }
}
