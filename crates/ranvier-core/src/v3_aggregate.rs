// SPDX-License-Identifier: AGPL-3.0-or-later
//! Experimental, pure composition of canonical v3 transition public values.
//!
//! This module validates and commits a bounded run of already verified child
//! public values. It does not verify an SP1 proof, admit a transition on L1, or
//! establish data availability. The caller pins the one permitted generic child
//! guest key through [`compose`]; a child public value never supplies a key.

use crate::{
    sha256::{sha256, Sha256},
    tao_statement::{TaoBoundary, EMPTY_OUTBOX_ROOT},
    v3_transition::Transition,
};

/// Canonical aggregate public-values domain, including its terminating NUL.
pub const DOMAIN: &[u8] = b"ranvier/v3/aggregate/v1\0";
/// Maximum diagnostic child capacity. This is not a production qualification
/// limit.
pub const MAX_CHILDREN: usize = 64;
/// The only currently admitted v3 integration mode. A mode-0 child may still
/// consume a contiguous forced prefix; mode does not encode that distinction.
pub const MODE_V3: u8 = 0;
/// Modulus of the KoalaBear field used by SP1's deferred-verification input.
///
/// The aggregate serializes the child verification key as eight canonical
/// field elements. Structural decoding intentionally remains permissive, but
/// composition rejects keys that cannot be represented by the pinned SP1
/// field.
pub const SP1_KOALABEAR_MODULUS: u32 = 0x7f00_0001;

/// Domain-separated ordered commitment to child public-value digests.
pub const CHILDREN_DOMAIN: &[u8] = b"ranvier/v3/aggregate/children/v1\0";
/// Domain-separated ordered commitment to per-height outbox descriptors.
pub const OUTBOXES_DOMAIN: &[u8] = b"ranvier/v3/aggregate/outboxes/v1\0";
/// Domain-separated ordered commitment to per-height DA descriptors.
///
/// This is an integrity/list commitment only. Availability still requires a
/// future L1 verifier to recompute each child commitment from replay envelopes.
pub const DA_DOMAIN: &[u8] = b"ranvier/v3/aggregate/da/v1\0";
/// Domain-separated ordered commitment to child outputs commitments.
pub const OUTPUTS_DOMAIN: &[u8] = b"ranvier/v3/aggregate/outputs/v1\0";
/// Domain-separated ordered commitment to child Alpha-effects commitments.
pub const ALPHA_EFFECTS_DOMAIN: &[u8] = b"ranvier/v3/aggregate/alpha-effects/v1\0";
/// Domain-separated ordered commitment to each child forced-queue endpoint.
///
/// A future L1 aggregate admission must recompute this from its exact-count
/// typed endpoint list and authenticate every checkpoint against its queue.
pub const FORCED_CHECKPOINTS_DOMAIN: &[u8] = b"ranvier/v3/aggregate/forced-checkpoints/v1\0";

/// The v3 profile's unique permitted Alpha-effects commitment. It is
/// Keccak-256, supplied here as its fixed digest because this dependency-free
/// crate only needs equality against the frozen profile value.
pub const ALPHA_EMPTY: [u8; 32] = [
    0x62, 0xa5, 0x5f, 0x88, 0x85, 0xb5, 0x04, 0xf9, 0x31, 0xcd, 0xe0, 0x6c, 0xe0, 0xd7, 0xa8, 0x9b,
    0xcb, 0xeb, 0x73, 0x12, 0xaa, 0x25, 0x02, 0x2c, 0x05, 0x2a, 0xca, 0xf7, 0xcf, 0x33, 0x7f, 0xa7,
];

/// Fixed byte length of [`AggregateTransition::bytes`].
pub const ENCODED_LEN: usize = 1041;

/// Canonical aggregate public values for a contiguous child range.
///
/// `successor` is the digest of the final *child* public values, so a later
/// child must point to `successor`; it is deliberately not `self.digest()`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AggregateTransition {
    /// SP1 deferred-verification input, serialized as eight big-endian u32s.
    /// This format is not automatically interchangeable with an L1 verifier
    /// key represented as `bytes32`.
    pub child_vk: [u32; 8],
    pub child_count: u64,
    pub chain_id: [u8; 32],
    pub vault: [u8; 20],
    pub queue: [u8; 20],
    pub instance: [u8; 32],
    pub execution_spec_digest: [u8; 32],
    pub epoch: u64,
    pub mode: u8,
    /// First child predecessor.
    pub predecessor: [u8; 32],
    pub first_height: u64,
    pub last_height: u64,
    /// SHA-256 of the last raw 906-byte child public-values payload.
    pub successor: [u8; 32],
    pub pre_root: [u8; 32],
    pub pre_version: u64,
    pub post_root: [u8; 32],
    pub post_version: u64,
    pub input_count: u64,
    pub kept_count: u64,
    pub gas_used_total: u128,
    pub proving_cost_total: u128,
    /// First child forced cursor start.
    pub forced_from: [u8; 32],
    /// Last child forced cursor end.
    pub forced_to: [u8; 32],
    /// Common child anchor block.
    pub anchor_block: [u8; 32],
    /// Last child forced accumulator endpoint.
    pub forced_acc_to: [u8; 32],
    /// First child boundary.
    pub old_boundary: TaoBoundary,
    /// Last child boundary.
    pub new_boundary: TaoBoundary,
    pub children_digest: [u8; 32],
    pub outboxes_digest: [u8; 32],
    pub da_digest: [u8; 32],
    pub outputs_digest: [u8; 32],
    pub alpha_effects_digest: [u8; 32],
    pub forced_checkpoints_digest: [u8; 32],
}

/// Failure to decode a fixed-width aggregate public-values payload.
///
/// Like the transition decoder, this is structural only. Admission and the
/// child-list recomputations are separate operations.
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
                    "invalid v3 aggregate length: expected {expected}, got {actual}"
                )
            }
            Self::InvalidDomain => write!(formatter, "invalid v3 aggregate domain"),
        }
    }
}

impl std::error::Error for DecodeError {}

/// Why a child range is not a valid diagnostic aggregate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AggregateError {
    EmptyChildren,
    TooManyChildren { max: usize, actual: usize },
    ZeroChildVk,
    NonCanonicalChildVkWord { index: usize, word: u32 },
    UnknownMode { index: usize, mode: u8 },
    ForcedRangeDecreases { index: usize },
    KeptExceedsInput { index: usize },
    PostVersionOverflow { index: usize },
    PostVersionMismatch { index: usize },
    ContextMismatch { index: usize, field: &'static str },
    HeightOverflow { index: usize },
    HeightDiscontinuity { index: usize },
    PredecessorMismatch { index: usize },
    StateBoundaryMismatch { index: usize, field: &'static str },
    ForcedContinuityMismatch { index: usize },
    BoundaryDecreases { index: usize, field: &'static str },
    BoundaryInvariant { index: usize, field: &'static str },
    BoundaryArithmeticOverflow { index: usize, field: &'static str },
    SupplyMismatch { index: usize },
    OutboxMismatch { index: usize },
    NoProgress { index: usize },
    AlphaEffectsMismatch { index: usize },
    AccountingOverflow { field: &'static str },
}

impl std::fmt::Display for AggregateError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::EmptyChildren => write!(formatter, "an aggregate needs at least one child"),
            Self::TooManyChildren { max, actual } => {
                write!(
                    formatter,
                    "aggregate child count {actual} exceeds diagnostic maximum {max}"
                )
            }
            Self::ZeroChildVk => write!(formatter, "child verification key must not be all zero"),
            Self::NonCanonicalChildVkWord { index, word } => {
                write!(
                    formatter,
                    "child verification key word {index} is not canonical: {word:#x}"
                )
            }
            Self::UnknownMode { index, mode } => {
                write!(formatter, "child {index} uses unknown mode {mode}")
            }
            Self::ForcedRangeDecreases { index } => {
                write!(
                    formatter,
                    "child {index} has a decreasing forced cursor range"
                )
            }
            Self::KeptExceedsInput { index } => {
                write!(
                    formatter,
                    "child {index} keeps more inputs than it contains"
                )
            }
            Self::PostVersionOverflow { index } => {
                write!(
                    formatter,
                    "child {index} post-version calculation overflows"
                )
            }
            Self::PostVersionMismatch { index } => {
                write!(
                    formatter,
                    "child {index} post-version does not match kept count"
                )
            }
            Self::ContextMismatch { index, field } => {
                write!(formatter, "child {index} does not match aggregate {field}")
            }
            Self::HeightOverflow { index } => {
                write!(
                    formatter,
                    "child {index} predecessor height cannot be incremented"
                )
            }
            Self::HeightDiscontinuity { index } => {
                write!(formatter, "child {index} height is not contiguous")
            }
            Self::PredecessorMismatch { index } => {
                write!(
                    formatter,
                    "child {index} does not point to the prior child public values"
                )
            }
            Self::StateBoundaryMismatch { index, field } => {
                write!(formatter, "child {index} does not continue prior {field}")
            }
            Self::ForcedContinuityMismatch { index } => {
                write!(
                    formatter,
                    "child {index} forced cursor does not continue the prior child"
                )
            }
            Self::BoundaryDecreases { index, field } => {
                write!(formatter, "child {index} {field} decreases")
            }
            Self::BoundaryInvariant { index, field } => {
                write!(
                    formatter,
                    "child {index} violates boundary invariant {field}"
                )
            }
            Self::BoundaryArithmeticOverflow { index, field } => {
                write!(formatter, "child {index} {field} calculation overflows")
            }
            Self::SupplyMismatch { index } => {
                write!(
                    formatter,
                    "child {index} supply does not match its boundary transition"
                )
            }
            Self::OutboxMismatch { index } => {
                write!(
                    formatter,
                    "child {index} has inconsistent empty outbox fields"
                )
            }
            Self::NoProgress { index } => {
                write!(
                    formatter,
                    "child {index} makes no state, deposit, or forced-cursor progress"
                )
            }
            Self::AlphaEffectsMismatch { index } => {
                write!(
                    formatter,
                    "child {index} does not use the pinned empty Alpha-effects tag"
                )
            }
            Self::AccountingOverflow { field } => {
                write!(formatter, "aggregate {field} total overflows")
            }
        }
    }
}

impl std::error::Error for AggregateError {}

impl AggregateTransition {
    /// Serialize the fixed-width aggregate public values.
    ///
    /// All integers are unsigned big-endian. There is no ABI padding, length
    /// prefix, or text hex in this representation.
    pub fn bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(ENCODED_LEN);
        out.extend(DOMAIN);
        for word in self.child_vk {
            out.extend(word.to_be_bytes());
        }
        out.extend(self.child_count.to_be_bytes());
        out.extend(self.chain_id);
        out.extend(self.vault);
        out.extend(self.queue);
        out.extend(self.instance);
        out.extend(self.execution_spec_digest);
        out.extend(self.epoch.to_be_bytes());
        out.push(self.mode);
        out.extend(self.predecessor);
        out.extend(self.first_height.to_be_bytes());
        out.extend(self.last_height.to_be_bytes());
        out.extend(self.successor);
        out.extend(self.pre_root);
        out.extend(self.pre_version.to_be_bytes());
        out.extend(self.post_root);
        out.extend(self.post_version.to_be_bytes());
        out.extend(self.input_count.to_be_bytes());
        out.extend(self.kept_count.to_be_bytes());
        out.extend(self.gas_used_total.to_be_bytes());
        out.extend(self.proving_cost_total.to_be_bytes());
        out.extend(self.forced_from);
        out.extend(self.forced_to);
        out.extend(self.anchor_block);
        out.extend(self.forced_acc_to);
        self.old_boundary.append(&mut out);
        self.new_boundary.append(&mut out);
        out.extend(self.children_digest);
        out.extend(self.outboxes_digest);
        out.extend(self.da_digest);
        out.extend(self.outputs_digest);
        out.extend(self.alpha_effects_digest);
        out.extend(self.forced_checkpoints_digest);
        debug_assert_eq!(out.len(), ENCODED_LEN);
        out
    }

    /// Decode exactly one canonical aggregate payload. This validates the
    /// fixed byte framing only; it cannot recreate or verify the child lists.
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
        let aggregate = Self {
            child_vk: std::array::from_fn(|_| reader.u32()),
            child_count: reader.u64(),
            chain_id: reader.array(),
            vault: reader.array(),
            queue: reader.array(),
            instance: reader.array(),
            execution_spec_digest: reader.array(),
            epoch: reader.u64(),
            mode: reader.byte(),
            predecessor: reader.array(),
            first_height: reader.u64(),
            last_height: reader.u64(),
            successor: reader.array(),
            pre_root: reader.array(),
            pre_version: reader.u64(),
            post_root: reader.array(),
            post_version: reader.u64(),
            input_count: reader.u64(),
            kept_count: reader.u64(),
            gas_used_total: reader.u128(),
            proving_cost_total: reader.u128(),
            forced_from: reader.array(),
            forced_to: reader.array(),
            anchor_block: reader.array(),
            forced_acc_to: reader.array(),
            old_boundary: reader.boundary(),
            new_boundary: reader.boundary(),
            children_digest: reader.array(),
            outboxes_digest: reader.array(),
            da_digest: reader.array(),
            outputs_digest: reader.array(),
            alpha_effects_digest: reader.array(),
            forced_checkpoints_digest: reader.array(),
        };
        debug_assert_eq!(reader.offset, ENCODED_LEN);
        Ok(aggregate)
    }

    /// Digest of this aggregate encoding. This is not the successor that a
    /// future v3 child uses as its predecessor.
    pub fn digest(&self) -> [u8; 32] {
        sha256(&self.bytes())
    }
}

/// Compose a contiguous run of canonical v3 public values.
///
/// `child_vk` is caller/program-pinned input for the one future generic Move VM
/// child guest. This pure helper cannot authenticate a proof; callers must only
/// pass transitions decoded from public values authenticated under that pinned
/// guest. Child digests are recomputed from the exact canonical 906-byte
/// encoding, never supplied by a child field.
pub fn compose(
    child_vk: [u32; 8],
    children: &[Transition],
) -> Result<AggregateTransition, AggregateError> {
    if children.is_empty() {
        return Err(AggregateError::EmptyChildren);
    }
    if children.len() > MAX_CHILDREN {
        return Err(AggregateError::TooManyChildren {
            max: MAX_CHILDREN,
            actual: children.len(),
        });
    }
    validate_child_vk(child_vk)?;

    let first = &children[0];
    let mut input_count = 0u64;
    let mut kept_count = 0u64;
    let mut gas_used_total = 0u128;
    let mut proving_cost_total = 0u128;
    let mut child_digests = Vec::with_capacity(children.len());
    let mut previous: Option<(&Transition, [u8; 32])> = None;

    for (index, child) in children.iter().enumerate() {
        validate_child(index, child)?;
        if index != 0 {
            validate_context(first, child, index)?;
            let (prior, prior_digest) = previous.expect("a non-first child has a predecessor");
            validate_adjacency(index, prior, prior_digest, child)?;
        }

        input_count = input_count.checked_add(child.input_count).ok_or(
            AggregateError::AccountingOverflow {
                field: "input count",
            },
        )?;
        kept_count =
            kept_count
                .checked_add(child.kept_count)
                .ok_or(AggregateError::AccountingOverflow {
                    field: "kept count",
                })?;
        gas_used_total = gas_used_total
            .checked_add(child.gas_used_total)
            .ok_or(AggregateError::AccountingOverflow { field: "gas used" })?;
        proving_cost_total = proving_cost_total
            .checked_add(child.proving_cost_total)
            .ok_or(AggregateError::AccountingOverflow {
                field: "proving cost",
            })?;

        let child_bytes = child.bytes();
        debug_assert_eq!(child_bytes.len(), crate::v3_transition::ENCODED_LEN);
        let child_digest = sha256(&child_bytes);
        child_digests.push(child_digest);
        previous = Some((child, child_digest));
    }

    let last = children.last().expect("non-empty children were checked");
    let child_count = children.len() as u64;
    Ok(AggregateTransition {
        child_vk,
        child_count,
        chain_id: first.chain_id,
        vault: first.vault,
        queue: first.queue,
        instance: first.instance,
        execution_spec_digest: first.execution_spec_digest,
        epoch: first.epoch,
        mode: first.mode,
        predecessor: first.predecessor,
        first_height: first.height,
        last_height: last.height,
        successor: *child_digests.last().expect("non-empty child digests"),
        pre_root: first.pre_root,
        pre_version: first.pre_version,
        post_root: last.post_root,
        post_version: last.post_version,
        input_count,
        kept_count,
        gas_used_total,
        proving_cost_total,
        forced_from: first.forced_from,
        forced_to: last.forced_to,
        anchor_block: first.anchor_block,
        forced_acc_to: last.forced_acc_to,
        old_boundary: first.old_boundary,
        new_boundary: last.new_boundary,
        children_digest: children_digest(child_vk, child_count, &child_digests),
        outboxes_digest: outboxes_digest(children, child_count),
        da_digest: da_digest(children, child_count),
        outputs_digest: outputs_digest(children, child_count),
        alpha_effects_digest: alpha_effects_digest(children, child_count),
        forced_checkpoints_digest: forced_checkpoints_digest(children, child_count),
    })
}

fn validate_child(index: usize, child: &Transition) -> Result<(), AggregateError> {
    if child.mode != MODE_V3 {
        return Err(AggregateError::UnknownMode {
            index,
            mode: child.mode,
        });
    }
    // The wire values are unsigned 256-bit *big-endian* integers.
    // Lexicographic byte comparison preserves their numeric order. Mode 0 is
    // the existing v3 integration mode and can consume a forced FIFO prefix.
    if child.forced_from > child.forced_to {
        return Err(AggregateError::ForcedRangeDecreases { index });
    }
    if child.kept_count > child.input_count {
        return Err(AggregateError::KeptExceedsInput { index });
    }
    let expected = child
        .pre_version
        .checked_add(child.kept_count)
        .ok_or(AggregateError::PostVersionOverflow { index })?;
    if child.post_version != expected {
        return Err(AggregateError::PostVersionMismatch { index });
    }
    validate_boundary(index, &child.old_boundary, &child.new_boundary)?;
    if (child.outbox_count == 0) != (child.outbox_root == EMPTY_OUTBOX_ROOT) {
        return Err(AggregateError::OutboxMismatch { index });
    }
    if child.alpha_effects != ALPHA_EMPTY {
        return Err(AggregateError::AlphaEffectsMismatch { index });
    }
    if child.post_root == child.pre_root
        && child.new_boundary.deposits_count == child.old_boundary.deposits_count
        && child.forced_to == child.forced_from
    {
        return Err(AggregateError::NoProgress { index });
    }
    Ok(())
}

fn validate_child_vk(child_vk: [u32; 8]) -> Result<(), AggregateError> {
    if child_vk == [0; 8] {
        return Err(AggregateError::ZeroChildVk);
    }
    for (index, word) in child_vk.into_iter().enumerate() {
        if word >= SP1_KOALABEAR_MODULUS {
            return Err(AggregateError::NonCanonicalChildVkWord { index, word });
        }
    }
    Ok(())
}

fn validate_boundary(
    index: usize,
    old: &TaoBoundary,
    new: &TaoBoundary,
) -> Result<(), AggregateError> {
    for (field, before, after) in [
        (
            "deposits count",
            old.deposits_count as u128,
            new.deposits_count as u128,
        ),
        (
            "deposits cumulative",
            old.deposits_cumulative,
            new.deposits_cumulative,
        ),
        (
            "issued withdrawals",
            old.issued_withdrawals,
            new.issued_withdrawals,
        ),
        (
            "issued deposit refunds",
            old.issued_deposit_refunds,
            new.issued_deposit_refunds,
        ),
        (
            "fee account transferred",
            old.fee_account_transferred,
            new.fee_account_transferred,
        ),
        (
            "escrow deposited",
            old.escrow_deposited,
            new.escrow_deposited,
        ),
        ("escrow refunded", old.escrow_refunded, new.escrow_refunded),
    ] {
        if after < before {
            return Err(AggregateError::BoundaryDecreases { index, field });
        }
    }
    if old.escrow_refunded > old.escrow_deposited
        || old.escrow_refunded > old.fee_account_transferred
        || new.escrow_refunded > new.escrow_deposited
        || new.escrow_refunded > new.fee_account_transferred
    {
        return Err(AggregateError::BoundaryInvariant {
            index,
            field: "escrow refunded bound",
        });
    }
    let consumed = new
        .deposits_cumulative
        .checked_sub(old.deposits_cumulative)
        .ok_or(AggregateError::BoundaryArithmeticOverflow {
            index,
            field: "consumed deposits",
        })?;
    let refunds = new
        .issued_deposit_refunds
        .checked_sub(old.issued_deposit_refunds)
        .ok_or(AggregateError::BoundaryArithmeticOverflow {
            index,
            field: "issued refunds",
        })?;
    let withdrawals = new
        .issued_withdrawals
        .checked_sub(old.issued_withdrawals)
        .ok_or(AggregateError::BoundaryArithmeticOverflow {
            index,
            field: "issued withdrawals",
        })?;
    if refunds > consumed {
        return Err(AggregateError::BoundaryInvariant {
            index,
            field: "refunds exceed consumed deposits",
        });
    }
    // Match v3 admission's checked intermediate value even when a later
    // refund would make the final result fit in u128.
    let expected_supply = old
        .supply
        .checked_add(consumed)
        .ok_or(AggregateError::BoundaryArithmeticOverflow {
            index,
            field: "supply addition",
        })?
        .checked_sub(refunds)
        .expect("refunds are bounded by consumed deposits")
        .checked_sub(withdrawals)
        .ok_or(AggregateError::BoundaryInvariant {
            index,
            field: "withdrawals exceed available supply",
        })?;
    if new.supply != expected_supply {
        return Err(AggregateError::SupplyMismatch { index });
    }
    Ok(())
}

fn validate_context(
    first: &Transition,
    child: &Transition,
    index: usize,
) -> Result<(), AggregateError> {
    let mismatched = if child.chain_id != first.chain_id {
        Some("chain id")
    } else if child.vault != first.vault {
        Some("vault")
    } else if child.queue != first.queue {
        Some("queue")
    } else if child.instance != first.instance {
        Some("instance")
    } else if child.execution_spec_digest != first.execution_spec_digest {
        Some("execution spec digest")
    } else if child.epoch != first.epoch {
        Some("epoch")
    } else if child.mode != first.mode {
        Some("mode")
    } else if child.anchor_block != first.anchor_block {
        Some("anchor block")
    } else {
        None
    };
    match mismatched {
        Some(field) => Err(AggregateError::ContextMismatch { index, field }),
        None => Ok(()),
    }
}

fn validate_adjacency(
    index: usize,
    prior: &Transition,
    prior_digest: [u8; 32],
    child: &Transition,
) -> Result<(), AggregateError> {
    let expected_height = prior
        .height
        .checked_add(1)
        .ok_or(AggregateError::HeightOverflow { index })?;
    if child.height != expected_height {
        return Err(AggregateError::HeightDiscontinuity { index });
    }
    if child.predecessor != prior_digest {
        return Err(AggregateError::PredecessorMismatch { index });
    }
    if child.pre_root != prior.post_root {
        return Err(AggregateError::StateBoundaryMismatch {
            index,
            field: "state root",
        });
    }
    if child.pre_version != prior.post_version {
        return Err(AggregateError::StateBoundaryMismatch {
            index,
            field: "state version",
        });
    }
    if child.old_boundary != prior.new_boundary {
        return Err(AggregateError::StateBoundaryMismatch {
            index,
            field: "TAO boundary",
        });
    }
    if child.forced_from != prior.forced_to {
        return Err(AggregateError::ForcedContinuityMismatch { index });
    }

    // `forced_acc_to` is only an end checkpoint. A transition has no matching
    // start accumulator field, so equating adjacent end checkpoints would
    // reject real non-empty ranges and cannot establish continuity. The final
    // endpoint is retained for a future queue-aware verifier.
    Ok(())
}

fn children_digest(child_vk: [u32; 8], child_count: u64, child_digests: &[[u8; 32]]) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(CHILDREN_DOMAIN);
    for word in child_vk {
        hash.update(&word.to_be_bytes());
    }
    hash.update(&child_count.to_be_bytes());
    for (index, child_digest) in child_digests.iter().enumerate() {
        hash.update(&(index as u64).to_be_bytes());
        hash.update(child_digest);
    }
    hash.finish()
}

fn outboxes_digest(children: &[Transition], child_count: u64) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(OUTBOXES_DOMAIN);
    hash.update(&child_count.to_be_bytes());
    for (index, child) in children.iter().enumerate() {
        hash.update(&(index as u64).to_be_bytes());
        hash.update(&child.height.to_be_bytes());
        hash.update(&child.outbox_count.to_be_bytes());
        hash.update(&child.outbox_root);
    }
    hash.finish()
}

fn da_digest(children: &[Transition], child_count: u64) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(DA_DOMAIN);
    hash.update(&child_count.to_be_bytes());
    for (index, child) in children.iter().enumerate() {
        hash.update(&(index as u64).to_be_bytes());
        hash.update(&child.height.to_be_bytes());
        hash.update(&child.da_commitment);
    }
    hash.finish()
}

fn outputs_digest(children: &[Transition], child_count: u64) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(OUTPUTS_DOMAIN);
    hash.update(&child_count.to_be_bytes());
    for (index, child) in children.iter().enumerate() {
        hash.update(&(index as u64).to_be_bytes());
        hash.update(&child.outputs_sha3_256);
    }
    hash.finish()
}

fn alpha_effects_digest(children: &[Transition], child_count: u64) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(ALPHA_EFFECTS_DOMAIN);
    hash.update(&child_count.to_be_bytes());
    for (index, child) in children.iter().enumerate() {
        hash.update(&(index as u64).to_be_bytes());
        hash.update(&child.alpha_effects);
    }
    hash.finish()
}

fn forced_checkpoints_digest(children: &[Transition], child_count: u64) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(FORCED_CHECKPOINTS_DOMAIN);
    hash.update(&child_count.to_be_bytes());
    for (index, child) in children.iter().enumerate() {
        hash.update(&(index as u64).to_be_bytes());
        hash.update(&child.forced_to);
        hash.update(&child.forced_acc_to);
    }
    hash.finish()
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
            .expect("v3 aggregate length was checked before decoding");
        self.offset = end;
        value
    }

    fn byte(&mut self) -> u8 {
        self.array::<1>()[0]
    }

    fn u32(&mut self) -> u32 {
        u32::from_be_bytes(self.array())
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
