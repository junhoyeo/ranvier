// SPDX-License-Identifier: AGPL-3.0-or-later
#[path = "../src/wire/v3_accounting.rs"]
#[allow(dead_code)]
mod accounting;
use accounting::{Accounting, BindingState, Consumed, StorageEscrow};
use move_core_types::account_address::AccountAddress;
pub use ranvier_aptos_executor::profile;
use ranvier_core::tao_statement::TaoBoundary;

#[test]
fn physical_balances_bind_cumulative_boundary_counters() {
    let mut boundary = TaoBoundary {
        fee_account_transferred: 100,
        escrow_deposited: 70,
        escrow_refunded: 20,
        ..TaoBoundary::default()
    };
    let observed = Accounting {
        consumed: Consumed {
            binding: BindingState::Bound {
                instance: vec![1; 32],
            },
            next_index: 0,
            cumulative_rao: 0,
            prefix_digest: vec![0; 32],
        },
        supply: 0,
        escrow: StorageEscrow {
            reserved: 50,
            earned: 30,
            holder: accounting::HOLDER.parse().unwrap(),
            transfer_ref: AccountAddress::TEN,
        },
        holding: 80,
    };
    observed.check_boundary(&boundary, [1; 32], false).unwrap();
    assert!(observed.check_boundary(&boundary, [2; 32], false).is_err());
    boundary.escrow_deposited += 1;
    assert!(observed.check_boundary(&boundary, [1; 32], false).is_err());
    boundary.escrow_deposited -= 1;
    boundary.fee_account_transferred += 1;
    assert!(observed.check_boundary(&boundary, [1; 32], false).is_err());
    boundary.fee_account_transferred -= 1;
    boundary.escrow_refunded += 1;
    assert!(observed.check_boundary(&boundary, [1; 32], false).is_err());
}

#[test]
fn initialization_requires_explicit_unbound_and_zero_accounting() {
    let observed = Accounting {
        consumed: Consumed {
            binding: BindingState::Unbound,
            next_index: 0,
            cumulative_rao: 0,
            prefix_digest: vec![0; 32],
        },
        supply: 0,
        escrow: StorageEscrow {
            reserved: 0,
            earned: 0,
            holder: accounting::HOLDER.parse().unwrap(),
            transfer_ref: AccountAddress::TEN,
        },
        holding: 0,
    };
    observed
        .check_boundary(&TaoBoundary::default(), [1; 32], true)
        .unwrap();
    assert!(observed
        .check_boundary(&TaoBoundary::default(), [1; 32], false)
        .is_err());
    let mut bound = observed.clone();
    bound.consumed.binding = BindingState::Bound {
        instance: vec![0; 32],
    };
    assert!(bound
        .check_boundary(&TaoBoundary::default(), [0; 32], true)
        .is_err());
}

#[test]
fn item_refund_can_exceed_fee_when_prior_escrow_covers_it() {
    let before = Accounting {
        consumed: Consumed {
            binding: BindingState::Bound {
                instance: vec![1; 32],
            },
            next_index: 0,
            cumulative_rao: 0,
            prefix_digest: vec![0; 32],
        },
        supply: 100,
        escrow: StorageEscrow {
            reserved: 80,
            earned: 10,
            holder: accounting::HOLDER.parse().unwrap(),
            transfer_ref: AccountAddress::TEN,
        },
        holding: 90,
    };
    let mut after = before.clone();
    after.escrow.reserved = 52;
    after.escrow.earned = 12;
    after.holding = 64;
    before.check_fee_successor(&after, 4, 2, 30).unwrap();
    assert!(before.check_fee_successor(&after, 4, 2, 81).is_err());
    after.escrow.earned += 1;
    assert!(before.check_fee_successor(&after, 4, 2, 30).is_err());
}
