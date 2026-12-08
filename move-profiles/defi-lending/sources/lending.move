// SPDX-License-Identifier: AGPL-3.0-or-later
/// Entry points for the local lending market, with the TaoCoin fee path.
///
/// Each state-changing entry takes a `Coin<CoinType>` fee and deposits it to the
/// protocol account before the coordinator applies the action. On the chain-184
/// profile the client passes `0x1::tao_coin::TaoCoin` as `CoinType`, which is
/// the same type the framework burns for gas; on a plain checkout the tests use
/// a local test coin.
///
/// Order of checks, matching `ranvier_core::lending`:
/// 1. the fee is at least the pinned entry fee;
/// 2. the oracle observation is fresh, non-zero, not future-dated, and within
///    the decimal limit;
/// 3. the coordinator accepts the action in its current phase.
///
/// A failed step aborts the whole entry, so no fee is taken and no receipt is
/// recorded.
module defi_lending::lending {
    use std::signer;
    use aptos_framework::coin::{Self, Coin};
    use aptos_framework::timestamp;
    use defi_lending::coordinator;
    use defi_lending::oracle_guard;

    public const E_FEE_REQUIRED: u64 = 1;

    /// Flat fee per state-changing entry, in fee-coin base units.
    public const ENTRY_FEE: u128 = 1000;

    public fun entry_fee(): u128 {
        ENTRY_FEE
    }

    /// Create the protocol fee store for a coin type. The publisher signs.
    public entry fun initialize<CoinType>(publisher: &signer) {
        coin::register<CoinType>(publisher);
    }

    /// The protocol's current fee balance for a coin type.
    public fun fee_balance<CoinType>(): u128 {
        coin::balance<CoinType>(@defi_lending)
    }

    fun take_fee<CoinType>(fee: Coin<CoinType>): u128 {
        let value = coin::value(&fee);
        assert!(value >= ENTRY_FEE, E_FEE_REQUIRED);
        coin::deposit(@defi_lending, fee);
        value
    }

    public entry fun supply<CoinType>(
        account: &signer,
        asset: address,
        amount: u128,
        fee: Coin<CoinType>,
    ) acquires coordinator::Coordinator, coordinator::ReceiptLog, oracle_guard::Oracle {
        let now = timestamp::now_seconds();
        let value = oracle_guard::read_fresh(asset, now);
        let decimals = oracle_guard::decimals_of(asset);
        let fee_value = take_fee(fee);
        coordinator::supply(signer::address_of(account), amount, fee_value, value, decimals, ENTRY_FEE);
    }

    public entry fun borrow<CoinType>(
        account: &signer,
        asset: address,
        amount: u128,
        fee: Coin<CoinType>,
    ) acquires coordinator::Coordinator, coordinator::ReceiptLog, oracle_guard::Oracle {
        let now = timestamp::now_seconds();
        let value = oracle_guard::read_fresh(asset, now);
        let decimals = oracle_guard::decimals_of(asset);
        let fee_value = take_fee(fee);
        coordinator::borrow(signer::address_of(account), amount, fee_value, value, decimals, ENTRY_FEE);
    }

    public entry fun repay<CoinType>(
        account: &signer,
        asset: address,
        amount: u128,
        fee: Coin<CoinType>,
    ) acquires coordinator::Coordinator, coordinator::ReceiptLog, oracle_guard::Oracle {
        let now = timestamp::now_seconds();
        let value = oracle_guard::read_fresh(asset, now);
        let fee_value = take_fee(fee);
        coordinator::repay(signer::address_of(account), amount, fee_value, value, ENTRY_FEE);
    }

    public entry fun withdraw<CoinType>(
        account: &signer,
        asset: address,
        amount: u128,
        fee: Coin<CoinType>,
    ) acquires coordinator::Coordinator, coordinator::ReceiptLog, oracle_guard::Oracle {
        let now = timestamp::now_seconds();
        let value = oracle_guard::read_fresh(asset, now);
        let decimals = oracle_guard::decimals_of(asset);
        let fee_value = take_fee(fee);
        coordinator::withdraw(signer::address_of(account), amount, fee_value, value, decimals, ENTRY_FEE);
    }

    public entry fun liquidate<CoinType>(
        liquidator: &signer,
        borrower: address,
        asset: address,
        amount: u128,
        fee: Coin<CoinType>,
    ) acquires coordinator::Coordinator, coordinator::ReceiptLog, oracle_guard::Oracle {
        let now = timestamp::now_seconds();
        let value = oracle_guard::read_fresh(asset, now);
        let decimals = oracle_guard::decimals_of(asset);
        let fee_value = take_fee(fee);
        let _ = liquidator;
        coordinator::liquidate(borrower, amount, fee_value, value, decimals, ENTRY_FEE);
    }

    public entry fun close<CoinType>(
        account: &signer,
        fee: Coin<CoinType>,
    ) acquires coordinator::Coordinator, coordinator::ReceiptLog {
        let fee_value = take_fee(fee);
        coordinator::close(signer::address_of(account), fee_value, ENTRY_FEE);
    }
}
