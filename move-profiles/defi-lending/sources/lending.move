// SPDX-License-Identifier: AGPL-3.0-or-later
/// Entry points for the local lending market, with the TaoCoin fee path.
///
/// Each state-changing entry withdraws a `u64` fee from its signer and deposits
/// it to the protocol account. Entry functions cannot accept a `Coin` resource
/// as a transaction argument, so the signer and type argument establish the
/// source unambiguously.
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
    use aptos_framework::coin;
    use aptos_framework::timestamp;
    use defi_lending::coordinator;
    use defi_lending::oracle_guard;

    const E_FEE_REQUIRED: u64 = 1;

    /// Flat fee per state-changing entry, in fee-coin base units.
    const ENTRY_FEE: u64 = 1000;

    public fun entry_fee(): u64 {
        ENTRY_FEE
    }

    /// Create the protocol fee store for a coin type. The publisher signs.
    public entry fun initialize<CoinType>(publisher: &signer) {
        assert!(signer::address_of(publisher) == @defi_lending, E_FEE_REQUIRED);
        coin::register<CoinType>(publisher);
    }

    /// The protocol's current fee balance for a coin type.
    public fun fee_balance<CoinType>(): u64 {
        coin::balance<CoinType>(@defi_lending)
    }

    fun take_fee<CoinType>(account: &signer, fee_amount: u64): u128 {
        let fee = coin::withdraw<CoinType>(account, fee_amount);
        let value = coin::value(&fee);
        assert!(value >= ENTRY_FEE, E_FEE_REQUIRED);
        coin::deposit(@defi_lending, fee);
        (value as u128)
    }

    public entry fun supply<CoinType>(
        account: &signer,
        asset: address,
        amount: u128,
        fee_amount: u64,
    ) {
        let now = timestamp::now_seconds();
        let (value, decimals, updated_at) = oracle_guard::read_fresh(asset, now);
        let fee_value = take_fee<CoinType>(account, fee_amount);
        coordinator::supply(signer::address_of(account), amount, fee_value, value, decimals, updated_at, (ENTRY_FEE as u128));
    }

    public entry fun borrow<CoinType>(
        account: &signer,
        asset: address,
        amount: u128,
        fee_amount: u64,
    ) {
        let now = timestamp::now_seconds();
        let (value, decimals, updated_at) = oracle_guard::read_fresh(asset, now);
        let fee_value = take_fee<CoinType>(account, fee_amount);
        coordinator::borrow(signer::address_of(account), amount, fee_value, value, decimals, updated_at, (ENTRY_FEE as u128));
    }

    public entry fun repay<CoinType>(
        account: &signer,
        asset: address,
        amount: u128,
        fee_amount: u64,
    ) {
        let now = timestamp::now_seconds();
        let (value, _decimals, updated_at) = oracle_guard::read_fresh(asset, now);
        let fee_value = take_fee<CoinType>(account, fee_amount);
        coordinator::repay(signer::address_of(account), amount, fee_value, value, updated_at, (ENTRY_FEE as u128));
    }

    public entry fun withdraw<CoinType>(
        account: &signer,
        asset: address,
        amount: u128,
        fee_amount: u64,
    ) {
        let now = timestamp::now_seconds();
        let (value, decimals, updated_at) = oracle_guard::read_fresh(asset, now);
        let fee_value = take_fee<CoinType>(account, fee_amount);
        coordinator::withdraw(signer::address_of(account), amount, fee_value, value, decimals, updated_at, (ENTRY_FEE as u128));
    }

    public entry fun liquidate<CoinType>(
        liquidator: &signer,
        borrower: address,
        asset: address,
        amount: u128,
        fee_amount: u64,
    ) {
        let now = timestamp::now_seconds();
        let (value, decimals, updated_at) = oracle_guard::read_fresh(asset, now);
        let fee_value = take_fee<CoinType>(liquidator, fee_amount);
        coordinator::liquidate(borrower, amount, fee_value, value, decimals, updated_at, (ENTRY_FEE as u128));
    }

    public entry fun close<CoinType>(
        account: &signer,
        fee_amount: u64,
    ) {
        let fee_value = take_fee<CoinType>(account, fee_amount);
        coordinator::close(signer::address_of(account), fee_value, (ENTRY_FEE as u128));
    }
}
