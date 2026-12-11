// SPDX-License-Identifier: AGPL-3.0-or-later
// Instance-independent TaoCoin deposit cursor for the v3 integration profile.
module aptos_framework::tao_deposit {
    friend aptos_framework::genesis;

    use std::bcs;
    use std::hash;
    use std::signer;
    use std::vector;

    use aptos_framework::coin;
    use aptos_framework::tao_coin::TaoCoin;

    /// BCS discriminants are part of the profile ABI: Unbound = 0, Bound = 1.
    enum BindingState has copy, drop, store {
        Unbound,
        Bound { instance: vector<u8> },
    }

    /// The authenticated deposit cursor. Genesis is deliberately unbound.
    struct Consumed has key {
        binding: BindingState,
        next_index: u64,
        cumulative_rao: u128,
        prefix_digest: vector<u8>,
    }

    /// The sole TaoCoin mint authority for authenticated L1 deposits.
    struct Mint has key {
        capability: coin::MintCapability<TaoCoin>,
    }

    const E_UNBACKED: u64 = 1;
    const E_ZERO_AMOUNT: u64 = 2;
    const E_NOT_CONTIGUOUS: u64 = 3;
    const E_ALREADY_BOUND: u64 = 4;
    const E_INSTANCE: u64 = 5;
    const E_AUTHORITY: u64 = 6;
    const E_UNBOUND: u64 = 7;
    const E_BIND_STATE: u64 = 8;

    /// Genesis-only setup. No instance, signer capability, or user-callable
    /// transition is retained by this module.
    public(friend) fun initialize(
        framework: &signer,
        capability: coin::MintCapability<TaoCoin>,
    ) {
        assert!(signer::address_of(framework) == @aptos_framework, E_AUTHORITY);
        assert!(!exists<Consumed>(@aptos_framework), E_BIND_STATE);
        assert!(!exists<Mint>(@aptos_framework), E_BIND_STATE);
        move_to(framework, Consumed {
            binding: BindingState::Unbound,
            next_index: 0,
            cumulative_rao: 0,
            prefix_digest: x"0000000000000000000000000000000000000000000000000000000000000000",
        });
        move_to(framework, Mint { capability });
    }

    /// Private VM-only first transition. It has no signer and is not an entry
    /// function: only the build-owned system dispatcher may bypass visibility.
    fun bind_instance(instance: vector<u8>) acquires Consumed {
        assert!(vector::length(&instance) == 32, E_INSTANCE);
        assert!(exists<Mint>(@aptos_framework), E_UNBACKED);
        let state = borrow_global_mut<Consumed>(@aptos_framework);
        assert!(state.next_index == 0 && state.cumulative_rao == 0
            && state.prefix_digest == x"0000000000000000000000000000000000000000000000000000000000000000", E_BIND_STATE);
        match (&state.binding) {
            BindingState::Unbound => state.binding = BindingState::Bound { instance },
            BindingState::Bound { instance: _ } => abort E_ALREADY_BOUND,
        };
    }

    /// Advance the authenticated prefix for either a successful issuance or a
    /// proven issuance failure. Keeping this private prevents a user entry
    /// point from consuming a deposit without the build-owned dispatcher.
    fun advance_consumed(
        receiver: address,
        refund: address,
        index: u64,
        rao: u64,
    ) acquires Consumed {
        assert!(rao > 0, E_ZERO_AMOUNT);
        assert!(exists<Mint>(@aptos_framework), E_UNBACKED);
        let state = borrow_global_mut<Consumed>(@aptos_framework);
        assert!(index == state.next_index, E_NOT_CONTIGUOUS);
        let instance = match (&state.binding) {
            BindingState::Unbound => abort E_UNBOUND,
            BindingState::Bound { instance } => *instance,
        };
        let next_digest = hash::sha2_256(step_preimage(
            &instance, &state.prefix_digest, index, receiver, refund, rao,
        ));
        state.next_index = index + 1;
        state.cumulative_rao = state.cumulative_rao + (rao as u128);
        state.prefix_digest = next_digest;
    }

    /// Private VM-only authenticated deposit consumption. The guest verifies
    /// the record instance; Move derives the prefix step from the bound state.
    fun consume(
        receiver: address,
        refund: address,
        index: u64,
        rao: u64,
    ) acquires Consumed, Mint {
        // A deposit failure rolls this prefix mutation back with the whole
        // session, so the dispatcher can retry the same exact record through
        // consume_refund without minting it.
        advance_consumed(receiver, refund, index, rao);
        let mint = borrow_global<Mint>(@aptos_framework);
        coin::deposit<TaoCoin>(receiver, coin::mint<TaoCoin>(rao, &mint.capability));
    }

    /// Private VM-only fallback after a failed `consume` of these exact
    /// arguments. It advances the same authenticated prefix without minting
    /// or touching the recipient, so the native refund obligation can carry
    /// the original L1 principal instead.
    fun consume_refund(
        receiver: address,
        refund: address,
        index: u64,
        rao: u64,
    ) acquires Consumed {
        advance_consumed(receiver, refund, index, rao);
    }

    fun step_preimage(
        instance: &vector<u8>,
        previous: &vector<u8>,
        index: u64,
        receiver: address,
        refund: address,
        rao: u64,
    ): vector<u8> {
        let out = b"ranvier/tao-deposit/v1";
        vector::push_back(&mut out, 0);
        vector::append(&mut out, *instance);
        vector::append(&mut out, *previous);
        vector::append(&mut out, be_u64(index));
        vector::append(&mut out, bcs::to_bytes(&receiver));
        vector::append(&mut out, bcs::to_bytes(&refund));
        vector::append(&mut out, be_u64(rao));
        out
    }

    fun be_u64(value: u64): vector<u8> {
        let out = vector::empty<u8>();
        let i = 0;
        while (i < 8) {
            vector::push_back(&mut out, ((value >> ((7 - i) * 8)) & 0xff) as u8);
            i = i + 1;
        };
        out
    }

    #[view]
    public fun binding(): BindingState acquires Consumed {
        borrow_global<Consumed>(@aptos_framework).binding
    }

    #[view]
    public fun next_index(): u64 acquires Consumed {
        borrow_global<Consumed>(@aptos_framework).next_index
    }

    #[view]
    public fun cumulative_rao(): u128 acquires Consumed {
        borrow_global<Consumed>(@aptos_framework).cumulative_rao
    }

    #[view]
    public fun prefix_digest(): vector<u8> acquires Consumed {
        borrow_global<Consumed>(@aptos_framework).prefix_digest
    }

    #[view]
    public fun mint_installed(): bool {
        exists<Mint>(@aptos_framework)
    }

    #[view]
    public fun step_digest(
        instance: vector<u8>,
        previous: vector<u8>,
        index: u64,
        receiver: address,
        refund: address,
        rao: u64,
    ): vector<u8> {
        hash::sha2_256(step_preimage(&instance, &previous, index, receiver, refund, rao))
    }
}
