// SPDX-License-Identifier: AGPL-3.0-or-later
// Research fixture for the witness-size measurement (#309). Not an admission
// rule, a production resource cap or a recommended application shape.
module probe::witness_probe {
    use std::signer;
    use std::vector;

    struct Left has drop { unused: bool }
    struct Right has drop { unused: bool }

    /// One seeded resource per marker type. A single write may not exceed 1 MiB,
    /// so the larger cells spread their seeded bytes over two resources.
    struct Blob<phantom Side> has key { chunks: vector<vector<u8>> }

    const EMPTY: u64 = 1;
    const FILL: u64 = 2;

    /// Setup transactions. The chunk bytes come from the signed transaction.
    public entry fun seed_left(owner: &signer, chunk: vector<u8>) acquires Blob {
        push<Left>(owner, chunk)
    }

    public entry fun seed_right(owner: &signer, chunk: vector<u8>) acquires Blob {
        push<Right>(owner, chunk)
    }

    /// Measured transaction. Loads both resources and writes nothing to them.
    public entry fun read(_caller: &signer, owner: address) acquires Blob {
        check<Left>(owner);
        check<Right>(owner);
    }

    fun push<Side>(owner: &signer, chunk: vector<u8>) acquires Blob {
        let owner_address = signer::address_of(owner);
        if (!exists<Blob<Side>>(owner_address)) {
            move_to(owner, Blob<Side> { chunks: vector::empty<vector<u8>>() });
        };
        vector::push_back(&mut borrow_global_mut<Blob<Side>>(owner_address).chunks, chunk);
    }

    fun check<Side>(owner: address) acquires Blob {
        let blob = borrow_global<Blob<Side>>(owner);
        assert!(!vector::is_empty(&blob.chunks), EMPTY);
        let first = vector::borrow(&blob.chunks, 0);
        assert!(!vector::is_empty(first), EMPTY);
        assert!(*vector::borrow(first, 0) == 7, FILL);
    }
}
