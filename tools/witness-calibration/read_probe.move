// SPDX-License-Identifier: AGPL-3.0-or-later
// Research fixture only. Not an admission rule or a production resource cap.
module defi_local::read_probe {
    use std::signer;
    use std::vector;

    struct Blob has key { data: vector<u8> }

    /// Called by a signed setup transaction before the measured batch.
    public entry fun seed(owner: &signer, size: u64) {
        assert!(size > 0, 1);
        let data = vector::empty<u8>();
        let index = 0;
        while (index < size) {
            vector::push_back(&mut data, 7);
            index = index + 1;
        };
        move_to(owner, Blob { data });
    }

    /// Actually reads the stored resource; all positive cases use the same key.
    public fun check(owner: address) acquires Blob {
        let data = &borrow_global<Blob>(owner).data;
        assert!(vector::length(data) > 0, 2);
        assert!(*vector::borrow(data, 0) == 7, 3);
    }
}
