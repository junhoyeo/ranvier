// SPDX-License-Identifier: AGPL-3.0-or-later
/// Diagnostic-only storage fixture. Never used as an authority or proof.
module ranvier::refund_slot {
    use std::signer;
    use std::vector;

    struct Slot has key { bytes: vector<u8> }

    public entry fun create(sender: &signer, bytes: vector<u8>) {
        assert!(vector::length(&bytes) == 4096, 1);
        move_to(sender, Slot { bytes });
    }

    public entry fun remove(sender: &signer) acquires Slot {
        let Slot { bytes: _ } = move_from<Slot>(signer::address_of(sender));
    }

    public entry fun abort_after_write(sender: &signer) acquires Slot {
        let slot = borrow_global_mut<Slot>(signer::address_of(sender));
        vector::push_back(&mut slot.bytes, 1);
        abort 17
    }

    public entry fun exhaust_gas_after_write(sender: &signer, iterations: u64) acquires Slot {
        let slot = borrow_global_mut<Slot>(signer::address_of(sender));
        vector::push_back(&mut slot.bytes, 1);
        let i = 0;
        while (i < iterations) {
            *vector::borrow_mut(&mut slot.bytes, 0) = 1;
            i = i + 1;
        }
    }
}
