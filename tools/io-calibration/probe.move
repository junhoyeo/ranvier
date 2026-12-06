// SPDX-License-Identifier: AGPL-3.0-or-later
// Local calibration fixture, not production code.
module calibration::io_probe {
    use std::bcs;
    use std::signer;
    use std::vector;
    use aptos_framework::account;

    struct Cell has key { value: u64 }

    // Setup runs before the measured transaction. Every index has its own key.
    public entry fun seed(owner: &signer, count: u64) {
        let i = 0;
        while (i < count) {
            let (resource, _capability) = account::create_resource_account(owner, bcs::to_bytes(&i));
            move_to(&resource, Cell { value: 0 });
            i = i + 1;
        };
    }

    // Both cases supply the same ordered address vector. Only count changes.
    public entry fun run(_caller: &signer, addresses: vector<address>, count: u64) acquires Cell {
        assert!(count <= vector::length(&addresses), 1);
        let i = 0;
        while (i < count) {
            let address = *vector::borrow(&addresses, i);
            let cell = borrow_global_mut<Cell>(address);
            assert!(cell.value == 0, 2);
            cell.value = 1;
            i = i + 1;
        };
    }
}
