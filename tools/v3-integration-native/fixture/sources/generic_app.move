// SPDX-License-Identifier: AGPL-3.0-or-later
module app::generic_app {
    use std::signer;
    use std::vector;
    use aptos_framework::tao_withdraw;

    struct Position has key { value: u64, bytes: vector<u8> }
    public entry fun open(owner: &signer, value: u64, size: u64) {
        let bytes = vector::empty<u8>();
        let i = 0;
        while (i < size) { vector::push_back(&mut bytes, 1); i = i + 1; };
        move_to(owner, Position { value, bytes });
    }
    public entry fun increase(owner: &signer, amount: u64) acquires Position {
        let p = borrow_global_mut<Position>(signer::address_of(owner));
        p.value = p.value + amount;
    }
    public entry fun close(owner: &signer) acquires Position {
        let Position { value: _, bytes: _ } = move_from<Position>(signer::address_of(owner));
    }
    public entry fun withdraw(owner: &signer, nonce: u64, amount: u64, recipient: vector<u8>) {
        tao_withdraw::withdraw(owner, nonce, amount, recipient);
    }
    public entry fun fail_after_write(owner: &signer) acquires Position {
        borrow_global_mut<Position>(signer::address_of(owner)).value = 999;
        abort 42
    }
}
