// Local-only refundable storage slot. The caller supplies exactly 4 KiB.
module ranvier::refund_slot {
    use std::signer;
    use std::vector;

    struct Slot has key { bytes: vector<u8> }

    public entry fun create(agent: &signer, bytes: vector<u8>) {
        assert!(vector::length(&bytes) == 4096, 1);
        move_to(agent, Slot { bytes });
    }

    public entry fun remove(agent: &signer) acquires Slot {
        let Slot { bytes: _ } = move_from<Slot>(signer::address_of(agent));
    }
}
