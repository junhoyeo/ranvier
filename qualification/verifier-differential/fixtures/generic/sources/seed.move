// SPDX-License-Identifier: AGPL-3.0-or-later
module 0x42::verifier_seed {
    struct Resource has key { value: u64 }
    fun callee<T>(a: address): u64 acquires Resource { borrow_global<Resource>(a).value }
    public fun caller<T>(a: address): u64 acquires Resource { callee<T>(a) }
}
