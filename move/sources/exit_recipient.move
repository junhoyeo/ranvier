// Copyright (c) 2026 Junho Yeo
// SPDX-License-Identifier: AGPL-3.0-or-later

/// An explicitly registered L1 withdrawal recipient, stored under its signer.
module ranvier::exit_recipient {
    use std::signer;
    use std::vector;

    const E_INVALID_L1_LENGTH: u64 = 1;
    const E_ZERO_L1: u64 = 2;

    struct ExitRecipient has key {
        l1: vector<u8>,
    }

    /// Register or replace the signer's 32-byte native L1 recipient.
    public entry fun set_exit_recipient(account: &signer, l1: vector<u8>) acquires ExitRecipient {
        assert!(vector::length(&l1) == 32, E_INVALID_L1_LENGTH);
        assert!(l1 != x"0000000000000000000000000000000000000000000000000000000000000000", E_ZERO_L1);
        let address = signer::address_of(account);
        if (exists<ExitRecipient>(address)) {
            borrow_global_mut<ExitRecipient>(address).l1 = l1;
        } else {
            move_to(account, ExitRecipient { l1 });
        }
    }

    #[test_only]
    use std::bcs;
    #[test_only]
    use aptos_framework::account;

    #[test]
    fun registers_and_serializes_canonically() acquires ExitRecipient {
        let owner = account::create_account_for_test(@0x1000);
        assert!(!exists<ExitRecipient>(@0x1000), 1);
        set_exit_recipient(&owner, x"00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff");
        let resource = borrow_global<ExitRecipient>(@0x1000);
        assert!(resource.l1 == x"00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff", 2);
        assert!(bcs::to_bytes(resource) == x"2000112233445566778899aabbccddeeff00112233445566778899aabbccddeeff", 3);
    }

    #[test]
    fun overwrite_and_caller_isolation() acquires ExitRecipient {
        let owner = account::create_account_for_test(@0x1000);
        let other = account::create_account_for_test(@0x2000);
        set_exit_recipient(&owner, x"0000000000000000000000000000000000000000000000000000000000000001");
        set_exit_recipient(&other, x"0000000000000000000000000000000000000000000000000000000000000002");
        set_exit_recipient(&other, x"0000000000000000000000000000000000000000000000000000000000000003");
        assert!(borrow_global<ExitRecipient>(@0x1000).l1 == x"0000000000000000000000000000000000000000000000000000000000000001", 1);
        assert!(borrow_global<ExitRecipient>(@0x2000).l1 == x"0000000000000000000000000000000000000000000000000000000000000003", 2);
    }

    #[test]
    #[expected_failure(abort_code = E_ZERO_L1, location = Self)]
    fun rejects_zero_recipient() {
        let owner = account::create_account_for_test(@0x1000);
        set_exit_recipient(&owner, x"0000000000000000000000000000000000000000000000000000000000000000");
    }

    #[test]
    #[expected_failure(abort_code = E_INVALID_L1_LENGTH, location = Self)]
    fun rejects_short_recipient() {
        let owner = account::create_account_for_test(@0x1000);
        set_exit_recipient(&owner, x"00000000000000000000000000000000000000000000000000000000000000");
    }

    #[test]
    #[expected_failure(abort_code = E_INVALID_L1_LENGTH, location = Self)]
    fun rejects_long_recipient() {
        let owner = account::create_account_for_test(@0x1000);
        set_exit_recipient(&owner, x"000000000000000000000000000000000000000000000000000000000000000000");
    }
}
