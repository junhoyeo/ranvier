    #[test_only]
    const TEST_INSTANCE: vector<u8> = x"ca99143f9b8dd9fedf19c146a9c29c36fcaf175b0a0ed8baf802d108b58e6d09";

    #[test_only]
    fun setup_for_test(framework: &signer) {
        let (burn, mint) = aptos_framework::tao_coin::initialize_for_test(framework);
        coin::destroy_burn_cap(burn);
        initialize(framework, mint);
    }

    #[test(framework = @aptos_framework)]
    fun bind_once_then_consume_and_refund_advance_one_prefix(framework: &signer) acquires Consumed, Mint {
        setup_for_test(framework);
        assert!(binding() == BindingState::Unbound, 100);
        bind_instance(TEST_INSTANCE);
        assert!(binding() == BindingState::Bound { instance: TEST_INSTANCE }, 101);
        assert!(next_index() == 0 && cumulative_rao() == 0, 102);

        let receiver = @0xcafe;
        let refund = @0xbeef;
        aptos_framework::aptos_account::create_account(receiver);
        consume(receiver, refund, 0, 7);
        let first = step_digest(TEST_INSTANCE, x"0000000000000000000000000000000000000000000000000000000000000000", 0, receiver, refund, 7);
        assert!(next_index() == 1 && cumulative_rao() == 7 && prefix_digest() == first, 103);
        assert!(coin::balance<TaoCoin>(receiver) == 7, 104);

        consume_refund(receiver, refund, 1, 5);
        let second = step_digest(TEST_INSTANCE, first, 1, receiver, refund, 5);
        assert!(next_index() == 2 && cumulative_rao() == 12 && prefix_digest() == second, 105);
        assert!(coin::balance<TaoCoin>(receiver) == 7, 106);
    }

    #[test(framework = @aptos_framework)]
    #[expected_failure(abort_code = E_ALREADY_BOUND, location = Self)]
    fun rebinding_same_instance_aborts(framework: &signer) acquires Consumed {
        setup_for_test(framework);
        bind_instance(TEST_INSTANCE);
        bind_instance(TEST_INSTANCE);
    }

    #[test(framework = @aptos_framework)]
    #[expected_failure(abort_code = E_ALREADY_BOUND, location = Self)]
    fun rebinding_different_instance_aborts(framework: &signer) acquires Consumed {
        setup_for_test(framework);
        bind_instance(TEST_INSTANCE);
        bind_instance(x"0000000000000000000000000000000000000000000000000000000000000001");
    }

    #[test(framework = @aptos_framework)]
    #[expected_failure(abort_code = E_INSTANCE, location = Self)]
    fun short_instance_aborts(framework: &signer) acquires Consumed {
        setup_for_test(framework);
        bind_instance(x"01");
    }

    #[test(framework = @aptos_framework)]
    #[expected_failure(abort_code = E_UNBOUND, location = Self)]
    fun consume_before_bind_aborts(framework: &signer) acquires Consumed, Mint {
        setup_for_test(framework);
        consume(@0xcafe, @0xbeef, 0, 7);
    }

    #[test(framework = @aptos_framework)]
    #[expected_failure(abort_code = E_UNBOUND, location = Self)]
    fun refund_before_bind_aborts(framework: &signer) acquires Consumed {
        setup_for_test(framework);
        consume_refund(@0xcafe, @0xbeef, 0, 7);
    }

    #[test(framework = @aptos_framework)]
    #[expected_failure(abort_code = E_NOT_CONTIGUOUS, location = Self)]
    fun noncontiguous_index_aborts(framework: &signer) acquires Consumed {
        setup_for_test(framework);
        bind_instance(TEST_INSTANCE);
        consume_refund(@0xcafe, @0xbeef, 1, 7);
    }

    #[test(framework = @aptos_framework)]
    #[expected_failure(abort_code = E_ZERO_AMOUNT, location = Self)]
    fun zero_amount_aborts(framework: &signer) acquires Consumed {
        setup_for_test(framework);
        bind_instance(TEST_INSTANCE);
        consume_refund(@0xcafe, @0xbeef, 0, 0);
    }
