/// Local-only prologue context probe. This is NOT an authenticator: it accepts
/// any abstract signature that matches the transaction argument.
module probe::context_probe {
    use std::bcs;
    use std::option;
    use std::signer;
    use std::string;
    use aptos_framework::auth_data::{Self, AbstractionAuthData};
    use aptos_framework::transaction_context;

    public fun authenticate(account: signer, data: AbstractionAuthData): signer {
        let sender = signer::address_of(&account);
        assert!(transaction_context::sender() == sender, 1);
        assert!(transaction_context::gas_payer() == sender, 2);
        assert!(transaction_context::secondary_signers() == vector[], 12);
        assert!(transaction_context::max_gas_amount() == 10000, 3);
        assert!(transaction_context::gas_unit_price() == 100, 4);
        assert!(transaction_context::chain_id() == 4, 5);
        let maybe = transaction_context::entry_function_payload();
        assert!(option::is_some(&maybe), 6);
        let payload = option::destroy_some(maybe);
        assert!(transaction_context::account_address(&payload) == @probe, 7);
        assert!(transaction_context::module_name(&payload) == string::utf8(b"context_probe"), 8);
        assert!(transaction_context::function_name(&payload) == string::utf8(b"supply"), 9);
        assert!(transaction_context::type_arg_names(&payload) == vector[], 10);
        let expected = *auth_data::derivable_abstract_signature(&data);
        assert!(transaction_context::args(&payload) == vector[bcs::to_bytes(&expected)], 11);
        account
    }

    public entry fun supply(_account: &signer, _action: vector<u8>) {}
}
