// SPDX-License-Identifier: Apache-2.0
#[test_only]
module flowx_clmm::fixture_tests {
    use std::signer;
    use aptos_framework::object;
    use aptos_framework::primary_fungible_store;
    use defi_local::assets;

    #[test(admin = @defi_local, user = @0x42)]
    fun local_assets_are_available(admin: signer, user: signer) {
        assets::initialize_for_test(&admin);
        let asset = assets::usdc();
        assets::mint(&admin, object::object_address(&asset), signer::address_of(&user), 100);
        assert!(primary_fungible_store::balance(signer::address_of(&user), asset) == 100, 0);
    }
}
