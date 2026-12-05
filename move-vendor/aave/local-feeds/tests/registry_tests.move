#[test_only]
module data_feeds::registry_tests {
    use data_feeds::registry;

    #[test(admin = @data_feeds, platform = @platform)]
    fun authorized_update(admin: &signer, platform: &signer) {
        registry::set_up_test(admin, platform);
        registry::set_price(admin, b"asset", 125, 10);
        let result = registry::get(b"asset");
        assert!(registry::get_benchmark_value(&result) == 125, 10);
        assert!(registry::get_benchmark_timestamp(&result) == 10, 11);
    }

    #[test(admin = @data_feeds, platform = @platform, other = @0x123)]
    #[expected_failure(abort_code = 1, location = data_feeds::registry)]
    fun reject_unauthorized_update(admin: &signer, platform: &signer, other: &signer) {
        registry::set_up_test(admin, platform);
        registry::set_price(other, b"asset", 125, 10);
    }
}
