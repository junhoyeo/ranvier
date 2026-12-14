// SPDX-License-Identifier: AGPL-3.0-or-later
#[test_only]
module flowx_clmm::i128_overflowing_sub_tests {
    use flowx_clmm::i128;

    const MIN_BITS: u128 = 1 << 127;

    #[test]
    fun min_minus_min_is_zero() {
        let min = i128::neg_from(MIN_BITS);
        let (diff, overflow) = i128::overflowing_sub(min, min);
        assert!(i128::as_u128(diff) == 0, 0);
        assert!(!overflow, 1);
    }

    #[test]
    fun zero_minus_min_overflows() {
        let (diff, overflow) = i128::overflowing_sub(i128::zero(), i128::neg_from(MIN_BITS));
        assert!(i128::as_u128(diff) == MIN_BITS, 0);
        assert!(overflow, 1);
    }

    #[test]
    fun negative_one_minus_min_is_max() {
        let (diff, overflow) = i128::overflowing_sub(i128::neg_from(1), i128::neg_from(MIN_BITS));
        assert!(i128::as_u128(diff) == MIN_BITS - 1, 0);
        assert!(!overflow, 1);
    }
}
