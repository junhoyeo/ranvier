# SPDX-License-Identifier: AGPL-3.0-or-later
"""Amount/fee comparison for four published Uniswap v3 one-for-zero examples.

See the README for the exact upstream vector revision and precision boundary.
Only the Ranvier host model runs here, not either chain's contracts.
"""

from math import isqrt
import unittest

from model import Q, swap_step


# Order within each triple: amount in, amount out, fee. All are raw units.
CAPPED_V3 = (9_975_124_224_178_055, 9_925_619_580_021_728, 5_988_667_735_148)
INPUT_V3 = (999_400_000_000_000_000, 666_399_946_655_997_866, 600_000_000_000_000)
OUTPUT_V3 = (2_000_000_000_000_000_000, 1_000_000_000_000_000_000, 1_200_720_432_259_356)


def sqrt_price(numerator, denominator, scale):
    return isqrt(numerator * scale * scale // denominator)


def ceiling(n, d):
    whole, remainder = divmod(n, d)
    return whole + bool(remainder)


class PublishedSwapSteps(unittest.TestCase):
    def test_target_caps_exact_input_and_exact_output(self):
        liquidity, remaining = 2 * 10**18, 10**18
        q96 = 1 << 96
        target96 = sqrt_price(101, 100, q96)
        target = sqrt_price(101, 100, Q)
        self.assertEqual(target96 >> 32, target)
        # For a reached upward target, amount in = ceil(L * (target - start) / scale).
        # Verify the published integer first, then compute the Q64 expectation; no tolerance.
        self.assertEqual(ceiling(liquidity * (target96 - q96), q96), CAPPED_V3[0])
        amount_at_q64 = ceiling(liquidity * (target - Q), Q)
        self.assertEqual(amount_at_q64, CAPPED_V3[0] - 1)
        for exact_in in (True, False):
            with self.subTest(exact_in=exact_in):
                end, amount_in, amount_out, fee = swap_step(Q, target, liquidity, remaining, 600, exact_in)
                self.assertEqual(end, target)
                self.assertEqual((amount_in, amount_out, fee), (amount_at_q64, *CAPPED_V3[1:]))
                self.assertLess(amount_in + fee if exact_in else amount_out, remaining)
                whole_amount_end = (Q + remaining * Q // liquidity if exact_in
                                    else ceiling(liquidity * Q, liquidity - remaining))
                self.assertLess(end, whole_amount_end)

    def test_full_amount_is_used_before_the_target(self):
        liquidity, remaining = 2 * 10**18, 10**18
        for exact_in, numerator, expected in [(True, 1000, INPUT_V3), (False, 10000, OUTPUT_V3)]:
            with self.subTest(exact_in=exact_in):
                target = sqrt_price(numerator, 100, Q)
                end, amount_in, amount_out, fee = swap_step(Q, target, liquidity, remaining, 600, exact_in)
                self.assertEqual((amount_in, amount_out, fee), expected)
                self.assertEqual(amount_in + fee if exact_in else amount_out, remaining)
                self.assertLess(end, target)
                # Start price is exactly one. The upstream test compares to a helper,
                # not to a published absolute Q96 integer for the final price.
                expected_end = (Q + amount_in * Q // liquidity if exact_in
                                else ceiling(liquidity * Q, liquidity - amount_out))
                self.assertEqual(end, expected_end)

    def test_nine_decimal_move_fixture_amounts(self):
        # The first three analogous Move cases use 10**9 rather than 10**18.
        for exact_in, numerator, expected in [
            (True, 101, (9_975_125, 9_925_619, 5_989)),
            (False, 101, (9_975_125, 9_925_619, 5_989)),
            (True, 1000, (999_400_000, 666_399_946, 600_000)),
        ]:
            with self.subTest(exact_in=exact_in, target_ratio=numerator):
                target = sqrt_price(numerator, 100, Q)
                end, *amounts = swap_step(Q, target, 2 * 10**9, 10**9, 600, exact_in)
                self.assertEqual(tuple(amounts), expected)
                self.assertEqual(end == target, numerator == 101)
