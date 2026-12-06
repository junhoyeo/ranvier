# SPDX-License-Identifier: AGPL-3.0-or-later
import unittest
from residual import calculate


class ResidualTest(unittest.TestCase):
    def test_signed_deltas_and_exact_fraction(self):
        low = dict(pgu=100, witness_bytes=9, execution_gas=4, io_gas=2)
        high = dict(pgu=101, witness_bytes=8, execution_gas=3, io_gas=5)
        result = calculate(low, high)
        self.assertEqual(result["numerator"], 1 + 119 + 1_237_514)
        self.assertEqual(result["residual_fraction"], "1237634/3")

    def test_zero_io_delta_is_undefined(self):
        case = dict(pgu=0, witness_bytes=0, execution_gas=0, io_gas=0)
        with self.assertRaises(ValueError):
            calculate(case, case)


if __name__ == "__main__":
    unittest.main()
