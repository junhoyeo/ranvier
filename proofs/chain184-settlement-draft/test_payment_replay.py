"""Replay checks over independently provided observations, not signed BCS."""
import unittest
from encode import check_payment_replay

class PaymentReplay(unittest.TestCase):
    def test_sequence_matches_parent(self):
        check_payment_replay(7, [{"kind":"sequence_number", "value":7}, {"kind":"sequence_number", "value":8}])
    def test_orderless_rejected(self):
        with self.assertRaises(ValueError):
            check_payment_replay(7, [{"kind":"nonce", "value":7}, {"kind":"sequence_number", "value":8}])
    def test_wrong_parent_sequence_rejected(self):
        with self.assertRaises(ValueError):
            check_payment_replay(7, [{"kind":"sequence_number", "value":8}, {"kind":"sequence_number", "value":9}])
    def test_overflow_rejected(self):
        with self.assertRaises(ValueError):
            check_payment_replay(2**64-1, [{"kind":"sequence_number", "value":2**64-1}, {"kind":"sequence_number", "value":0}])

if __name__ == "__main__": unittest.main()
