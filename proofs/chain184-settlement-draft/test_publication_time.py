"""Time-boundary vectors, source only; no proof or execution authority."""
import unittest
from encode import check_publication_time

class PublicationTime(unittest.TestCase):
    def test_valid_capability_at_boundary(self):
        check_publication_time(100, 99_999_999, [101, 102], [100, 101])
    def test_expired_transaction(self):
        with self.assertRaises(ValueError):
            check_publication_time(100, 100_000_000, [101, 100], [100, 100])
    def test_capability_one_second_after_boundary(self):
        check_publication_time(100, 0, [101, 101], [101, 101])
    def test_expired_capability(self):
        with self.assertRaises(ValueError):
            check_publication_time(100, 99_000_000, [101, 102], [100, 99])
    def test_parent_clock_after_publication(self):
        with self.assertRaises(ValueError):
            check_publication_time(100, 100_000_001, [101, 102], [100, 100])
    def test_publication_outside_u64(self):
        with self.assertRaises(ValueError):
            check_publication_time(2**64, 0, [101, 102], [100, 100])

if __name__ == "__main__":
    unittest.main()
