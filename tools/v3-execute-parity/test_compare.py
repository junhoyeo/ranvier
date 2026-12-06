# SPDX-License-Identifier: AGPL-3.0-or-later
import tempfile
import unittest
from pathlib import Path

from compare import compare, sha3
from unframe import unframe


class CompareTests(unittest.TestCase):
    def test_guest_frame(self):
        frame = (3).to_bytes(8, "big") + b"abc" + b"r" * 32
        self.assertEqual(unframe(frame), (b"abc", b"r" * 32))
        for invalid in (frame[:-1], frame + b"x", b""):
            with self.assertRaises(ValueError):
                unframe(invalid)

    def test_equal_and_each_mismatch(self):
        with tempfile.TemporaryDirectory() as tmp:
            paths = [Path(tmp) / str(i) for i in range(5)]
            genesis, native, guest, native_root, guest_root = paths
            for path, data in zip(paths, [b"genesis", b"output", b"output", b"x" * 32, b"x" * 32]):
                path.write_bytes(data)
            args = [genesis, sha3(b"genesis"), native, guest, native_root, guest_root]
            self.assertEqual(compare(*args)["output_bytes"], 6)
            with self.assertRaises(ValueError):
                compare(genesis, sha3(b"other"), native, guest, native_root, guest_root)
            guest.write_bytes(b"wrong")
            with self.assertRaises(ValueError):
                compare(*args)
            guest.write_bytes(b"output")
            guest_root.write_bytes(b"x" * 31)
            with self.assertRaises(ValueError):
                compare(*args)
            guest_root.write_bytes(b"y" * 32)
            with self.assertRaises(ValueError):
                compare(*args)


if __name__ == "__main__":
    unittest.main()
