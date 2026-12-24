# SPDX-License-Identifier: AGPL-3.0-or-later
import importlib.util
import sys
from pathlib import Path
import unittest

if importlib.util.find_spec("eth_abi") is None:
    raise unittest.SkipTest("run with uv --with eth-account==0.13.7 --with xxhash==3.6.0")

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools/autopilot"))
spec = importlib.util.spec_from_file_location("native_finality", ROOT / "tools/autopilot/native_finality.py")
native = importlib.util.module_from_spec(spec)
spec.loader.exec_module(native)


class NativeFinalityTest(unittest.TestCase):
    def setUp(self):
        self.contract = native.load_artifact(native.ESCROW)

    def values(self):
        instance = bytes.fromhex("11" * 32)
        root = bytes.fromhex("22" * 32)
        post = bytes.fromhex("33" * 32)
        owner = bytes.fromhex("44" * 20)
        record = (
            bytes([5])
            + owner
            + (7).to_bytes(8, "big")
            + (10).to_bytes(8, "big")
            + (20).to_bytes(8, "big")
            + (100).to_bytes(8, "big")
            + bytes.fromhex("55" * 32)
            + bytes.fromhex("66" * 32)
        )
        return (
            b"RVNM"
            + bytes([1, 4])
            + (1).to_bytes(2, "big")
            + instance
            + (8).to_bytes(8, "big")
            + root
            + post
            + record
        )

    def test_submit_binds_accepted_and_withdrawal_events(self):
        s, _, logs = native.expected(self.contract, self.values(), b"proof", "submit", consumed=3)
        self.assertEqual(s["count"], 1)
        self.assertEqual(len(logs), 2)
        self.assertEqual(
            logs[0]["topics"][0], native._topic("WithdrawalIssued(bytes32,address,uint64,uint64)")
        )
        self.assertEqual(logs[1]["topics"][0], native._topic("Accepted(bytes32,bytes32,uint64,uint64)"))
        payload = bytes.fromhex(logs[1]["data"][2:])
        self.assertEqual(
            [int.from_bytes(payload[slot * 32 : (slot + 1) * 32], "big") for slot in (0, 1)], [9, 3]
        )

    def test_anchor_binds_order_prestate_and_chain_clock(self):
        s, _, logs = native.expected(
            self.contract, self.values(), b"", "anchor", anchored_at=1234, anchor_block=88
        )
        self.assertEqual(logs[0]["topics"][1], native._hx(s["orderDigest"]))
        self.assertEqual(logs[0]["topics"][2], native._hx(s["preRoot"]))
        payload = bytes.fromhex(logs[0]["data"][2:])
        self.assertEqual(
            [int.from_bytes(payload[slot * 32 : (slot + 1) * 32], "big") for slot in (0, 1, 2)], [8, 1234, 88]
        )

    def test_anchor_behind_unsettled_batches_names_the_settled_head(self):
        def check(version, root):
            head = version, bytes.fromhex(root * 32)
            return native.expected(
                self.contract, self.values(), b"", "anchor", anchored_at=1234, anchor_block=88, head=head
            )[2][0]

        log = check(5, "77")
        self.assertEqual(log["topics"][2], "0x" + "77" * 32)
        self.assertEqual(int(log["data"][2:66], 16), 5)
        check(8, "22")
        for version, root in ((8, "77"), (9, "22")):
            with self.assertRaisesRegex(ValueError, "cannot build on"):
                check(version, root)

    def test_rejects_wrong_rvnm_layout(self):
        with self.assertRaisesRegex(ValueError, "RVNM"):
            native.statement(b"bad")


if __name__ == "__main__":
    unittest.main()
