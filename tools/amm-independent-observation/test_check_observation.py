# SPDX-License-Identifier: AGPL-3.0-or-later
"""Controls for check_observation.py on synthetic transactions. No fixture bytes are used, so
these tests show the checker's logic, not agreement with a real export."""
import hashlib
import unittest

import check_observation as cc

POOL = bytes.fromhex("29ddaf5ae25d29dacae41ca638a8f2d58f0ae621d06a4592ba607a3f7a2663df")
PUBLISHER = b"\x02" * 32
# Public numbers of docs/evidence/amm-execute-only-host-history.md (observation 7cc31358...).
SNAPS = [
    (([2996, 2996, 997004, 997004], 18446744073709551616), ([3096, 2898, 996904, 997102], 18444918026824895952)),
    (([3096, 2898, 996904, 997102], 18444918026824895952), ([3196, 2800, 996804, 997200], 18443092341425949279)),
]


def uleb(n):
    out = bytearray()
    while True:
        byte, n = n & 0x7F, n >> 7
        out.append(byte | (0x80 if n else 0))
        if not n:
            return bytes(out)


def blob(data):
    return uleb(len(data)) + data


def module(name, address=PUBLISHER, body=b""):
    """A minimal Move binary: header, three tables, and the self module handle index."""
    tables = [(0x1, uleb(0) + uleb(0)), (0x7, blob(name.encode())), (0x8, address)]
    header, content, offset = b"\xa1\x1c\xeb\x0b" + (7).to_bytes(4, "little") + uleb(len(tables)), b"", 0
    for kind, data in tables:
        header += bytes([kind]) + uleb(offset) + uleb(len(data))
        offset, content = offset + len(data), content + data
    return header + content + uleb(0) + body


def digest(code):
    return hashlib.sha3_256(code).digest()


def encode(swaps, hashes, probe, balance_width=8, pool=POOL):
    out = uleb(len(swaps))
    for pair in swaps:
        for balances, price in pair:
            values = [pool] + [b.to_bytes(balance_width, "little") for b in balances]
            out += uleb(len(values)) + b"".join(blob(v) for v in values) + price.to_bytes(16, "little")
    return out + uleb(len(hashes)) + b"".join(blob(h) for h in hashes) + blob(probe)


def txs(carried):
    """The 24 scenario transactions; `carried` maps a transaction index to the modules it carries."""
    out, sequence = [], {}
    for i, function in enumerate(cc.SCRIPT):
        sender = b"\x01" * 32 if function in ("setup", "swap", "assert_pool_version") else PUBLISHER
        args = [b"", b"", b""]
        if function in ("mint", "mint_y"):
            args = [(1_000_000).to_bytes(8, "little")]
        if function in cc.STAGED:
            modules = carried.get(i, [])
            args[cc.STAGED[function]] = uleb(len(modules)) + b"".join(blob(m) for m in modules)
        out.append({"sender": sender, "sequence": sequence.setdefault(sender, 0), "function": function, "args": args})
        sequence[sender] += 1
    return out


class CheckObservation(unittest.TestCase):
    pool_v1, pool_v2 = module("pool", body=b"one"), module("pool", body=b"two")
    probe, other = module("upgrade_probe"), module("swap_math")

    def fixture(self, hashes=None, probe_hash=None):
        carried = {4: [self.pool_v1, self.other], 17: [self.pool_v2, self.other], 21: [self.probe]}
        hashes = hashes or [digest(self.pool_v1), digest(self.pool_v2)]
        return txs(carried), encode(SNAPS, hashes, probe_hash or digest(self.probe))

    def test_module_id_is_read_from_the_bytecode(self):
        self.assertEqual(cc.module_id(self.pool_v1), (PUBLISHER, "pool"))
        self.assertEqual(cc.module_id(module("tick", address=POOL)), (POOL, "tick"))
        with self.assertRaises(cc.Rejected):
            cc.module_id(b"not move bytecode")

    def test_oracle_reproduces_the_observation(self):
        tx, data = self.fixture()
        self.assertEqual(cc.check(tx, data), SNAPS)

    def test_pool_identity_is_derived_from_the_fixture(self):
        # The real pinned pool, independently reconstructed by the Rust state reader.
        sender = bytes.fromhex("ad8a90ea7bbda704b0c9e2c8a69d727f9e711d93b9a98968d91cc433f5984042")
        pool = bytes.fromhex("1d0f48a010175aeaf7d9149225496d5349ebcc5673830154de622ebdeaf30bde")
        self.assertEqual(cc.fixture_pool_address(sender), pool)
        tx, data = self.fixture()
        hashes, probe = cc.observation(data)[1:]
        with self.assertRaises(cc.Rejected):
            cc.check(tx, encode(SNAPS, hashes, probe, pool=pool))

    def test_lengths_are_canonical_u32(self):
        self.assertEqual(cc.Reader(uleb(128)).uleb(), 128)
        self.assertEqual(cc.Reader(uleb(2**32 - 1)).uleb(), 2**32 - 1)
        for data in (b"\x81\x00", uleb(2**32)):
            with self.assertRaises(cc.Rejected):
                cc.Reader(data).uleb()

    def test_balance_views_must_be_u64(self):
        for width in (7, 9):
            with self.subTest(width=width), self.assertRaises(cc.Rejected):
                cc.observation(encode(SNAPS, [], b"", balance_width=width))

    def test_rejects_other_numbers(self):
        tx, data = self.fixture()
        hashes, probe = cc.observation(data)[1:]
        bad_price = encode([(SNAPS[0][0], (SNAPS[0][1][0], SNAPS[0][1][1] + 1)), SNAPS[1]], hashes, probe)
        bad_balance = encode([((SNAPS[0][0][0][:3] + [997005], SNAPS[0][0][1]), SNAPS[0][1]), SNAPS[1]], hashes, probe)
        for name, bad in (("price", bad_price), ("balance", bad_balance)):
            with self.subTest(name), self.assertRaises(cc.Rejected):
                cc.check(tx, bad)

    def test_a_hash_must_belong_to_the_named_module_in_its_window(self):
        for name, hashes, probe in (
            ("another module carried in the same window", [digest(self.other), digest(self.pool_v2)], None),
            ("the pool of the other window", [digest(self.pool_v2), digest(self.pool_v2)], None),
            ("a module that is not carried", [digest(module("pool", body=b"x")), digest(self.pool_v2)], None),
            ("a pool in place of the probe", None, digest(self.pool_v2)),
        ):
            tx, data = self.fixture(hashes, probe)
            with self.subTest(name), self.assertRaises(cc.Rejected):
                cc.check(tx, data)

    def test_rejects_modules_of_another_publisher(self):
        carried = {4: [module("pool", address=POOL)], 17: [self.pool_v2], 21: [self.probe]}
        data = encode(SNAPS, [digest(self.pool_v1), digest(self.pool_v2)], digest(self.probe))
        with self.assertRaises(cc.Rejected):
            cc.check(txs(carried), data)

    def test_rejects_malformed_bytes_and_a_wrong_scenario(self):
        tx, data = self.fixture()
        for bad in (data[:-1], data + b"\0"):
            with self.assertRaises(cc.Rejected):
                cc.check(tx, bad)
        with self.assertRaises(cc.Rejected):
            cc.check(tx[:-1] + [dict(tx[-1], function="mint")], data)
        skipped = [dict(t, sequence=t["sequence"] + (i == 5)) for i, t in enumerate(tx)]
        with self.assertRaises(cc.Rejected):
            cc.check(skipped, data)


if __name__ == "__main__":
    unittest.main()
