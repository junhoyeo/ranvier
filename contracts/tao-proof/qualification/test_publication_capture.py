# /// script
# requires-python = ">=3.11"
# dependencies = ["eth-account==0.13.7", "xxhash==3.6.0"]
# ///
"""Offline checks against the freshly compiled fixture artifact; no node."""
import unittest
from eth_abi import encode, decode
from eth_utils import keccak
import publication_capture as c


class LayoutAndAbi(unittest.TestCase):
    def test_publication_abi_and_layout(self):
        a = c.artifact()
        item = next(x for x in a["abi"] if x.get("name") == "publication")
        fields = item["outputs"][0]["components"]
        self.assertEqual([x["type"] for x in fields], ["bytes32", "bytes32", "uint64", "uint64", "uint8", "uint64", "uint64", "uint256", "uint256", "uint256"])
        values = (bytes.fromhex("11" * 32), bytes.fromhex("22" * 32), 7, 1, 0, 2, 1, 12, 1234, 10)
        types = [x["type"] for x in fields]
        self.assertEqual(decode(types, encode(types, values)), values)
        pid = bytes.fromhex("55" * 32)
        slots = c.layout_slots(a["storageLayout"], pid, count=2)
        self.assertEqual(slots[:2], [0, 2])
        array = int.from_bytes(keccak(bytes(32)), "big")
        self.assertEqual(slots[2:11], [array+i for i in range(9)])
        mapping = int.from_bytes(keccak(pid + bytes(31) + b"\x01"), "big")
        self.assertEqual(slots[11:], [mapping+i for i in range(7)])
        address = "0x" + "12"*20
        key = bytes.fromhex(c.slot_key(address, slots[-1])[2:])
        self.assertEqual(len(key), 32+16+20+16+32)
        self.assertEqual(key[48:68], bytes.fromhex(address[2:]))
        self.assertEqual(key[-32:], slots[-1].to_bytes(32, "big"))
        self.assertEqual(len(set(c.slot_key(address, x) for x in slots)), len(slots))

    def test_frontier_digest_link(self):
        raw = "0466726f6e090101a4ff7008022bf1ee7689cb2731468e11165c57fb863f09b59878ae1ba1ca657604afcb0e92d4dc718a9e7589e7eb136c02d067ace783505c9482c926f38217892a"
        block = "0xa4ff7008022bf1ee7689cb2731468e11165c57fb863f09b59878ae1ba1ca6576"
        tx_hash = "0xafcb0e92d4dc718a9e7589e7eb136c02d067ace783505c9482c926f38217892a"
        header = {"digest": {"logs": ["0x" + raw]}}
        self.assertEqual(c.frontier_link(header, {"blockHash": block}, tx_hash)["evm_block_hash"], block)
        with self.assertRaises(ValueError):
            c.frontier_link(header, {"blockHash": block}, "0x" + "00" * 32)
        with self.assertRaises(ValueError):
            c.read_compact(b"\x05\x00", 0)  # noncanonical encoding of one

    def test_fixture_id_binds_frozen_prefix(self):
        address = "0x" + "12"*20
        preimage, one = c.pub_id(address, 2, 1, 12, 1234, 10)
        _, two = c.pub_id(address, 2, 2, 12, 1234, 10)
        self.assertEqual(one, __import__("hashlib").sha256(preimage).digest())
        self.assertNotEqual(one, two)

if __name__ == "__main__":
    unittest.main()
