#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Second implementation of the 24-transaction AMM observation checks, without Aptos code.

Scope: offline and read-only. It rebuilds the 445-byte observation of the retained AMM lab
fixture (#235 export, chain 4) from the fixture's constants with the independent integer
CLMM oracle in tools/clmm-reference, and checks that the module hashes in the observation
are hashes of the `pool` and `upgrade_probe` modules carried by the signed transactions
(the module id is read from each carried blob). The Rust example amm_independent_observation.rs
reads the exported state instead.

Not covered: no transaction is re-executed and no signature is verified; per-sender sequence
numbers are only checked to be consecutive. `transactions.bcs` is pinned by size and SHA3-256
to the retained export unless --unpinned is given; the observation is compared, not pinned.
It does not show that a guest or proof agrees with these bytes, or anything about a chain.

usage: check_observation.py [--unpinned] <export-dir> <observation-file>
"""
import hashlib
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "clmm-reference"))
import model  # noqa: E402

# Constants of the fixture Move module (fixture.move): the pool is created at price 1 with
# fee tier 3000, one position over ticks [-60, 60] gets liquidity 1,000,000, and each swap
# sends 100 of X for Y with the price limit at tick -59. The mint amounts are read from the
# signed transactions.
FEE, LOWER, UPPER, LIQUIDITY, SWAP_IN, LIMIT_TICK = 3000, -60, 60, 1_000_000, 100, -59
SCRIPT = (
    ["publish_package_txn"] * 2
    + ["stage_code_chunk"] * 5 + ["stage_code_chunk_and_publish_to_account"]
    + ["publish_package_txn", "approve", "mint", "mint_y", "setup", "swap", "assert_pool_version"]
    + ["stage_code_chunk"] * 6 + ["stage_code_chunk_and_publish_to_account"]
    + ["assert_pool_version", "swap"]
)
STAGED = {"stage_code_chunk": 2, "stage_code_chunk_and_publish_to_account": 2, "publish_package_txn": 1}
# Size and SHA3-256 of transactions.bcs in the retained export (#235 bc3f709f).
PIN = (171820, "e92dda86ff523ba9906055712dd2eb0ac17f03486ca45a2750256e8118952997")
MODULE_HANDLES, IDENTIFIERS, ADDRESS_IDENTIFIERS = 0x1, 0x7, 0x8


class Rejected(Exception):
    pass


def require(condition, message):
    if not condition:
        raise Rejected(message)


class Reader:
    def __init__(self, data):
        self.data, self.at = data, 0

    def take(self, n):
        chunk = self.data[self.at:self.at + n]
        require(len(chunk) == n, "unexpected end of input")
        self.at += n
        return chunk

    def uleb(self):
        value = shift = 0
        while True:
            byte = self.take(1)[0]
            require(shift < 28 or byte <= 0x0F, "ULEB128 exceeds u32")
            value |= (byte & 0x7F) << shift
            if byte < 0x80:
                require(not shift or byte != 0, "noncanonical ULEB128")
                return value
            shift += 7

    def blob(self):
        return self.take(self.uleb())

    def u64(self):
        return int.from_bytes(self.take(8), "little")

    def u128(self):
        return int.from_bytes(self.take(16), "little")

    def end(self):
        require(self.at == len(self.data), "trailing bytes")


def module_id(code):
    """(address, name) of the module a Move bytecode blob defines: its self module handle."""
    r = Reader(code)
    require(r.take(4) == b"\xa1\x1c\xeb\x0b", "not Move bytecode")
    r.take(4)  # format version
    tables = {}
    for _ in range(r.uleb()):
        kind = r.take(1)[0]
        tables[kind] = (r.uleb(), r.uleb())  # offset, size in bytes
    base = r.at
    require({MODULE_HANDLES, IDENTIFIERS, ADDRESS_IDENTIFIERS} <= tables.keys(), "missing tables")
    r.at = base + max(offset + size for offset, size in tables.values())
    self_index = r.uleb()

    def table(kind):
        offset, size = tables[kind]
        return Reader(code[base + offset:base + offset + size])

    handles = table(MODULE_HANDLES)
    for _ in range(self_index + 1):
        address_index, name_index = handles.uleb(), handles.uleb()
    names = table(IDENTIFIERS)
    identifiers = []
    while names.at < len(names.data):
        identifiers.append(names.blob().decode())
    addresses = table(ADDRESS_IDENTIFIERS)
    return addresses.data[32 * address_index:32 * address_index + 32], identifiers[name_index]


def transactions(data):
    """Entry-function transactions signed with one Ed25519 key, as the exporter writes them."""
    r, out = Reader(data), []
    for _ in range(r.uleb()):
        sender, sequence = r.take(32), r.u64()
        require(r.uleb() == 2, "not an entry function")
        r.take(32), r.blob()  # module address and name
        function = r.blob().decode()
        require(r.uleb() == 0, "type arguments")
        args = [r.blob() for _ in range(r.uleb())]
        r.u64(), r.u64(), r.u64(), r.take(1)
        require(r.uleb() == 0, "not an Ed25519 authenticator")
        r.blob(), r.blob()
        out.append({"sender": sender, "sequence": sequence, "function": function, "args": args})
    r.end()
    return out


def observation(data):
    r = Reader(data)
    swaps = []
    for _ in range(r.uleb()):
        pair = []
        for _ in range(2):
            values = [r.blob() for _ in range(r.uleb())]
            require(len(values) == 5 and len(values[0]) == 32, "expected a pool address and four balances")
            require(all(len(v) == 8 for v in values[1:]), "expected eight-byte u64 balances")
            pair.append((values, r.u128()))
        swaps.append(pair)
    hashes = [r.blob() for _ in range(r.uleb())]
    probe = r.blob()
    r.end()
    return swaps, hashes, probe


def fixture_pool_address(publisher):
    """Derive the fixture's asset metadata, registry account and named pool object."""
    def named(owner, seed):
        return hashlib.sha3_256(owner + seed + b"\xfe").digest()

    asset_x = named(publisher, b"tUSDC")
    # The generator selects the first Y seed giving the Move pool's required X > Y order.
    for i in range(1024):
        asset_y = named(publisher, f"rollback-output-{i}".encode())
        if asset_x > asset_y:
            break
    else:
        raise Rejected("no ordered asset pair for the fixture publisher")
    registry = hashlib.sha3_256(publisher + b"ranvier-clmm-pool-registry" + b"\xff").digest()
    return named(registry, asset_x + asset_y + FEE.to_bytes(8, "little"))


def replay(txs):
    """Pool balances, caller balances and square-root prices before and after each swap."""
    mints = [int.from_bytes(txs[i]["args"][-1], "little") for i in (10, 11)]
    pool = model.Pool(FEE, 0)
    minted = pool.change("position", "caller", LOWER, UPPER, LIQUIDITY, True)
    caller = [mints[0] - minted["amount_x"], mints[1] - minted["amount_y"]]
    snaps = []
    for _ in range(2):
        before = (pool.reserves + caller, pool.price)
        swap = pool.swap(True, True, SWAP_IN, model.tick_price(LIMIT_TICK))
        caller = [caller[0] - swap["amount_in"], caller[1] + swap["amount_out"]]
        snaps.append((before, (pool.reserves + caller, pool.price)))
    return snaps


def carried(txs, publisher, window):
    """SHA3-256 of every module carried by the transactions in `window`, by module name."""
    found = {}
    for i in window:
        at = STAGED.get(txs[i]["function"])
        if at is None:
            continue
        r = Reader(txs[i]["args"][at])
        for _ in range(r.uleb()):
            code = r.blob()
            address, name = module_id(code)
            require(address == publisher, f"tx {i} carries a module of another publisher")
            found.setdefault(name, set()).add(hashlib.sha3_256(code).digest())
    return found


def check(txs, data):
    swaps, hashes, probe = observation(data)
    require([t["function"] for t in txs] == SCRIPT, "the transactions are not the 24-step scenario")
    senders = {t["sender"] for t in txs}
    require(len(senders) == 2, "the scenario has one publisher and one caller")
    for sender in senders:
        mine = [t["sequence"] for t in txs if t["sender"] == sender]
        require(mine == list(range(len(mine))), "sequence numbers are not consecutive")
    require(len({t["sender"] for t in txs if t["function"] == "swap"}) == 1, "swaps come from different senders")
    expected = replay(txs)
    require(len(swaps) == len(expected) == 2, "swap count")
    publisher = txs[0]["sender"]
    pool_address = fixture_pool_address(publisher)
    require(all(values[0] == pool_address for pair in swaps for values, _ in pair),
            "snapshot does not identify the fixture-derived pool")
    for n, (pair, want) in enumerate(zip(swaps, expected), 1):
        for (values, price), (balances, want_price), when in zip(pair, want, ("before", "after")):
            got = [int.from_bytes(v, "little") for v in values[1:]]
            require(got == balances and price == want_price,
                    f"swap {n} {when}: observation {got} at {price}, oracle {balances} at {want_price}")
    first, upgrade = carried(txs, publisher, range(3, 8)), carried(txs, publisher, range(16, 22))
    require(len(hashes) == 2 and hashes[0] != hashes[1], "pool module hashes")
    for what, digest, modules, name in (("pool before the upgrade", hashes[0], first, "pool"),
                                        ("pool after the upgrade", hashes[1], upgrade, "pool"),
                                        ("upgrade probe", probe, upgrade, "upgrade_probe")):
        require(digest in modules.get(name, ()), f"the {what} hash is not a carried `{name}` module")
    return expected


def main():
    args = sys.argv[1:]
    unpinned = "--unpinned" in args
    args = [a for a in args if a != "--unpinned"]
    if len(args) != 2:
        sys.exit(__doc__.split("usage: ")[-1].strip())
    export = pathlib.Path(args[0])
    raw = (export / "transactions.bcs").read_bytes()
    data = pathlib.Path(args[1]).read_bytes()
    digest = hashlib.sha3_256(raw).hexdigest()
    try:
        require(unpinned or (len(raw), digest) == PIN, f"transactions.bcs has {len(raw)} bytes and SHA3-256 {digest}, not the retained pin")
        expected = check(transactions(raw), data)
    except (Rejected, model.Abort) as error:
        sys.exit(f"REJECTED: {error}")
    for n, (before, after) in enumerate(expected, 1):
        print(f"swap {n}: pool X/Y and caller X/Y {before[0]} -> {after[0]}, sqrt_price {before[1]} -> {after[1]}")
    pinned = "UNPINNED" if unpinned else "pinned"
    print(f"observation {len(data)} bytes sha3_256={hashlib.sha3_256(data).hexdigest()} equals the oracle replay and its module hashes are carried "
          f"`pool` and `upgrade_probe` modules; transactions.bcs {len(raw)} bytes sha3_256={digest} ({pinned}). "
          "No transaction was re-executed and no signature was verified; this is not a proof, guest, chain or production claim.")


if __name__ == "__main__":
    main()
