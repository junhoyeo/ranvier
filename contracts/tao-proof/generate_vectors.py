#!/usr/bin/env python3
"""Generate the frozen TaoProofStatement wire vectors.

Independent Python reference implementation of the canonical encoding in
`crates/ranvier-core/src/tao_statement.rs` and `contracts/tao-proof/src/`.
Writes the hex vectors consumed by the Rust and Solidity tests. Run from the
repository root; no arguments, no network:

    python3 contracts/tao-proof/generate_vectors.py

Value-free fixtures only: no instance is real, no proof exists, and no vector
authorizes a transition, mint, or payout.
"""

from hashlib import sha256
from pathlib import Path

STATEMENT_DOMAIN = b"ranvier/tao-proof/statement/v1\x00"
LEAF_DOMAIN = b"ranvier/tao-obligation/leaf/v1\x00"
NODE_DOMAIN = b"ranvier/tao-obligation/node/v1\x00"
TAO_EFFECTS_DOMAIN = b"ranvier/tao-proof/tao-effects/v1\x00"
PROOF_SYSTEM_TAG = b"ranvier/proof-system/sp1-groth16/v6.0.0\x00"

EMPTY_OUTBOX_ROOT = bytes(32)


def d(n: int) -> bytes:
    return bytes([n] * 32)


def wide(n: int) -> int:
    return (1 << 72) + n


def be(value: int, width: int) -> bytes:
    return value.to_bytes(width, "big")


def sp1_groth16_v6() -> bytes:
    return sha256(PROOF_SYSTEM_TAG).digest()


def boundary_bytes(count: int, digest: bytes, cumulative: int, supply: int,
                   withdrawals: int, refunds: int, fee_transferred: int, escrow_deposited: int,
                   escrow_refunded: int) -> bytes:
    return (
        be(count, 8) + digest + be(cumulative, 16) + be(supply, 16)
        + be(withdrawals, 16) + be(refunds, 16) + be(fee_transferred, 16)
        + be(escrow_deposited, 16) + be(escrow_refunded, 16)
    )


def boundary(n: int) -> bytes:
    return boundary_bytes(
        0x10200 + n, d(n + 1), wide(n + 2), wide(n + 4),
        wide(n + 5), wide(n + 6), wide(n + 7), wide(n + 8), wide(n + 9),
    )


def statement_bytes(s: dict) -> bytes:
    out = STATEMENT_DOMAIN
    out += (
        s["instance"] + s["vkey"] + s["proof_system"] + s["execution_spec"]
        + s["fee_policy"] + s["predecessor"]
    )
    out += be(s["height"], 8) + be(s["epoch"], 8) + be(s["mode"], 1)
    out += be(s["input_count"], 8) + be(s["kept_count"], 8)
    out += s["ordered_inputs"] + s["outputs"] + s["tao_effects"] + s["alpha_effects"]
    out += s["pre_state_root"] + be(s["pre_version"], 8)
    out += s["post_state_root"] + be(s["post_version"], 8)
    out += s["old"] + s["new"]
    out += be(s["outbox_count"], 8) + s["outbox_root"]
    return out


def tao_effects(s: dict) -> bytes:
    h = sha256()
    h.update(TAO_EFFECTS_DOMAIN)
    h.update(s["instance"])
    h.update(be(s["epoch"], 8))
    h.update(be(s["height"], 8))
    h.update(s["old"])
    h.update(s["new"])
    h.update(be(s["outbox_count"], 8))
    h.update(s["outbox_root"])
    return h.digest()


def leaf_bytes(instance: bytes, epoch: int, height: int, index: int, intent: bytes,
               kind: int, amount: int, beneficiary: bytes) -> bytes:
    return (
        LEAF_DOMAIN + instance + be(epoch, 8) + be(height, 8) + be(index, 8)
        + intent + be(kind, 1) + be(amount, 8) + beneficiary
    )


def leaf(i: int) -> bytes:
    return leaf_bytes(d(1), 5, 0x0102030405060708, i, d(60 + i), i % 2, 0x1000 + i, d(70 + i))


def node_hash(left: bytes, right: bytes) -> bytes:
    return sha256(NODE_DOMAIN + left + right).digest()


def outbox_root(leaves: list) -> bytes:
    if not leaves:
        return EMPTY_OUTBOX_ROOT
    level = [sha256(x).digest() for x in leaves]
    while len(level) > 1:
        nxt = []
        i = 0
        while i + 1 < len(level):
            nxt.append(node_hash(level[i], level[i + 1]))
            i += 2
        if i < len(level):
            nxt.append(level[i])
        level = nxt
    return level[0]


def inclusion(leaves: list, index: int):
    level = [sha256(x).digest() for x in leaves]
    siblings = []
    position = index
    while len(level) > 1:
        if position % 2 == 1:
            siblings.append(level[position - 1])
        elif position + 1 < len(level):
            siblings.append(level[position + 1])
        nxt = []
        i = 0
        while i + 1 < len(level):
            nxt.append(node_hash(level[i], level[i + 1]))
            i += 2
        if i < len(level):
            nxt.append(level[i])
        level = nxt
        position //= 2
    return siblings


def write(path: Path, data: bytes) -> None:
    path.write_text("0x" + data.hex() + "\n")
    print(f"{path.name} {len(data)} bytes sha256={sha256(data).hexdigest()}")


WITHDRAWAL_INTENT_DOMAIN = b"ranvier/tao-intent/withdrawal/v1\x00"
DEPOSIT_REFUND_INTENT_DOMAIN = b"ranvier/tao-intent/deposit-refund/v1\x00"


def withdrawal_intent(instance: bytes, request: bytes) -> bytes:
    return sha256(WITHDRAWAL_INTENT_DOMAIN + instance + request).digest()


def deposit_refund_intent(instance: bytes, deposit_index: int) -> bytes:
    return sha256(DEPOSIT_REFUND_INTENT_DOMAIN + instance + be(deposit_index, 8)).digest()


def main() -> None:
    root = Path(__file__).resolve().parent / "test" / "vectors"
    root.mkdir(parents=True, exist_ok=True)

    write(root / "leaf.hex", leaf_bytes(d(1), 5, 0x0102030405060708, 7, d(57), 0, 0x1020304, d(58)))
    write(root / "proof-system.hex", sp1_groth16_v6())
    write(root / "intent-withdrawal.hex", withdrawal_intent(d(1), d(81)))
    write(root / "intent-deposit-refund.hex", deposit_refund_intent(d(1), 0))

    write(root / "zero-statement.hex", statement_bytes({
        "instance": bytes(32), "vkey": bytes(32), "proof_system": bytes(32),
        "execution_spec": bytes(32), "fee_policy": bytes(32), "predecessor": bytes(32),
        "height": 0, "epoch": 0, "mode": 0,
        "input_count": 0, "kept_count": 0, "ordered_inputs": bytes(32),
        "outputs": bytes(32), "tao_effects": bytes(32), "alpha_effects": bytes(32),
        "pre_state_root": bytes(32), "pre_version": 0, "post_state_root": bytes(32),
        "post_version": 0, "old": boundary_bytes(0, bytes(32), 0, 0, 0, 0, 0, 0, 0),
        "new": boundary_bytes(0, bytes(32), 0, 0, 0, 0, 0, 0, 0),
        "outbox_count": 0, "outbox_root": bytes(32),
    }))

    statement = {
        "instance": d(1), "vkey": d(2), "proof_system": sp1_groth16_v6(),
        "execution_spec": d(4), "fee_policy": d(5), "predecessor": d(3),
        "height": 0x0102030405060708, "epoch": 5, "mode": 1,
        "input_count": 7, "kept_count": 6,
        "ordered_inputs": d(48), "outputs": d(49), "alpha_effects": d(50),
        "pre_state_root": d(11), "pre_version": 0x0F0E0D0C0B0A0908,
        "post_state_root": d(12), "post_version": 0x0F0E0D0C0B0A0908 + 6,
        "old": boundary(16), "new": boundary(32),
        "outbox_count": 4, "outbox_root": d(51),
    }
    statement["tao_effects"] = tao_effects(statement)
    write(root / "statement.hex", statement_bytes(statement))

    trees = {"empty": [], "one": [leaf(0)], "two": [leaf(0), leaf(1)],
             "three": [leaf(0), leaf(1), leaf(2)],
             "five": [leaf(0), leaf(1), leaf(2), leaf(3), leaf(4)]}
    for name, leaves in trees.items():
        write(root / f"outbox-{name}.hex", outbox_root(leaves))
        if name == "three":
            write(root / "outbox-three-leaf-2.hex", leaves[2])
            write(root / "outbox-three-witness-2.hex", b"".join(inclusion(leaves, 2)))
        if name == "five":
            write(root / "outbox-five-leaf-1.hex", leaves[1])
            write(root / "outbox-five-witness-1.hex", b"".join(inclusion(leaves, 1)))
            write(root / "outbox-five-leaf-4.hex", leaves[4])
            write(root / "outbox-five-witness-4.hex", b"".join(inclusion(leaves, 4)))


if __name__ == "__main__":
    main()
