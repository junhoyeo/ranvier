"""Offline policy tests for an instance WITHOUT an atomic runtime identity guard.

Run with python3 docs/design/check_runtime_compatibility.py -v. No node, RPC,
proof, transfer or execution of a Subtensor runtime. The fixture is a proposed
ledger state, not a user balance. It starts after the last accepted head.
"""

import json
import unittest
from dataclasses import dataclass, replace
from pathlib import Path


@dataclass(frozen=True)
class Right:
    ref: str
    owner: str
    amount: int


@dataclass(frozen=True)
class Books:
    head: str
    deposits: tuple[Right, ...]  # incl. original refund owner
    consumed: int
    claims: tuple[Right, ...]
    spent: frozenset[str]
    free: tuple[Right, ...]
    locked: tuple[Right, ...]

    def outstanding(self):
        return {
            "unconsumed": self.deposits[self.consumed:],
            "unpaid": tuple(c for c in self.claims if c.ref not in self.spent),
            "free": self.free,
            "locked": self.locked,
        }


@dataclass(frozen=True)
class Recovery:
    books: Books
    deadline: int  # already fixed by the protocol; not supplied by a monitor
    frozen_at: int | None = None
    recovery_refs: frozenset[str] = frozenset()

    def step(self, operation, height, ref=None):
        # Only model the compatibility restriction, not proof/claim validation.
        # In particular there is NO runtime-is-compatible input to this model.
        if operation == "reconstruct":
            return self, self.books.outstanding()
        if operation == "record_recovery_interest":
            # Permissionless, non-spending record for an existing right. Cannot
            # select a new beneficiary, alter a partition, or reset a deadline.
            if not any(right.ref == ref for rights in self.books.outstanding().values()
                       for right in rights):
                raise ValueError("no outstanding right")
            return replace(self, recovery_refs=self.recovery_refs | {ref}), None
        if operation == "activate_terminal":
            if self.frozen_at is not None or height < self.deadline:
                raise ValueError("terminal already active or not yet due")
            return replace(self, frozen_at=height), None
        raise PermissionError("no authenticated identity of the executing runtime")


def archived_testnet_observations():
    directory = Path(__file__).resolve().parents[1] / "evidence"
    first = json.loads((directory / "alpha-runtime-2026-12-02.json").read_text())
    second = json.loads((directory / "alpha-settlement-runtime-2026-12-03.json").read_text())
    a, = (n for n in first["networks"] if n["evm_chain_id"] == 945)
    b, = (n for n in second["networks"] if n["evm_chain_id"] == 945)
    return a, b


class RuntimeCompatibilityTest(unittest.TestCase):
    def setUp(self):
        self.books = Books(
            head="accepted-1",
            deposits=(Right("d0", "A", 13), Right("d1", "B", 7)), consumed=1,
            claims=(Right("w0", "A", 2), Right("w1", "B", 3)), spent=frozenset({"w0"}),
            free=(Right("f0", "A", 5),), locked=(Right("l0", "B", 3),),
        )
        self.recovery = Recovery(self.books, deadline=100)

    def denied(self, state, height):
        for op in ("deposit", "consume_deposit", "accept_normal_proof", "accept_forced_proof",
                   "withdraw", "provider_payout", "burn", "refund", "terminal_free_exit",
                   "terminal_locked_exit", "top_up_via_adapter", "migrate", "override"):
            with self.subTest(operation=op, frozen_at=state.frozen_at):
                with self.assertRaises(PermissionError):
                    state.step(op, height)
        self.assertEqual(state.books, self.books)

    def test_archived_runtime_change_cannot_authorize_or_forfeit(self):
        a, b = archived_testnet_observations()
        self.assertEqual(a["genesis_hash"], b["chain_genesis"])
        self.assertLess(a["finalized_substrate_number"], b["state_query_height"])
        self.assertEqual((a["spec_version"], b["spec_version"]), (497, 498))
        self.assertNotEqual(a["runtime_code_hash"], b["code_storage_hash"])
        # Neither observation is passed to step(): even a matching RPC hash
        # is not an authority, and a changed one cannot spend or freeze early.
        self.denied(self.recovery, 99)
        with self.assertRaises(ValueError):
            self.recovery.step("activate_terminal", 99)

    def test_permissionless_freeze_preserves_individual_rights(self):
        expected = {"unconsumed": (Right("d1", "B", 7),), "unpaid": (Right("w1", "B", 3),),
                    "free": (Right("f0", "A", 5),), "locked": (Right("l0", "B", 3),)}
        self.assertEqual(self.recovery.step("reconstruct", 99), (self.recovery, expected))
        with self.assertRaises(ValueError):
            self.recovery.step("record_recovery_interest", 99, ref="w0")
        registered, _ = self.recovery.step("record_recovery_interest", 99, ref="w1")
        self.assertEqual(registered.deadline, 100)
        terminal, _ = registered.step("activate_terminal", 100)
        self.assertEqual(terminal.recovery_refs, {"w1"})
        self.assertEqual(terminal.frozen_at, 100)
        self.assertEqual(terminal.books.head, "accepted-1")
        self.assertEqual(terminal.books.spent, {"w0"})
        self.assertEqual(terminal.step("reconstruct", 101), (terminal, expected))
        recorded, _ = terminal.step("record_recovery_interest", 101, ref="d1")
        self.assertEqual(recorded.recovery_refs, {"d1", "w1"})
        self.assertEqual(recorded.books, terminal.books)
        self.denied(terminal, 101)
        with self.assertRaises(ValueError):
            terminal.step("activate_terminal", 101)


if __name__ == "__main__":
    unittest.main()
