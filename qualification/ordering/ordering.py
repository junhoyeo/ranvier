"""Executable ordering rules for the no-value V2 design; NOT an execution verifier.

Heights are monotone inputs from a modeled L1. Publication IDs stand for immutable
L1 records and integer revisions for accepted predecessor IDs. Only the queue-order
part of admission is modeled. There is no money, proof acceptance, or network I/O.
"""
from bisect import bisect_right
from dataclasses import dataclass
from typing import Literal

Kind = Literal["deposit", "forced"]
Mode = Literal["normal", "forced", "terminal"]


class Rejected(ValueError):
    pass


@dataclass(frozen=True)
class Rules:
    maturity: int
    window: int
    terminal_delay: int
    slots: int
    entry_bytes: int

    def __post_init__(self):
        if min(self.maturity, self.window, self.terminal_delay, self.slots, self.entry_bytes) <= 0:
            raise ValueError("limits must be positive")


@dataclass(frozen=True)
class Candidate:
    publication_height: int
    visible_tail: int
    parent_revision: int
    epoch: int
    start: int  # consumed count; candidate covers entries [start, end)
    end: int
    ordinary: tuple[bytes, ...]


class Ordering:
    def __init__(self, rules: Rules):
        self.rules = rules
        self.height = self.cursor = self.revision = self.epoch = 0
        self.mode: Mode = "normal"
        self.heights: list[int] = []
        self.entries: list[tuple[Kind, bytes]] = []
        self.publications: list[Candidate] = []

    def at(self, height: int):
        if height < self.height:
            raise ValueError("L1 height cannot decrease")
        self.height = height

    def _bounded(self, data: bytes):
        if not isinstance(data, bytes) or not 0 < len(data) <= self.rules.entry_bytes:
            raise Rejected("entry size")

    def register(self, kind: Kind, data: bytes):
        if self.mode == "terminal" or self.terminal_eligible or kind not in ("deposit", "forced"):
            raise Rejected("registration closed or invalid")
        self._bounded(data)
        self.entries.append((kind, data))
        self.heights.append(self.height)

    @property
    def head_age(self) -> int | None:
        return self.height - self.heights[self.cursor] if self.cursor < len(self.entries) else None

    @property
    def forced_eligible(self) -> bool:
        age = self.head_age
        return age is not None and age >= self.rules.maturity + self.rules.window

    @property
    def terminal_eligible(self) -> bool:
        age = self.head_age
        return age is not None and age >= self.rules.maturity + self.rules.window + self.rules.terminal_delay

    def force(self):
        if self.mode != "normal" or self.terminal_eligible or not self.forced_eligible:
            raise Rejected("forced mode unavailable")
        self.mode = "forced"
        self.epoch += 1

    def freeze(self):
        if self.mode == "terminal" or not self.terminal_eligible:
            raise Rejected("terminal mode unavailable")
        self.mode = "terminal"
        self.epoch += 1

    def publish(self, queue_count: int, ordinary: tuple[bytes, ...] = ()) -> int:
        if self.mode == "terminal" or self.terminal_eligible:
            raise Rejected("terminal priority")
        ordinary = tuple(ordinary)
        tail = len(self.entries)
        total = queue_count + len(ordinary)
        if not 0 <= queue_count <= tail - self.cursor or not 1 <= total <= self.rules.slots:
            raise Rejected("invalid or empty prefix/batch")
        for data in ordinary:
            self._bounded(data)
        due_tail = bisect_right(self.heights, self.height - self.rules.maturity, lo=self.cursor, hi=tail)
        due = (tail if self.mode == "forced" else due_tail) - self.cursor
        if (due or self.mode == "forced") and (queue_count != min(self.rules.slots, due) or ordinary):
            raise Rejected("queue-only prefix required")
        self.publications.append(Candidate(self.height, tail, self.revision, self.epoch,
                                           self.cursor, self.cursor + queue_count, ordinary))
        return len(self.publications) - 1

    def apply_order(self, publication: int):
        """Update ordering bookkeeping only. A real finalizer must ALSO check the real proof."""
        if not 0 <= publication < len(self.publications):
            raise Rejected("unknown publication")
        p = self.publications[publication]
        if self.mode == "terminal" or self.terminal_eligible:
            raise Rejected("terminal priority")
        if (p.parent_revision, p.epoch, p.start) != (self.revision, self.epoch, self.cursor):
            raise Rejected("stale predecessor or mode")
        if self.height > p.publication_height + self.rules.window:
            raise Rejected("expired publication")
        # The publication-time rule implies this guard for all unexpired normal
        # candidates: if the oldest item is hard-due now, it was mature at P.
        if self.forced_eligible and (p.end == p.start or p.ordinary):
            raise Rejected("omitted hard-due head")
        self.cursor = p.end
        self.revision += 1
        return tuple(self.entries[p.start:p.end]), p.ordinary
