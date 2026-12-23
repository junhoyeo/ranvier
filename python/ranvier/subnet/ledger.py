"""The subnet's rules as one replayable state machine.

The job board appends events to a public, hash-chained log. A validator replays that log with its own proof checks and
its own copy of the public randomness. It reaches the same scores, or it stops at the event that breaks a rule.

Events, each with its number `n`, its time `t` in milliseconds and the hash of the one before it in `prev`:

    job     a batch that needs a proof
    draw    the miners that asked for work, fixed before the random round that shares the work out among them
    silent  a miner stopped answering, so its batch may go to somebody else as well
    proof   a finished proof

A miner without a new batch proves an old one again. That shows what it can do, and it is paid for it, but less.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from hashlib import sha256
import json
from typing import Callable, Iterable

BEACON_GENESIS, BEACON_PERIOD = 1692803367, 3  # drand quicknet
HEADER, ROW, MAX_ORDERS = 112, 117, 16
FILES = ("batch.bcs", "instance.bin", "parent.bcs")
START = "0" * 64


class Broken(ValueError):
    """An event that the rules do not allow."""


def require(condition, message):
    if not condition:
        raise Broken(message)


def digest(value) -> str:
    text = json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)
    return sha256(text.encode()).hexdigest()


def published(number: int) -> int:
    """When a random round becomes public."""
    return BEACON_GENESIS + (number - 1) * BEACON_PERIOD


def round_after(t: float) -> int:
    """The first random round that nobody can know yet at time `t`, with a second to spare."""
    return int((t + 1 - BEACON_GENESIS) // BEACON_PERIOD) + 2


def nonce(seed: bytes, job: str, hotkey: str) -> tuple[int, ...]:
    """The number a miner has to put into its proof, as the four words SP1 takes.

    It comes from the draw's random round, so nobody can start before the draw, not even together with the board. It
    cannot be changed in a finished proof, so somebody else's proof is worth nothing.
    """
    data = sha256(b"ranvier/proof/1" + seed + f"{job}/{hotkey}".encode()).digest()
    return tuple(int.from_bytes(data[at : at + 4], "big") >> 2 for at in (0, 4, 8, 12))


def nonce_value(words: Iterable[int]) -> int:
    """The same number as SP1 writes it into the finished proof: four words of 31 bits."""
    value = 0
    for word in words:
        value = (value << 31) + word
    return value


@dataclass(frozen=True)
class Rules:
    epoch: float = 360 * 12  # seconds
    grace: float = 120  # seconds on top of the proving time, for downloads and start-up
    speed: int = 1_000_000  # instructions a second that every miner has to reach
    early: float = 0.25  # extra pay for a proof that takes no time at all
    old_value: float = 0.5  # what proving an old batch again pays, compared with a new one
    old_batches: int = 64  # how many of them there are to choose from
    memory: int = 5  # epochs that count toward a miner's record
    reliable: float = 0.8  # share of its work a miner has to finish before it is given new batches
    copies: int = 2  # miners that prove the same new batch when there are enough of them
    tries: int = 10  # a batch that failed this often within an epoch may be broken, so it has to wait
    # Instructions without any order, and for one more. Measured: 294,983,789 with 1 order, 338,572,827 with 4 and
    # 451,895,689 with 10. The line is at most 3% off.
    base: int = 277_549_133
    each: int = 17_434_656

    def work(self, orders: int) -> int:
        return self.base + self.each * orders

    def allowed(self, work: int) -> float:
        return self.grace + work / self.speed


@dataclass
class Task:
    """One batch given to one miner."""

    job: Job
    hotkey: str
    new: bool  # False if the batch had a proof before
    nonce: tuple[int, ...]
    start: float
    deadline: float
    done: float | None = None
    cancelled: float | None = None  # taken away for a more urgent batch
    silent: bool = False

    @property
    def end(self) -> float:
        return next(at for at in (self.done, self.cancelled, self.deadline) if at is not None)

    def running(self, t: float) -> bool:
        return t < self.end

    def failed(self, t: float) -> bool:
        return self.done is None and self.cancelled is None and t >= self.deadline


@dataclass
class Job:
    id: str
    statement: bytes
    files: dict[str, str]
    work: int
    posted: float
    tasks: list[Task] = field(default_factory=list)  # the tries at its first proof
    proven: float | None = None
    proof: bytes | None = None

    def live(self, t: float) -> int:
        return sum(task.running(t) and not task.silent for task in self.tasks)

    def failures(self, since: float, t: float) -> int:
        return sum(task.failed(t) and task.deadline > since for task in self.tasks)

    def failed(self, hotkey: str, t: float) -> bool:
        return any(task.hotkey == hotkey and task.failed(t) for task in self.tasks)

    def trying(self, hotkey: str, t: float) -> bool:
        return any(task.hotkey == hotkey and task.running(t) for task in self.tasks)


@dataclass
class Plan:
    """What a draw is about, fixed before its random round."""

    first: list[Job]  # batches nobody is proving
    extra: list[Job]  # batches that get another miner if there are enough of them
    idle: list[str]
    repeating: list[str]  # on an old batch
    spare: list[str]  # on a new batch that somebody else is proving, or has proved
    speeds: dict[str, int]  # of those that are reliable enough for new batches


class Ledger:
    """`check(statement, nonce, proof)` verifies one proof. `beacon(round)` returns that round's 32 random bytes."""

    def __init__(self, rules: Rules, check: Callable, beacon: Callable[[int], bytes]):
        self.rules, self.check, self.beacon = rules, check, beacon
        self.trusted = False  # True while reading events whose proofs were checked before
        self.jobs: dict[str, Job] = {}
        self.open: list[Job] = []  # without a proof, oldest first
        self.proven: list[Job] = []  # with one, oldest first
        self.tasks: dict[str, list[Task]] = defaultdict(list)
        self.pending: tuple[int, Plan] | None = None
        self.n, self.t, self.head = 0, 0.0, START

    # -- the log -----------------------------------------------------------------------------------------------

    def event(self, t: float, name: str, /, **fields) -> dict:
        """The next event. It changes nothing until it is applied."""
        event = {"n": self.n, "t": round(1000 * max(t, self.t)), "prev": self.head, "type": name, **fields}
        if name == "draw":
            event["round"] = round_after(event["t"] / 1000)
        return event

    def apply(self, event: dict) -> dict:
        require(event["n"] == self.n and event["prev"] == self.head, "the log does not continue here")
        require(type(event["t"]) is int and event["t"] >= round(1000 * self.t), "time runs backwards")
        t = event["t"] / 1000
        rule = {"job": self._job, "draw": self._draw, "silent": self._silent, "proof": self._proof}.get(event["type"])
        require(rule, "unknown event")
        self.advance(t)
        rule(event, t)
        self.n, self.t, self.head = self.n + 1, t, digest(event)
        return event

    def advance(self, t: float) -> None:
        """Share out the work of a draw once its random round is public."""
        if self.pending and t >= published(self.pending[0]):
            number, plan = self.pending
            seed = self.beacon(number)
            # No later event may be dated before this, or the log would replay in a different order.
            self.pending, self.t = None, max(self.t, published(number))
            self._assign(published(number), seed, plan)

    # -- events ------------------------------------------------------------------------------------------------

    @staticmethod
    def job_id(statement: str, files: dict[str, str]) -> str:
        return digest(dict(statement=statement, files=files))

    def _job(self, event, t):
        statement = bytes.fromhex(event["statement"])
        orders = int.from_bytes(statement[6:8], "big")
        require(
            statement[:6] == b"RVNM\x01\x04" and 1 <= orders <= MAX_ORDERS and len(statement) == HEADER + ROW * orders,
            "not a batch statement",
        )
        require(sorted(event["files"]) == list(FILES), "a batch needs its three input files")
        name = self.job_id(event["statement"], event["files"])
        require(name not in self.jobs, "this batch is already here")
        self.jobs[name] = Job(name, statement, event["files"], self.rules.work(orders), t)
        self.open.append(self.jobs[name])

    def _draw(self, event, t):
        names = event["from"]
        require(not self.pending, "one draw at a time")
        require(event["round"] == round_after(t), "a draw uses the next random round")
        require(names and names == sorted(set(names)), "the miners in a draw are sorted and unique")
        self.pending = event["round"], self.plan(names, t)

    def _silent(self, event, t):
        task = self._given(event, t)
        require(task.new and not task.silent, "nothing to give to somebody else")
        task.silent = True

    def _proof(self, event, t):
        task, proof = self._given(event, t), bytes.fromhex(event["proof"])
        require(
            self.trusted or self.check(task.job.statement, nonce_value(task.nonce), proof),
            "the proof does not verify",
        )
        task.done = t
        if task.job.proven is None:
            task.job.proven, task.job.proof = t, proof
            self.open.remove(task.job)
            self.proven = [*self.proven, task.job][-self.rules.old_batches :]

    def _given(self, event, t) -> Task:
        task = self.current(event["hotkey"], t)
        require(task and task.job.id == event["job"], "this batch was not given to this miner, or it is too late")
        return task

    # -- who works on what -------------------------------------------------------------------------------------

    def current(self, hotkey: str, t: float) -> Task | None:
        tasks = self.tasks.get(hotkey)
        return tasks[-1] if tasks and tasks[-1].running(t) else None

    def recent(self, hotkey: str, since: float, t: float) -> list[Task]:
        """This miner's tasks that ended between `since` and `t` and say something about it, oldest first.

        Failing at a batch says nothing as long as nobody else could prove it either: it may be broken.
        """
        found = []
        for task in reversed(self.tasks.get(hotkey, ())):  # one starts only after the one before has ended
            if task.end <= since:
                break
            possible = task.job.proven is not None and task.job.proven <= t
            if task.end <= t and task.cancelled is None and possible:
                found.append(task)
        return found[::-1]

    def record(self, hotkey: str, t: float) -> tuple[float, int]:
        """Share of its recent work this miner finished, and its middle speed in instructions a second."""
        given = finished = 0
        speeds = []
        for task in self.recent(hotkey, t - self.rules.memory * self.rules.epoch, t):
            given += task.job.work
            if task.done is not None:
                finished += task.job.work
                speeds.append(int(task.job.work / max(task.done - task.start, 1)))
        speeds = sorted(speeds[-5:])
        return finished / given if given else 0.0, speeds[len(speeds) // 2] if speeds else 0

    def plan(self, names: list[str], t: float) -> Plan:
        # A batch that miners keep failing at may be broken, so it goes behind the others and then has to wait.
        failures = {job.id: job.failures(t - self.rules.epoch, t) for job in self.open}
        waiting = sorted(self.open, key=lambda job: failures[job.id])
        live = [(job, job.live(t)) for job in waiting if failures[job.id] < self.rules.tries]
        plan = Plan([job for job, n in live if n == 0], [], [], [], [], {})
        plan.extra = [job for copy in range(1, self.rules.copies) for job, n in live if max(n, 1) <= copy]
        for hotkey in names:
            task = self.current(hotkey, t)
            if task is None:
                plan.idle.append(hotkey)
            elif not task.new:
                plan.repeating.append(hotkey)
            elif self._can_wait(hotkey, t):
                plan.spare.append(hotkey)
            if live:
                share, speed = self.record(hotkey, t)
                if share >= self.rules.reliable:
                    plan.speeds[hotkey] = speed
        return plan

    def _can_wait(self, hotkey: str, t: float) -> bool:
        """False while this miner is the only one proving a new batch."""
        task = self.current(hotkey, t)
        return not (task and task.new) or task.silent or task.job.proven is not None or task.job.live(t) > 1

    def takers(self, plan: Plan, job: Job, t: float, *, extra=False, taken=frozenset()) -> list[str]:
        """Who can be given this batch. Idle miners come first, then those whose work can wait.

        Right after the start nobody has a record, and then anyone may try.
        """
        groups = (plan.idle, plan.repeating) if extra else (plan.idle, plan.repeating, plan.spare)
        for again in (False, True):  # one that failed at this batch gets it back only if nobody else can take it
            for group in groups:
                able = [
                    name
                    for name in group
                    if name not in taken
                    and self._can_wait(name, t)
                    and (name in plan.speeds or not plan.speeds)
                    and not job.trying(name, t)
                    and (again or not job.failed(name, t))
                ]
                if able:
                    return able
        return []

    def _assign(self, t, seed, plan):
        taken = set()

        def give(job, hotkey, new):
            taken.add(hotkey)
            before = self.current(hotkey, t)
            if before:
                before.cancelled = t
            words = nonce(seed, job.id, hotkey)
            task = Task(job, hotkey, new, words, t, t + self.rules.allowed(job.work))
            self.tasks[hotkey].append(task)
            if new:
                job.tasks.append(task)

        for extra, jobs in ((False, plan.first), (True, plan.extra)):
            for job in jobs:
                able = self.takers(plan, job, t, extra=extra, taken=taken) if job.proven is None else []
                if able:  # faster miners are drawn more often
                    weights = [max(1, plan.speeds.get(name, 1)) for name in able]
                    ticket = int.from_bytes(sha256(seed + f"{job.id}/{extra}".encode()).digest(), "big") % sum(weights)
                    for name, weight in zip(able, weights):
                        ticket -= weight
                        if ticket < 0:
                            give(job, name, True)
                            break
        if self.proven:
            old = self.proven[int.from_bytes(seed, "big") % len(self.proven)]
            for hotkey in plan.idle:
                if hotkey not in taken:
                    give(old, hotkey, False)

    # -- pay ---------------------------------------------------------------------------------------------------

    def scores(self, end: float) -> dict[str, float]:
        """Each miner's share of the reward for the epoch that ends at `end`. What is missing to 1 is burned.

        Only finished proofs count, so nobody can lower another miner's pay by taking work and failing at it.
        """
        shares, total = {}, 0.0
        for hotkey in list(self.tasks):
            for task in self.recent(hotkey, end - self.rules.epoch, end):
                if task.done is not None:
                    left = (task.deadline - task.done) / (task.deadline - task.start)
                    worth = task.job.work * (1 + self.rules.early * left)
                    total += worth
                    shares[hotkey] = shares.get(hotkey, 0.0) + worth * (1 if task.new else self.rules.old_value)
        return {hotkey: share / total * self.record(hotkey, end)[0] ** 2 for hotkey, share in shares.items()}
