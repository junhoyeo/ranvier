"""Run the real rules and the real board against simulated miners. No chain, no GPUs, no network.

python -m ranvier.subnet.simulate
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, replace
from hashlib import sha256
import random
import statistics

from .board import SILENT, Board
from .ledger import BEACON_GENESIS, FILES, Broken, Ledger, Rules, nonce_value

A40 = 1_000_000  # instructions a second. Only the ratios between miners matter for the pay
START = float(BEACON_GENESIS + 10**8)


@dataclass
class Miner:
    name: str
    speed: float = A40
    drops: float = 0.0  # share of its batches it silently gives up on
    dies: float = 0.0  # share of its batches during which it crashes, for ten minutes
    copies: bool = False  # has no GPU and hands in other miners' proofs
    picky: bool = False  # only works on new batches
    task: object = None
    ready: float = 0.0
    away: float = 0.0


def statement(tag: str, orders: int = 10) -> bytes:
    """Looks like the statement of a batch, but describes nothing."""
    seed = sha256(tag.encode()).digest()
    return (b"RVNM\x01\x04" + orders.to_bytes(2, "big") + seed * 60)[: 112 + 117 * orders]


def proof(values: bytes, number: int) -> bytes:
    return sha256(values + str(number).encode()).digest()


def new_board(rules: Rules, seed: int = 1, silent: float = SILENT) -> Board:
    return Board(
        Ledger(
            rules,
            check=lambda values, number, given: given == proof(values, number),
            beacon=lambda number: sha256(f"{seed}/{number}".encode()).digest(),
        ),
        silent=silent,
    )


def run(miners, *, epochs=40, every=0.0, waiting=0, rules=Rules(), silent=SILENT, seed=1, step=10.0):
    """Simulate some epochs. A batch arrives `every` so many seconds, or there are always `waiting` of them.

    Pay and timings leave out the first six epochs, while the miners are still building their records.
    """
    rnd, board = random.Random(seed), new_board(rules, seed, silent)
    ledger, files = board.ledger, {name: name.encode() for name in FILES}
    now, posted, pay = START, [], {miner.name: 0.0 for miner in miners}
    warm = START + 6 * rules.epoch
    due = {"batch": START, "pay": START + rules.epoch}

    def post():
        posted.append(board.post(statement(f"batch {len(posted)}"), files, now))

    post()  # there has to be one that miners can prove again
    while now < START + epochs * rules.epoch:
        now += step
        while (every and now >= due["batch"]) or (now >= warm and len(ledger.open) < waiting):
            due["batch"] += every
            post()
        for miner in miners:
            if now < miner.away:
                continue
            task = board.poll(miner.name, now)
            if task is not miner.task:
                miner.task = task
                if task:
                    lost = rnd.random() < miner.drops or (miner.picky and not task.new)
                    seconds = task.job.work / miner.speed * rnd.uniform(0.95, 1.1)
                    miner.ready = float("inf") if lost else task.start + seconds
                    if rnd.random() < miner.dies:
                        miner.away = now + 600
                        continue
            if task and miner.copies:
                others = [
                    t for tasks in ledger.tasks.values() for t in tasks[-1:] if t.job is task.job and t is not task
                ]
                made_for = others[0] if others else task
                handed_in = proof(task.job.statement, nonce_value(made_for.nonce)) if others else b""
            elif task and now >= miner.ready:
                handed_in = proof(task.job.statement, nonce_value(task.nonce))
            else:
                continue
            try:
                board.submit(task.job.id, miner.name, handed_in, now)
            except Broken:
                pass
        board.tick(now)
        if now >= due["pay"]:
            if now >= warm:
                for name, share in ledger.scores(due["pay"]).items():
                    pay[name] += share
            due["pay"] += rules.epoch
    jobs = [ledger.jobs[job] for job in posted if ledger.jobs[job].posted >= warm]
    counted = round((due["pay"] - warm) / rules.epoch)
    return dict(
        pay={name: value / counted for name, value in pay.items()},  # shares of the whole reward
        burned=1 - sum(pay.values()) / counted,
        waits=[job.proven - job.posted for job in jobs if job.proven],
        rate=sum(job.proven is not None for job in jobs) / ((now - warm) / 3600),
        ledger=ledger,
    )


def percent(result) -> str:
    """Shares of the whole reward. The hotkeys C0, C1 and so on belong to the same miner."""
    shares = Counter()
    for name, share in result["pay"].items():
        shares[name[0]] += share
    shares["burned"] = result["burned"]
    return "".join(f"{name:>9s} {100 * share:2.0f}%" for name, share in shares.items())


def main():
    a, b, c = (
        (lambda **k: Miner("A", **k)),
        (lambda **k: Miner("B", 2 * A40, **k)),
        (lambda **k: Miner("C", 4 * A40, **k)),
    )
    print("Reward of three miners with 14%, 29% and 57% of the hardware, and a new batch every 5 minutes")
    for label, miners in (
        ("all honest", [a(), b(), c()]),
        ("C runs four hotkeys on its GPU", [a(), b(), *(Miner(f"C{i}", A40) for i in range(4))]),
        ("T has no GPU and copies proofs", [a(), b(), c(), Miner("T", copies=True)]),
        ("T has 20 hotkeys that never finish", [a(), b(), c(), *(Miner(f"T{i}", drops=1.0) for i in range(20))]),
        ("B gives up on half of its batches", [a(), b(drops=0.5), c()]),
        ("C only works on new batches", [a(), b(), c(picky=True)]),
    ):
        print(f"  {label:36s}{percent(run(miners, every=300))}")
    print(f"  {'all honest, but no new batches':36s}{percent(run([a(), b(), c()]))}")

    print("\nBatches proved in an hour with 16 always waiting, every GPU at the same speed")
    for n in (1, 2, 4, 8, 16):
        result = run([Miner(f"m{i:02d}", 2 * A40) for i in range(n)], epochs=12, waiting=16)
        print(f"  {n:2d} miners  {result['rate']:6.1f}")

    print("\nSeconds from a new batch to its first proof. 6 miners, a batch every 5 minutes, 10% of the proofs crash")
    one, never = replace(Rules(), copies=1), float("inf")
    for label, rules, silent in (
        ("one miner, replaced at its deadline", one, never),
        ("one miner, replaced after 45 s of silence", one, SILENT),
        ("two miners, replaced after 45 s of silence", Rules(), SILENT),
    ):
        miners = [Miner(f"m{i}", 2 * A40, dies=0.1) for i in range(6)]
        waits = sorted(run(miners, epochs=100, every=300, rules=rules, silent=silent)["waits"])
        middle, most = statistics.median(waits), waits[int(0.95 * len(waits))]
        print(f"  {label:44s}half within {middle:4.0f}   95% within {most:4.0f}   slowest {waits[-1]:4.0f}")


if __name__ == "__main__":
    main()
