"""The proof subnet: its rules, its job board, and that a validator catches a board that breaks them."""

from __future__ import annotations

from dataclasses import replace
import json
from pathlib import Path
import re
import sys
import threading
import time

import pytest

from ranvier.subnet.ledger import FILES, Broken, Ledger, Rules, nonce, nonce_value, published
from ranvier.subnet.simulate import A40, START, Miner, new_board, proof, run, statement

ROOT = Path(__file__).resolve().parents[2]
INPUTS = {name: name.encode() for name in FILES}
RULES = Rules()


class World:
    """A board with a clock that the test moves. Every miner asks for work whenever time passes."""

    def __init__(self, *miners: str, rules: Rules = RULES, known: bool = True):
        self.board, self.now, self.miners = new_board(rules), START, list(miners)
        if known:  # give everybody a record first
            self.post("warm-up")
            for _ in range(2 * len(miners)):
                self.wait(10)
                for name in miners:
                    self.finish(name)

    @property
    def ledger(self) -> Ledger:
        return self.board.ledger

    def post(self, tag: str) -> str:
        return self.board.post(statement(tag), INPUTS, self.now)

    def wait(self, seconds: float) -> None:
        for _ in range(round(seconds)):
            self.now += 1
            for name in self.miners:
                self.board.poll(name, self.now)
            self.board.tick(self.now)

    def task(self, name: str):
        return self.ledger.current(name, self.now)

    def finish(self, name: str):
        task = self.task(name)
        if task:
            self.board.submit(task.job.id, name, proof(task.job.statement, nonce_value(task.nonce)), self.now)
        return task

    def provers(self, job: str) -> set[str]:
        return {task.hotkey for task in self.ledger.jobs[job].tasks if task.running(self.now)}


# -- who works on what -------------------------------------------------------------------------------------------


def test_several_batches_are_proved_at_the_same_time_by_different_miners():
    world = World("a", "b", "c", "d")
    jobs = [world.post(f"batch {i}") for i in range(4)]
    world.wait(8)
    provers = [world.provers(job) for job in jobs]
    assert all(len(names) == 1 for names in provers) and len(set.union(*provers)) == 4
    for name in world.miners:
        assert world.finish(name).new
    assert not world.ledger.open


def test_spare_miners_prove_the_same_batch_so_one_failure_costs_no_time():
    world = World("a", "b", "c")
    job = world.post("batch")
    world.wait(8)
    assert len(world.provers(job)) == 2


def test_a_new_batch_does_not_wait_for_miners_on_old_ones():
    world = World("a")
    world.wait(8)
    assert not world.task("a").new
    job = world.post("batch")
    world.wait(8)
    assert world.provers(job) == {"a"}


def test_a_batch_that_only_one_miner_is_proving_is_not_interrupted():
    world = World("a")
    first = world.post("first")
    world.wait(8)
    second = world.post("second")
    world.wait(30)
    assert world.provers(first) == {"a"} and not world.provers(second)
    world.finish("a")
    world.wait(8)
    assert world.provers(second) == {"a"}


def test_a_miner_that_goes_silent_is_replaced_long_before_its_deadline():
    world = World("a", "b", rules=replace(RULES, copies=1))
    job = world.post("batch")
    world.wait(8)
    [gone] = world.provers(job)
    world.miners.remove(gone)
    world.wait(60)
    [other] = world.miners
    assert world.task(other).job.id == job
    assert world.task(gone).deadline - world.now > 400
    # The first one may still finish. It was working all the time and only could not be reached.
    world.finish(gone)
    assert world.ledger.jobs[job].proven


def test_a_miner_without_a_record_shows_what_it_can_do_on_old_batches_first():
    world = World("a", "b")
    world.miners.append("new")
    for i in range(3):
        world.post(f"batch {i}")
    world.wait(8)
    assert not world.task("new").new
    world.finish("new")
    world.wait(8)
    assert world.task("new").new


def test_a_batch_that_nobody_proves_harms_no_record_and_rests_for_an_epoch():
    world = World("a", "b", rules=replace(RULES, tries=4))
    before = {name: world.ledger.record(name, world.now)[0] for name in world.miners}
    job = world.ledger.jobs[world.post("broken")]

    def fail_for(seconds):
        """Everybody proves the old batches and fails at this one."""
        until, tried = world.now + seconds, set()
        while world.now < until:
            world.wait(60)
            tried |= world.provers(job.id)
            for name in world.miners:
                if world.task(name) and not world.task(name).new:
                    world.finish(name)
        return tried

    fail_for(3600)
    assert len(job.tasks) in (4, 5) and not fail_for(300)
    assert {name: world.ledger.record(name, world.now)[0] for name in world.miners} == before
    # It may have been the miners' fault, and the batches after it cannot settle without it.
    assert fail_for(RULES.epoch)


def test_taking_a_spare_miner_away_does_not_count_as_a_failure():
    world = World("a", "b")
    job = world.ledger.jobs[world.post("first")]
    world.wait(8)
    assert len(world.provers(job.id)) == 2
    world.post("second")
    world.wait(8)
    assert len(world.provers(job.id)) == 1 and not job.failures(START, world.now)


# -- what counts as a proof --------------------------------------------------------------------------------------


def test_only_the_miners_own_proof_for_its_own_task_counts():
    world = World("a", "b")
    job = world.post("batch")
    world.wait(8)
    a, b = world.task("a"), world.task("b")
    assert a.job is b.job and a.nonce != b.nonce
    copied = proof(a.job.statement, nonce_value(a.nonce))
    with pytest.raises(Broken, match="does not verify"):
        world.board.submit(job, "b", copied, world.now)
    with pytest.raises(Broken, match="not given"):
        world.board.submit(job, "somebody", copied, world.now)
    world.finish("a")
    with pytest.raises(Broken, match="not given"):  # already done
        world.board.submit(job, "a", copied, world.now)


def test_a_late_proof_is_worth_nothing():
    world = World("a")
    job = world.post("batch")
    world.wait(8)
    task = world.task("a")
    with pytest.raises(Broken, match="too late"):
        world.board.submit(job, "a", proof(task.job.statement, nonce_value(task.nonce)), task.deadline + 1)


def test_wrong_proofs_cannot_keep_the_board_busy():
    world = World("a")
    job = world.post("batch")
    world.wait(8)
    for _ in range(3):
        with pytest.raises(Broken, match="does not verify"):
            world.board.submit(job, "a", b"wrong", world.now)
    with pytest.raises(Broken, match="too many"):
        world.finish("a")


def test_the_nonce_is_the_number_sp1_writes_into_the_proof():
    words = nonce(bytes(32), "job", "miner")
    assert all(0 <= word < 1 << 30 for word in words)
    assert nonce_value((1, 2, 3, 4)) == (((1 << 31) + 2 << 31) + 3 << 31) + 4
    assert nonce(bytes(32), "job", "other") != words != nonce(b"\1" * 32, "job", "miner")


# -- pay ---------------------------------------------------------------------------------------------------------


def pay(*miners, **options):
    return run(miners, epochs=20, step=20, **options)


def test_pay_follows_the_hardware():
    shares = pay(Miner("a"), Miner("b", 2 * A40), Miner("c", 4 * A40), every=300)["pay"]
    paid = sum(shares.values())
    assert shares["a"] / paid == pytest.approx(1 / 7, abs=0.04)
    assert shares["b"] / paid == pytest.approx(2 / 7, abs=0.05)
    assert shares["c"] / paid == pytest.approx(4 / 7, abs=0.06)


def test_cheating_does_not_pay():
    # A new batch every half hour, so there is time for old ones as well.
    honest = pay(Miner("a"), Miner("b", 2 * A40), every=1800)["pay"]["b"]
    assert pay(Miner("a"), Miner("b", 2 * A40), Miner("thief", copies=True), every=1800)["pay"]["thief"] == 0
    for cheat in ({"drops": 0.5}, {"picky": True}):
        assert pay(Miner("a"), Miner("b", 2 * A40, **cheat), every=1800)["pay"]["b"] < honest / 3


def test_hotkeys_that_take_work_and_never_finish_it_change_nobody_elses_pay():
    honest = [Miner("a"), Miner("b", 2 * A40)]
    alone = pay(*honest, every=1800)["pay"]
    crowded = pay(*honest, *(Miner(f"idle{i}", drops=1.0) for i in range(10)), every=1800)["pay"]
    assert {name: crowded[name] for name in alone} == pytest.approx(alone, abs=0.03)


def test_without_new_batches_half_of_the_reward_is_burned():
    assert pay(Miner("a"), Miner("b"))["burned"] == pytest.approx(0.5, abs=0.02)


# -- validators --------------------------------------------------------------------------------------------------


def replayed(events, rules=RULES) -> Ledger:
    ledger = new_board(rules).ledger
    for event in events:
        ledger.apply(json.loads(json.dumps(event)))
    return ledger


def busy_world() -> World:
    world = World("a", "b", "c")
    for i in range(6):
        world.post(f"batch {i}")
        world.wait(40)
        for name in world.miners[: 1 + i % 3]:
            world.finish(name)
    return world


def test_a_validator_that_replays_the_log_gets_the_same_scores():
    world = busy_world()
    ledger = replayed(world.board.events)
    assert ledger.head == world.ledger.head
    end = world.now + 1
    assert ledger.scores(end) == world.ledger.scores(end) and len(ledger.scores(end)) == 3


def forged(events, index, **changes):
    """The log with one event changed, and every later hash adjusted, as a lying board would do it."""
    ledger, result = new_board(RULES).ledger, []
    for n, event in enumerate(events):
        event = dict(event, prev=ledger.head, **(changes if n == index else {}))
        result.append(ledger.apply(event))
    return result


def find(events, kind, last=False):
    return [n for n, event in enumerate(events) if event["type"] == kind][-1 if last else 0]


@pytest.mark.parametrize(
    "kind, changes, reason",
    [
        ("proof", {"proof": "00" * 32}, "does not verify"),
        ("proof", {"hotkey": "somebody"}, "not given"),
        ("draw", {"round": 5}, "next random round"),
        ("draw", {"from": ["b", "a"]}, "sorted and unique"),
        ("draw", {"from": []}, "sorted and unique"),
        ("job", {"statement": "00"}, "not a batch"),
        ("proof", {"t": 0}, "backwards"),
        ("proof", {"type": "silent", "hotkey": "somebody"}, "not given"),
        ("proof", {"type": "gift"}, "unknown event"),
    ],
)
def test_a_validator_stops_at_the_event_that_breaks_a_rule(kind, changes, reason):
    events = busy_world().board.events
    with pytest.raises(Broken, match=reason):
        forged(events, find(events, kind), **changes)


def test_a_slow_beacon_does_not_hold_up_the_board():
    world = World("a")
    world.post("batch")
    world.board.tick(world.now)
    due, beacon = published(world.ledger.pending[0]), world.ledger.beacon

    def slow(number):
        # Another request can take the lock while the random number is still on its way.
        thread = threading.Thread(target=lambda: world.board.lock.acquire(timeout=5) and free.set())
        thread.start()
        thread.join()
        world.ledger.beacon = beacon
        raise RuntimeError("no answer")

    free, world.ledger.beacon = threading.Event(), slow
    with pytest.raises(RuntimeError, match="no answer"):
        world.board.poll("a", due)
    assert free.is_set() and world.ledger.pending


def test_a_draw_matches_the_time_it_is_logged_with():
    # The board reads its clock and waits for the lock. Meanwhile a request that came in later is logged.
    world = World("a", known=False)
    world.wait(1)
    world.board.post(statement("batch"), INPUTS, world.now + 4)
    world.board.tick(world.now)
    assert world.board.events[-1]["type"] == "draw"


def test_events_cannot_be_dropped_or_reordered():
    events = busy_world().board.events
    n = find(events, "proof")
    for broken in (events[:n] + events[n + 1 :], events[: n - 1] + [events[n], events[n - 1]] + events[n + 1 :]):
        with pytest.raises(Broken, match="does not continue"):
            replayed(broken)


def test_the_board_continues_from_its_log_after_a_restart(tmp_path):
    from ranvier.subnet.board import Board

    first = Board(new_board(RULES).ledger, tmp_path)
    first.post(statement("batch"), INPUTS, START)
    first.poll("a", START)
    first.tick(START)
    first.poll("a", START + 8)
    second = Board(new_board(RULES).ledger, tmp_path)
    assert second.ledger.head == first.ledger.head
    # The board does not remember who has asked for work, so nobody counts as silent right after a restart.
    second.tick(START + 100)
    assert second.poll("a", START + 100).job.statement == statement("batch")
    assert second.ledger.open[0].live(START + 100) == 1


# -- the real thing ----------------------------------------------------------------------------------------------


def test_real_sp1_proofs_are_checked_like_the_contract_checks_them():
    pytest.importorskip("py_ecc")
    from ranvier.subnet import groth16

    vectors = ROOT / "contracts/tao-proof/test/vectors/autopilot"
    program = "0x00d4ec2fc1f2f6ced747e63944892dbc782cd62a8dea6e9e0f3c4062c27cf31d"
    values = (vectors / "public-values.bin").read_bytes()
    real = (vectors / "solidity-proof.bin").read_bytes()
    assert groth16.verify(program, values, real) and groth16.nonce(real) == 0

    def flipped(data, at):
        return data[:at] + bytes([data[at] ^ 1]) + data[at + 1 :]

    assert not groth16.verify(program, flipped(values, 151), real)
    assert not groth16.verify(program[:-1] + "e", values, real)
    for at in (0, 35, 67, 99, 100, 355):  # selector, exit code, key root, nonce, first and last point
        assert not groth16.verify(program, values, flipped(real, at))
    assert not groth16.verify(program, values, real[:-1])


def test_the_key_is_the_one_in_the_pinned_contract():
    pytest.importorskip("py_ecc")
    from ranvier.subnet import groth16, proofs

    source = ROOT / "contracts/tao-proof/upstream/src/v6.1.0"
    solidity = (source / "Groth16Verifier.sol").read_text()
    constant = {k: int(v) for k, v in re.findall(r"uint256 constant (\w+) = (\d+);", solidity)}
    assert groth16.ALPHA == (constant["ALPHA_X"], constant["ALPHA_Y"])
    assert groth16.CONSTANT == (constant["CONSTANT_X"], constant["CONSTANT_Y"])
    for name in ("BETA", "GAMMA", "DELTA"):
        expected = tuple(tuple(constant[f"{name}_NEG_{axis}_{i}"] for i in (0, 1)) for axis in "XY")
        assert getattr(groth16, f"{name}_NEG") == expected
    assert groth16.PUBLIC == tuple((constant[f"PUB_{i}_X"], constant[f"PUB_{i}_Y"]) for i in range(5))
    selector, root = re.findall(r"return (0x[0-9a-f]{64});", (source / "SP1VerifierGroth16.sol").read_text())
    assert groth16.SELECTOR.hex() == selector[2:10] and groth16.VK_ROOT == int(root, 16)
    worker = (ROOT / "tools/autopilot/native_worker.py").read_text()
    assert f'KEY = "{proofs.PROGRAM}"' in worker and f'GUEST_HASH = "{proofs.GUEST}"' in worker


def test_over_http_with_signed_requests(tmp_path):
    pytest.importorskip("bittensor")
    pytest.importorskip("py_ecc")
    from bittensor.sp_core import Keypair

    from ranvier.subnet.board import Board, Server
    from ranvier.subnet.client import Client, Refused
    from ranvier.subnet.miner import Miner as RealMiner
    from ranvier.subnet.proofs import Checker, pretend, pretended
    from ranvier.subnet.validator import Validator

    keys = {name: Keypair.create_from_uri(f"//{name}") for name in ("board", "app", "one", "two", "stranger")}
    randomness = new_board(RULES).ledger.beacon
    board = Board(Ledger(RULES, Checker(pretended), randomness), tmp_path / "board")
    members = {keys[name].ss58_address: uid for uid, name in enumerate(("one", "two"))}
    server = Server(board, keys["board"], lambda: members, [keys["app"].ss58_address]).start()

    def client(name=None):
        return Client(server.url, keys["board"].ss58_address, keys[name] if name else None)

    def prove(folder, task, stop):
        for name in FILES:
            assert (folder / name).read_bytes() == INPUTS[name]
        return pretend(statement("batch"), nonce_value(task["nonce"]))

    stopping = threading.Event()
    miners = [RealMiner(client(name), prove, tmp_path / name) for name in ("one", "two")]
    try:
        for name, wrong in (("one", "403"), (None, "401")):  # a miner may not post batches, nor may anybody unsigned
            with pytest.raises(Refused, match=wrong):
                client(name).post(statement("batch"), INPUTS)
        with pytest.raises(Refused, match="403"):
            client("stranger").json("POST", "/v1/work")
        job = client("app").post(statement("batch"), INPUTS)
        assert client("app").post(statement("batch"), INPUTS) == job and client().proof(job) is None
        for miner in miners:
            threading.Thread(target=miner.run, args=(stopping,), daemon=True).start()
        until = time.time() + 60
        while client().proof(job) is None:
            assert time.time() < until, "no proof"
            time.sleep(0.2)

        judge = Validator(client(), RULES, Checker(pretended), randomness)
        judge.follow(time.time())
        assert judge.broken is None and judge.ledger.head == board.ledger.head
        # A board that rewrites what this validator has already seen, or lies about the time, is caught.
        judge.followed += 10_000
        client("app").post(statement("another"), INPUTS)
        judge.follow(time.time())
        assert "did not happen when it says" in judge.broken
    finally:
        stopping.set()
        server.stop()


def test_the_prover_program_stays_running_and_is_stopped_when_the_batch_is_taken_away(tmp_path):
    pytest.importorskip("bittensor")
    from ranvier.subnet.miner import Prover

    script = tmp_path / "prover.py"
    script.write_text(
        "import json, os, sys, time\n"
        "for line in sys.stdin:\n"
        "    batch = json.loads(line)\n"
        "    print('a log line', flush=True)\n"
        "    if batch['nonce'] == [0]: time.sleep(60)\n"
        "    answer = dict(error='bad batch') if batch['nonce'] == [9] else dict(proof='%08x' % os.getpid())\n"
        "    print(json.dumps(answer), flush=True)\n"
    )
    prover, stop = Prover([sys.executable, str(script)]), threading.Event()
    first = prover(tmp_path, dict(nonce=[1]), stop)
    assert prover(tmp_path, dict(nonce=[2]), stop) == first
    with pytest.raises(RuntimeError, match="bad batch"):
        prover(tmp_path, dict(nonce=[9]), stop)
    threading.Timer(1, stop.set).start()
    with pytest.raises(RuntimeError, match="stopped"):
        prover(tmp_path, dict(nonce=[0]), stop)
    assert prover(tmp_path, dict(nonce=[3]), threading.Event()) != first
    prover.process.kill()


def test_the_published_round_times_are_those_of_the_beacon():
    # From https://api.drand.sh/52db9ba7.../info: round 1 at 1692803367, then one every three seconds.
    assert published(1) == 1692803367 and published(35078957) == 1692803367 + 3 * 35078956
