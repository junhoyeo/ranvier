#!/usr/bin/env python3
"""Exercise the real native processes against vault_smoke's A/B payment export."""
import argparse
import concurrent.futures
import contextlib
import hashlib
import json
import selectors
import socket
import sqlite3
import subprocess
import tempfile
from pathlib import Path


def run(*cmd, check=True):
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=150)
    if check and p.returncode:
        raise RuntimeError(f"{cmd[1:3]} failed ({p.returncode}): {p.stderr[-1500:]}")
    return p


@contextlib.contextmanager
def service(binary, role, config, key, db=None, *, timings=False):
    cmd = [binary, "serve", role, config, key] + ([db] if db else [])
    if timings:
        cmd.append("--timings")
    with subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) as p:
        try:
            with selectors.DefaultSelector() as selector:
                selector.register(p.stdout, selectors.EVENT_READ)
                if not selector.select(20) or not p.stdout.readline().startswith("listening "):
                    raise RuntimeError(f"{role} did not bind: {p.stderr.read() if p.poll() is not None else ''}")
            yield p
        finally:
            if p.poll() is not None and p.returncode:
                raise RuntimeError(f"{role} exited {p.returncode}: {p.stderr.read()[-1500:]}")
            p.terminate()
            try:
                p.wait(timeout=10)
            except subprocess.TimeoutExpired:
                p.kill()
                p.wait()


def read(p):
    return json.loads(p.read_text())


def timing_record(proc, kind):
    with selectors.DefaultSelector() as selector:
        selector.register(proc.stderr, selectors.EVENT_READ)
        if not selector.select(5):
            raise ValueError("native coordinator did not emit --timings record")
    record = json.loads(proc.stderr.readline())
    if record.pop("kind") != kind:
        raise ValueError("wrong coordinator timing record")
    return record


def distinct_ports(count):
    with contextlib.ExitStack() as stack:
        sockets = [stack.enter_context(socket.socket()) for _ in range(count)]
        for s in sockets:
            s.bind(("127.0.0.1", 0))
        return [s.getsockname()[1] for s in sockets]


def exercise(binary, fixtures, tmp):
    roles = ["coordinator", "miner", "validator"]
    keys = {r: tmp / f"{r}.key" for r in [*roles, "client"]}
    public = {r: run(binary, "keygen", key).stdout.strip() for r, key in keys.items()}
    cfg = {"anchor": read(fixtures / "anchor.json"), "workers": 2, "client_key": public["client"]}
    for r, port in zip(roles, distinct_ports(len(roles)), strict=True):
        cfg[r] = {"address": f"127.0.0.1:{port}", "public_key": public[r]}
    config = tmp / "network.json"
    config.write_text(json.dumps(cfg))
    db = tmp / "ledger.sqlite3"
    genesis = fixtures / "genesis-head.json"
    parent_a = fixtures / "a-head.json"
    admin = binary.with_name("ranvier-native-ledger")
    init = (admin, "init", db, fixtures / "anchor.json", fixtures / "parent.bcs")
    assert json.loads(run(*init).stdout) == read(genesis)
    assert run(*init, check=False).returncode

    def submit(label, parent, batch, **kwargs):
        return run(binary, "submit", config, keys["client"], label, parent, fixtures / f"{batch}.bcs", **kwargs)

    def validate(p, label, parent, batch):
        r = json.loads(p.stdout)
        assert r["key"] == label and r["parent"] == read(parent)
        assert r["head"] == read(fixtures / f"{batch}-head.json")
        expected = (fixtures / f"{batch}.out.bcs").read_bytes()
        assert bytes(r["outputs_bcs"]) == expected
        assert r["outputs_digest"] == hashlib.sha3_256(expected).hexdigest()
        assert r["batch_digest"] == hashlib.sha3_256((fixtures / f"{batch}.bcs").read_bytes()).hexdigest()
        return r

    with service(binary, "coordinator", config, keys["coordinator"], db, timings=True) as coordinator, service(binary, "miner", config, keys["miner"]):
        # The coordinator has a full VM and parent, but cannot commit until the independent validator is available.
        assert submit("payment-a", genesis, "a", check=False).returncode
        discarded_prepare = timing_record(coordinator, "native_uncommitted_prepare")
        assert json.loads(run(admin, "head", db, fixtures / "anchor.json").stdout) == read(genesis)
        with sqlite3.connect(f"{db.as_uri()}?mode=ro", uri=True) as readonly:
            assert readonly.execute("SELECT count(*) FROM windows").fetchone() == (0,)
        with service(binary, "validator", config, keys["validator"]):
            receipt_a = validate(submit("payment-a", genesis, "a"), "payment-a", genesis, "a")
    # A second database at the same real post-A state lets us race two distinct
    # valid continuations separately from the uninterrupted A/B comparison.
    race_db = tmp / "race.sqlite3"
    with sqlite3.connect(db) as src, sqlite3.connect(race_db) as dst:
        src.backup(dst)
    # A copy missing state data must be unavailable, never treated as a new or partial parent.
    damaged = tmp / "incomplete.sqlite3"
    with sqlite3.connect(db) as src, sqlite3.connect(damaged) as dest:
        src.backup(dest)
        assert dest.execute("DELETE FROM state WHERE k IN (SELECT k FROM state LIMIT 1)").rowcount == 1
    with service(binary, "coordinator", config, keys["coordinator"], damaged):
        incomplete = submit("missing-parent", parent_a, "b", check=False)
        assert incomplete.returncode and "stored state root mismatch" in incomplete.stderr, incomplete.stderr
    missing = run(binary, "serve", "coordinator", config, keys["coordinator"], tmp / "missing.db", check=False)
    assert missing.returncode and not (tmp / "missing.db").exists()
    with contextlib.ExitStack() as stack:
        stack.enter_context(service(binary, "coordinator", config, keys["coordinator"], db))
        # A historical receipt must not require a live worker or current-head execution.
        assert json.loads(submit("payment-a", genesis, "a").stdout) == receipt_a
        stack.enter_context(service(binary, "miner", config, keys["miner"]))
        stack.enter_context(service(binary, "validator", config, keys["validator"]))
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            labels = ["payment-b1", "payment-b2"]
            pending = [pool.submit(submit, label, parent_a, "b", check=False) for label in labels]
            results = [(label, f.result()) for label, f in zip(labels, pending, strict=True)]
        winners = [(label, p) for label, p in results if not p.returncode]
        assert len(winners) == 1, [(label, p.stderr[:300]) for label, p in results]
        label, result = winners[0]
        receipt_b = validate(result, label, parent_a, "b")
        other = next(k for k in labels if k != label)
        assert submit(other, parent_a, "b", check=False).returncode
        assert submit("payment-a", parent_a, "b", check=False).returncode
        assert json.loads(submit(label, parent_a, "b").stdout) == receipt_b
        assert json.loads(submit("payment-a", genesis, "a").stdout) == receipt_a
    # Reopen the stopped coordinator's ledger and compare all persisted state
    # bytes with vault_smoke's independent sequential A/B execution.
    snapshot = tmp / "after-b.bcs"
    exported = run(admin, "snapshot", db, fixtures / "anchor.json", snapshot)
    assert json.loads(exported.stdout) == receipt_b["head"], "persisted B head mismatch"
    final_bytes = snapshot.read_bytes()
    assert final_bytes == (fixtures / "final.bcs").read_bytes(), "persisted A/B snapshot mismatch"
    # Each coordinator instance has independent local workers and the same pinned
    # role keys. Only the two coordinator processes open the shared test DB.
    secondary_cfg = dict(cfg)
    with contextlib.ExitStack() as stack:
        for role in roles:
            stack.enter_context(service(binary, role, config, keys[role], race_db if role == "coordinator" else None))
        for role, port in zip(roles, distinct_ports(3), strict=True):
            secondary_cfg[role] = dict(cfg[role], address=f"127.0.0.1:{port}")
        secondary = tmp / "second-instance.json"
        secondary.write_text(json.dumps(secondary_cfg))
        for role in roles:
            stack.enter_context(service(binary, role, secondary, keys[role], race_db if role == "coordinator" else None))
        contenders = [(config, "b"), (secondary, "b-alt")]
        def compete(entry):
            conf, name = entry
            return run(binary, "submit", conf, keys["client"], f"race-{name}", parent_a, fixtures / f"{name}.bcs", check=False)
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(compete, contenders))
        won = [i for i, p in enumerate(results) if not p.returncode]
        assert len(won) == 1, [(p.returncode, p.stderr[:300]) for p in results]
        winner = won[0]
        race_receipt = json.loads(results[winner].stdout)
        canonical = json.loads(run(admin, "head", race_db, fixtures / "anchor.json").stdout)
        assert canonical == race_receipt["head"] and canonical["sequence"] == receipt_a["head"]["sequence"] + 1
        assert race_receipt["parent"] == receipt_a["head"]
        assert json.loads(compete(contenders[winner]).stdout) == race_receipt
        assert compete(contenders[1 - winner]).returncode
    print(json.dumps({"uncommitted_prepare":discarded_prepare,"a_head":receipt_a["head"],"b_head":receipt_b["head"],"final_snapshot_bytes":len(final_bytes),"b_winners":len(winners),"distinct_batch_winner":contenders[winner][1],"a_output_bytes":len(receipt_a["outputs_bcs"]),"b_output_bytes":len(receipt_b["outputs_bcs"])}))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("fixtures", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="ranvier-native-http-") as tmp:
        exercise(args.binary.resolve(strict=True), args.fixtures.resolve(strict=True), Path(tmp))
