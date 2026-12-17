# SPDX-License-Identifier: AGPL-3.0-or-later
"""One ordered, resumable RVNM proof stream per NativeStrategy deployment."""

from contextlib import nullcontext
import fcntl
import hashlib
import json
import logging
import os
from pathlib import Path
import signal
import subprocess
import sys
import time

from eth_abi import encode
from eth_utils import keccak
from engine import ROOT, encoded, require
from native_frames import check_replay, inputs, materialize, order_digest, raw
from native_queue import publisher_lock

RUNNER = ROOT / "target/native-market/native-market"
GUEST = ROOT / "target/native-market/ranvier-native-market"
SUPERVISOR = ROOT / "tools/recursive-integration/run_proof.py"
KEY = "0x00851406273fdc93ca000efec792d59fbc20cd1c6dadde825dfed0df00004b5b"
GUEST_HASH = "3da5f39a1f36a2812b43f199ec6cb7ceaac924f70bf9ce180a24110f0256bd7f"
ATTEMPT_LIMIT = 40 * 3600
CHAIN_TTL = 48 * 3600


def program_key():
    require(hashlib.sha256(GUEST.read_bytes()).hexdigest() == GUEST_HASH, "Unexpected RVNM guest")
    key = subprocess.check_output([RUNNER, "--vkey", GUEST], text=True, timeout=180).strip()
    require(key == KEY, "Unexpected RVNM verification key")
    return key


def _save(market, batch_id, status, **changes):
    with market.write():
        current = market.conn.execute("SELECT details FROM batches WHERE id=?", (batch_id,)).fetchone()
        details = {**json.loads(current[0]), **changes, "status": status}
        market.conn.execute(
            "UPDATE batches SET status=?,details=? WHERE id=?", (status, encoded(details), batch_id)
        )
        market.conn.execute("UPDATE events SET proof=? WHERE batch=?", (encoded(details), batch_id))
        return details


def reserve(market, window):
    """Seal one range before any external calls. Restart always selects the same range."""
    with market.write():
        row = market.conn.execute(
            "SELECT * FROM batches WHERE status!='settled' ORDER BY id LIMIT 1"
        ).fetchone()
        if row:
            first, last = row["first_event"], row["last_event"]
        else:
            if market.escrow.state(market.maker)["frozen"]:
                return
            market._sync()
            queued = market.conn.execute(
                "SELECT id,payload FROM events WHERE batch IS NULL ORDER BY id LIMIT 16"
            ).fetchall()
            if not queued:
                return
            first, last = queued[0]["id"], queued[-1]["id"]
            events = [json.loads(q["payload"]) for q in queued]
            elapsed = market.escrow.touch() - events[0]["executedAt"]
            if (len(queued) < 14 and elapsed < window) or not any(ev["ok"] for ev in events):
                return
        frames = inputs(market.conn, first, last, market.instance)
        public = frames["expected.bin"]
        digest = hashlib.sha256(public).hexdigest()
        root = market.data / "proofs" / digest
        materialize(root, frames)
        if not row:
            details = dict(
                kind="native",
                status="queued",
                programKey=KEY,
                statementSha256=digest,
                firstEvent=first,
                lastEvent=last,
                orderDigest=order_digest(public),
            )
            batch_id = market.conn.execute(
                "INSERT INTO batches(first_event,last_event,digest,status,details) VALUES(?,?,?,?,?)",
                (first, last, digest, "queued", encoded(details)),
            ).lastrowid
            market.conn.execute(
                "UPDATE events SET batch=?,proof=? WHERE id BETWEEN ? AND ?",
                (batch_id, encoded(details), first, last),
            )
        else:
            require(digest == row["digest"], "Journal changed after sealing")
            batch_id = row["id"]
            details = json.loads(row["details"])
            require(
                details["statementSha256"] == digest
                and details["orderDigest"] == order_digest(public)
                and details["programKey"] == KEY,
                "Sealed batch mismatch",
            )
        return batch_id, root, public, details


def _call(escrow, method, *args):
    return escrow.chain.call(escrow.info["escrow"], escrow.contract, method, list(args))[0]


def publishing(chain):
    return publisher_lock(chain) if chain is not None else nullcontext()


def _on_chain(escrow, public):
    return _call(escrow, "acceptedBatches", hashlib.sha256(public).digest())


def anchor(market, public, digest):
    e = market.escrow
    state = e.state(market.maker)
    start = int.from_bytes(public[40:48], "big")
    require(
        not state["frozen"] and state["headVersion"] == start and raw(state["headRoot"]) == public[48:80],
        "Settlement no longer extends this checkpoint",
    )
    consumed = state["consumedDepositCount"]
    pending = {entry["index"]: entry for entry in e.deposits(consumed)}
    for offset in range(112, len(public), 117):
        owner = "0x" + public[offset + 1 : offset + 21].hex()
        require(owner in market.allow or owner == market.maker, "Unknown wallet")
        if public[offset] == 1:
            consumed += 1
            row = pending.get(consumed)
            require(
                row
                and row["owner"].lower() == owner
                and encode_record(row) == public[offset + 21 : offset + 45],
                "Deposit differs from finalized escrow",
            )
    if not _call(e, "anchorOrderDigest").strip(b"\0"):
        require(e.touch() <= int.from_bytes(public[157:165], "big") + 580, "Expired before precommit")
    with publishing(getattr(e.chain, "directory", None)):
        receipt = e.anchor(digest)
    stamp = _call(e, "anchorAt")
    require(
        _call(e, "anchorOrderDigest") == raw(digest)
        and _call(e, "anchorRoot") == public[48:80]
        and _call(e, "anchorVersion") == start
        and _call(e, "anchorBlock") == receipt["block"]
        and stamp - 600
        <= int.from_bytes(public[157:165], "big")
        <= int.from_bytes(public[-72:-64], "big")
        <= stamp
        and e.now() < stamp + CHAIN_TTL,
        "Anchor disagrees with proof window or expired",
    )
    return dict(anchor=receipt, anchorAt=stamp, consumedDeposits=consumed)


def encode_record(row):
    return b"".join(row[k].to_bytes(8, "big") for k in ("index", "usdc", "btc"))


def _run(command, stopping):
    # The supervisor has a separate process group; SIGINT triggers its child cleanup.
    process = subprocess.Popen(command, start_new_session=True)
    try:
        while process.poll() is None:
            if stopping.wait(1):
                raise InterruptedError("Stopping proof worker")
        if process.returncode:
            raise subprocess.CalledProcessError(process.returncode, command)
    finally:
        if process.poll() is None:
            process.send_signal(signal.SIGINT)
            process.wait(timeout=20)


def _prove(root, stopping):
    out = root / "verified"
    if not out.exists():
        attempts = root / "attempts"
        attempts.mkdir(exist_ok=True)
        attempt = attempts / str(time.time_ns())
        new = attempt / "result"
        paths = [root / name for name in ("parent.bcs", "batch.bcs", "instance.bin")]
        expected = root / "expected.bin"
        command = [sys.executable, SUPERVISOR, "--attempt", attempt, "--wall-seconds", str(ATTEMPT_LIMIT)]
        for path in [GUEST, expected, *paths]:
            command.extend(["--input", path])
        command.extend(["--", RUNNER, "--prove", GUEST, expected, new, *paths])
        _run(command, stopping)
        stats = json.loads((attempt / "receipt.json").read_text())
        require(stats["inputs_unchanged"] and stats["exit_code"] == 0, "Incomplete proof attempt")
        new.rename(out)
    return out


def verify(root, public):
    out = root / "verified"
    require(
        (root / "expected.bin").read_bytes() == public == (out / "public-values.bin").read_bytes()
        and (out / "solidity-vk.txt").read_text().strip() == KEY,
        "Wrong proven statement",
    )
    subprocess.run(
        [RUNNER, "--verify", GUEST, root / "expected.bin", out / "proof.bin"], check=True, timeout=300
    )
    proof = (out / "solidity-proof.bin").read_bytes()
    require(len(proof) == 356, "Invalid Groth16 envelope")
    return proof


def settle(market, public, proof, consumed):
    e = market.escrow
    digest = hashlib.sha256(public).hexdigest()
    receipt_file = market.data / f"native-submit-{digest}.json"
    if _on_chain(e, public):
        require(
            receipt_file.with_suffix(".submitted.json").exists(),
            "Reconcile a third-party publication separately",
        )
    with publishing(getattr(e.chain, "directory", None)):
        receipt = e.submit(public, proof)
    end = int.from_bytes(public[40:48], "big") + int.from_bytes(public[6:8], "big")
    state = e.state(market.maker)
    require(
        _on_chain(e, public)
        and raw(state["headRoot"]) == public[80:112]
        and state["headVersion"] == end
        and state["consumedDepositCount"] == consumed,
        "Settlement head mismatch",
    )
    accepted = [
        log
        for log in json.loads(receipt_file.read_text())["logs"]
        if log["address"].lower() == e.info["escrow"].lower()
        and log["topics"]
        == [
            "0x" + keccak(text="Accepted(bytes32,bytes32,uint64,uint64)").hex(),
            "0x" + digest,
            "0x" + public[80:112].hex(),
        ]
    ]
    require(
        len(accepted) == 1 and raw(accepted[0]["data"], 64) == encode(["uint64", "uint64"], [end, consumed]),
        "Settlement event mismatch",
    )
    for pos in range(112, len(public), 117):
        if public[pos] != 5:
            continue
        owner = "0x" + public[pos + 1 : pos + 21].hex()
        nonce = int.from_bytes(public[pos + 21 : pos + 29], "big")
        claim = _call(e, "withdrawalClaimId", owner, nonce)
        u, b, _ = e.chain.call(e.info["escrow"], e.contract, "withdrawalClaims", [claim])
        require(u.to_bytes(8, "big") + b.to_bytes(8, "big") == public[pos + 29 : pos + 45], "Payout mismatch")
    return receipt


def _confirmed(escrow, tx):
    if escrow.info["chainId"] == 31337:
        return True
    rpc = escrow.chain.node.rpc
    finalized = rpc("chain_getHeader", rpc("chain_getFinalizedHead"))
    if int(finalized["number"], 16) < tx["block"]:
        return False
    block = rpc("eth_getBlockByNumber", hex(tx["block"]), False)
    require(block["hash"] == tx["blockHash"], "Settlement block is no longer canonical")
    return True


def process(market, stopping, window=60):
    pending = reserve(market, window)
    if pending is None:
        return
    batch_id, root, public, details = pending
    e = market.escrow
    require(e.info["programKey"] == KEY, "Wrong deployment program key")
    try:
        check_replay(market.binary, root, public)
        if not _on_chain(e, public):
            fixed = anchor(market, public, details["orderDigest"])
            details = _save(market, batch_id, "proving", **fixed)
            if not (root / "verified").is_dir():
                _prove(root, stopping)
        proof = verify(root, public)
        details = _save(market, batch_id, "proven", proofSha256=hashlib.sha256(proof).hexdigest())
        receipt = settle(market, public, proof, details["consumedDeposits"])
        if e.info["chainId"] == 42:
            _save(market, batch_id, "included", **receipt)
            while not _confirmed(e, receipt):
                if stopping.wait(3):
                    return
        return _save(
            market,
            batch_id,
            "settled",
            **receipt,
            confirmation="private-node" if e.info["chainId"] == 42 else "local-block",
        )
    except InterruptedError:
        _save(market, batch_id, "held")
        raise
    except Exception:
        _save(market, batch_id, "failed")
        raise


def serve_worker(market, stopping, window, *, once=False):
    slot = Path(os.environ.get("RANVIER_PROVER_LOCK", ROOT / "target/native-market/prover.lock"))
    require(slot.is_absolute(), "Use an absolute prover lock path")
    slot.parent.mkdir(parents=True, exist_ok=True)
    with slot.open("a") as lease:
        while not stopping.is_set():
            try:
                fcntl.flock(lease, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                if once:
                    raise RuntimeError("Prover is busy; retry this exact window later") from None
                stopping.wait(3)
                continue
            try:
                result = process(market, stopping, window)
                if once:
                    return result
            except InterruptedError:
                if not stopping.is_set():
                    raise
                return
            except Exception:
                if once:
                    raise
                logging.exception("RVNM settlement paused: reconcile sealed inputs and restart to resume")
                return
            finally:
                fcntl.flock(lease, fcntl.LOCK_UN)
            stopping.wait(3)
