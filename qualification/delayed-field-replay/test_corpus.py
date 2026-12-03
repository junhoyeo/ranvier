#!/usr/bin/env python3
"""Replay real signed local fixtures with either guarded or tracing diagnostics."""
import json
import pathlib
import subprocess
import sys
import time

HERE = pathlib.Path(__file__).resolve().parent
FILES = ("parent.bcs", "transactions.bcs", "outputs.bcs", "poststate.bcs")
CASES = json.loads((HERE / "cases.json").read_text())


def run(binary, name, execution="both"):
    case = CASES[name]
    command = [str(binary), str(HERE / "fixtures" / name)]
    command.extend(case[f] for f in FILES)
    command.append(case["parent_root"])
    command.append(execution)
    # A panic inside Block-STM can strand the diagnostic process. Never leave it spinning.
    started = time.monotonic()
    process = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        stdout, stderr = process.communicate(timeout=60)
    except subprocess.TimeoutExpired:
        process.kill()
        process.communicate()
        elapsed = time.monotonic() - started
        raise RuntimeError(f"{name} {execution}: PID {process.pid} failed to terminate after {elapsed:.2f}s")
    elapsed = time.monotonic() - started
    print(f"{name} {execution}: PID {process.pid} exit={process.returncode} elapsed={elapsed:.2f}s", flush=True)
    return subprocess.CompletedProcess(command, process.returncode, stdout, stderr)


def main():
    rejection = {
        "reject-group": ("chain83-payment", "CONTROL REJECT group exchange"),
        "reject-write": ("snapshot-artifacts", "CONTROL REJECT resource write exchange"),
        "reject-event": ("snapshot-artifacts", "CONTROL REJECT event exchange"),
    }
    if len(sys.argv) != 3 or sys.argv[1] not in ("guard", "trace", *rejection):
        raise SystemExit("usage: test_corpus.py guard|trace|reject-group|reject-write|reject-event /absolute/path/to/delayed-field-replay")
    mode, binary = sys.argv[1], pathlib.Path(sys.argv[2]).resolve()
    if mode in rejection:
        target, marker = rejection[mode]
        for execution in ("sequential", "parallel"):
            positive = run(binary, target, execution)
            text = positive.stdout + positive.stderr
            assert positive.returncode != 0 and marker in text, (target, execution, text)
        negative = run(binary, "payment-artifacts")
        assert negative.returncode == 0, ("payment-artifacts", negative.stdout, negative.stderr)
        print(f"{mode}: diagnostic stopped at target hook, not a VM rejection; chain184 payment matched full outputs and state")
        return
    for name in CASES:
        is_positive = name in ("snapshot-artifacts", "chain83-payment")
        if mode == "guard" and is_positive:
            for execution in ("sequential", "parallel"):
                result = run(binary, name, execution)
                text = result.stdout + result.stderr
                assert result.returncode == 86 and "GUARD: attempted delayed-field ID allocation" in text, (name, execution, result.returncode, text)
        else:
            result = run(binary, name)
            text = result.stdout + result.stderr
            assert result.returncode == 0, (name, text)
        if mode == "trace" and is_positive:
            markers = (
                ("CONTROL resource_write_exchange", "CONTROL resource_exchange_ids=1", "CONTROL event_exchange", "CONTROL event_exchange_ids=1")
                if name == "snapshot-artifacts"
                else ("CONTROL allocated_id width=16", "CONTROL group_write_exchange", "CONTROL resource_exchange_ids=1")
            )
            for label in ("sequential", "parallel"):
                begin, end = f"CONTROL BEGIN {label}", f"CONTROL END {label}"
                assert text.count(begin) == text.count(end) == 1, (name, label, text)
                section = text.split(begin, 1)[1].split(end, 1)[0]
                for marker in markers:
                    assert marker in section, (name, label, marker, section)
        print(f"{mode}: {name}: {'diagnostic exit 86, not a VM rejection' if mode == 'guard' and is_positive else 'matched full outputs and state'}")


if __name__ == "__main__":
    main()
