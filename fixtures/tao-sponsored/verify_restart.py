"""Replay an actual exported fee-payer batch through separate native ledger processes."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile


def verify(binary: Path, fixture: Path, refund: bool = False) -> None:
    # The pinned outputs are checked only after running real transactions. They
    # cannot supply any VM result or write a row to the ledger.
    evidence = json.loads(Path(__file__).with_name("evidence-renamed-genesis.json").read_text())
    if json.loads((fixture / "readback.json").read_text()) != evidence["readback"]:
        raise ValueError("reported payment/fee evidence differs from the qualified fixture")
    for name, digest in evidence["sha3_256"].items():
        if hashlib.sha3_256((fixture / name).read_bytes()).hexdigest() != digest:
            raise ValueError(f"export differs from pinned evidence: {name}")
    anchor = fixture / "anchor.json"
    with tempfile.TemporaryDirectory() as directory:
        work = Path(directory)
        db = work / "ledger.sqlite"

        def run(action, *args):
            output = subprocess.check_output([binary, action, db, anchor, *args])
            return json.loads(output)

        genesis = run("init", fixture / "genesis.bcs")
        profile = Path(__file__).resolve().parents[2] / "move-profiles/taocoin-local-test/genesis.json"
        trusted = json.loads(profile.read_text())
        if (genesis["version"] != 0 or genesis["state_root"] != trusted["genesis_state_root"]
                or evidence["sha3_256"]["genesis.bcs"] != trusted["parent_bcs_sha3_256"]):
            raise ValueError("ledger did not start at the independently pinned test genesis")
        genesis_head = work / "genesis.json"
        genesis_head.write_text(json.dumps(genesis))
        setup_args = (genesis_head, "setup", fixture / "setup.bcs", "parallel_only", "2")
        setup = run("submit", *setup_args)["receipt"]
        head_file = work / "expected.json"
        if bytes(setup["outputs_bcs"]) != (fixture / "setup.outputs.bcs").read_bytes():
            raise ValueError("setup output BCS differs from serial execution")
        pre_payment = work / "pre-payment.bcs"
        initial = run("snapshot", pre_payment)
        if (initial != setup["head"] or initial["version"] != 5
                or pre_payment.read_bytes() != (fixture / "parent.bcs").read_bytes()):
            raise ValueError("post-setup head or complete state differs from serial execution")
        head_file.write_text(json.dumps(initial))
        args = (head_file, "sponsored-alpha", fixture / "batch.bcs", "parallel_only", "2")
        receipt = run("submit", *args)["receipt"]
        if bytes(receipt["outputs_bcs"]) != (fixture / "outputs.bcs").read_bytes():
            raise ValueError("SQLite execution differs from the serial native output BCS")
        if receipt["parent"] != initial or receipt["head"]["version"] != initial["version"] + 2:
            raise ValueError("unexpected SQLite commit head/version")
        snapshot = work / "reopened.bcs"
        reopened = run("snapshot", snapshot)
        if (reopened != receipt["head"] or reopened["state_root"] != evidence["state_root"]
                or snapshot.read_bytes() != (fixture / "final.bcs").read_bytes()):
            raise ValueError("reopened head or full state differs from native execution")
        if (run("submit", *setup_args)["receipt"] != setup or run("submit", *args)["receipt"] != receipt
                or run("head") != reopened):
            raise ValueError("durable replay changed the original receipt/head")
        print(f"SQLite reopen and idempotent replay: version={reopened['version']} root={reopened['state_root']}")
        if refund:
            extra = fixture / "refund"
            expected = json.loads(Path(__file__).with_name("refund").joinpath("evidence.json").read_text())
            if json.loads((extra / "readback.json").read_text()) != expected:
                raise ValueError("observed storage deposit/refund differs from pinned evidence")
            head_file.write_text(json.dumps(reopened))
            receipt = run("submit", head_file, "refund", extra / "batch.bcs", "parallel_only", "2")["receipt"]
            if bytes(receipt["outputs_bcs"]) != (extra / "outputs.bcs").read_bytes():
                raise ValueError("refund output BCS differs from native oracle")
            after = work / "post-refund.bcs"
            head = run("snapshot", after)
            if (head != receipt["head"] or head["version"] != 10 or head["state_root"] != expected["final_root"]
                    or after.read_bytes() != (extra / "final.bcs").read_bytes()):
                raise ValueError("reopened refund state differs from native oracle")
            print(f"SQLite storage-refund reopen: version={head['version']} root={head['state_root']}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("native_ledger_binary", type=Path)
    parser.add_argument("export_directory", type=Path)
    parser.add_argument("--refund", action="store_true", help="also qualify the optional storage-refund batch")
    args = parser.parse_args()
    verify(args.native_ledger_binary.resolve(), args.export_directory.resolve(), args.refund)
