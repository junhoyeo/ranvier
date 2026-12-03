#!/usr/bin/env python3
"""Qualify a --split sponsored TaoCoin export through authenticated loopback roles."""
import argparse
from contextlib import ExitStack
from hashlib import sha3_256
import json
from pathlib import Path
from tempfile import TemporaryDirectory

from native_http_acceptance import distinct_ports, read, run, service


def equal(actual, expected, what):
    if actual != expected:
        raise ValueError(f"{what} differs from expected")


def exercise(binary, fixture, tmp):
    split = fixture / "split"
    evidence = read(Path(__file__).resolve().parents[1] / "fixtures/tao-sponsored/evidence-renamed-genesis.json")
    for name, digest in evidence["sha3_256"].items():
        equal(sha3_256((fixture / name).read_bytes()).hexdigest(), digest, name)
    equal(read(fixture / "readback.json"), evidence["readback"], "sponsored readback")
    success, abort = read(split / "windows.json")
    equal([success["window"], abort["window"]], ["success", "abort"], "split windows")
    roles = ["coordinator", "miner", "validator"]
    keys = {r: tmp / f"{r}.key" for r in [*roles, "client"]}
    public = {r: run(binary, "keygen", path).stdout.strip() for r, path in keys.items()}
    anchor = fixture / "anchor.json"
    cfg = {"anchor": read(anchor), "workers": 2, "client_key": public["client"]}
    for role, port in zip(roles, distinct_ports(3), strict=True):
        cfg[role] = {"address": f"127.0.0.1:{port}", "public_key": public[role]}
    config = tmp / "network.json"
    config.write_text(json.dumps(cfg))
    db = tmp / "ledger.sqlite3"
    admin = binary.with_name("ranvier-native-ledger")

    def start(stack, role):
        stack.enter_context(service(binary, role, config, keys[role], db if role == "coordinator" else None))

    def submit(label, parent, batch):
        head_file = tmp / "expected-head.json"
        head_file.write_text(json.dumps(parent))
        return json.loads(run(binary, "submit", config, keys["client"], label, head_file, batch).stdout)

    def check_window(label, parent, batch, out, post, version, root):
        receipt = submit(label, parent, batch)
        expected = out.read_bytes()
        head = dict(parent, sequence=parent["sequence"] + 1, version=version, state_root=root)
        equal(receipt, {"key": label, "parent": parent, "head": head,
                        "batch_digest": sha3_256(batch.read_bytes()).hexdigest(),
                        "outputs_digest": sha3_256(expected).hexdigest(),
                        "outputs_bcs": list(expected)}, f"{label} receipt")
        snapshot = tmp / f"{label}.snapshot.bcs"
        equal(json.loads(run(admin, "snapshot", db, anchor, snapshot).stdout), head, f"{label} snapshot head")
        equal(snapshot.read_bytes(), post.read_bytes(), f"{label} complete state BCS")
        return receipt

    genesis = json.loads(run(admin, "init", db, anchor, fixture / "genesis.bcs").stdout)
    with ExitStack() as stack:
        for role in roles:
            start(stack, role)
        setup = check_window("setup", genesis, fixture / "setup.bcs", fixture / "setup.outputs.bcs",
                             fixture / "parent.bcs", success["parent_version"], success["parent_root"])
        a = check_window("success", setup["head"], split / "success.bcs", split / "success.outputs.bcs",
                         split / "success.post.bcs", success["version"], success["root"])
    with ExitStack() as stack:
        start(stack, "coordinator")
        equal(submit("success", setup["head"], split / "success.bcs"), a, "success retry without workers")
        equal([a["head"]["version"], a["head"]["state_root"]],
              [abort["parent_version"], abort["parent_root"]], "abort parent")
        for role in roles[1:]:
            start(stack, role)
        b = check_window("abort", a["head"], split / "abort.bcs", split / "abort.outputs.bcs",
                         split / "abort.post.bcs", abort["version"], abort["root"])
    with ExitStack() as stack:
        start(stack, "coordinator")
        for label, receipt in [("success", a), ("abort", b)]:
            equal(submit(label, receipt["parent"], split / f"{label}.bcs"), receipt, f"durable {label} retry")
        equal(json.loads(run(admin, "head", db, anchor).stdout), b["head"], "head after retries")
    equal((split / "abort.post.bcs").read_bytes(), (fixture / "final.bcs").read_bytes(), "combined final state")
    print(json.dumps({r["key"]: {"head": r["head"], "outputs_digest": r["outputs_digest"]} for r in [a, b]}))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("native_http_binary", type=Path)
    parser.add_argument("export_directory", type=Path)
    args = parser.parse_args()
    with TemporaryDirectory(prefix="ranvier-taocoin-http-") as work:
        exercise(args.native_http_binary.resolve(strict=True), args.export_directory.resolve(strict=True), Path(work))
