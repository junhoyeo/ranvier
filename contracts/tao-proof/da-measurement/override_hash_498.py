# SPDX-License-Identifier: AGPL-3.0-or-later
# /// script
# requires-python = ">=3.11"
# dependencies = ["xxhash==3.6.0", "eth-account==0.13.7"]
# ///
"""Read-only eth_call hash execution deltas on the designated native 498 chain.

State overrides exist only within each RPC call. No signer, transaction, deploy,
or Docker operation is used. Deltas are not receipts or total L1 gas.
"""
import hashlib
import json
import subprocess
import sys
from pathlib import Path
from eth_abi import encode, decode
from eth_utils import keccak

TRANSPORT = Path("/Users/junhoyeo/ranvier-worktrees/205-native-loopback-runner")
RUN = Path("/Users/junhoyeo/ranvier-worktrees/205-native-pilot-4bfd547f")
TRANSPORT_COMMIT = "e8d5eaacadc323eacfcdc71aae7fad492ddd46c2"
TRANSPORT_DIR = "qualification/subtensor-grandpa-finality"

ADDR = "0x1111111111111111111111111111111111111111"
MANIFEST_SHA = "0a22b69ea83fc6af0f3b91ff9e0d1a1f4200352157dea48e0a3a9dbbf195426e"
RUNTIME_SHA = "903495c7a433428966c95a1ea257b128412d558d5f1bef8b557f71723181486b"


def main():
    manifest_path, output = map(lambda x: Path(x).resolve(), sys.argv[1:])
    if output.exists():
        raise ValueError("output exists")
    rev = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=TRANSPORT, text=True).strip()
    if rev != TRANSPORT_COMMIT:
        raise ValueError("wrong transport revision")
    # Compare all local transport modules with their committed blobs before
    # executing any of them, then execute the verified bytes without pyc reuse.
    import types
    modules = {}
    for name in ("capture_grandpa", "live_chain", "native_chain"):
        relative = f"{TRANSPORT_DIR}/{name}.py"
        path = TRANSPORT / relative
        source = subprocess.check_output(["git", "show", f"{TRANSPORT_COMMIT}:{relative}"], cwd=TRANSPORT)
        if path.read_bytes() != source:
            raise ValueError(f"modified transport module: {relative}")
        modules[name] = (path, source)
    for name, (path, source) in modules.items():
        module = types.ModuleType(name)
        module.__file__ = str(path)
        sys.modules[name] = module
        exec(compile(source, str(path), "exec"), module.__dict__)
    native, live = sys.modules["native_chain"], sys.modules["live_chain"]
    data = manifest_path.read_bytes()
    if hashlib.sha256(data).hexdigest() != MANIFEST_SHA:
        raise ValueError("wrong manifest")
    manifest = json.loads(data)
    here = Path(__file__).resolve().parent
    artifact = json.loads((here / "out/HashExecutionProbe.sol/HashExecutionProbe.json").read_text())
    runtime = bytes.fromhex(artifact["deployedBytecode"]["object"].removeprefix("0x"))
    if hashlib.sha256(runtime).hexdigest() != RUNTIME_SHA:
        raise ValueError("wrong compiled runtime")
    report = {"transport_commit": rev, "runtime_sha256": RUNTIME_SHA,
              "fixture_manifest": manifest, "manifest_sha256": MANIFEST_SHA,
              "scope": "read-only eth_call override; not transaction receipt, gas estimate, or total L1 cost", "calls": []}
    def rpc(method, *params):
        node = native.checked_node(RUN)
        live.check_identity(node)
        row = node.raw_rpc(method, *params)
        report["calls"].append({"method": method, "params": params, "response": row})
        if "result" not in row:
            raise ValueError(str(row))
        return row["result"]
    try:
        head = rpc("chain_getFinalizedHead")
        header = rpc("chain_getHeader", head)
        report["substrate_head_code_hash"] = rpc("state_getStorageHash", "0x3a636f6465", head)
        if report["substrate_head_code_hash"] != sys.modules["capture_grandpa"].CODE_HASH:
            raise ValueError("sampled finalized head has different runtime")
        blocknum = header["number"]
        block = rpc("eth_getBlockByNumber", blocknum, False)
        if block is None or block["number"] != blocknum:
            raise ValueError("EVM block unavailable")
        report.update(substrate_finalized_head=head, evm_block_number=blocknum, evm_block_hash=block["hash"],
                      correspondence="same height on checked node; no hash-linked EVM finality verified")
        if rpc("eth_getCode", ADDR, blocknum) != "0x":
            raise ValueError("override address occupied")
        call = {"to": ADDR, "data": "0x"}
        sentinel = rpc("eth_call", call, blocknum, {ADDR: {"code": "0x602a60005260206000f3"}})
        if sentinel != "0x" + "00" * 31 + "2a":
            raise ValueError("override sentinel failed")
        samples = [(f"zero-{n}", bytes(n)) for n in (0, 31, 32, 33, 63, 64, 65, 135, 136, 137)]
        for row in manifest["records"]:
            filename = row["file"]
            if Path(filename).name != filename:
                raise ValueError("invalid fixture name")
            batch = (manifest_path.parent / filename).read_bytes()
            if len(batch) != row["actual_bytes"] or hashlib.sha256(batch).hexdigest() != row["sha256"]:
                raise ValueError("fixture mismatch")
            samples.append((filename, batch))
        report["samples"] = []
        for label, batch in samples:
            sample = {"label": label, "bytes": len(batch), "sha256": hashlib.sha256(batch).hexdigest(), "methods": []}
            for name in ("baseline", "keccakProbe", "sha256Probe"):
                payload = keccak(text=name + "(bytes)")[:4] + encode(["bytes"], [batch])
                out = rpc("eth_call", {"to": ADDR, "data": "0x" + payload.hex()}, blocknum,
                          {ADDR: {"code": "0x" + runtime.hex()}})
                if name == "baseline":
                    (delta,) = decode(["uint256"], bytes.fromhex(out[2:]))
                    digest = None
                else:
                    digest, delta = decode(["bytes32", "uint256"], bytes.fromhex(out[2:]))
                    expected = keccak(batch) if name == "keccakProbe" else hashlib.sha256(batch).digest()
                    if digest != expected:
                        raise ValueError("hash output mismatch")
                zeros = payload.count(0)
                sample["methods"].append({"method": name, "digest": None if digest is None else "0x" + digest.hex(),
                    "gasleft_delta": delta, "abi_bytes": len(payload), "zero_bytes": zeros,
                    "nonzero_bytes": len(payload) - zeros, "calldata_4_16_model": zeros * 4 + (len(payload) - zeros) * 16})
            baseline = sample["methods"][0]["gasleft_delta"]
            if baseline != 7 or any(row["gasleft_delta"] <= baseline for row in sample["methods"][1:]):
                raise ValueError(f"unexpected gas delta: {label}")
            report["samples"].append(sample)
        report["outcome"] = "pass"
    except Exception as e:
        report.update(outcome="failed", error=str(e))
        raise
    finally:
        output.write_text(json.dumps(report, indent=2) + "\n")


if __name__ == "__main__":
    main()
