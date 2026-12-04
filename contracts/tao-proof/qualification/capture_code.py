# /// script
# requires-python = ">=3.11"
# dependencies = ["eth-account==0.13.7", "xxhash==3.6.0"]
# ///
"""Read-only code-storage proofs for an existing isolated fixture node."""
import json
import sys
from pathlib import Path
from eth_utils import keccak
import publication_capture as c
import run

report_path, output_dir = map(Path, sys.argv[1:])
report = json.loads(report_path.read_text())
run.check(report["outcome"] == "pass", "capture incomplete")
info = json.loads(run.run([*run.DOCKER, "inspect", report["container_id"]]))[0]
run.check(info["Id"] == report["container_id"] and info["HostConfig"]["NetworkMode"] == "none" and not info["HostConfig"].get("PortBindings") and not info["NetworkSettings"].get("Ports") and info["Image"] == "sha256:fbe5ff50a1e9ced01aaa39f53d9e4661612c333469caad6fe12717df15d29422", "isolation mismatch")
node = run.Node(report["container_id"])
address = report["fixture"]
key = "0x" + (c.twox("EVM") + c.twox("AccountCodes") + c.concat(bytes.fromhex(address[2:]))).hex()
for i, old in enumerate(report["captures"]):
    block = old["frozen_block"]
    calls = [("state_getReadProof", [[key], block]), ("state_getStorage", [key, block])]
    responses = node.batch(calls)
    run.check(all("result" in r for r in responses) and responses[0]["result"]["at"] == block, "proof RPC failed")
    header = node.rpc("chain_getHeader", block)
    run.check(header == old["header"], "header changed")
    code = node.rpc("eth_getCode", address, header["number"])
    run.check("0x" + keccak(bytes.fromhex(code[2:])).hex() == report["fixture_code_hash"], "historical code mismatch")
    result = {"frozen_block": block, "storage_keys_by_solidity_slot": {"EVM.AccountCodes": key}, "calls": calls, "responses": responses, "header": header, "eth_getCode": code}
    path = output_dir / f"code-proof-{i}.json"
    run.check(not path.exists(), "existing capture")
    path.write_text(json.dumps(result, indent=2) + "\n")
    print(path)
