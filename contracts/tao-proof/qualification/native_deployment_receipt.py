# /// script
# requires-python = ">=3.11"
# dependencies = ["eth-account==0.13.7", "xxhash==3.6.0"]
# ///
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Read-only #205 native CREATE receipt checks. Does not authorize deposits.

The caller must separately complete the deferred-hook/source audit and the
full deployment gate. A successful check is conditional on the pinned runtime
and its receipt semantics; the tool never calls a transaction RPC.
"""
import argparse
import copy
import hashlib
import json
import subprocess
import tempfile
from pathlib import Path

import native_settlement as native
import private_settlement as core

MANIFEST_SHA256 = "dd03ca4d671eec8088184a5e967b2659b690e32f64df59da9e139ad7a52e5f34"
PLAN_SHA256 = "a562a18976c8f68a7417dbdb455fb2b613e604e89b699cab3cef330d148b38ae"
RECEIPT_BIN_SHA256 = "1d2292b8259cbbd3e5906ca34b67f9bf7360b9936e6b5b96b263577455275c24"
REC_KEY = "0x2013754dd003840aea66b349f8241e25b1ef0b108928f2a3c149728bbd19fb48"
PENDING_KEY = "0x9e94fc9ecf3c8d51c7baba39080fb4338173bba2dfa293825291136ab47d7365"
CODE_KEY = "0x3a636f6465"


def proof(path, key, expected_block):
    row = json.loads(path.read_text())
    core.run.check(row.get("key") == key and row.get("result",{}).get("at") == expected_block,
        f"proof key/block mismatch: {path.name}")
    return row["result"]


def check_result(result, expected_block, expected_parent, expected_tx, expected_evm_block):
    core.run.check(result.get("block_hash") == expected_block and result.get("parent_hash") == expected_parent
        and result.get("transaction_hash") == expected_tx and result.get("ethereum_block_hash") == expected_evm_block
        and result.get("substrate_index") == 2 and result.get("ethereum_index") == 0
        and result.get("status") == 1 and result.get("logs") == [], "verified receipt differs from intended CREATE")


def verify_snapshot(binary_bytes, evidence, export_bytes):
    """The verifier receives private copies of the validated input bytes."""
    with tempfile.TemporaryDirectory(prefix="ranvier-frontier-proof-") as temporary:
        scratch = Path(temporary)
        binary = core.snapshot_executable(scratch,"frontier-receipt-verifier",binary_bytes)
        private_export = scratch/"export.bin"
        private_export.write_bytes(export_bytes)
        snapshot = copy.deepcopy(evidence)
        # The same relative path works in the private verification directory
        # and beside the retained input/export, without rewriting proof bytes.
        snapshot["export"] = "export.bin"
        input_bytes = (json.dumps(snapshot,indent=2,sort_keys=True)+"\n").encode()
        private_input = scratch/"receipt-input.json"
        private_input.write_bytes(input_bytes)
        result = json.loads(subprocess.check_output([
            "/usr/bin/sandbox-exec","-p","(version 1)(allow default)(deny network*)",
            binary,str(private_input)],text=True,cwd=scratch))
    return result,input_bytes


def run(capture, output):
    chain = native.RUN_DIR
    deployment = chain / "settlement-evidence-aeae435"
    extra = chain / "deployment-extra-proofs"
    manifest_path = deployment / "deployment.json"
    manifest_bytes = manifest_path.read_bytes()
    core.run.check(hashlib.sha256(manifest_bytes).hexdigest() == MANIFEST_SHA256,
        "deployment manifest changed")
    dep = json.loads(manifest_bytes)
    plan_path = deployment / "plan.json"
    plan_bytes = plan_path.read_bytes()
    core.run.check(hashlib.sha256(plan_bytes).hexdigest() == PLAN_SHA256
        and dep["plan_sha256"] == PLAN_SHA256, "plan changed")
    plan = json.loads(plan_bytes)
    core.run.check(plan["run_identity"] == native.RUN_ID and plan["verifier_nonce"] == 0
        and plan["vault_nonce"] == 1 and dep["vkey"] == "0x"+core.VKEY.hex()
        and dep["verifier"] == plan["verifier"] == core.predicted_create(core.run.ALITH.address,0)
        and dep["vault"] == plan["vault"] == core.predicted_create(core.run.ALITH.address,1)
        and dep["inbox"] == plan["inbox"] == core.predicted_create(dep["vault"],1),
        "wrong run, CREATE addresses or guest pin")
    verifier_art = core.artifact("v6.1.0-498/SP1VerifierGroth16.sol/SP1Verifier.json", "upstream/src/v6.1.0-498/SP1VerifierGroth16.sol")
    vault_art = core.artifact("NativePublicationRedemption.sol/NativePublicationRedemption.json", "src/NativePublicationRedemption.sol")
    verifier_init = bytes.fromhex(verifier_art["bytecode"]["object"].removeprefix("0x"))
    vault_init = bytes.fromhex(vault_art["bytecode"]["object"].removeprefix("0x"))
    core.run.check(hashlib.sha256(verifier_init).hexdigest() == core.VERIFIER_INIT_SHA256
        and hashlib.sha256(vault_init).hexdigest() == core.VAULT_INIT_SHA256, "wrong initcode")
    constructor = bytes.fromhex(dep["constructor_arg_bytes"].removeprefix("0x"))
    transactions = [
        core.verify_signed_journal(deployment,"verifier",0,0,verifier_init,dep["verifier_tx"]),
        core.verify_signed_journal(deployment,"vault",1,core.ED_RAO*core.WEI_PER_RAO,vault_init+constructor,dep["vault_tx"]),
    ]
    core.run.check([t["hash"] for t in transactions] == [dep["verifier_tx"]["hash"],dep["vault_tx"]["hash"]],
        "manifest and signed journals differ")
    capture_meta_bytes = (capture/"capture.json").read_bytes()
    export_bytes = (capture/"export.bin").read_bytes()
    capture_meta = json.loads(capture_meta_bytes)
    target = capture_meta["finalized_head"]
    native_module,_ = native.load_pinned_runner()
    block62 = dep["immediate_predeploy_hash"]; block63 = dep["deployment_substrate_hash"]
    configs = [
        (62,block62,extra/"block62-rpc.json",extra/"code-parent61.json",deployment/"immediate-predeploy-code-proof.json",
         extra/"pending-parent61.json",extra/"pending-parent62.json",extra/"receipts62.json"),
        (63,block63,extra/"block63-rpc.json",deployment/"immediate-predeploy-code-proof.json",deployment/"deploy-code-proof.json",
         extra/"pending-parent62.json",extra/"pending-post63.json",extra/"receipts63.json"),
    ]
    core.run.check(not output.exists(), "output exists")
    output.mkdir(parents=True)
    # The receipt verifier opens only this retained snapshot. Report the hash
    # of those same bytes, never of a later read of the source capture.
    export_snapshot = output/"export.bin"
    with export_snapshot.open("xb") as f:
        f.write(export_bytes); f.flush()
        import os
        os.fsync(f.fileno())
    binary_bytes = core.read_pinned_binary(chain,"frontier-receipt-f48e25c",RECEIPT_BIN_SHA256)
    results = []
    for (number,block_hash,block_file,parent_code,target_code,parent_pending,target_pending,receipt_file), transaction, name in zip(
        configs,transactions,("verifier_tx","vault_tx")):
        pinned_receipt = dep[name]["receipt"]
        block = json.loads(block_file.read_text())["result"]["block"]
        header = block["header"]
        encoded_header = native_module.c.scale_header(header)
        core.run.check(int(header["number"],16) == number
            and "0x"+hashlib.blake2b(encoded_header,digest_size=32).hexdigest() == block_hash,
            "raw block header mismatch")
        parent_hash = header["parentHash"]
        extrinsics = block["extrinsics"]
        core.run.check(len(extrinsics) == 3, "unexpected private block body shape")
        txhash = transaction["hash"]
        evidence = {"export":str(export_snapshot.resolve()), "finalized_hash":target,
            "block_hash":block_hash,"header_scale":"0x"+encoded_header.hex(),
            "extrinsic_index":2,"extrinsic_scale":extrinsics[2],"transaction_hash":txhash,
            "allowed_transaction_hashes":[txhash],
            "receipt_proof":proof(receipt_file,REC_KEY,block_hash),
            "parent_code_proof":proof(parent_code,CODE_KEY,parent_hash),
            "target_code_proof":proof(target_code,CODE_KEY,block_hash),
            "parent_pending_proof":proof(parent_pending,PENDING_KEY,parent_hash),
            "target_pending_proof":proof(target_pending,PENDING_KEY,block_hash)}
        input_path = output / f"block{number}-receipt-input.json"
        result,input_bytes = verify_snapshot(binary_bytes,evidence,export_bytes)
        check_result(result,block_hash,parent_hash,txhash,pinned_receipt["blockHash"])
        # The verifier input and retained export use the same relative path;
        # replay the retained input with its evidence directory as cwd.
        with input_path.open("xb") as f:
            f.write(input_bytes); f.flush()
            import os
            os.fsync(f.fileno())
        core.write_new(output/f"block{number}-receipt-verified.json",result)
        results.append({"block":number,"input_sha256":hashlib.sha256(input_bytes).hexdigest(),
            "transaction_hash":txhash,"status":result["status"]})
    core.write_new(output/"receipt-check-summary.json",{"scope":"conditional offline receipt check; not deposit authorization",
        "finalized_hash":target,"results":results,"binary_sha256":RECEIPT_BIN_SHA256,
        "export_sha256":hashlib.sha256(export_bytes).hexdigest(),
        "capture_metadata_sha256":hashlib.sha256(capture_meta_bytes).hexdigest()})
    print(json.dumps(results))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("capture",type=Path,help="new native GRANDPA capture covering both blocks")
    parser.add_argument("output",type=Path,help="new directory inside native run")
    args = parser.parse_args()
    run(native.in_run(args.capture),native.in_run(args.output))

if __name__ == "__main__": main()
