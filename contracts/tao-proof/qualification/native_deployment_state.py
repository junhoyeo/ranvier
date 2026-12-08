# /// script
# requires-python = ">=3.11"
# dependencies = ["eth-account==0.13.7", "xxhash==3.6.0"]
# ///
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Read-only finalized deployment state inspection; never authorizes deposits.

Checks deployment/parent ancestry, alias and runtime proofs, authenticated code
and genesis storage against the pinned private fixture. Transaction receipts,
other runtime queues and the complete deployment policy remain separate gates.
"""
import argparse
import fcntl
import json
from pathlib import Path
import native_deployment_receipt as receipt
import native_settlement as native
import private_settlement as core


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("capture",type=Path,help="native GRANDPA export covering the deployment")
    parser.add_argument("output",type=Path,help="new evidence directory inside the native run")
    args = parser.parse_args()
    capture,output = native.in_run(args.capture),native.in_run(args.output)
    core.run.check(not output.exists(), "output exists")
    native_module,live = native.load_pinned_runner()
    evidence = native.RUN_DIR / "settlement-evidence-aeae435"
    with (native.RUN_DIR / "alith-signer.lock").open("a") as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        node = native.CheckedNode(native_module,live,native.RUN_DIR,evidence)
        dep, report = core.inspect_deployment_state(node,evidence,native.RUN_DIR,capture,
            receipt.MANIFEST_SHA256)
        report["scope"] = ("read-only state inspection; no receipt or deferred-hook authorization")
        report["vault"] = dep["vault"]
        report["inbox"] = dep["inbox"]
        output.mkdir(parents=True)
        core.write_new(output/"deployment-state-inspection.json",report)
        print(json.dumps({"output":str(output),"scope":report["scope"]}))

if __name__ == "__main__": main()
