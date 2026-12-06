# /// script
# requires-python = ">=3.11"
# dependencies = ["eth-account==0.13.7", "xxhash==3.6.0"]
# ///
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Prepare only the owner's exact observed A provisional execution context.

Publication is NOT authenticated. Native observation is NOT independently
verified by this module. Output does not authorize a proof or submission.
A separate native VM producer and later finalized publication verification
are mandatory. This module never executes a guest, signs, proves or sends.
"""
import argparse
import hashlib
import json
from pathlib import Path

import native_deposit_witness_builder as witness
import private_settlement as core
import retrospective_deposit_bundle as deposits
import retrospective_deposit_collect as collector
import unified_context
import withdrawal_reference as reference

PUB_ID="51dcbbd292c984294db15383980ad5cc429130c942ba1da63741254d00ab1d09"
HEIGHT=1568
TIMESTAMP=1796560080
CUTOFF=1566


def prepare(bundle,chain_dir,witness_dir,native_observation,native_outputs):
    """Derive bytes, labeling independently supplied VM observations unverified."""
    bundle,chain_dir,witness_dir,native_observation,native_outputs=map(Path,
        (bundle,chain_dir,witness_dir,native_observation,native_outputs))
    # Read once before verification; only returned verified journal snapshots bind L1.
    report_bytes=(witness_dir/"witness-preparation.json").read_bytes()
    witness_bytes=(witness_dir/"issuance-witness.bcs").read_bytes()
    input_bytes=(witness_dir/"issuance-input.bcs").read_bytes()
    observation_bytes=native_observation.read_bytes(); outputs=native_outputs.read_bytes()
    report=json.loads(report_bytes); obs=json.loads(observation_bytes)
    verified=deposits.verify(bundle,chain_dir)
    pinned_input=witness.export_verified(verified)
    core.run.check(input_bytes == pinned_input and report["bundle_input_sha256"] == verified["input_sha256"]
        and report["transaction_hashes"] == verified["transaction_hashes"]
        and report["elf_sha256"] == witness.ELF_SHA256 and report["vkey"] == witness.VKEY,
        "witness preparation not bound to verified deposit evidence")
    core.run.check(obs.get("diagnostic_only") is True and obs["outputs_sha3"] == hashlib.sha3_256(outputs).hexdigest()
        and obs["post_root"] == report["a_post_root"] and obs["post_version"] == report["a_post_version"] == 2,
        "native observation does not match witness preparation")
    pub={"chain_id":42,"inbox":reference.INBOX,"ordered_inputs":hashlib.sha3_256(input_bytes).hexdigest(),
        "input_count":2,"predecessor":reference.ZERO,"epoch":7,"mode":0,"visible_count":2,
        "eligible_count":2,"height":HEIGHT,"timestamp":TIMESTAMP,"cutoff":CUTOFF}
    old={key:(reference.ZERO if key=="deposits_digest" else 0) for key in reference.BOUNDARY_FIELDS}
    context={"vkey":reference.VKEY,"predecessor":reference.ZERO,"height":1,"epoch":7,"mode":0,
        "pre_root":reference.GENESIS,"pre_version":0,"old":old}
    execution={"pre_root":reference.GENESIS,"pre_version":0,"post_root":obs["post_root"],
        "post_version":obs["post_version"],"kept_count":obs["kept_count"],"outputs_bcs":outputs.hex(),
        "alpha_effect_rows":obs["alpha_effect_rows"],"deposit_count":obs["deposit_count"],
        "deposit_total":obs["deposit_total"],"deposit_digest":obs["deposit_digest"],"post_supply":obs["post_supply"]}
    core.run.check(execution["deposit_count"] == 2 and execution["deposit_total"] == 1_000_100_000
        and execution["deposit_digest"] == witness.PREFIX_2 and execution["post_supply"] == 1_000_100_000,
        "native issuance observations do not match qualified deposit records")
    result=reference.issuance_candidate(context,pub,execution,input_bytes)
    core.run.check(result["publication_id"] == PUB_ID, "observed publication ID mismatch")
    context_bytes=unified_context.unified_context_bcs(context,pub,reference.VAULT_NATIVE)
    files={"issuance-context.bcs":context_bytes,"expected-public.bin":result["public"]}
    info={"scope":"PROVISIONAL; publication and native observation UNVERIFIED; no proof/submission authorization",
        "publication_id_claim":"0x"+PUB_ID,"publication_height_claim":HEIGHT,
        "publication_timestamp_claim":TIMESTAMP,"publication_cutoff_claim":CUTOFF,
        "proof_launch_authorized":False,"submission_authorized":False,
        "source_sha256":{"witness_preparation":hashlib.sha256(report_bytes).hexdigest(),
            "issuance_witness":hashlib.sha256(witness_bytes).hexdigest(),
            "issuance_input":hashlib.sha256(input_bytes).hexdigest(),
            "native_observation":hashlib.sha256(observation_bytes).hexdigest(),
            "native_outputs":hashlib.sha256(outputs).hexdigest()},
        "deposit_verified_input_sha256":verified["input_sha256"],
        "output_sha256":{name:hashlib.sha256(data).hexdigest() for name,data in files.items()}}
    return files,info


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ("bundle","chain_dir","witness_dir","native_observation","native_outputs","output"):
        parser.add_argument(name,type=Path)
    a=parser.parse_args()
    core.run.check(not a.output.exists() and not a.output.is_symlink(), "output exists")
    files,report=prepare(a.bundle,a.chain_dir,a.witness_dir,a.native_observation,a.native_outputs)
    collector.write_new(a.output,files,report)
    print(json.dumps(report,indent=2))

if __name__ == "__main__": main()
