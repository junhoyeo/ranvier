# /// script
# requires-python = ">=3.11"
# dependencies = ["eth-account==0.13.7", "xxhash==3.6.0"]
# ///
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Private B diagnostic reference adapter. No guest, signing, proving or send.

Directly re-verifies A acceptance. B publication and native observations remain
UNVERIFIED. Output does not authorize proof launch or transaction submission.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path

import native_publication_b_reference as reference
import native_settlement as native
import private_settlement as core
import retrospective_deposit_collect as collector

RUN=native.RUN_DIR
A_BUNDLE=RUN/"a-acceptance-bundle-d37a433-first-descendant"
PUBLICATION_A=RUN/"publication-a-bundle-c0213ef-first-descendant"
DEPOSITS=RUN/"deposit-bundle-c0213ef-first-descendant"
B_OBSERVATION=RUN/"settlement-evidence-aeae435/publication-b-observation.json"
NATIVE_OBSERVATION=RUN/"b-native-observation-7abc5cd/observation.json"
NATIVE_OUTPUTS=RUN/"b-native-observation-7abc5cd/outputs.bcs"
NATIVE_OBSERVATION_SHA256="2bf68aaad504435b410408bb32a12d7c930462e89dbed80f5473d4d868f728ef"
NATIVE_OUTPUTS_SHA256="86875a63a5eb3d2601e13b143d495b624762b142a45df8df100b22a52cf73038"


def prepare():
    result=reference.prepare_from_files(A_BUNDLE,PUBLICATION_A,DEPOSITS,RUN,
        B_OBSERVATION,NATIVE_OBSERVATION,NATIVE_OUTPUTS)
    core.run.check(result["source_sha256"]["native_observation"]==NATIVE_OBSERVATION_SHA256
        and result["source_sha256"]["native_outputs"]==NATIVE_OUTPUTS_SHA256,
        "wrong independently observed native snapshots")
    core.run.check(result["publication_id_claim"]==reference.evidence_b.OBSERVED_ID
        and len(result["context_bcs"])==550 and len(result["expected_public"])==873
        and result["proof_launch_authorized"] is False and result["submission_authorized"] is False,
        "wrong provisional context or safety flags")
    files={"context.bcs":result["context_bcs"],"expected-public.bin":result["expected_public"]}
    report={"scope":"PROVISIONAL: B publication and native observation are UNVERIFIED; no proof or submission authority",
        "publication_id_claim":result["publication_id_claim"],
        "timestamp_claim":reference.evidence_b.OBSERVED_TIMESTAMP,
        "proof_launch_authorized":False,"submission_authorized":False,
        "source_sha256":result["source_sha256"],
        "output_sha256":{name:hashlib.sha256(data).hexdigest() for name,data in files.items()}}
    return files,report


def write_private(output,files,report):
    """No-overwrite owner-only durable output; retain partial failure evidence."""
    output=Path(output)
    core.run.check(not output.exists() and not output.is_symlink(),"output exists")
    os.mkdir(output,0o700); collector.sync_directory(output.parent)
    for name,data in [*files.items(),("report.json",collector.encoded(report))]:
        core.run.check(name in ("context.bcs","expected-public.bin","report.json"),"unexpected output name")
        fd=os.open(output/name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
        with os.fdopen(fd,"wb") as f:
            f.write(data); f.flush(); os.fsync(f.fileno())
    collector.sync_directory(output)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output",type=Path,help="new private directory in pinned run")
    args=parser.parse_args()
    core.run.check(not args.output.is_symlink(),"output is a symlink")
    output=native.in_run(args.output)
    core.run.check(not output.exists(),"output exists")
    files,report=prepare()
    write_private(output,files,report)
    print(json.dumps(report,indent=2))

if __name__ == "__main__":main()
