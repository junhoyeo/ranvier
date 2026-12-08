# /// script
# requires-python = ">=3.11"
# dependencies = ["eth-account==0.13.7", "xxhash==3.6.0"]
# ///
# SPDX-License-Identifier: AGPL-3.0-or-later
"""WIP direct native capability replay; no chain RPC, signing or proving.

This module is not a standalone trust boundary. Only the B evidence verifier
may pass a directly authenticated publication result. The exporter and all
fixture snapshots are fixed to the reviewed, privately retained rebuild.
"""
import hashlib
import json
import os
import re
import subprocess
import tempfile
from pathlib import Path

import native_publication_b as b
import native_settlement as native
import private_settlement as core
import retrospective_deposit_assemble as safe

# Fixed cryptographic artifact pin; never accept a caller-supplied binary hash.
EXPORTER_SHA256="d2e99c08c8d161c48d7bbe089dafc3d6987271152502330e6858cab96ac7509d"
EXPORTER_SIZE=100751856
PROTECTED_MANIFEST_SHA256="1b0845c2511068e328a49f75a70edb340d9eae7db39b694b06f033430ecb1f95"
RUN=native.RUN_DIR
PROTECTED=RUN/"b-capability-replay-d2e99c08"
EXPORTER=PROTECTED/"inputs/exporter"
SOURCE=Path(__file__).resolve().parents[3]/"crates/ranvier-aptos-executor/examples/chain184_b_native_observation.rs"
SOURCE_SHA256="b9fab24c3b34e6fa589176c454d455071e856955d65e5963715a62d366ab049f"
REVIEW=Path("/Users/junhoyeo/ranvier-worktrees/evidence-issue-225/astra-205-B-reference-and-launch-GO-review.md")
REVIEW_SHA256="96fcafe6bb12ccb9d1384fd001a7a5aac0e7909bfd0df2a812f3f3bf4874826e"
INPUTS={"parent":(PROTECTED/"inputs/parent","e6aeffff395325d6fcc085e806fe5651083df9d5d9087cf0bc6d7e7f31c9a014",590504),
    "transactions":(PROTECTED/"inputs/transactions","8815d2d9c97794fae7a6eab410977513d5c712dd0e1f49cd2f2fd0663582202a",843),
    "expected_outputs":(PROTECTED/"inputs/expected_outputs","86875a63a5eb3d2601e13b143d495b624762b142a45df8df100b22a52cf73038",6153),
    "poststate":(PROTECTED/"inputs/poststate","f969e2f191647b8eac2e6f0a2073d0022fb5eda53b6c6821c6a22d9491809d89",591394),
    "witness":(PROTECTED/"inputs/witness","821815146efd2283f7f96034ef5b06726623a31cd7b53db1fbfd9ffdf499622e",192652)}
OBS_SHA256="2bf68aaad504435b410408bb32a12d7c930462e89dbed80f5473d4d868f728ef"
OUTPUT_SHA256="86875a63a5eb3d2601e13b143d495b624762b142a45df8df100b22a52cf73038"
PUBID="0x926249eec8a2d086456d69d2cfed9ef974753028a8bb9674c85a5b90f167ccfa"
TIMESTAMP=1796572908


def _pinned(path,expected,size=None):
    data=safe.read_no_symlinks(path)
    core.run.check(hashlib.sha256(data).hexdigest()==expected and (size is None or len(data)==size), "native replay input pin mismatch")
    return data


def _check_observation(result,outputs,publication):
    check=core.run.check
    timestamp=publication["timestamp"]
    check(publication["publication_id"]==PUBID and publication["predecessor"]=="0x"+b.A_HEAD.hex()
        and type(timestamp) is int and timestamp==TIMESTAMP and timestamp < b.EXPIRY,
        "wrong authenticated B publication context")
    check(hashlib.sha256(outputs).hexdigest()==OUTPUT_SHA256 and result["diagnostic_only"] is True
        and result["pre_root"]==b.A_ROOT.hex() and result["pre_version"]==2
        and result["publication_timestamp_secs"]==timestamp and result["post_version"]==4
        and result["post_root"]=="b47f8cabee72a008d41a93ad06e21485865a808e717994e4cbd44f74ab8268db"
        and result["kept_count"]==2 and result["outputs_sha3"]==hashlib.sha3_256(outputs).hexdigest(),
        "native replay observation mismatch")
    expiration=result["expiration_timestamp_secs"]; capability=result["capability_expirations"]
    check(isinstance(expiration,list) and len(expiration)==2 and all(type(x) is int and timestamp<x<2**64 for x in expiration)
        and isinstance(capability,list) and len(capability)==2 and all(type(x) is int and timestamp<=x<2**64 for x in capability)
        and expiration==[b.EXPIRY,b.EXPIRY] and capability==[2**64-1,2**64-1],
        "B transaction or capability expired or differs from reviewed replay")
    return {"transaction_expirations":expiration,"capability_expirations":capability}


def _sandbox(writable):
    core.run.check(writable.is_absolute() and not any(ord(c)<32 for c in str(writable)), "invalid sandbox path")
    return ("(version 1)(allow default)(deny network*)(deny file-write*)"
        + "(allow file-write* (subpath "+json.dumps(str(writable),ensure_ascii=False)
        + ") (literal \"/dev/null\") (literal \"/dev/tty\"))")


def replay_authenticated(publication):
    """Re-execute the reviewed exporter against pinned private snapshots.

    `publication` must come directly from the B evidence verifier; the fixed
    stored timestamp is trusted under its runtime/contract assumption.
    """
    core.run.check(isinstance(EXPORTER_SHA256,str) and re.fullmatch(r"[0-9a-f]{64}",EXPORTER_SHA256) is not None,
        "reviewed B native replay executable pin unavailable")
    core.run.check(publication["publication_id"]==PUBID and publication["predecessor"]=="0x"+b.A_HEAD.hex()
        and type(publication["timestamp"]) is int and publication["timestamp"]==TIMESTAMP,
        "wrong authenticated B publication context")
    source=_pinned(SOURCE,SOURCE_SHA256); review=_pinned(REVIEW,REVIEW_SHA256)
    manifest_bytes=_pinned(PROTECTED/"input-manifest.json",PROTECTED_MANIFEST_SHA256)
    manifest=json.loads(manifest_bytes)
    expected_inputs={name:{"sha256":digest,"size":size} for name,(_,digest,size) in INPUTS.items()}
    expected_inputs["exporter"]={"sha256":EXPORTER_SHA256,"size":EXPORTER_SIZE}
    core.run.check(manifest["inputs"]==expected_inputs and manifest["authenticated_timestamp"]==TIMESTAMP
        and manifest["source_commit"]=="7abc5cd7b9973552cdb4f2ca1ee5d8b704dffc26", "wrong replay manifest")
    binary=_pinned(EXPORTER,EXPORTER_SHA256,EXPORTER_SIZE)
    inputs={name:_pinned(path,digest,size) for name,(path,digest,size) in INPUTS.items()}
    with tempfile.TemporaryDirectory(prefix="ranvier-b-capability-") as temp:
        scratch=Path(temp).resolve(); input_dir=scratch/"inputs"; tools=scratch/"tools"; output=scratch/"output"
        for folder in (input_dir,tools,output):folder.mkdir(mode=0o700)
        executable=Path(core.snapshot_executable(tools,"native-replay",binary))
        for name,data in inputs.items():
            path=input_dir/name;path.write_bytes(data);path.chmod(0o400)
        input_dir.chmod(0o500);executable.chmod(0o500);tools.chmod(0o500)
        tmp=output/"tmp";tmp.mkdir(mode=0o700)
        out=output/"replayed.bcs";obs=output/"observation.json"
        command=["/usr/bin/nice","-n","10","/usr/bin/sandbox-exec","-p",_sandbox(output),
            str(executable),*(str(input_dir/name) for name in ("parent","transactions","expected_outputs","poststate","witness")),
            str(publication["timestamp"]),str(out),str(obs)]
        subprocess.run(command,cwd=scratch,check=True,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
            env={"PATH":"/usr/bin:/bin","HOME":str(output),"TMPDIR":str(tmp)})
        for name,(_,expected,size) in INPUTS.items():_pinned(input_dir/name,expected,size)
        _pinned(executable,EXPORTER_SHA256,EXPORTER_SIZE)
        out_bytes=_pinned(out,OUTPUT_SHA256,6153);obs_bytes=_pinned(obs,OBS_SHA256)
        details=_check_observation(json.loads(obs_bytes),out_bytes,publication)
    return {"scope":"direct pinned native replay, dependent on authenticated publication input",
        "source_sha256":hashlib.sha256(source).hexdigest(),"review_sha256":hashlib.sha256(review).hexdigest(),
        "manifest_sha256":hashlib.sha256(manifest_bytes).hexdigest(),
        "binary_sha256":hashlib.sha256(binary).hexdigest(),"observation_sha256":hashlib.sha256(obs_bytes).hexdigest(),
        "outputs_sha256":hashlib.sha256(out_bytes).hexdigest(),"timestamp":publication["timestamp"],**details}
