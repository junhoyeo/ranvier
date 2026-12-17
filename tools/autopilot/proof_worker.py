#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Durable local-only v3 proof and private-settlement worker.

The worker consumes atomically-published ``jobs/<id>.json`` files.  It never
accepts a prover command from a job: the operator-owned ``proof-worker.json``
selects the source-pinned recursive runner, ELFs, and (optionally) the isolated
private settlement chain.  Missing pins, an unsupported execution profile, or
an interrupted submission are holds, never a simulated proof or rebroadcast.

Required job shape (written with rename by the coordinator)::

  {"id":"<64 lowercase hex>","txHash":"0x…","preRoot":"0x…",
   "postRoot":"0x…","artifacts":"/absolute/path","status":"queued"}

``artifacts/proof-input.json`` is the immutable execution manifest.  It binds
the signed BCS request, native output, expected 906-byte public values and the
profile/deployment pins through SHA-256 checksums.  See ``--print-contract``.
"""

import argparse
import datetime as dt
import fcntl
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
RUN_PROOF = ROOT / "tools/recursive-integration/run_proof.py"
NATIVE_SETTLEMENT = ROOT / "tools/recursive-integration/native_settlement.py"
PUBLIC_VALUES = ROOT / "tools/recursive-integration/public_values.py"
ID_RE = re.compile(r"^[0-9a-f]{64}$")
HEX32_RE = re.compile(r"^0x[0-9a-f]{64}$")
TX_RE = re.compile(r"^0x[0-9a-fA-F]{64}$")


class Hold(Exception):
    """A durable, actionable non-retry state; not a proving failure."""


def now() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat().replace("+00:00", "Z")


def sha256(path: Path) -> str:
    with path.open("rb") as file:
        return hashlib.file_digest(file, "sha256").hexdigest()


def sha3_256(path: Path) -> str:
    with path.open("rb") as file:
        return hashlib.file_digest(file, "sha3_256").hexdigest()


def fsync_dir(path: Path) -> None:
    fd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def atomic_json(path: Path, value: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile("w", dir=path.parent, prefix=f".{path.name}.", delete=False) as file:
        json.dump(value, file, indent=2, sort_keys=True)
        file.write("\n")
        file.flush()
        os.fsync(file.fileno())
        tmp = Path(file.name)
    os.replace(tmp, path)
    fsync_dir(path.parent)


def load_json(path: Path, label: str) -> dict[str, Any]:
    try:
        value = json.loads(path.read_text())
    except (OSError, json.JSONDecodeError) as error:
        raise Hold(f"{label} is not readable JSON: {path}: {error}") from error
    if not isinstance(value, dict):
        raise Hold(f"{label} must be a JSON object: {path}")
    return value


def require_string(value: Any, label: str) -> str:
    if not isinstance(value, str) or not value:
        raise Hold(f"{label} must be a nonempty string")
    return value


def hex32(value: Any, label: str) -> str:
    value = require_string(value, label).lower()
    if not HEX32_RE.fullmatch(value):
        raise Hold(f"{label} must be a 32-byte lowercase 0x hex value")
    return value


def checked_file(item: Any, artifact_dir: Path, label: str) -> Path:
    if not isinstance(item, dict):
        raise Hold(f"proof-input.{label} must be an object with path and sha256")
    raw = require_string(item.get("path"), f"proof-input.{label}.path")
    expected = require_string(item.get("sha256"), f"proof-input.{label}.sha256").lower()
    if not re.fullmatch(r"[0-9a-f]{64}", expected):
        raise Hold(f"proof-input.{label}.sha256 must be lowercase SHA-256")
    path = Path(raw)
    if not path.is_absolute():
        path = artifact_dir / path
    try:
        path = path.resolve(strict=True)
    except OSError as error:
        raise Hold(f"proof-input.{label} path is missing: {path}") from error
    if not path.is_file() or sha256(path) != expected:
        raise Hold(f"proof-input.{label} digest mismatch: {path}")
    return path


def hex_digest(value: Any, label: str) -> str:
    value = require_string(value, label).lower().removeprefix("0x")
    if not re.fullmatch(r"[0-9a-f]{64}", value):
        raise Hold(f"{label} must be a 32-byte lowercase hex digest")
    return value


def pinned_config_file(config: dict[str, Any], path_key: str) -> Path:
    """Resolve an operator-selected executable/ELF and enforce its SHA-256 pin."""
    path = Path(require_string(config.get(path_key), f"worker.{path_key}")).resolve(strict=True)
    expected = require_string(config.get(path_key + "Sha256"), f"worker.{path_key}Sha256").lower()
    if not re.fullmatch(r"[0-9a-f]{64}", expected) or sha256(path) != expected:
        raise Hold(f"operator pin mismatch for {path_key}: {path}")
    return path


def load_decoder():
    spec = importlib.util.spec_from_file_location("ranvier_public_values", PUBLIC_VALUES)
    if spec is None or spec.loader is None:
        raise Hold("cannot load independent public-value decoder")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def profile_matches(manifest: dict[str, Any], config: dict[str, Any]) -> None:
    profile = manifest.get("profile")
    configured = config.get("profile")
    if not isinstance(profile, dict) or not isinstance(configured, dict):
        raise Hold("proof-input.profile and worker profile pins are required")
    for key in ("kind", "genesisRoot", "profileSha3", "specCommitment"):
        left, right = profile.get(key), configured.get(key)
        if left != right:
            raise Hold(f"unqualified profile: {key} differs from operator pin")
    if profile["kind"] != "ranvier-v3-generic":
        raise Hold("unsupported proof profile; only ranvier-v3-generic is admissible")
    for key in ("genesisRoot", "profileSha3", "specCommitment"):
        hex32(profile[key], f"proof-input.profile.{key}")


def deployment_matches(manifest: dict[str, Any], config: dict[str, Any], decoded: dict[str, Any]) -> None:
    deployment, pinned = manifest.get("deployment"), config.get("deployment")
    if not isinstance(deployment, dict) or not isinstance(pinned, dict):
        raise Hold("proof-input.deployment and worker deployment pins are required")
    for key in ("chainId", "vault", "queue", "instance", "executionSpecDigest"):
        if deployment.get(key) != pinned.get(key):
            raise Hold(f"unqualified deployment: {key} differs from operator pin")
        if decoded.get(key) != deployment.get(key):
            raise Hold(f"expected public values do not match deployment pin {key}")
    if not isinstance(deployment["chainId"], int) or deployment["chainId"] < 0:
        raise Hold("deployment.chainId must be a nonnegative integer")
    for key in ("vault", "queue"):
        value = require_string(deployment[key], f"deployment.{key}").lower()
        if not re.fullmatch(r"0x[0-9a-f]{40}", value):
            raise Hold(f"deployment.{key} must be a 20-byte lowercase address")
    for key in ("instance", "executionSpecDigest"):
        hex32(deployment[key], f"deployment.{key}")


def validate_operator_import(manifest: dict[str, Any], config: dict[str, Any]) -> None:
    """Only pre-authorized local fixture imports may progress to a broadcaster."""
    import_id = require_string(manifest.get("operatorImportId"), "proof-input.operatorImportId")
    allowed = config.get("operatorImportIds")
    if not isinstance(allowed, list) or import_id not in allowed:
        raise Hold("v3 work must be an operator-import fixture pre-authorized in worker configuration")


def bcs_bytes(raw: bytes) -> bytes:
    length = len(raw)
    result = bytearray()
    while length >= 128:
        result.append((length & 127) | 128)
        length >>= 7
    result.append(length)
    return bytes(result) + raw


def check_membership(signed: bytes, envelope: bytes, request: bytes, decoded: dict[str, Any]) -> None:
    """Only import the single-user Execute form (no deposits or forced prefix)."""
    if not signed or len(signed) > 1_048_576 or len(request) > 10_485_760:
        raise Hold("v3 transaction or request length outside bounds")
    # Execute variant, empty forced and deposits, exactly one user transaction.
    if envelope != bytes([1, 0, 0, 1]) + bcs_bytes(signed):
        raise Hold("signed transaction is not the sole member of the replay envelope")
    if not request.endswith(bcs_bytes(envelope)) or decoded["inputCount"] != 1 or decoded["keptCount"] != 1:
        raise Hold("request or public statement does not match the one-transaction envelope")
    # v3_general::da_commitment uses Ethereum Keccak, not NIST SHA3.
    data = b"ranvier/da-envelope/v1\x00" + len(envelope).to_bytes(8, "big") + envelope
    digest = subprocess.check_output(
        ["cast", "keccak"], input="0x" + data.hex(), text=True, timeout=15
    ).strip()
    if digest != decoded["daCommitment"]:
        raise Hold("replay envelope differs from the proved DA commitment")


def validate(job: dict[str, Any], config: dict[str, Any]) -> dict[str, Any]:
    job_id = require_string(job.get("id"), "job.id")
    if not ID_RE.fullmatch(job_id):
        raise Hold("job.id must be a stable 64-character lowercase hex identifier")
    if job.get("status") != "queued":
        raise Hold("only queued jobs can be claimed")
    tx_hash = require_string(job.get("txHash"), "job.txHash")
    if not TX_RE.fullmatch(tx_hash):
        raise Hold("job.txHash must be a 32-byte transaction hash")
    pre_root, post_root = hex32(job.get("preRoot"), "job.preRoot"), hex32(job.get("postRoot"), "job.postRoot")
    artifact_dir = Path(require_string(job.get("artifacts"), "job.artifacts"))
    if not artifact_dir.is_absolute():
        raise Hold("job.artifacts must be an absolute path")
    artifact_dir = artifact_dir.resolve(strict=True)
    manifest = load_json(artifact_dir / "proof-input.json", "proof input manifest")
    if manifest.get("schema") != 1:
        raise Hold("proof-input.schema must be 1")
    if manifest.get("txHash", "").lower() != tx_hash.lower():
        raise Hold("proof input txHash does not bind this job")
    if hex32(manifest.get("preRoot"), "proof-input.preRoot") != pre_root:
        raise Hold("proof input preRoot does not bind this job")
    if hex32(manifest.get("postRoot"), "proof-input.postRoot") != post_root:
        raise Hold("proof input postRoot does not bind this job")
    profile_matches(manifest, config)
    signed = checked_file(manifest.get("signedRequest"), artifact_dir, "signedRequest")
    envelope = checked_file(manifest.get("envelope"), artifact_dir, "envelope")
    native_output = checked_file(manifest.get("nativeOutput"), artifact_dir, "nativeOutput")
    expected = checked_file(manifest.get("expectedPublicValues"), artifact_dir, "expectedPublicValues")
    frames = manifest.get("stdinFrames")
    if not isinstance(frames, list) or len(frames) != 1:
        raise Hold("generic v3 requires exactly one request frame")
    frame_paths = [
        checked_file(frame, artifact_dir, f"stdinFrames[{index}]") for index, frame in enumerate(frames)
    ]
    raw = expected.read_bytes()
    try:
        decoded = load_decoder().decode_transition(raw)
    except (ValueError, OSError) as error:
        raise Hold(f"expected public values are not an exact canonical v3 transition: {error}") from error
    if decoded["preRoot"] != pre_root or decoded["postRoot"] != post_root:
        raise Hold("expected v3 public values do not bind the job roots")
    deployment_matches(manifest, config, decoded)
    if manifest["profile"]["specCommitment"] != decoded["executionSpecDigest"]:
        raise Hold("deployment and guest execution specifications differ")
    check_membership(signed.read_bytes(), envelope.read_bytes(), frame_paths[0].read_bytes(), decoded)
    if decoded["outputsSha3_256"].removeprefix("0x") != sha3_256(native_output):
        raise Hold("native output SHA3-256 does not equal the signed v3 transition outputsSha3_256")
    if hex_digest(manifest.get("envelopeSha3_256"), "proof-input.envelopeSha3_256") != sha3_256(envelope):
        raise Hold("envelope SHA3-256 does not match its manifest commitment")
    signed_sha256 = sha256(signed)
    if tx_hash.lower().removeprefix("0x") != signed_sha256:
        raise Hold("job txHash must equal SHA-256 of the exact signed transaction fixture")
    receipt = load_json(
        checked_file(manifest.get("executionReceipt"), artifact_dir, "executionReceipt"), "execution receipt"
    )
    if receipt.get("requestSha256") != sha256(frame_paths[0]) or receipt.get("envelopeSha3_256") != sha3_256(
        envelope
    ):
        raise Hold("execution receipt does not bind the replay request and envelope")
    if receipt.get("signedTransactionSha256") != signed_sha256 or receipt.get("outputsSha3_256") != sha3_256(
        native_output
    ):
        raise Hold("execution receipt does not bind the signed transaction and native outputs")
    validate_operator_import(manifest, config)
    runner = pinned_config_file(config, "runner")
    child_elf = pinned_config_file(config, "childElf")
    aggregator_elf = pinned_config_file(config, "aggregatorElf")
    return {
        "id": job_id,
        "artifact_dir": artifact_dir,
        "manifest": manifest,
        "signed": signed,
        "envelope": envelope,
        "native_output": native_output,
        "expected": expected,
        "frames": frame_paths,
        "runner": runner,
        "child_elf": child_elf,
        "aggregator_elf": aggregator_elf,
        "pre_root": pre_root,
        "post_root": post_root,
        "tx_hash": tx_hash,
    }


def status(path: Path, job: dict[str, Any], state: str, **extra: Any) -> dict[str, Any]:
    updated = dict(job)
    updated.update(status=state, updatedAt=now(), **extra)
    atomic_json(path, updated)
    return updated


def proof_stage(data: Path, job_id: str, name: str, inputs: list[Path], command: list[str]) -> Path:
    attempt = data / "attempts" / job_id / f"{name}-{int(time.time() * 1000)}"
    run = [sys.executable, str(RUN_PROOF), "--attempt", str(attempt)]
    for item in inputs:
        run.extend(["--input", str(item)])
    run.extend(["--", *command])
    completed = subprocess.run(run, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    if completed.returncode:
        raise RuntimeError(
            f"{name} stage failed (see {attempt / 'pipeline.log'}): {completed.stdout[-2000:]}"
        )
    receipt = load_json(attempt / "receipt.json", f"{name} supervisor receipt")
    if receipt.get("exit_code") != 0 or receipt.get("reason") or not receipt.get("inputs_unchanged"):
        raise RuntimeError(
            f"{name} supervisor did not attest successful unchanged inputs: {attempt / 'receipt.json'}"
        )
    return attempt


def settlement_acceptance(receipt: Path, expected_head: str, expected_root: str) -> Path:
    accepted = receipt.with_suffix(".accepted.json")
    value = load_json(accepted, "native settlement acceptance")
    if value.get("head") != expected_head or value.get("receipt") is None:
        raise Hold(f"native settlement acceptance is incomplete or binds a different aggregate: {accepted}")
    # The submit tool checks the vault's accepted root before it writes this file;
    # preserve the exact output root in our own journal too.
    if not isinstance(expected_root, str) or not HEX32_RE.fullmatch(expected_root):
        raise Hold("invalid expected post root while verifying settlement")
    return accepted


def settle(
    data: Path,
    job_path: Path,
    job: dict[str, Any],
    item: dict[str, Any],
    aggregate: Path,
    child: Path,
    config: dict[str, Any],
) -> dict[str, Any]:
    settlement = config.get("privateSettlement")
    if not isinstance(settlement, dict) or settlement.get("enabled") is not True:
        return {"status": "proven", "settlement": "not configured; proof retained without broadcast"}
    if settlement.get("privateTestOnly") is not True:
        raise Hold("private settlement requires privateTestOnly: true")
    chain = Path(require_string(settlement.get("chain"), "privateSettlement.chain")).resolve(strict=True)
    deployment = Path(require_string(settlement.get("deployment"), "privateSettlement.deployment")).resolve(
        strict=True
    )
    journal = data / "submissions" / f"{item['id']}.json"
    if journal.exists():
        raise Hold(f"submission journal already exists: {journal}; do not automatically rebroadcast")
    status(job_path, job, "submitting", submissionStartedAt=now())
    intent = {
        "jobId": item["id"],
        "txHash": item["tx_hash"],
        "aggregate": str(aggregate),
        "aggregateSha256": sha256(aggregate / "aggregate.bundle"),
        "createdAt": now(),
        "state": "intent",
    }
    atomic_json(journal, intent)
    receipt = journal.with_suffix(".receipt.json")
    # native_settlement.submit consumes CHILD_DIR/envelope.bcs, not an arbitrary
    # API field.  This is a digest-checked copy of the execution replay envelope.
    child_envelope = child / "envelope.bcs"
    if child_envelope.exists():
        raise Hold(f"refusing to replace existing child replay envelope: {child_envelope}")
    shutil.copyfile(item["envelope"], child_envelope)
    with child_envelope.open("rb") as file:
        os.fsync(file.fileno())
    if sha3_256(child_envelope) != hex_digest(
        item["manifest"]["envelopeSha3_256"], "proof-input.envelopeSha3_256"
    ):
        raise Hold("copied child replay envelope digest differs from execution manifest")
    command = [
        sys.executable,
        str(NATIVE_SETTLEMENT),
        "submit",
        str(chain),
        str(deployment),
        str(aggregate),
        str(child),
        "--out",
        str(receipt),
    ]
    completed = subprocess.run(command, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    if completed.returncode:
        atomic_json(
            journal, {**intent, "state": "unknown", "error": completed.stdout[-2000:], "updatedAt": now()}
        )
        raise Hold(f"settlement command ended nonzero; submission may be unknown, inspect {journal}")
    aggregate_values = load_decoder().decode_aggregate((aggregate / "public-values.bin").read_bytes())
    accepted = settlement_acceptance(receipt, aggregate_values["successor"], item["post_root"])
    atomic_json(
        journal,
        {
            **intent,
            "state": "included",
            "receipt": str(receipt),
            "accepted": str(accepted),
            "updatedAt": now(),
        },
    )
    status(
        job_path,
        job,
        "included",
        submissionReceipt=str(receipt),
        acceptedReceipt=str(accepted),
        submissionJournal=str(journal),
        includedAt=now(),
    )
    return {
        "status": "included",
        "settlementReceipt": str(receipt),
        "acceptedReceipt": str(accepted),
        "submissionJournal": str(journal),
    }


def process(data: Path, job_path: Path, config: dict[str, Any]) -> None:
    if not ID_RE.fullmatch(job_path.stem):
        raise Hold("Invalid job file name")
    lock = data / "locks" / (job_path.stem + ".lock")
    lock.parent.mkdir(parents=True, exist_ok=True)
    with lock.open("a") as lease:
        try:
            fcntl.flock(lease, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return
        job = load_json(job_path, "job")
        if job.get("status") != "queued" or job.get("kind") == "policy":
            return
        if job.get("id") != job_path.stem:
            raise Hold("Mismatched job path")
        try:
            item = validate(job, config)
            job = status(
                job_path,
                job,
                "proving",
                execution={
                    "verifiedAt": now(),
                    "nativeOutput": str(item["native_output"]),
                    "expectedPublicValues": str(item["expected"]),
                },
                startedAt=now(),
                proof=None,
                error=None,
            )
            final_dir = data / "proofs" / item["id"]
            child, aggregate = final_dir / "child", final_dir / "aggregate"
            if child.exists() or aggregate.exists():
                raise Hold(
                    f"proof output already exists at {final_dir}; manually reconcile immutable artifact"
                )
            final_dir.mkdir(parents=True, exist_ok=False)
            proof_stage(
                data,
                item["id"],
                "compressed-child",
                [item["runner"], item["child_elf"], item["expected"], *item["frames"]],
                [
                    str(item["runner"]),
                    "--compressed-child",
                    str(item["child_elf"]),
                    str(item["expected"]),
                    str(child),
                    *map(str, item["frames"]),
                ],
            )
            proof_stage(
                data,
                item["id"],
                "aggregate-groth16",
                [item["runner"], item["child_elf"], item["aggregator_elf"], child / "child.bundle"],
                [
                    str(item["runner"]),
                    "--aggregate-groth16",
                    str(item["child_elf"]),
                    str(item["aggregator_elf"]),
                    str(aggregate),
                    str(child),
                ],
            )
            aggregate_values = aggregate / "public-values.bin"
            decoded = load_decoder().decode_aggregate(aggregate_values.read_bytes())
            if decoded["preRoot"] != item["pre_root"] or decoded["postRoot"] != item["post_root"]:
                raise Hold("aggregate statement roots do not bind the queued trade")
            proof = {
                "child": str(child),
                "aggregate": str(aggregate),
                "childBundleSha256": sha256(child / "child.bundle"),
                "aggregateBundleSha256": sha256(aggregate / "aggregate.bundle"),
                "aggregatePublicValuesSha256": sha256(aggregate_values),
            }
            job = status(job_path, job, "proven", proof=proof, provenAt=now())
            settlement = settle(data, job_path, job, item, aggregate, child, config)
            status(job_path, job, settlement.pop("status"), **settlement)
        except Hold as error:
            status(job_path, job, "blocked", error=str(error), blockedAt=now())
        except Exception as error:  # retained error makes a retry explicit, never a fake receipt
            status(job_path, job, "failed", error=str(error), failedAt=now())


def contract() -> str:
    return (
        json.dumps(
            {
                "proof-input.json": {
                    "schema": 1,
                    "txHash": "job txHash",
                    "preRoot": "job root",
                    "postRoot": "job root",
                    "profile": {
                        "kind": "ranvier-v3-generic",
                        "genesisRoot": "0x…",
                        "profileSha3": "0x…",
                        "specCommitment": "0x…",
                    },
                    "deployment": {
                        "chainId": 42,
                        "vault": "0x…",
                        "queue": "0x…",
                        "instance": "0x…",
                        "executionSpecDigest": "0x…",
                    },
                    "signedRequest": {"path": "signed-transaction.bcs", "sha256": "…"},
                    "envelope": {"path": "envelope.bcs", "sha256": "…"},
                    "envelopeSha3_256": "…",
                    "nativeOutput": {"path": "outputs.bcs", "sha256": "…"},
                    "expectedPublicValues": {"path": "public-values.bin", "sha256": "…"},
                    "executionReceipt": {"path": "execution-receipt.json", "sha256": "…"},
                    "stdinFrames": [{"path": "request.bcs", "sha256": "…"}],
                    "operatorImportId": "operator-configured-fixture",
                },
                "proof-worker.json": {
                    "runner": "/absolute/recursive-aggregation-runner",
                    "runnerSha256": "…",
                    "childElf": "/absolute/qualified-child.elf",
                    "childElfSha256": "…",
                    "aggregatorElf": "/absolute/aggregator.elf",
                    "aggregatorElfSha256": "…",
                    "profile": "same four profile pins",
                    "deployment": "same five deployment pins",
                    "operatorImportIds": ["operator-configured-fixture"],
                    "privateSettlement": {
                        "enabled": False,
                        "privateTestOnly": True,
                        "chain": "/absolute/private-chain.json",
                        "deployment": "/absolute/deployment.json",
                    },
                },
            },
            indent=2,
        )
        + "\n"
    )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data", type=Path, required=True, help="worker data directory")
    parser.add_argument("--once", action="store_true", help="process each currently queued job once")
    parser.add_argument("--print-contract", action="store_true")
    parser.add_argument("--poll-seconds", type=float, default=2.0)
    args = parser.parse_args()
    if args.print_contract:
        print(contract(), end="")
        return
    if args.poll_seconds <= 0:
        parser.error("--poll-seconds must be positive")
    data = args.data.resolve()
    config_path = data / "proof-worker.json"
    while True:
        config = load_json(config_path, "worker configuration") if config_path.exists() else {}
        for job_path in sorted((data / "jobs").glob("*.json")) if (data / "jobs").exists() else []:
            job = load_json(job_path, "job")
            if job.get("kind") == "policy":
                continue
            if job.get("status") == "queued":
                process(data, job_path, config)
        if args.once:
            return
        time.sleep(args.poll_seconds)


if __name__ == "__main__":
    main()
