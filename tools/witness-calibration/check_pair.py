#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Check independently pinned local pair artifacts; does not execute a VM."""
import argparse
import hashlib
import json
from pathlib import Path
from make_case import hash32, u64
from preflight import read_regular


def sha3(data):
    return hashlib.sha3_256(data).digest()


def require(condition, message):
    if not condition:
        raise ValueError(message)


def object_with_bytes(path, limit, expected_sha3):
    data = read_regular(path, limit)
    require(sha3(data) == expected_sha3, f"independent pin mismatch: {path}")
    value = json.loads(data)
    require(isinstance(value, dict) and value, f"expected nonempty object: {path}")
    return value


def artifact_map(source_root, compiler, expected_compiler, expected_map, max_artifact):
    require(isinstance(compiler.get("version"), str) and compiler["version"], "missing compiler version")
    require(compiler.get("compiler_sha256") == expected_compiler.hex(), "compiler pin mismatch")
    artifacts = compiler.get("artifacts_sha256")
    require(isinstance(artifacts, dict) and artifacts, "missing artifact map")
    for name, digest in artifacts.items():
        require(isinstance(name, str) and name and isinstance(digest, str)
            and len(digest) == 64 and all(c in "0123456789abcdef" for c in digest),
            "invalid artifact entry")
    encoded = json.dumps(artifacts, sort_keys=True, separators=(",", ":")).encode()
    require(hashlib.sha256(encoded).digest() == expected_map, "artifact-map pin mismatch")
    root = source_root.resolve(strict=True)
    require(root.is_dir(), "source root is not a directory")
    for name, digest in artifacts.items():
        relative = Path(name)
        require(not relative.is_absolute() and all(p not in ("", ".", "..") for p in relative.parts),
            "invalid artifact path")
        candidate = root
        for part in relative.parts:
            candidate = candidate / part
            require(not candidate.is_symlink(), "symlink in artifact path")
        actual = read_regular(candidate, max_artifact)
        require(hashlib.sha256(actual).hexdigest() == digest, f"artifact content mismatch: {name}")
    return artifacts


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("left", type=Path)
    p.add_argument("right", type=Path)
    p.add_argument("--left-source-root", type=Path, required=True)
    p.add_argument("--right-source-root", type=Path, required=True)
    p.add_argument("--signed-sha3", type=hash32, required=True)
    p.add_argument("--left-root", type=hash32, required=True)
    p.add_argument("--right-root", type=hash32, required=True)
    p.add_argument("--left-manifest-sha3", type=hash32, required=True)
    p.add_argument("--right-manifest-sha3", type=hash32, required=True)
    p.add_argument("--left-compiler-record-sha3", type=hash32, required=True)
    p.add_argument("--right-compiler-record-sha3", type=hash32, required=True)
    p.add_argument("--left-reads-sha3", type=hash32, required=True)
    p.add_argument("--right-reads-sha3", type=hash32, required=True)
    p.add_argument("--compiler", type=Path, required=True)
    p.add_argument("--compiler-sha256", type=hash32, required=True)
    p.add_argument("--artifact-map-sha256", type=hash32, required=True,
                   help="SHA-256 of sorted compact JSON artifacts_sha256 mapping")
    p.add_argument("--parent-config-sha256", type=hash32, required=True,
                   help="SHA-256 of sorted compact JSON parent_config mapping")
    p.add_argument("--publisher", type=hash32, required=True)
    p.add_argument("--caller", type=hash32, required=True)
    p.add_argument("--parent-version", type=u64, required=True)
    p.add_argument("--blob-key-bcs-hex", required=True)
    p.add_argument("--left-blob-bytes", type=u64, required=True)
    p.add_argument("--right-blob-bytes", type=u64, required=True)
    p.add_argument("--max-signed-bytes", type=u64, required=True)
    p.add_argument("--max-json-bytes", type=u64, required=True)
    p.add_argument("--max-reads-bytes", type=u64, required=True)
    p.add_argument("--max-artifact-bytes", type=u64, required=True)
    p.add_argument("--max-compiler-bytes", type=u64, required=True)
    a = p.parse_args()
    require(all((a.max_signed_bytes, a.max_json_bytes, a.max_reads_bytes, a.max_artifact_bytes,
        a.max_compiler_bytes, a.left_blob_bytes, a.right_blob_bytes)), "positive sizes and operator limits required")
    require(hashlib.sha256(read_regular(a.compiler, a.max_compiler_bytes)).digest() == a.compiler_sha256,
        "compiler executable differs from independent pin")
    try:
        blob_key = bytes.fromhex(a.blob_key_bcs_hex)
    except ValueError as exc:
        raise ValueError("invalid blob key hex") from exc
    require(blob_key and blob_key.hex() == a.blob_key_bcs_hex, "noncanonical blob key hex")
    signed = [read_regular(d / "transactions.bcs", a.max_signed_bytes) for d in (a.left, a.right)]
    require(signed[0] and signed[0] == signed[1] and sha3(signed[0]) == a.signed_sha3,
        "target signed bytes differ or are not independently pinned")
    manifests = [object_with_bytes(d / "manifest.json", a.max_json_bytes, pin)
                 for d, pin in ((a.left, a.left_manifest_sha3), (a.right, a.right_manifest_sha3))]
    compilers = [object_with_bytes(d / "compiler.json", a.max_json_bytes, pin)
                 for d, pin in ((a.left, a.left_compiler_record_sha3), (a.right, a.right_compiler_record_sha3))]
    for d, pin in ((a.left, a.left_reads_sha3), (a.right, a.right_reads_sha3)):
        reads = read_regular(d / "reads.bcs", a.max_reads_bytes)
        require(reads and sha3(reads) == pin, "readset pin mismatch")
    left_artifacts = artifact_map(a.left_source_root, compilers[0], a.compiler_sha256,
                                  a.artifact_map_sha256, a.max_artifact_bytes)
    right_artifacts = artifact_map(a.right_source_root, compilers[1], a.compiler_sha256,
                                   a.artifact_map_sha256, a.max_artifact_bytes)
    require(left_artifacts == right_artifacts, "compiled artifacts differ")
    require(compilers[0]["version"] == compilers[1]["version"], "compiler versions differ")
    for manifest, root, size in zip(manifests, (a.left_root, a.right_root),
                                    (a.left_blob_bytes, a.right_blob_bytes)):
        blob = manifest.get("blob")
        config = manifest.get("parent_config")
        require(manifest.get("scope") == "witness-size-calibration-no-delayed-fields-lab"
            and manifest.get("parent_root") == root.hex()
            and type(manifest.get("parent_version")) is int and manifest["parent_version"] == a.parent_version
            and isinstance(manifest.get("publisher"), str) and hash32(manifest["publisher"]) == a.publisher
            and isinstance(manifest.get("caller"), str) and hash32(manifest["caller"]) == a.caller
            and type(manifest.get("chain_id")) is int and manifest["chain_id"] == 4
            and type(manifest.get("transaction_count")) is int and manifest["transaction_count"] == 2
            and type(manifest.get("prerequisite_count")) is int and manifest["prerequisite_count"] == 8
            and isinstance(blob, dict) and blob and type(blob.get("requested_bytes")) is int
            and blob["requested_bytes"] == size and blob.get("state_key_bcs_hex") == blob_key.hex()
            and type(blob.get("value_bytes")) is int and blob["value_bytes"] > size
            and isinstance(blob.get("value_sha3"), str) and len(blob["value_sha3"]) == 64
            and hash32(blob["value_sha3"]).hex() == blob["value_sha3"]
            and blob.get("caller_read") is True and isinstance(config, dict) and config,
            "missing or mismatched case fields")
        for name in ("features.bcs", "gas-v2.bcs"):
            item = config.get(name)
            require(isinstance(item, dict) and item.get("present") is True
                and isinstance(item.get("sha256"), str) and len(item["sha256"]) == 64
                and hash32(item["sha256"]).hex() == item["sha256"]
                and isinstance(item.get("sha3_256"), str) and len(item["sha3_256"]) == 64
                and hash32(item["sha3_256"]).hex() == item["sha3_256"],
                "invalid required config entry")
        require(config.get("gas-v1.bcs") == {"present": False}, "gas v1 absence not pinned")
        config_bytes = json.dumps(config, sort_keys=True, separators=(",", ":")).encode()
        require(hashlib.sha256(config_bytes).digest() == a.parent_config_sha256,
            "parent config differs from independent pin")
    require(a.left_root != a.right_root and a.left_blob_bytes != a.right_blob_bytes,
        "expected distinct roots and sizes")
    print("pinned metadata, readset bytes and compiled artifacts match; native/sparse replay, "
          "closure and independent oracle remain required")


if __name__ == "__main__":
    main()
