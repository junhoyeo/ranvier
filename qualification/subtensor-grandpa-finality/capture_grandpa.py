# /// script
# requires-python = ">=3.11"
# dependencies = ["xxhash==3.6.0"]
# ///
"""Capture real GRANDPA finality from a new isolated spec-498 authority dev chain.

This driver starts a fresh disposable development chain with the pinned release
runtime and the node's real authority configuration: NO `--sealing` flag (the
pinned node's service starts the GRANDPA voter only when `sealing.is_none()`;
any `--sealing` value selects the manual-seal worker, which advances
`chain_getFinalizedHead` without storing any GRANDPA justification), real Aura
authoring, and a keystore holding the dev chain's two public authority fixture
keys from `authority_keys_from_seed("One")`: sr25519 //One for Aura and
ed25519 //One for GRANDPA. It does not reuse, re-label or extend the
manual-seal chain captured for #180: the database, container and blocks are
new. The pinned dev genesis is identical (same spec and same release Wasm), so
the independently derivable trust anchor is the pinned genesis hash, not any
prior capture. No public RPC, no network, no pull, no operator key and no
transaction is used. The node runs with one GRANDPA authority (5Caq1V1MnhfN
NoGza9sqx1so37LNq2N5xMeR7xpVpv7Nqgnf, weight 1, the ed25519 development
fixture key //One embedded in the pinned dev chain spec patch).

The captured evidence is raw: exported SignedBlock records (headers and FRNK
justifications read from the node database after stopping the node) plus the
RPC observations. Verification is NOT done here; it is done offline by
`src/lib.rs` (cargo test) against the spec-derived genesis, authority set and
set id. The node's own reports are only cross-checks.
"""

import argparse
import hashlib
import json
import os
import secrets
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

import xxhash

IMAGE = "ghcr.io/raofoundation/subtensor-localnet@sha256:fbe5ff50a1e9ced01aaa39f53d9e4661612c333469caad6fe12717df15d29422"
IMAGE_ID = "sha256:fbe5ff50a1e9ced01aaa39f53d9e4661612c333469caad6fe12717df15d29422"
BINARY = "/target/non-fast-runtime/release/node-subtensor"
SHA256 = "7521dae347c93a9d380c9216afc260ff7a272afd10331f734305c9eb95f04f1e"
CODE_HASH = "0x40d46b2ecf0242659b043822302ba9a9932ef7839bf65ef349706747c911121d"
GENESIS = "0x3b583a9dd0bc8348551c8595b88b0b9da166f2c6a78383cd2a268abd61133650"
# Public development fixture keys from the pinned dev chain spec patch
# (`authority_keys_from_seed("One")` in the pinned node's localnet chain
# spec); never wallets read from the environment. The GRANDPA authority is
# ed25519 //One (16f97016..., SS58 5Caq1V1M...); the Aura authoring authority
# is sr25519 //One (ac859f8a...).
AUTHORITY_GRANDPA_ED25519 = "16f97016bbea8f7b45ae6757b49efc1080accc175d8f018f9ba719b60b0815e4"
AUTHORITY_GRANDPA_SS58 = "5Caq1V1MnhfNNoGza9sqx1so37LNq2N5xMeR7xpVpv7Nqgnf"
AURA_SR25519_ONE = "ac859f8a216eeb1b320b4c76d118da3d7407fa523484d0a980126d3b4d0d220a"
ROOT = Path(__file__).resolve().parent
FIXTURES = ROOT / "fixtures"
SOCKET = Path("/var/run/docker.sock")
if not SOCKET.is_socket():
    SOCKET = Path.home() / ".docker/run/docker.sock"
DOCKER = ["docker", "--host", f"unix://{SOCKET}"]


def check(condition, why):
    if not condition:
        raise ValueError(why)


def run(args, **kwargs):
    return subprocess.check_output(args, text=True, **kwargs).strip()


def twox128(name):
    return b"".join(
        xxhash.xxh64(name.encode(), seed=i).intdigest().to_bytes(8, "little")
        for i in range(2)
    )


def compact(value):
    if value < 1 << 6:
        return bytes([value << 2])
    if value < 1 << 14:
        return ((value << 2) | 1).to_bytes(2, "little")
    if value < 1 << 30:
        return ((value << 2) | 2).to_bytes(4, "little")
    raw = value.to_bytes((value.bit_length() + 7) // 8, "little")
    return bytes([((len(raw) - 4) << 2) | 3]) + raw


def read_compact(data, offset):
    check(offset < len(data), "truncated compact")
    mode = data[offset] & 3
    size = (1, 2, 4)[mode] if mode < 3 else (data[offset] >> 2) + 5
    raw = data[offset : offset + size]
    check(len(raw) == size, "truncated compact")
    value = int.from_bytes(raw, "little") >> 2 if mode < 3 else int.from_bytes(raw[1:], "little")
    check(compact(value) == raw, "noncanonical compact")
    return value, offset + size


def read_raw(data, offset, size):
    """Plain fixed-width little-endian integer bytes (parity-scale-codec
    `impl_endians!`); `u64`/`u32` fields are NOT compact."""
    raw = data[offset : offset + size]
    check(len(raw) == size, "truncated integer")
    return int.from_bytes(raw, "little"), offset + size


def read_u64(data, offset):
    return read_raw(data, offset, 8)


def read_u32(data, offset):
    return read_raw(data, offset, 4)


class Node:
    """JSON-RPC over `docker exec` curl on the isolated container."""

    def __init__(self, name):
        self.name = name
        self.ready = False

    def batch(self, calls):
        body = [
            {"jsonrpc": "2.0", "id": i, "method": method, "params": params}
            for i, (method, params) in enumerate(calls)
        ]
        raw = run(
            [
                *DOCKER,
                "exec",
                "-i",
                self.name,
                "curl",
                "-fsS",
                "--max-time",
                "15",
                "-H",
                "Content-Type:application/json",
                "--data",
                "@-",
                "http://127.0.0.1:9944",
            ],
            input=json.dumps(body),
        )
        return sorted(json.loads(raw), key=lambda item: item["id"])

    def rpc(self, method, *args):
        (row,) = self.batch([(method, list(args))])
        check("result" in row, row)
        return row["result"]

    def raw_rpc(self, method, *args):
        """One call preserving error bodies for API-availability evidence."""
        (row,) = self.batch([(method, list(args))])
        return row


def scale_header(header):
    """Re-encode a JSON-RPC header exactly as SCALE, like #180's driver."""
    logs = header["digest"]["logs"]
    return (
        bytes.fromhex(header["parentHash"][2:])
        + compact(int(header["number"], 16))
        + bytes.fromhex(header["stateRoot"][2:])
        + bytes.fromhex(header["extrinsicsRoot"][2:])
        + compact(len(logs))
        + b"".join(bytes.fromhex(log[2:]) for log in logs)
    )


def decode_authority_list(blob):
    """Decode `Vec<(ed25519_public, u64 weight)>` SCALE bytes: the `Vec` count
    is compact, the weight is a plain little-endian `u64`."""
    (count, offset) = read_compact(blob, 0)
    authorities = []
    for _ in range(count):
        check(offset + 32 <= len(blob), "truncated authority id")
        key = blob[offset : offset + 32]
        offset += 32
        weight, offset = read_u64(blob, offset)
        authorities.append((key.hex(), weight))
    check(offset == len(blob), "trailing authority bytes")
    return authorities


def parse_signed_block(data, offset):
    """Parse one exported SignedBlock: header, extrinsics, justifications."""
    start = offset
    parent = data[offset : offset + 32]
    offset += 32
    number, offset = read_compact(data, offset)
    state_root = data[offset : offset + 32]
    offset += 32
    extrinsics_root = data[offset : offset + 32]
    offset += 32
    (log_count, offset) = read_compact(data, offset)
    logs = []
    for _ in range(log_count):
        variant = data[offset]
        offset += 1
        if variant in (4, 5, 6):  # Consensus, Seal, PreRuntime (engine + payload)
            engine = data[offset : offset + 4]
            offset += 4
            (length, offset) = read_compact(data, offset)
            payload = data[offset : offset + length]
            offset += length
            logs.append(bytes([variant]) + engine + compact(length) + payload)
        elif variant == 0:  # Other
            (length, offset) = read_compact(data, offset)
            payload = data[offset : offset + length]
            offset += length
            logs.append(bytes([variant]) + compact(length) + payload)
        elif variant == 8:  # RuntimeEnvironmentUpdated
            logs.append(bytes([variant]))
        else:
            raise ValueError(f"unsupported digest variant {variant} at {offset - 1}")
    header_scale = (
        parent + compact(number) + state_root + extrinsics_root + compact(log_count)
    ) + b"".join(logs)
    header_hash = hashlib.blake2b(header_scale, digest_size=32).digest()
    (extrinsic_count, offset) = read_compact(data, offset)
    extrinsic_sizes = []
    for _ in range(extrinsic_count):
        (length, offset) = read_compact(data, offset)
        offset += length
        extrinsic_sizes.append(length)
    justifications = []
    option = data[offset]
    offset += 1
    if option == 1:
        (count, offset) = read_compact(data, offset)
        for _ in range(count):
            engine = data[offset : offset + 4].decode()
            offset += 4
            (length, offset) = read_compact(data, offset)
            justifications.append((engine, data[offset : offset + length]))
            offset += length
    elif option != 0:
        raise ValueError("bad justification option")
    block = {
        "number": number,
        "hash": "0x" + header_hash.hex(),
        "parent": "0x" + parent.hex(),
        "state_root": "0x" + state_root.hex(),
        "extrinsics_root": "0x" + extrinsics_root.hex(),
        "log_variants": [log[0] for log in logs],
        "extrinsics": extrinsic_count,
        "header_scale": header_scale,
        "justifications": justifications,
        "bytes": offset - start,
    }
    return block, offset


def parse_export(data):
    # The pinned export_blocks writer emits the u64 block count with plain
    # `Encode` (`output.write_all(&len.encode())`), not a Vec compact prefix.
    (count, offset) = read_u64(data, 0)
    blocks = []
    for _ in range(count):
        block, offset = parse_signed_block(data, offset)
        blocks.append(block)
    check(offset == len(data), "trailing export bytes")
    return blocks


def decode_justification(blob):
    """Decode finality-grandpa 0.16.3 GrandpaJustification SCALE bytes: the
    round is a plain `u64`, commit and precommit numbers are plain `u32`; only
    the `Vec` counts are compact."""
    (round_number, offset) = read_u64(blob, 0)
    target_hash = blob[offset : offset + 32]
    offset += 32
    target_number, offset = read_u32(blob, offset)
    (precommit_count, offset) = read_compact(blob, offset)
    precommits = []
    for _ in range(precommit_count):
        pre_target = blob[offset : offset + 32]
        offset += 32
        pre_number, offset = read_u32(blob, offset)
        signature = blob[offset : offset + 64]
        offset += 64
        authority = blob[offset : offset + 32]
        offset += 32
        precommits.append(
            {
                "target_hash": "0x" + pre_target.hex(),
                "target_number": pre_number,
                "signature": "0x" + signature.hex(),
                "authority": "0x" + authority.hex(),
            }
        )
    (ancestry_count, offset) = read_compact(blob, offset)
    votes_ancestries = []
    for _ in range(ancestry_count):
        header, offset = parse_signed_block_just_header(blob, offset)
        votes_ancestries.append(header)
    check(offset == len(blob), "trailing justification bytes")
    return {
        "round": round_number,
        "target_hash": "0x" + target_hash.hex(),
        "target_number": target_number,
        "precommits": precommits,
        "votes_ancestries": votes_ancestries,
    }


def parse_signed_block_just_header(data, offset):
    """Header-only parse used for votes_ancestries inside justifications."""
    parent = data[offset : offset + 32]
    offset += 32
    number, offset = read_compact(data, offset)
    state_root = data[offset : offset + 32]
    offset += 32
    extrinsics_root = data[offset : offset + 32]
    offset += 32
    (log_count, offset) = read_compact(data, offset)
    logs = []
    for _ in range(log_count):
        variant = data[offset]
        offset += 1
        if variant in (4, 5, 6):
            offset += 4
            (length, offset) = read_compact(data, offset)
            logs.append(bytes([variant]) + data[offset : offset + length])
            offset += length
        elif variant == 0:
            (length, offset) = read_compact(data, offset)
            logs.append(bytes([variant]) + data[offset : offset + length])
            offset += length
        elif variant == 8:
            logs.append(bytes([variant]))
        else:
            raise ValueError(f"unsupported digest variant {variant} at {offset - 1}")
    scale = parent + compact(number) + state_root + extrinsics_root + compact(log_count) + b"".join(logs)
    return {
        "hash": "0x" + hashlib.blake2b(scale, digest_size=32).hexdigest(),
        "parent": "0x" + parent.hex(),
        "number": number,
        "state_root": "0x" + state_root.hex(),
        "extrinsics_root": "0x" + extrinsics_root.hex(),
        "log_variants": [log[0] for log in logs],
    }, offset


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("wasm", type=Path)
    # The GRANDPA voter only runs when NO `--sealing` flag is given (the
    # pinned node's service gates it on `sealing.is_none()`; any `--sealing`
    # value selects the manual-seal worker, whose finality advances
    # `chain_getFinalizedHead` without ever storing a GRANDPA justification —
    # that was the recorded blocked-no-justification outcome). With the real
    # Aura authoring the voter finalizes a few blocks behind the best chain
    # and persists an FRNK justification at the first finalized block (and at
    # every `justification_generation_period` 512 boundary), so a short run
    # is enough. First finality takes ~30 s on this image.
    parser.add_argument("--want-finalized", type=int, default=2)
    parser.add_argument("--timeout", type=int, default=180)
    parser.add_argument("--db-quota-mb", type=int, default=512)
    parser.add_argument("--keep-container", action="store_true")
    args = parser.parse_args()
    wasm = args.wasm.resolve()
    check(hashlib.sha256(wasm.read_bytes()).hexdigest() == SHA256, "wrong Wasm")
    check(FIXTURES.is_dir(), "missing fixtures directory")
    check(not (FIXTURES / "evidence.json").exists(), "fixtures already captured")
    # Per-job space budget (the owner waived the old 13 GiB blanket guard):
    # this run's host footprint is ~10 MiB (fixtures, evidence, keystore) plus
    # container overhead; require a 2 GiB floor and let the watchdog enforce
    # the 5 GiB emergency stop line during the run.
    check(shutil.disk_usage(ROOT).free > 2 * 1024**3, "requires more than 2 GiB free")
    check(SOCKET.is_socket(), "local Docker Unix socket unavailable")
    check(
        run([*DOCKER, "image", "inspect", IMAGE, "--format", "{{.Id}}"]) == IMAGE_ID,
        "pinned local image missing",
    )
    node = Node("ranvier-grandpa-" + secrets.token_hex(6))
    report = {
        "image": IMAGE,
        "release_sha256": SHA256,
        "container": node.name,
        "outcome": "failed",
        # No `--sealing` flag: the GRANDPA voter is gated on `sealing.is_none()`.
        "sealing": None,
        "authoring": "aura",
        "authority_keys": "//One (sr25519 aura, ed25519 grandpa)",
        "want_finalized": args.want_finalized,
        "timeout_s": args.timeout,
        "grandpa_disabled": False,
        "grandpa_rpc_probes": {},
        "runtime_api_probes": {},
        "timeline": [],
    }
    docker = [
        *DOCKER,
        "run",
        "--pull=never",
        "--network",
        "none",
        "--no-healthcheck",
        "--read-only",
        "--tmpfs",
        "/tmp:size=256m",
        "--memory=3g",
        "--cpus=2",
        "--pids-limit=256",
        "--entrypoint",
        BINARY,
    ]
    started = False
    container_id = None
    keystore = None
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        try:
            spec = json.loads(
                run(
                    docker
                    + [
                        # `--rm` keeps the read-only build-spec container from
                        # lingering as a stopped container on shared Docker.
                        "--rm",
                        "-v",
                        f"{wasm}:/qual/runtime.wasm:ro",
                        "-e",
                        "SUBTENSOR_LOCALNET_RUNTIME_WASM=/qual/runtime.wasm",
                        IMAGE,
                        "build-spec",
                        "--chain",
                        "dev",
                        "--raw",
                        "--disable-default-bootnode",
                    ]
                )
            )
            top = spec["genesis"]["raw"]["top"]
            check(
                hashlib.sha256(bytes.fromhex(top["0x3a636f6465"][2:])).hexdigest() == SHA256,
                "spec code mismatch",
            )
            check(
                not spec["bootNodes"] and not spec["codeSubstitutes"],
                "unexpected overrides",
            )
            grandpa_key = "0x" + (twox128("Grandpa") + twox128("Authorities")).hex()
            check(grandpa_key in top, "grandpa authorities missing from raw spec")
            authorities = decode_authority_list(bytes.fromhex(top[grandpa_key][2:]))
            check(
                authorities == [(AUTHORITY_GRANDPA_ED25519, 1)],
                f"unexpected genesis grandpa authority set: {authorities}",
            )
            report["spec_authorities"] = [
                {"id": key, "weight": weight} for key, weight in authorities
            ]
            report["spec_set_id"] = 0
            spec_path = tmp / "qual.json"
            spec_path.write_text(json.dumps(spec))
            # Authority keystore: the dev chain's authorities come from
            # `authority_keys_from_seed("One")` in the pinned node's localnet
            # chain spec — sr25519 //One for Aura (block authoring) and
            # ed25519 //One for GRANDPA (the spec-pinned authority below).
            # Without the `aura` key the node seals no block; without the
            # `gran` key the voter cannot sign. `key insert` writes the
            # substrate keystore files into a host temp dir (two public
            # development fixture keys, bounded and removed after the run).
            keystore = Path(tempfile.mkdtemp(prefix="ranvier-grandpa-ks-"))
            report["keystore_files"] = []
            for scheme, key_type in (("sr25519", "aura"), ("ed25519", "gran")):
                run(
                    [
                        *DOCKER,
                        "run",
                        "--rm",
                        "--network",
                        "none",
                        "--entrypoint",
                        BINARY,
                        "-v",
                        f"{spec_path}:/qual.json:ro",
                        "-v",
                        f"{keystore}:/ks",
                        IMAGE,
                        "key",
                        "insert",
                        "--chain",
                        "/qual.json",
                        "--keystore-path",
                        "/ks",
                        "--scheme",
                        scheme,
                        "--suri",
                        "//One",
                        "--key-type",
                        key_type,
                    ]
                )
            report["keystore_files"] = sorted(
                path.name for path in keystore.iterdir()
            )
            check(
                len(report["keystore_files"]) == 2,
                "authority keystore incomplete",
            )
            # The node process is supervised by a shell so the container (and
            # its tmpfs) survives a clean node shutdown for the export below.
            # No `--sealing` flag: the GRANDPA voter only runs when
            # `sealing.is_none()` (pinned node service.rs).
            node_command = " ".join(
                [
                    BINARY,
                    "--chain",
                    "/qual.json",
                    "--validator",
                    "--base-path",
                    "/db",
                    "--keystore-path",
                    "/ks",
                    "--unsafe-force-node-key-generation",
                    "--rpc-methods",
                    "unsafe",
                    "--no-mdns",
                    "--no-telemetry",
                    "--no-prometheus",
                ]
            )
            # Fail-closed tmpfs cap probe: try to write one MiB more than the
            # database quota before starting the node. If the write succeeds,
            # the cap is not enforced on this Docker setup and the run aborts.
            cap_probe = (
                f"if dd if=/dev/zero of=/db/.cap-probe bs=1M count={args.db_quota_mb + 1} "
                "2>/tmp/probe.err; then echo DB-CAP-NOT-ENFORCED; "
                "rm -f /db/.cap-probe; exit 9; "
                "else echo DB-CAP-ENFORCED; rm -f /db/.cap-probe; fi"
            )
            # The chain database is a size-capped tmpfs: a real hard bound with
            # no host-disk footprint; exceeding the cap fails the node closed.
            container_id = run(
                docker
                + [
                    "-d",
                    "--name",
                    node.name,
                    "-v",
                    f"{spec_path}:/qual.json:ro",
                    # The keystore stays writable so the node's aura->babe key
                    # copy does not warn; it holds only the two public
                    # development fixture authority keys.
                    "-v",
                    f"{keystore}:/ks",
                    "--tmpfs",
                    f"/db:size={args.db_quota_mb}m",
                    "--entrypoint",
                    "/bin/sh",
                    IMAGE,
                    "-c",
                    # The supervisor must outlive the node: `wait` returns when
                    # the node exits, and if the shell then exits the container
                    # stops and its tmpfs (the chain database) is lost before
                    # the export. `exec sleep infinity` keeps the container
                    # alive for the in-place export after a clean shutdown.
                    f"{cap_probe}; {node_command} & echo $! > /tmp/node.pid; wait; exec sleep infinity",
                ]
            )
            started = True
            report["container_id"] = container_id
            info = json.loads(run([*DOCKER, "inspect", container_id]))[0]
            check(info["HostConfig"]["NetworkMode"] == "none", "network isolation missing")
            check(not info["HostConfig"].get("PortBindings"), "published ports")
            check(not info["NetworkSettings"].get("Ports"), "exposed ports")
            check(info["Image"] == IMAGE_ID, "wrong image")
            report["docker_inspect_isolation"] = {
                "network": "none",
                "ports": info["NetworkSettings"].get("Ports"),
                "image": info["Image"],
            }
            # The real database bound is the tmpfs cap passed above. This
            # watchdog is a *sampled* reporter and a sampled free-disk guard:
            # it stops the node if host free disk reaches the 5 GiB stop line.
            report["db_budget"] = {
                "kind": "tmpfs-size-cap",
                "quota_mb": args.db_quota_mb,
                "sampled_max_used_mb": 0,
                "sampled_free_gib": None,
            }
            stop_reason = []

            def watch():
                while not stop_reason:
                    try:
                        usage = run(
                            [*DOCKER, "exec", node.name, "du", "-sm", "/db"],
                            stderr=subprocess.DEVNULL,
                        )
                        used = int(usage.split()[0]) if usage else 0
                    except (subprocess.CalledProcessError, ValueError):
                        used = 0
                    free = shutil.disk_usage("/").free
                    report["db_budget"]["sampled_max_used_mb"] = max(
                        report["db_budget"]["sampled_max_used_mb"], used
                    )
                    report["db_budget"]["sampled_free_gib"] = round(free / 1024**3, 2)
                    if free <= 5 * 1024**3:
                        stop_reason.append("free disk reached the 5 GiB stop")
                    if stop_reason:
                        subprocess.run([*DOCKER, "stop", node.name], check=False, timeout=30)
                        return
                    time.sleep(2.0)

            watchdog = threading.Thread(target=watch, daemon=True)
            watchdog.start()
            for _ in range(90):
                if stop_reason:
                    raise ValueError(f"watchdog stopped the node: {stop_reason[0]}")
                logs = run([*DOCKER, "logs", node.name])
                check(
                    "DB-CAP-NOT-ENFORCED" not in logs,
                    "tmpfs database cap is not enforced on this Docker setup",
                )
                report["db_budget"]["cap_probe"] = (
                    "enforced" if "DB-CAP-ENFORCED" in logs else "pending"
                )
                try:
                    if node.rpc("eth_chainId") == "0x2a":
                        break
                except subprocess.CalledProcessError:
                    # `docker inspect` succeeds on exited containers, so the
                    # fail-fast check must read the live running state.
                    check(
                        run(
                            [
                                *DOCKER,
                                "inspect",
                                node.name,
                                "--format",
                                "{{.State.Running}}",
                            ]
                        )
                        == "true",
                        "node exited before RPC",
                    )
                time.sleep(0.5)
            probe_error = run(
                [*DOCKER, "exec", node.name, "cat", "/tmp/probe.err"],
                stderr=subprocess.DEVNULL,
            )
            report["db_budget"]["cap_probe_stderr_tail"] = probe_error[-200:]
            genesis = node.rpc("chain_getBlockHash", 0)
            code = node.rpc("state_getStorageHash", "0x3a636f6465", genesis)
            runtime = node.rpc("state_getRuntimeVersion", genesis)
            check(
                code == CODE_HASH
                and genesis == GENESIS
                and runtime.get("specVersion") == 498
                and runtime.get("stateVersion") == 1
                and runtime.get("transactionVersion") == 2
                and node.rpc("eth_chainId") == "0x2a"
                and node.rpc("system_health")["peers"] == 0,
                "identity mismatch",
            )
            # Interval sealing authors block 1 immediately, so the fresh-chain
            # check must pin block 0 to the spec-derived genesis, not the head.
            check(node.rpc("chain_getBlockHash", 0) == genesis, "not fresh genesis")
            report.update(
                substrate_genesis=genesis,
                spec_version=runtime["specVersion"],
                state_version=runtime["stateVersion"],
                transaction_version=runtime["transactionVersion"],
                code_hash=code,
                chain_id=42,
                peers=0,
            )
            node.ready = True

            # Finality proof API availability: exact responses are the evidence.
            for method, params in (
                ("grandpa_proveFinality", [genesis]),
                ("grandpa_roundState", []),
                ("grandpa_subscribeJustifications", []),
            ):
                report["grandpa_rpc_probes"][method] = node.raw_rpc(method, *params)
            for method in ("GrandpaApi_grandpa_authorities", "GrandpaApi_current_set_id"):
                row = node.raw_rpc("state_call", method, "0x", genesis)
                report["runtime_api_probes"][f"{method}@genesis"] = row
                if "result" in row:
                    blob = bytes.fromhex(row["result"][2:])
                    decoded = decode_authority_list(blob) if "authorities" in method else read_u64(blob, 0)[0]
                    report["runtime_api_probes"][f"{method}@genesis"]["decoded"] = (
                        [{"id": k, "weight": w} for k, w in decoded]
                        if isinstance(decoded, list)
                        else decoded
                    )

            deadline = time.monotonic() + args.timeout
            finalized = genesis
            while time.monotonic() < deadline:
                if stop_reason:
                    raise ValueError(f"watchdog stopped the node: {stop_reason[0]}")
                finalized = node.rpc("chain_getFinalizedHead")
                fin_header = node.rpc("chain_getHeader", finalized)
                finalized_number = int(fin_header["number"], 16)
                report["timeline"].append(
                    {
                        "elapsed": round(time.monotonic() - (deadline - args.timeout), 1),
                        "finalized": finalized,
                        "finalized_number": finalized_number,
                    }
                )
                if finalized_number >= args.want_finalized:
                    break
                time.sleep(1.0)
            finalized_number = int(node.rpc("chain_getHeader", finalized)["number"], 16)
            report["node_finalized_head"] = finalized
            report["node_finalized_number"] = finalized_number
            report["timeout"] = finalized_number < args.want_finalized

            if finalized_number == 0:
                # Blocked interface: the pinned node did not advance GRANDPA
                # finality in this mode. Record and stop without exporting.
                report["outcome"] = "blocked-no-finality"
                print(json.dumps({"outcome": report["outcome"], "finalized": 0}))
                return

            # The node persists a justification with the first finalized block
            # and at every justification-period (512) boundary, so the
            # observed finalized head usually sits past the last block that
            # actually carries one. Walk back to the nearest
            # justification-bearing block and cut the capture there: later
            # blocks are finalized by commits whose justifications the node
            # did not persist, so they are not justification-backed evidence.
            justified = None
            for number in range(finalized_number, 0, -1):
                block_hash = node.rpc("chain_getBlockHash", number)
                signed = node.rpc("chain_getBlock", block_hash)
                if signed.get("justifications"):
                    justified = (block_hash, number)
                    break
            check(justified is not None, "no stored justification below the finalized head")
            finalized, finalized_number = justified
            report["finalized_head"] = finalized
            report["finalized_number"] = finalized_number

            headers = {}
            for n in range(0, finalized_number + 1):
                block = node.rpc("chain_getBlockHash", n)
                header = node.rpc("chain_getHeader", block)
                encoded = scale_header(header)
                check(
                    "0x" + hashlib.blake2b(encoded, digest_size=32).hexdigest() == block,
                    "SCALE header hash mismatch",
                )
                headers[n] = {"hash": block, "header": header, "scale": "0x" + encoded.hex()}
            report["rpc_headers"] = headers
            report["runtime_api_probes"]["GrandpaApi_grandpa_authorities@finalized"] = node.raw_rpc(
                "state_call", "GrandpaApi_grandpa_authorities", "0x", finalized
            )
            row = report["runtime_api_probes"]["GrandpaApi_grandpa_authorities@finalized"]
            if "result" in row:
                decoded = decode_authority_list(bytes.fromhex(row["result"][2:]))
                row["decoded"] = [{"id": k, "weight": w} for k, w in decoded]
            report["runtime_api_probes"]["GrandpaApi_current_set_id@finalized"] = node.raw_rpc(
                "state_call", "GrandpaApi_current_set_id", "0x", finalized
            )
            row = report["runtime_api_probes"]["GrandpaApi_current_set_id@finalized"]
            if "result" in row:
                row["decoded"] = read_u64(bytes.fromhex(row["result"][2:]), 0)[0]

            # Stop only the node process (the container and its tmpfs stay
            # alive), then export from the released database in place.
            run(
                [
                    *DOCKER,
                    "exec",
                    node.name,
                    "/bin/sh",
                    "-c",
                    "kill -TERM $(cat /tmp/node.pid)",
                ]
            )
            exited = False
            for _ in range(60):
                state = run(
                    [
                        *DOCKER,
                        "exec",
                        node.name,
                        "/bin/sh",
                        "-c",
                        "kill -0 $(cat /tmp/node.pid) 2>/dev/null && echo running || echo exited",
                    ]
                )
                if state == "exited":
                    exited = True
                    break
                time.sleep(0.5)
            check(exited, "node process did not exit after SIGTERM")
            run(
                [
                    *DOCKER,
                    "exec",
                    node.name,
                    BINARY,
                    "export-blocks",
                    "--chain",
                    "/qual.json",
                    "--base-path",
                    "/db",
                    "--binary",
                    "--to",
                    str(finalized_number),
                    "/tmp/export.bin",
                ]
            )
            # `docker cp` cannot read files on a running container's tmpfs
            # (verified on this Docker setup: the daemon only sees the
            # container's root filesystem, not its runtime mount namespace),
            # so bound the size first and stream the bytes out over
            # `docker exec` in binary mode.
            size = int(
                run([*DOCKER, "exec", node.name, "stat", "-c", "%s", "/tmp/export.bin"])
            )
            # Hard acceptance bound for the exported bytes: the run fails and
            # no fixtures are written if it is exceeded.
            check(size <= 4 * 1024 * 1024, "export exceeded its bounded budget")
            export = subprocess.check_output(
                [*DOCKER, "exec", node.name, "cat", "/tmp/export.bin"]
            )
            check(len(export) == size, "export size changed while streaming")
            export_path = tmp / "export.bin"
            export_path.write_bytes(export)
            report["export_bytes"] = len(export)
            blocks = parse_export(export)
            check(len(blocks) == finalized_number, "export length mismatch")
            for n, block in enumerate(blocks, start=1):
                check(block["number"] == n, "export block order mismatch")
                check(
                    block["hash"] == headers[n]["hash"],
                    f"export header differs from RPC header at {n}",
                )
                check(
                    block["state_root"] == headers[n]["header"]["stateRoot"],
                    f"export state root differs at {n}",
                )
            report["exported_blocks"] = [
                {
                    "number": b["number"],
                    "hash": b["hash"],
                    "parent": b["parent"],
                    "justifications": [
                        {"engine": engine, "hex": "0x" + blob.hex()}
                        for engine, blob in b["justifications"]
                    ],
                }
                for b in blocks
            ]
            justifications = []
            for b in blocks:
                for engine, blob in b["justifications"]:
                    check(engine == "FRNK", f"unexpected justification engine {engine}")
                    decoded = decode_justification(blob)
                    decoded["hex"] = "0x" + blob.hex()
                    decoded["block_number"] = b["number"]
                    decoded["block_hash"] = b["hash"]
                    justifications.append(decoded)
            report["justifications"] = justifications
            report["outcome"] = "pass" if justifications else "blocked-no-justification"
            if justifications:
                (FIXTURES / "subtensor.wasm").write_bytes(wasm.read_bytes())
                (FIXTURES / "genesis-top.json").write_text(
                    json.dumps({k: v for k, v in top.items() if k != "0x3a636f6465"}, sort_keys=True)
                )
                (FIXTURES / "export.bin").write_bytes(export)
        finally:
            # Preserve the capture evidence in every outcome, including failure.
            if started:
                subprocess.run([*DOCKER, "stop", node.name], check=False, timeout=30)
                if not args.keep_container:
                    subprocess.run([*DOCKER, "rm", node.name], check=False, timeout=30)
            # Remove the temporary authority-keystore directory (its two
            # public fixture keys are re-created by `key insert` on each run).
            if keystore is not None:
                shutil.rmtree(keystore, ignore_errors=True)
            try:
                (FIXTURES / "evidence.json").write_text(json.dumps(report, indent=2) + "\n")
            except Exception as exc:  # pragma: no cover - evidence preservation
                print(f"could not write evidence: {exc}", file=sys.stderr)
    print(json.dumps({"outcome": report["outcome"], "finalized": report.get("finalized_number"), "justifications": len(report.get("justifications", []))}))


if __name__ == "__main__":
    main()
