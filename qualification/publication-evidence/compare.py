#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Compare a local diagnostic run with cold VM outputs and exact RV64 public bytes."""
import argparse
import hashlib
import json
import subprocess
from pathlib import Path

PLAN = ("failing_init_module_publish", "same_id_publish", "call_original", "compatible_upgrade", "call_upgraded",
        "call_after_grant_consumed")


def require(ok, message):
    if not ok:
        raise ValueError(message)


def h(value):
    return bytes(value).hex()


def compare(fixture, decoder, native_public, guest_public):
    native = native_public.read_bytes()
    require(native, "empty native public bytes")
    if guest_public is not None:
        require(guest_public.read_bytes() == native, "native/RV64 public bytes differ")
    expected = json.loads((fixture / "oracle.json").read_text())
    actual = json.loads(subprocess.check_output([str(decoder.resolve(strict=True)), "--decode", str(native_public)]))
    prefix = (Path(__file__).parent / "fixture-pin.bcs").read_bytes()
    require((fixture / "pin.bcs").read_bytes() == prefix, "fixture pin differs from the build-owned pin")
    require(prefix == bytes.fromhex(expected["pre_root"]) + expected["pre_version"].to_bytes(8, "little"),
            "reference root/version does not match fixture pin")
    require(actual["domain"] == "ranvier.publication-evidence.transcript.v1", "wrong diagnostic domain")
    vm_pin = (Path(__file__).parent / "diagnostic-vm.sha3").read_bytes()
    require(len(vm_pin) == 32 and bytes(actual["diagnostic_vm_sha3"]) == vm_pin, "wrong diagnostic VM source pin")
    require(h(actual["input_digest"]) == hashlib.sha3_256((fixture / "input.bcs").read_bytes()).hexdigest(),
            "wrong input digest")
    require(h(actual["profile_sha3"]) == expected["profile_sha3_256"], "wrong pinned profile")
    require(h(actual["parent_digest"]) == expected["post_fund_parent_sha3_256"], "wrong funded parent")
    v = expected["verifier"]
    require(v["configs_match"] is True and v["native_prod_verifier_config_sha3_256"] == expected["expected_verifier_digest"],
            "cold VM state and pinned verifier configuration differ")
    for field in ("expected_verifier_digest", "expected_deserializer_digest"):
        require(h(actual[field]) == expected[field], f"{field} differs from reference configuration")
    require((h(actual["trusted_root"]), actual["trusted_version"]) == (expected["pre_root"], expected["pre_version"]),
            "starting point differs from cold reference")
    require((h(actual["final_root"]), actual["final_version"]) == (expected["post_root"], expected["post_version"]),
            "endpoint differs from cold reference")
    require(tuple(row["step"] for row in expected["steps"]) == PLAN, "unexpected cold fixture plan")
    require(len(actual["attempts"]) == len(PLAN), "missing or extra diagnostic attempts")
    for i, (cold, run) in enumerate(zip(expected["steps"], actual["attempts"])):
        label = PLAN[i]
        require(run["index"] == i, f"{label}: attempt index")
        for field in ("txn_digest", "output_digest", "pre_root", "post_root"):
            require(h(run[field]) == cold[field], f"{label}: {field} differs from cold reference")
        for field in ("pre_version", "post_version"):
            require(run[field] == cold[field], f"{label}: {field} differs from cold reference")
        require(run["kept_success"] is (cold["status"] == "Keep(Success)"), f"{label}: unexpected status")
        require(cold["module_deletes"] == 0 and cold["module_puts"] == int(i in (1, 3)),
                f"{label}: unexpected cold module writes")
        hit = run["scoped_hit"]
        if i in (2, 4):
            require(hit is not None and hit["targeted_hits"] == 1,
                    f"{label}: expected an observed scoped hit on the just-committed module")
        else:
            require(hit is None, f"{label}: unexpected scoped comparison")
        pub = run["publication"]
        if i not in (1, 3):
            require(pub is None, f"{label}: unexpected publication")
            continue
        require(pub is not None and len(pub["modules"]) == cold["module_puts"], f"{label}: missing or extra publication")
        require(pub["verifier_digest"] == actual["expected_verifier_digest"] and
                pub["deserializer_digest"] == actual["expected_deserializer_digest"], f"{label}: staging configuration mismatch")
        observed, = pub["modules"]
        written, = cold["module_changes"]
        require(h(observed["address"]) == written["address"].removeprefix("0x").zfill(64) and
                observed["name"] == written["name"], f"{label}: wrong module ID")
        require(observed["change"] == written["change"] and observed["len"] == written["len"],
                f"{label}: wrong operation or length")
        old = observed["old_digest"]
        require((None if old is None else h(old)) == written["old_digest"] and
                h(observed["new_digest"]) == written["new_digest"], f"{label}: wrong old or new module digest")
    return hashlib.sha256(native).hexdigest()


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for arg in ("fixture", "decoder", "native_public"):
        p.add_argument(arg, type=Path)
    p.add_argument("--guest-public", type=Path, help="actual bytes from the execute-only RV64 run")
    args = p.parse_args()
    digest = compare(**vars(args))
    scope = "native and RV64" if args.guest_public is not None else "native only"
    print(f"{len(PLAN)} cold-reference steps match ({scope}); public SHA-256 {digest}.")


if __name__ == "__main__":
    main()
