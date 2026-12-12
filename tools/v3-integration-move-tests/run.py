#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Run Move unit tests against a fresh v3 integration framework copy.

The genesis recipe stays unchanged: tests are spliced only into a private,
newly materialized copy. Upstream friend test modules come from the same
pinned Aptos revision. The exit-recipient package's own tests run against the
same copy. The output receipt records the pre-splice module hash and each run's
pass count; any failure or a count other than the expected one exits nonzero.
"""
import argparse
import hashlib
import io
import json
from pathlib import Path
import re
import subprocess
import sys
import tarfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import materialize_v3_integration as recipe  # noqa: E402

FRAMEWORK = Path("aptos-move/framework")
# Upstream modules named by framework friend declarations. They are compiled
# only so the test build links; none of their tests are selected below.
FRIEND_TESTS = (
    "aptos-framework/tests/account_abstraction_tests.move",
    "aptos-framework/tests/function_info_tests.move",
    "move-stdlib/tests/mem_tests.move",
    "aptos-stdlib/tests/cryptography/keyless_tests.move",
    "aptos-stdlib/tests/cryptography/federated_keyless_tests.move",
)
SPLICES = {
    "aptos-framework/sources/tao_deposit.move": HERE / "tao_deposit_tests.move",
    "aptos-framework/sources/transaction_fee.move": HERE / "transaction_fee_tests.move",
}
# Exact counts: a deleted or skipped test fails the run. The transaction_fee
# filter is a substring match and also selects three 0x1::stake fee tests.
FILTERS = {"tao_deposit": 8, "tao_withdraw": 8, "transaction_fee": 16}
# These patch-resident tests are selected by module and test prefix. The run
# fails unless the passing names are exactly these.
EXACT_TESTS = {
    "transaction_validation::v3_legacy_": (
        "payer_equal_rejected", "payer_simulation_rejected", "payer_zero_rejected",
        "unified_equal_rejected", "unified_simulation_rejected", "unified_zero_rejected",
    ),
    "aptos_governance::v3_": (
        "force_end_epoch_testnet_path_is_disabled", "testnet_signer_is_disabled",
    ),
}
EXIT_RECIPIENT_TESTS = 5
PASSED = re.compile(r"^\[ PASS    \] (\S+)$", re.MULTILINE)
RESULT = re.compile(r"Test result: OK\. Total tests: (\d+); passed: (\d+); failed: 0")


def sha3(data: bytes) -> str:
    return hashlib.sha3_256(data).hexdigest()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--upstream", type=Path, required=True)
    parser.add_argument("--aptos", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    out = args.out.resolve()
    sources = out / "sources"
    recipe.materialize(args.upstream, sources)
    framework = sources / FRAMEWORK
    archive = subprocess.check_output(
        ["git", "-C", str(args.upstream), "archive", recipe.PIN,
         *[str(FRAMEWORK / path) for path in FRIEND_TESTS]]
    )
    with tarfile.open(fileobj=io.BytesIO(archive)) as tar:
        for member in tar:
            if member.isfile():
                text = tar.extractfile(member).read().decode()
                text = recipe.COIN_IDS.sub(lambda match: recipe.RENAMES[match[0]], text)
                destination = sources / member.name
                destination.parent.mkdir(parents=True, exist_ok=True)
                destination.write_text(text)
    spliced = {}
    for relative, fragment in SPLICES.items():
        path = framework / relative
        original = path.read_bytes()
        body = original.decode().rstrip()
        if not body.endswith("}"):
            raise ValueError(f"unexpected module ending: {relative}")
        path.write_text(body[:-1].rstrip() + "\n" + fragment.read_text() + "}\n")
        spliced[relative] = {"original_sha3_256": sha3(original),
                             "tests_sha3_256": sha3(fragment.read_bytes())}
    runs = [(name, framework / "aptos-framework", ["--filter", name], expected)
            for name, expected in FILTERS.items()]
    runs += [(name, framework / "aptos-framework", ["--filter", name], len(names))
             for name, names in EXACT_TESTS.items()]
    runs.append(("exit_recipient", sources / "exit-recipient", [], EXIT_RECIPIENT_TESTS))
    results = []
    for name, package, extra, expected in runs:
        run = subprocess.run(
            [str(args.aptos), "move", "test", "--package-dir", str(package),
             "--skip-fetch-latest-git-deps", *extra],
            capture_output=True, text=True,
        )
        output = run.stdout + run.stderr
        (out / f"{re.sub(r'[^A-Za-z0-9_]+', '_', name).strip('_')}.log").write_text(output)
        match = RESULT.search(output)
        passed = run.returncode == 0 and match is not None and int(match[1]) == int(match[2]) == expected
        if name in EXACT_TESTS:
            expected_names = sorted(f"0x1::{name}{test}" for test in EXACT_TESTS[name])
            passed = passed and sorted(PASSED.findall(output)) == expected_names
        results.append({"filter": name, "exit": run.returncode, "passed": passed, "expected": expected,
                        "tests": int(match[1]) if match else None})
    receipt = {"aptos_revision": recipe.PIN, "aptos_cli_sha256": hashlib.sha256(args.aptos.read_bytes()).hexdigest(),
               "spliced": spliced, "results": results}
    (out / "receipt.json").write_text(json.dumps(receipt, indent=2) + "\n")
    print(json.dumps(results))
    if not all(result["passed"] for result in results):
        raise SystemExit(1)


if __name__ == "__main__":
    main()
