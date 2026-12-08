# /// script
# requires-python = ">=3.11"
# dependencies = ["eth-account==0.13.7", "xxhash==3.6.0"]
# ///
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Read-only negative controls for an accepted native aggregate settlement.

This tool never signs or sends a transaction.  It constructs the exact
calldata used by ``native_settlement.py`` and sends it only through the checked
local node's ``eth_call`` endpoint.  Each invocation writes one new JSON
report, including every attempted control and any setup failure.
"""
import argparse
import hashlib
import json
from pathlib import Path
import sys

from native_settlement import (
    ALITH,
    Chain,
    artifact,
    call_data,
    decode_aggregate,
    decode_transition,
    load_artifact,
    raw,
    require,
    write_new,
)


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def json_value(value):
    if isinstance(value, bytes):
        return "0x" + value.hex()
    if isinstance(value, tuple):
        return [json_value(entry) for entry in value]
    if isinstance(value, list):
        return [json_value(entry) for entry in value]
    if isinstance(value, dict):
        return {key: json_value(entry) for key, entry in value.items()}
    return value


def rpc_error(row):
    error = row.get("error", {})
    return {
        "code": error.get("code"),
        "message": error.get("message"),
        "data": json_value(error.get("data")),
    }


def is_evm_revert(error):
    message = error.get("message", "")
    code = error.get("code")
    normalized = message.lower()
    return code == 3 or "execution reverted" in normalized or "revert" in normalized


def eth_call(chain, to, payload):
    """Return a JSON-RPC observation without converting a revert to success."""
    try:
        row = chain.node.raw_rpc(
            "eth_call",
            {"from": ALITH.address, "to": to, "data": "0x" + payload.hex()},
            "latest",
        )
    except Exception as exc:  # Preserve transport/identity failures as evidence.
        return {"kind": "transport_error", "error": f"{type(exc).__name__}: {exc}"}
    if "result" in row:
        return {"kind": "success", "result": row["result"]}
    if "error" in row:
        error = rpc_error(row)
        return {"kind": "revert" if is_evm_revert(error) else "rpc_error", "error": error}
    return {"kind": "malformed_response", "response": json_value(row)}


def case(name, expected, observation, applicable=True, reason=None):
    passed = applicable and observation.get("kind") == expected
    return {
        "name": name,
        "expected": expected,
        "applicable": applicable,
        "reason": reason,
        "observation": observation,
        "passed": passed,
    }


def skipped_case(name, expected, reason, allowed=False):
    return {
        "name": name,
        "expected": expected,
        "applicable": False,
        "reason": reason,
        "observation": None,
        "passed": False,
        "allowed": allowed,
    }


def submit_case(report, name, expected, build):
    """Record one control even when constructing its calldata fails."""
    try:
        payload = build()
        report["cases"].append(case(name, expected, eth_call(report["chain"], report["deployment"]["vault"], payload)))
    except Exception as exc:
        report["cases"].append(skipped_case(name, expected, f"input preparation failed: {exc}"))


def load_submission(args):
    require(args.aggregate.is_dir(), f"aggregate directory missing: {args.aggregate}")
    require(args.children, "at least one child capture is required")
    for child in args.children:
        require(child.is_dir(), f"child capture directory missing: {child}")
    aggregate_path = args.aggregate / "public-values.bin"
    proof_path = args.aggregate / "solidity-proof.bin"
    require(aggregate_path.is_file(), f"missing aggregate public values: {aggregate_path}")
    require(proof_path.is_file(), f"missing aggregate Solidity proof: {proof_path}")
    children = [decode_transition((child / "public-values.bin").read_bytes()) for child in args.children]
    envelopes = [(child / "envelope.bcs").read_bytes() for child in args.children]
    aggregate = decode_aggregate(aggregate_path.read_bytes())
    require(aggregate["childCount"] == len(children), "aggregate child count mismatch")
    successor = "0x" + hashlib.sha256((args.children[-1] / "public-values.bin").read_bytes()).hexdigest()
    require(aggregate["successor"] == successor, "aggregate successor mismatch")
    return {
        "aggregate": aggregate,
        "children": children,
        "envelopes": envelopes,
        "proof": proof_path.read_bytes(),
        "paths": {
            "aggregate": str(args.aggregate),
            "aggregate_public_values_sha256": sha256(aggregate_path),
            "proof_sha256": sha256(proof_path),
            "children": [str(child) for child in args.children],
        },
    }


def submit_payload(vault, children, envelopes, proof):
    return call_data(vault, "submitAggregateV3", [children, envelopes, proof])


def mutate_proof(value):
    require(value, "cannot mutate an empty byte string")
    return value[:-1] + bytes([value[-1] ^ 1])


def mutate_envelope(value):
    require(value, "cannot mutate an empty byte string")
    return value[:-1] + bytes([value[-1] ^ 1])


def before_submit(args, report):
    info, vault, submission = report["deployment"], report["vault_artifact"], load_submission(args)
    report["inputs"] = submission["paths"]
    submit_case(report, "valid_submit", "success", lambda: submit_payload(
        vault, submission["children"], submission["envelopes"], submission["proof"]
    ))
    submit_case(report, "mutated_proof", "revert", lambda: submit_payload(
        vault, submission["children"], submission["envelopes"], mutate_proof(submission["proof"])
    ))

    def mutated_envelope():
        envelopes = list(submission["envelopes"])
        envelopes[0] = mutate_envelope(envelopes[0])
        return submit_payload(vault, submission["children"], envelopes, submission["proof"])

    submit_case(report, "mutated_envelope", "revert", mutated_envelope)

    if len(submission["children"]) < 2:
        report["cases"].append(skipped_case(
            "reversed_children", "revert", "requires at least two child captures", allowed=True
        ))
    else:
        submit_case(report, "reversed_children", "revert", lambda: submit_payload(
            vault,
            list(reversed(submission["children"])),
            list(reversed(submission["envelopes"])),
            submission["proof"],
        ))

    submit_case(report, "duplicated_child", "revert", lambda: submit_payload(
        vault,
        [submission["children"][0], *submission["children"]],
        [submission["envelopes"][0], *submission["envelopes"]],
        submission["proof"],
    ))

    submit_case(report, "missing_child", "revert", lambda: submit_payload(
        vault, submission["children"][:-1], submission["envelopes"][:-1], submission["proof"]
    ))


def after_submit(args, report):
    info, vault, submission = report["deployment"], report["vault_artifact"], load_submission(args)
    report["inputs"] = submission["paths"]
    expected_height = submission["children"][-1]["height"]
    expected_head = raw(submission["aggregate"]["successor"])
    observed_height = report["chain"].call(info["vault"], vault, "acceptedHeight")[0]
    observed_head = report["chain"].call(info["vault"], vault, "acceptedHead")[0]
    accepted = observed_height == expected_height and observed_head == expected_head
    report["preconditions"] = {
        "accepted_height": observed_height,
        "expected_height": expected_height,
        "accepted_head": "0x" + observed_head.hex(),
        "expected_head": "0x" + expected_head.hex(),
        "accepted": accepted,
    }
    payload = submit_payload(vault, submission["children"], submission["envelopes"], submission["proof"])
    observation = eth_call(report["chain"], info["vault"], payload)
    replay = case("identical_submit_replay", "revert", observation, applicable=accepted,
                  reason=None if accepted else "chain head does not prove this aggregate was accepted")
    report["cases"].append(replay)


def checked_receipt(chain, receipt_path, vault_address, payload):
    require(receipt_path.is_file(), f"claim receipt missing: {receipt_path}")
    receipt = json.loads(receipt_path.read_text())
    tx_hash = receipt.get("transactionHash")
    require(isinstance(tx_hash, str), "claim receipt has no transactionHash")
    observed = chain.node.rpc("eth_getTransactionReceipt", tx_hash)
    require(observed == receipt, "claim receipt differs from checked-chain receipt")
    require(receipt.get("to", "").lower() == vault_address.lower(), "claim receipt target is not the vault")
    require(int(receipt.get("status", "0"), 16) == 1, "claim receipt reverted")
    transaction = chain.node.rpc("eth_getTransactionByHash", tx_hash)
    require(transaction is not None, "claim transaction unavailable")
    require(transaction.get("to", "").lower() == vault_address.lower(), "claim transaction target is not the vault")
    transaction_data = transaction.get("input", transaction.get("data"))
    require(transaction_data == "0x" + payload.hex(), "claim transaction calldata differs from replay control")
    return {"path": str(receipt_path), "sha256": sha256(receipt_path), "transaction": tx_hash}


def after_claim(args, report):
    info, vault, chain = report["deployment"], report["vault_artifact"], report["chain"]
    require(args.outbox.is_file(), f"outbox file missing: {args.outbox}")
    require(args.payout.is_file(), f"payout evidence missing: {args.payout}")
    leaves = json.loads(args.outbox.read_text())
    require(isinstance(leaves, list) and len(leaves) == 1 and leaves[0].get("index") == 0,
            "claim control requires the one-leaf qualification outbox")
    leaf = leaves[0]
    payload = call_data(vault, "claimOutbox", [leaf, []])
    payout = json.loads(args.payout.read_text())
    receipt = checked_receipt(chain, args.claim_receipt, info["vault"], payload)
    beneficiary = "0x" + leaf["beneficiary"].removeprefix("0x")
    amount = leaf["amount"]
    require(payout.get("beneficiary", "").lower() == beneficiary.lower(), "payout beneficiary differs from outbox")
    require(payout.get("amount") == amount, "payout amount differs from outbox")
    observed_beneficiary = chain.balance(beneficiary)
    observed_vault = chain.balance(info["native_vault_account"])
    report["inputs"] = {
        "outbox": str(args.outbox), "outbox_sha256": sha256(args.outbox),
        "payout": str(args.payout), "payout_sha256": sha256(args.payout), "claim_receipt": receipt,
    }
    report["preconditions"] = {
        "beneficiary": beneficiary,
        "amount": amount,
        "payout_delta_exact": payout.get("after") == payout.get("before", -1) + amount,
        "current_beneficiary_matches_payout": observed_beneficiary == payout.get("after"),
        "current_vault_matches_payout": observed_vault == payout.get("vault_after"),
    }
    report["cases"].append(case("claim_replay", "revert", eth_call(chain, info["vault"], payload)))

    inbox = load_artifact(artifact("NativePublicationInboxV3"))
    deposit_count = chain.call(info["inbox"], inbox, "count")[0]
    _, total_deposits = chain.call(info["inbox"], inbox, "prefix", [deposit_count])
    paid_names = ("paidEscapes", "paidUnconsumedRefunds", "paidWithdrawals", "paidIssuedRefunds")
    paid = {name: chain.call(info["vault"], vault, name)[0] for name in paid_names}
    paid_total = sum(paid.values())
    ed_reserve = chain.call(info["vault"], vault, "ED_RESERVE")[0]
    expected_reserve = total_deposits - paid_total + ed_reserve
    report["reserve"] = {
        "total_deposits": total_deposits,
        "paid": paid,
        "paid_total": paid_total,
        "ed_reserve": ed_reserve,
        "expected_vault_free_rao": expected_reserve,
        "observed_vault_free_rao": observed_vault,
        "exact": observed_vault == expected_reserve,
    }
    report["cases"].append({
        "name": "payout_and_reserve_evidence",
        "expected": "receipt succeeds, beneficiary delta equals leaf amount, and reserve is exact",
        "applicable": True,
        "reason": None,
        "observation": {"receipt": receipt, "payout": payout, "reserve": report["reserve"]},
        "passed": all((
            report["preconditions"]["payout_delta_exact"],
            report["preconditions"]["current_beneficiary_matches_payout"],
            report["preconditions"]["current_vault_matches_payout"],
            report["reserve"]["exact"],
        )),
    })


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="mode", required=True)
    for name in ("before-submit", "after-submit"):
        command = sub.add_parser(name)
        command.add_argument("chain", type=Path)
        command.add_argument("deployment", type=Path)
        command.add_argument("aggregate", type=Path)
        command.add_argument("children", type=Path, nargs="+")
        command.add_argument("--out", type=Path, required=True)
    command = sub.add_parser("after-claim")
    command.add_argument("chain", type=Path)
    command.add_argument("deployment", type=Path)
    command.add_argument("outbox", type=Path)
    command.add_argument("claim_receipt", type=Path)
    command.add_argument("payout", type=Path)
    command.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    require(not args.out.exists(), f"output already exists: {args.out}")

    expected_cases = {
        "before-submit": ("valid_submit", "mutated_proof", "mutated_envelope", "reversed_children", "duplicated_child", "missing_child"),
        "after-submit": ("identical_submit_replay",),
        "after-claim": ("claim_replay", "payout_and_reserve_evidence"),
    }
    report = {"mode": args.mode, "read_only": True, "cases": [], "outcome": "FAIL"}
    try:
        require(args.deployment.is_file(), f"deployment file missing: {args.deployment}")
        report["deployment"] = json.loads(args.deployment.read_text())
        report["deployment_path"] = str(args.deployment)
        report["deployment_sha256"] = sha256(args.deployment)
        report["vault_artifact"] = load_artifact(artifact("AggregateNativeJmtVaultV3"))
        report["chain"] = Chain(args.chain)
        if args.mode == "before-submit":
            before_submit(args, report)
        elif args.mode == "after-submit":
            after_submit(args, report)
        else:
            after_claim(args, report)
    except Exception as exc:
        report["setup_error"] = f"{type(exc).__name__}: {exc}"
    finally:
        report.pop("chain", None)
        report.pop("vault_artifact", None)
        seen = {entry["name"] for entry in report["cases"]}
        for name in expected_cases[args.mode]:
            if name not in seen:
                report["cases"].append(skipped_case(name, "unavailable", report.get("setup_error", "not reached")))
        if report.get("setup_error"):
            report["outcome"] = "FAIL"
        elif report["cases"] and all(
            entry["passed"] or (not entry["applicable"] and entry.get("allowed", False))
            for entry in report["cases"]
        ):
            report["outcome"] = "PASS"
        elif report["cases"]:
            report["outcome"] = "PARTIAL"
        write_new(args.out, report)
        print(json.dumps({"outcome": report["outcome"], "output": str(args.out), "cases": len(report["cases"]) }))
        if report["outcome"] != "PASS":
            raise SystemExit(1)


if __name__ == "__main__":
    main()
