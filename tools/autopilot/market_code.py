# SPDX-License-Identifier: AGPL-3.0-or-later
"""Prove the deployed registry, verifier and market code at the two receipt boundaries."""

import hashlib
import json
from pathlib import Path
import subprocess
import tempfile

from native_receipts import BASE, check, raw
from native_settlement import ALITH
from verify_finalized_payout import account_code, evm_code_key, read_proof, rpc_proof

SOURCES = {
    "registry": ("src/AutopilotNativeReceipts.sol", "AutopilotNativeReceipts"),
    "market": ("src/AutopilotNativeMarket.sol", "AutopilotNativeMarket"),
    "verifier": ("upstream/src/v6.1.0-498/SP1VerifierGroth16.sol", "SP1Verifier"),
}
CALLS = {"registry": ("registry", "verifier"), "market": ("market", "registry")}


def _addresses(registration, settlement):
    check(registration["registry"] == settlement["registry"], "Registry mismatch")
    addresses = {k: registration[k] for k in ("registry", "verifier")}
    addresses["market"] = settlement["market"]
    check(all(len(raw(address)) == 20 for address in addresses.values()), "Invalid contract address")
    return addresses


def capture_code(node, registration, settlement, archive):
    """Capture only public trie nodes. Verification derives the keys and roots independently."""
    addresses = _addresses(registration, settlement)
    proofs = {"statementSha256": hashlib.sha256(raw(archive["publicValues"])).hexdigest()}
    for role, summary in (("registry", registration), ("market", settlement)):
        target = node.rpc("chain_getBlockHash", summary["block"])
        parent = node.rpc("chain_getHeader", target)["parentHash"]
        proofs[role] = {
            stage: {
                contract: rpc_proof(node, evm_code_key(addresses[contract]), at) for contract in CALLS[role]
            }
            for stage, at in (("parent", parent), ("target", target))
        }
    return proofs


def _compile():
    """Resolve Solidity AST IDs and immutable ranges from the *same* clean compilation."""
    with tempfile.TemporaryDirectory(prefix="autopilot-code-") as temp:
        out = Path(temp) / "out"
        subprocess.run(
            [
                "forge",
                "build",
                "--offline",
                "--ast",
                "-q",
                "--out",
                out,
                "--cache-path",
                Path(temp) / "cache",
                *(path for path, _ in SOURCES.values()),
            ],
            cwd=BASE,
            check=True,
            timeout=180,
        )
        templates = {}
        for role, (path, name) in SOURCES.items():
            artifact = json.loads((out / Path(path).name / (name + ".json")).read_text())
            (contract,) = [
                n
                for n in artifact["ast"]["nodes"]
                if n.get("nodeType") == "ContractDefinition" and n["name"] == name
            ]
            variables = {
                str(n["id"]): n["name"]
                for n in contract["nodes"]
                if n.get("stateVariable") and n.get("mutability") == "immutable"
            }
            refs = artifact["deployedBytecode"].get("immutableReferences", {})
            check(variables.keys() == refs.keys(), f"Unresolved immutables: {role}")
            groups = {
                variables[key]: [(v["start"], v["length"]) for v in entries] for key, entries in refs.items()
            }
            templates[role] = artifact, groups
        return templates


def _template_match(code, artifact, groups, expected_values):
    """Construct the exact expected bytes, including every copy of every immutable."""
    template = bytearray(raw(artifact["deployedBytecode"]["object"]))
    check(groups.keys() == expected_values.keys(), "Unexpected immutable names")
    for name, offsets in groups.items():
        word = expected_values[name]
        check(offsets and len(word) == 32, f"Bad immutable: {name}")
        for start, width in offsets:
            check(width == 32 and 0 <= start <= len(template) - width, "Invalid immutable width or offset")
            template[start : start + width] = word
    check(code == template, "Authenticated runtime or immutable differs from the compiled contract")


def _word(address):
    check(len(raw(address)) == 20, "Expected an EVM address")
    return raw(address).rjust(32, b"\0")


def _immutables(addresses, archive):
    before = archive["event"]["before"]
    policy = archive["kind"] == "policy"
    vault = (
        hashlib.sha256(raw(before["instance"]) + raw(before["owner"])).digest()
        if policy
        else raw(archive["publicValues"])[142:174]
    )
    return {
        "registry": {"verifier": _word(addresses["verifier"])},
        "verifier": {},
        "market": {
            "board": _word(addresses["registry"]),
            "vaultId": vault,
            "owner": _word(before["owner"]),
            "agent": raw(before["agent"]),
            "kind": (1 if policy else 2).to_bytes(32, "big"),
            "operator": _word(ALITH.address),
        },
    }


def verify_code(bundle, registration, settlement, archive, authenticated, trie_binary):
    """Verify code against roots from the GRANDPA-authenticated receipts, never the RPC."""
    check(
        bundle["statementSha256"]
        == registration["statementSha256"]
        == settlement["statementSha256"]
        == hashlib.sha256(raw(archive["publicValues"])).hexdigest(),
        "Different code witness statement",
    )
    addresses = _addresses(registration, settlement)
    expected = _immutables(addresses, archive)
    deployed = {}
    for role, contracts in CALLS.items():
        receipt = authenticated[role]
        check(
            receipt["logs"][0]["address"] == addresses[role],
            "Contract address differs from authenticated log",
        )
        for stage, prefix in (("parent", "parent_"), ("target", "")):
            for contract in contracts:
                key = evm_code_key(addresses[contract])
                with tempfile.NamedTemporaryFile("w", suffix=".json") as handle:
                    json.dump(bundle[role][stage][contract], handle)
                    handle.flush()
                    value = read_proof(
                        trie_binary,
                        receipt[prefix + "state_root"],
                        receipt[prefix + "hash" if prefix else "block_hash"],
                        key,
                        Path(handle.name),
                    )
                code = account_code(value)
                check(deployed.setdefault(contract, code) == code, f"Deployed {contract} code changed")
    for role, (artifact, groups) in _compile().items():
        _template_match(deployed[role], artifact, groups, expected[role])
    return {name: hashlib.sha256(code).hexdigest() for name, code in deployed.items()}
