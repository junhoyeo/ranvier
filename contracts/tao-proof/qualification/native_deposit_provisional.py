# /// script
# requires-python = ">=3.11"
# dependencies = ["eth-account==0.13.7", "xxhash==3.6.0"]
# ///
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Trusted-local provisional pre-send snapshot; never signs or sends.

The caller must hold the shared Alith signer lock and ensure exclusive writers
through transport. This snapshot is NOT authenticated and does not establish
the actual parent of any future transaction. That exact parent must later be
authenticated retrospectively; this helper is not deposit authorization.
"""
import hashlib

import native_deposit_outcome as outcome
import native_settlement as native
import private_settlement as core

ACCOUNTS = {
    "alith_account": bytes.fromhex("0200000000000000010000000000000048828da7d10100000000000000000000000000000000000000000000000000000000000000000080"),
    "vault_account": bytes.fromhex("02000000000000000100000001000000f4010000000000000000000000000000000000000000000000000000000000000000000000000080"),
}


def _keys():
    keys = {"vault_alias": core.alias_key(outcome.VAULT),
        "alith_alias": core.alias_key(core.run.ALITH.address),
        "vault_account": core.system_account_key(outcome.VAULT_ACCOUNT),
        "alith_account": core.system_account_key(outcome.ALITH_ACCOUNT),
        "verifier_code": core.evm_code_key(outcome.VERIFIER),
        "vault_code": core.evm_code_key(outcome.VAULT),
        "inbox_code": core.evm_code_key(outcome.INBOX), "runtime": "0x3a636f6465"}
    keys.update({f"vault_slot_{i}": core.evm_storage_key(outcome.VAULT, i) for i in range(23)})
    keys.update({f"inbox_slot_{i}": core.evm_storage_key(outcome.INBOX, i) for i in range(2)})
    base = int.from_bytes(core.keccak(bytes(32)), "big")
    keys.update({f"inbox_prefix_{i}": core.evm_storage_key(outcome.INBOX, (base+i) % 2**256) for i in range(9)})
    core.run.check(keys.keys() == outcome.PROOF_SHA256.keys(), "snapshot inventory mismatch")
    return keys


def _snapshot(node):
    check = core.run.check
    block = node.rpc("chain_getBlockHash")
    check(isinstance(block, str) and len(block) == 66 and block.startswith("0x"), "invalid block hash")
    bytes.fromhex(block[2:])
    keys = _keys()
    calls = [("chain_getBlockHash", [0]), ("eth_chainId", []),
        ("chain_getHeader", [block]), ("state_getRuntimeVersion", [block])]
    calls += [("state_getStorage", [key, block]) for key in keys.values()]
    calls += [("eth_getTransactionCount", [core.run.ALITH.address, "latest"]),
        ("eth_getTransactionCount", [core.run.ALITH.address, "pending"]),
        ("chain_getBlockHash", [])]
    rows = node.batch(calls)
    check(isinstance(rows, list) and len(rows) == len(calls), "snapshot batch count mismatch")
    check(all(isinstance(row, dict) and row.get("jsonrpc") == "2.0"
        and row.get("id") == index and "result" in row and "error" not in row
        for index, row in enumerate(rows)), "invalid or unordered snapshot batch response")
    results = [row["result"] for row in rows]
    check(results[0] == core.L1_GENESIS and results[1] == "0x2a", "wrong chain")
    header, runtime = results[2:4]
    check(isinstance(header, dict) and isinstance(header.get("stateRoot"), str)
        and len(header["stateRoot"]) == 66 and header["stateRoot"].startswith("0x"), "invalid header")
    bytes.fromhex(header["stateRoot"][2:])
    check(runtime["specVersion"] == 498 and runtime["stateVersion"] == 1
        and runtime["transactionVersion"] == 2, "wrong snapshot runtime version")
    values = {}
    for name, value in zip(keys, results[4:4+len(keys)]):
        check(value is None or isinstance(value, str) and value.startswith("0x"), "invalid storage response")
        values[name] = None if value is None else bytes.fromhex(value[2:])
    # JSON-RPC batch members can execute in any order: this detects some head
    # drift but does not establish atomicity or a predeposit parent.
    check(results[-1] == block, "head changed during snapshot")
    absent = ["vault_alias", "alith_alias", "inbox_slot_1"]
    absent += [f"vault_slot_{i}" for i in range(23) if i != 9]
    absent += [f"inbox_prefix_{i}" for i in range(9)]
    check(all(values[name] is None for name in absent), "snapshot has nonempty state")
    check(values["vault_slot_9"] == core.GENESIS and values["inbox_slot_0"] == (1).to_bytes(32, "big"), "wrong snapshot genesis state")
    check(all(values[name] == value for name, value in ACCOUNTS.items()), "snapshot account mismatch")
    for name, digest in outcome.CODE_SHA256.items():
        check(values[name] is not None and hashlib.sha256(values[name]).hexdigest() == digest, "snapshot code mismatch: " + name)
    check(values["runtime"] is not None and hashlib.sha256(values["runtime"]).hexdigest() == core.WASM_SHA256, "snapshot runtime mismatch")
    check(core.legacy_account(core.run.ALITH.address) == outcome.ALITH_ACCOUNT
        and core.legacy_account(outcome.VAULT) == outcome.VAULT_ACCOUNT, "legacy mapping mismatch")
    nonce = core.decode_account_info_v498(values["alith_account"])["nonce"]
    latest, pending = (int(value, 16) for value in results[-3:-1])
    check(latest == pending == nonce, "latest/pending/account nonce mismatch")
    return {"scope": "provisional trusted-local snapshot; NOT authenticated; exact predeposit parent requires retrospective authentication",
        "block_hash": block, "header": header, "state_root": header["stateRoot"],
        "base_nonce": nonce, "storage_values_checked": len(values),
        "assumption": "caller holds signer lock and maintains exclusive trusted-local writers through transport; batch head check detects some drift only, not atomicity or send authorization"}


def validate(chain_dir, capture, manifest, proofs, evidence):
    """Verify #512 then inspect a checked node. Caller holds the signer lock."""
    historical = outcome.verify(chain_dir, capture, manifest, proofs)
    core.run.check(historical["block"] == outcome.BLOCK and historical["state_root"] == outcome.ROOT, "wrong historical outcome")
    native_module, live = native.load_pinned_runner()
    node = native.CheckedNode(native_module, live, native.RUN_DIR, native.in_run(evidence))
    return _snapshot(node)
