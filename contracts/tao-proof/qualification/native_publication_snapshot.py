# /// script
# requires-python = ">=3.11"
# dependencies = ["eth-account==0.13.7", "xxhash==3.6.0"]
# ///
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Read-only provisional publication preflight, not send authorization.

The caller holds the Alith flock and excludes other local writers. No CLI,
signing or sending. The verified historical state and this RPC snapshot are
not proof of the actual parent of a future transaction.
"""
import hashlib
from pathlib import Path

import native_deposit_witness_builder as witness
import native_frontier_mapping as mapping
import native_publication_transport as transport
import native_settlement as native
import retrospective_deposit_bundle as retrospective

core = native.core


def _snapshot(verified, node):
    """Compare a checked-node snapshot to independently verified post values.

    Two RPC batches and their members are not atomic; head checks detect only
    some drift. Caller must maintain exclusive trusted-local writers.
    """
    expected = verified["post_snapshot"]
    keys = retrospective._keys()
    core.run.check(set(expected["value_sha256"]) == set(keys), "incomplete authenticated post-state inventory")
    issuance = witness.export_verified(verified)
    ordered = hashlib.sha3_256(issuance).digest()
    core.run.check(ordered == transport.EXPECTED_ORDERED_INPUTS, "wrong verified issuance digest")
    # A latest header can be fetched without first knowing its hash. Hash its
    # pinned SCALE encoding locally, then anchor every storage read to it. JSON
    # batches need not execute in order: the final head check only detects some
    # drift and does not make this snapshot atomic.
    initial = node.batch([("chain_getHeader",[])])
    core.run.check(isinstance(initial,list) and len(initial) == 1 and isinstance(initial[0],dict)
        and initial[0].get("jsonrpc") == "2.0" and initial[0].get("id") == 0
        and "result" in initial[0] and "error" not in initial[0], "invalid header response")
    header = initial[0]["result"]
    block = "0x" + hashlib.blake2b(mapping._pinned_encoder()(header),digest_size=32).hexdigest()
    number = int(header["number"],16)
    calls = [("eth_getBlockByNumber",[hex(number),False]), ("chain_getBlockHash",[0]),
        ("eth_chainId",[]), ("state_getRuntimeVersion",[block])]
    calls += [("state_getStorage",[key,block]) for key in keys.values()]
    calls += [("eth_getTransactionCount",[core.run.ALITH.address,"latest"]),
        ("eth_getTransactionCount",[core.run.ALITH.address,"pending"]), ("chain_getBlockHash",[])]
    rows = node.batch(calls)
    core.run.check(isinstance(rows,list) and len(rows) == len(calls)
        and all(isinstance(row,dict) and row.get("jsonrpc") == "2.0"
            and row.get("id") == i and "result" in row and "error" not in row
            for i,row in enumerate(rows)), "invalid snapshot batch")
    data = [row["result"] for row in rows]
    evm = data[0]
    mapped = mapping.map_header(header,block,evm["hash"])
    core.run.check(mapped["number"] == number and int(evm["number"],16) == number
        and number >= expected["block_number"] and number >= 1192, "current block mapping mismatch or immature deposits")
    core.run.check(data[1] == core.L1_GENESIS and data[2] == "0x2a", "wrong chain")
    version = data[3]
    core.run.check(version["specVersion"] == 498 and version["stateVersion"] == 1
        and version["transactionVersion"] == 2 and data[-1] == block, "runtime or head changed")
    values = {}
    for name, raw in zip(keys,data[4:4+len(keys)]):
        core.run.check(raw is None or isinstance(raw,str) and raw.startswith("0x"), "invalid storage value")
        value = None if raw is None else bytes.fromhex(raw[2:])
        actual = None if value is None else hashlib.sha256(value).hexdigest()
        core.run.check(actual == expected["value_sha256"][name], "post-state changed: " + name)
        values[name] = value
    core.run.check(all(values[name] is not None and hashlib.sha256(values[name]).hexdigest() == digest
        for name,digest in witness.outcome.CODE_SHA256.items())
        and values["runtime"] is not None
        and hashlib.sha256(values["runtime"]).hexdigest() == core.WASM_SHA256,
        "runtime or contract code pin mismatch")
    # In addition to the exhaustive byte comparison, assert the safety-critical
    # facts explicitly rather than relying on an opaque digest inventory.
    core.run.check(values["vault_alias"] is None and values["alith_alias"] is None
        and values["vault_slot_1"] is None and values["vault_slot_9"] == core.GENESIS
        and values["inbox_slot_0"] == core.evm_word(3), "unexpected accepted head or inbox length")
    words = core.deposit_words([(core.OWNER, witness.outcome.ALITH_ACCOUNT, 100_000, 1188),
        (core.SPONSOR, witness.outcome.ALITH_ACCOUNT, 1_000_000_000, 1190)])
    core.run.check(all(values[f"inbox_prefix_{3*i+j}"] == words[f"prefix_{i}_{kind}"]
        for i in (1,2) for j,kind in enumerate(("digest","total","height"))), "deposit prefix changed")
    signer = core.decode_account_info_v498(values["alith_account"])
    vault = core.decode_account_info_v498(values["vault_account"])
    core.run.check(signer["nonce"] == 4 and vault["free"] == 1_000_100_500
        and int(data[-3],16) == int(data[-2],16) == 4, "unexpected nonce or reserve")
    return {"scope":"provisional RPC snapshot; not a finality proof or transaction authorization",
        "block_hash":block, "block_number":number, "state_root":header["stateRoot"],
        "ethereum_hash":evm["hash"], "authenticated_post_block":expected["block_hash"],
        "authenticated_post_root":expected["state_root"], "ordered_inputs":"0x"+ordered.hex(),
        "issuance_sha256":hashlib.sha256(issuance).hexdigest(), "nonce":4}


def capture(bundle, chain_dir=native.RUN_DIR):
    """Verify retained evidence internally, then inspect the fixed checked node."""
    core.run.check(isinstance(bundle, Path) and isinstance(chain_dir, Path)
        and chain_dir.resolve() == native.RUN_DIR.resolve(), "wrong bundle or native run")
    verified = retrospective.verify(bundle, chain_dir)
    native_module, live = native.load_pinned_runner()
    node = native.CheckedNode(native_module,live,native.RUN_DIR,native.DEPOSIT_EVIDENCE)
    return _snapshot(verified,node)
