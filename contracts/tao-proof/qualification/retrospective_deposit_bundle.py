# /// script
# requires-python = ">=3.11"
# dependencies = ["eth-account==0.13.7", "xxhash==3.6.0"]
# ///
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Offline #205 retrospective bundle validation. Never signs or sends.

Successful validation is conditional on the pinned verifier implementations and
private-run configuration. It is not an authorization for future transactions.
"""
import argparse
import hashlib
import json
import tempfile
from pathlib import Path

import native_settlement as native
import native_deployment_receipt as receipt
import native_deposit_outcome as outcome
import private_settlement as core


def _hash(data):
    return hashlib.sha256(data).hexdigest()


def _post_snapshot(keys, values, ancestor, block):
    """Summarize authenticated in-memory values without reopening proof files."""
    core.run.check(values.keys() == keys.keys() and ancestor["block_hash"] == block,
        "post-state inventory or block mismatch")
    return {"block_hash":block, "state_root":ancestor["state_root"],
        "block_number":ancestor["block_number"],
        "value_sha256":{name:None if value is None else _hash(value)
            for name,value in values.items()}}


def _keys():
    keys = {"vault_alias":core.alias_key(outcome.VAULT), "alith_alias":core.alias_key(core.run.ALITH.address),
        "vault_account":core.system_account_key(outcome.VAULT_ACCOUNT),
        "alith_account":core.system_account_key(outcome.ALITH_ACCOUNT),
        "verifier_code":core.evm_code_key(outcome.VERIFIER), "vault_code":core.evm_code_key(outcome.VAULT),
        "inbox_code":core.evm_code_key(outcome.INBOX), "runtime":"0x3a636f6465"}
    keys.update({f"vault_slot_{i}":core.evm_storage_key(outcome.VAULT,i) for i in range(23)})
    keys.update({f"inbox_slot_{i}":core.evm_storage_key(outcome.INBOX,i) for i in range(2)})
    base = int.from_bytes(core.keccak(bytes(32)),"big")
    keys.update({f"inbox_prefix_{i}":core.evm_storage_key(outcome.INBOX,(base+i) % 2**256) for i in range(9)})
    return keys


def _expected_event(index, digest):
    receiver, amount = ((core.OWNER,100_000),(core.SPONSOR,1_000_000_000))[index]
    return {"address":outcome.INBOX.lower(), "topics":[
        "0x"+core.keccak(text="Deposit(uint64,bytes32,bytes32,uint64,bytes32)").hex(),
        "0x"+index.to_bytes(32,"big").hex(), "0x"+receiver.hex(), "0x"+outcome.ALITH_ACCOUNT.hex()],
        "data":"0x"+(amount.to_bytes(32,"big")+digest).hex()}


def _check_journal_log(claimed, authenticated_logs, txhash):
    """Compare RPC log content to authenticated receipt logs and bind metadata.

    Frontier receipt proofs authenticate address, topics and data, not RPC
    logIndex or other JSON-RPC metadata. Those fields are not proof of order.
    """
    logs = claimed["logs"]
    core.run.check(isinstance(logs,list) and len(logs) == len(authenticated_logs) == 1,
        "journal log count mismatch")
    log = logs[0]
    actual = {"address":log["address"].lower(), "topics":[topic.lower() for topic in log["topics"]],
        "data":log["data"].lower()}
    core.run.check(actual == authenticated_logs[0] and log.get("removed") is False
        and log["transactionHash"].lower() == txhash.lower()
        and log["blockHash"].lower() == claimed["blockHash"].lower()
        and int(log["blockNumber"],16) == int(claimed["blockNumber"],16)
        and int(log["transactionIndex"],16) == int(claimed["transactionIndex"],16),
        "journal log differs from authenticated receipt")


def _check_state(values, index, heights, dep):
    check = core.run.check
    absent = ["vault_alias","alith_alias","inbox_slot_1"]
    absent += [f"vault_slot_{i}" for i in range(23) if i != 9]
    absent += [f"inbox_prefix_{i}" for i in range(9) if i < 3 or i >= (index+1)*3]
    check(all(values[n] is None for n in absent), "unexpected nonempty state")
    check(values["vault_slot_9"] == core.GENESIS and values["inbox_slot_0"] == core.evm_word(index+1),
        "wrong fixed state or prefix length")
    records = [(core.OWNER,outcome.ALITH_ACCOUNT,100_000,heights[0]),
        (core.SPONSOR,outcome.ALITH_ACCOUNT,1_000_000_000,heights[1])]
    words = core.deposit_words(records)
    for i in range(1,index+1):
        for offset,kind in enumerate(("digest","total","height")):
            check(values[f"inbox_prefix_{3*i+offset}"] == words[f"prefix_{i}_{kind}"], "wrong deposit prefix")
    for name,digest in outcome.CODE_SHA256.items():
        check(values[name] is not None and _hash(values[name]) == digest, "wrong contract code")
    check(values["runtime"] is not None and _hash(values["runtime"]) == core.WASM_SHA256,
        "wrong runtime code")
    check(core.keccak(core.scale_vec(values["verifier_code"])) == core.VERIFIER_HASH
        and _hash(core.scale_vec(values["vault_code"])) == dep["vault_runtime_sha256"]
        and _hash(core.scale_vec(values["inbox_code"])) == dep["inbox_runtime_sha256"], "wrong contract runtime")
    return {name:core.decode_account_info_v498(values[name]) for name in ("alith_account","vault_account")}


def _check_account_history(values, accounts):
    check = core.run.check
    expected_parent = {
        "alith_account":bytes.fromhex("0200000000000000010000000000000048828da7d10100000000000000000000000000000000000000000000000000000000000000000080"),
        "vault_account":bytes.fromhex("02000000000000000100000001000000f4010000000000000000000000000000000000000000000000000000000000000000000000000080")}
    check(all(values[0][name] == data for name,data in expected_parent.items()), "wrong parent accounts")
    for name in expected_parent:
        for field in ("consumers", "providers", "sufficients", "reserved", "frozen", "flags"):
            check(all(a[name][field] == accounts[0][name][field] for a in accounts[1:]),
                "account metadata changed")
    check([a["alith_account"]["nonce"] for a in accounts] == [2,3,4]
        and [a["vault_account"]["nonce"] for a in accounts] == [2,2,2], "wrong account nonces")
    balances=[a["vault_account"]["free"] for a in accounts]
    check(balances[1]-balances[0] == 100_000 and balances[2]-balances[1] == 1_000_000_000,
        "wrong native deposit deltas")


def _check_start_nonce(intents):
    core.run.check(type(intents[0]["nonce"]) is int and intents[0]["nonce"] == 2, "wrong start nonce")
    return 2


def _check_intervening_state(values):
    core.run.check(values[1] == values[2], "state changed between first inclusion and second parent")


def _check_heights(heights):
    core.run.check(heights[0]+1 == heights[1] and heights[1] <= heights[2]
        and heights[2]+1 == heights[3], "wrong deposit parent or ordering")


def verify(bundle, chain_dir=native.RUN_DIR):
    """Verify immutable snapshots; missing inputs raise, and no network is used."""
    bundle,chain_dir = Path(bundle),Path(chain_dir)
    keys = _keys()
    names = ["manifest.json","finality/capture.json","finality/export.bin"]
    names += [f"deposit-{i}-{kind}.json" for i in range(2) for kind in ("intent","tx")]
    names += [f"receipt-{i}.json" for i in range(2)]
    names += [f"{stage}-proofs/{name}.json" for stage in ("parent","first","second-parent","post") for name in keys]
    snapshots = {name:(bundle/name).read_bytes() for name in names}
    binary_pins = {"frontier-receipt-f48e25c":receipt.RECEIPT_BIN_SHA256,
        "subtensor-grandpa-finality-qualification":core.GRANDPA_VERIFY_SHA256,
        "alias_absence-6a0dbff":core.ALIAS_VERIFY_SHA256, "read_proof":core.TRIE_VERIFY_SHA256,
        "read_proof_optional":core.OPTIONAL_TRIE_VERIFY_SHA256}
    binaries = {name:core.read_pinned_binary(chain_dir,name,digest) for name,digest in binary_pins.items()}
    check = core.run.check
    check(_hash(snapshots["manifest.json"]) == outcome.MANIFEST_SHA256, "wrong deployment manifest")
    dep = json.loads(snapshots["manifest.json"])
    check(dep["vault"] == outcome.VAULT and dep["inbox"] == outcome.INBOX
        and dep["verifier"] == outcome.VERIFIER and core.byte32(dep["vault_native"]) == outcome.VAULT_ACCOUNT
        and core.byte32(dep["signer_native"]) == outcome.ALITH_ACCOUNT
        and core.legacy_account(outcome.VAULT) == outcome.VAULT_ACCOUNT
        and core.legacy_account(core.run.ALITH.address) == outcome.ALITH_ACCOUNT, "wrong manifest identity")
    meta = json.loads(snapshots["finality/capture.json"])
    check(meta["genesis"] == core.L1_GENESIS, "wrong genesis")
    target = meta["finalized_head"]
    intents = [json.loads(snapshots[f"deposit-{i}-intent.json"]) for i in range(2)]
    nonce = _check_start_nonce(intents)
    txhashes = []
    for i,(receiver,amount) in enumerate(((core.OWNER,100_000),(core.SPONSOR,1_000_000_000))):
        txhashes.append(native.verify_signed_deposit_intent(snapshots[f"deposit-{i}-intent.json"],
            signer=core.run.ALITH.address,chain_id=42,nonce=nonce+i,inbox=outcome.INBOX,
            value=amount*core.WEI_PER_RAO,calldata=bytes.fromhex(core.run.data("append(bytes32)",receiver)[2:]),
            gas_price=20_000_000_000,gas=10_000_000))
    check(txhashes[0] != txhashes[1], "duplicate transactions")
    results=[]; blocks=[]
    words = core.deposit_words([(core.OWNER,outcome.ALITH_ACCOUNT,100_000,0),
        (core.SPONSOR,outcome.ALITH_ACCOUNT,1_000_000_000,0)])
    for i in range(2):
        ev=json.loads(snapshots[f"receipt-{i}.json"])
        journal=json.loads(snapshots[f"deposit-{i}-tx.json"])
        tx, claimed = journal["transaction"], journal["receipt"]
        receiver,amount = ((core.OWNER,100_000),(core.SPONSOR,1_000_000_000))[i]
        check(journal["hash"] == txhashes[i] and tx["hash"] == txhashes[i]
            and claimed["transactionHash"] == txhashes[i]
            and tx["from"].lower() == claimed["from"].lower() == core.run.ALITH.address.lower()
            and tx["to"].lower() == claimed["to"].lower() == outcome.INBOX.lower()
            and int(tx["nonce"],16) == nonce+i and int(tx["chainId"],16) == 42
            and int(tx["value"],16) == amount*core.WEI_PER_RAO
            and tx["input"].lower() == core.run.data("append(bytes32)",receiver).lower()
            and int(claimed["status"],16) == 1 and tx["blockHash"] == claimed["blockHash"]
            and tx["blockNumber"] == claimed["blockNumber"]
            and tx["transactionIndex"] == claimed["transactionIndex"], "transaction journal mismatch")
        block=ev["block_hash"]
        check(ev["finalized_hash"] == target and ev["transaction_hash"] == txhashes[i]
            and ev["allowed_transaction_hashes"] == [txhashes[i]], "receipt input binding mismatch")
        result,_=receipt.verify_snapshot(binaries["frontier-receipt-f48e25c"],ev,snapshots["finality/export.bin"])
        check(result["block_hash"] == block and result["transaction_hash"] == txhashes[i]
            and result["ethereum_block_hash"] == journal["receipt"]["blockHash"]
            and result["ethereum_index"] == int(journal["receipt"]["transactionIndex"],16)
            and result["substrate_index"] == ev["extrinsic_index"] and result["status"] == 1
            and result["logs"] == [_expected_event(i,words[f"prefix_{i+1}_digest"])], "authenticated receipt mismatch")
        _check_journal_log(claimed,result["logs"],txhashes[i])
        results.append(result); blocks.append(block)
    check(blocks[0] != blocks[1], "same-block deposits unsupported")
    blocks = [results[0]["parent_hash"],blocks[0],results[1]["parent_hash"],blocks[1]]
    with tempfile.TemporaryDirectory(prefix="ranvier-retrospective-") as tmp:
        scratch=Path(tmp); (scratch/"verifier-binaries").mkdir()
        for name,data in binaries.items(): (scratch/"verifier-binaries"/name).write_bytes(data)
        values=[]; ancestors=[]
        for stage,block in zip(("parent","first","second-parent","post"),blocks):
            folder=scratch/(stage+"-proofs"); folder.mkdir()
            for name in keys: (folder/(name+".json")).write_bytes(snapshots[f"{stage}-proofs/{name}.json"])
            ancestor=core.verify_ancestor(scratch,scratch,block,outcome.VAULT,folder/"vault_alias.json",
                folder/"runtime.json",(snapshots["finality/capture.json"],snapshots["finality/export.bin"]))
            check(ancestor["finalized_hash"] == target and ancestor["ancestor"]["block_hash"] == block,
                "ancestor mismatch")
            ancestors.append(ancestor["ancestor"])
            root=ancestor["ancestor"]["state_root"]
            values.append({name:core.optional_proved(scratch,root,block,key,folder/(name+".json"))[0]
                for name,key in keys.items()})
        heights=[a["block_number"] for a in ancestors]
        _check_heights(heights)
        check(all(int(json.loads(snapshots[f"deposit-{i}-tx.json"])["receipt"]["blockNumber"],16)
            == heights[1 if i == 0 else 3] for i in range(2)), "journal block height mismatch")
        check(results[0]["state_root"] == ancestors[1]["state_root"]
            and results[0]["parent_state_root"] == ancestors[0]["state_root"]
            and results[1]["parent_hash"] == blocks[2]
            and results[1]["parent_state_root"] == ancestors[2]["state_root"]
            and results[1]["state_root"] == ancestors[3]["state_root"], "receipt/state root mismatch")
        deposit_heights = [heights[1],heights[3]]
        accounts=[_check_state(v,i,deposit_heights,dep)
            for v,i in zip(values,(0,1,1,2))]
        _check_intervening_state(values)
        _check_account_history([values[0],values[2],values[3]],
            [accounts[0],accounts[2],accounts[3]])
    post_snapshot = _post_snapshot(keys, values[3], ancestors[3], blocks[3])
    return {"scope":"offline retrospective evidence; not transaction authorization", "blocks":blocks,
        "post_snapshot":post_snapshot,
        "input_sha256":{name:_hash(data) for name,data in snapshots.items()},
        "journal_bytes_hex":{name:snapshots[name].hex() for name in names if name.startswith("deposit-")},
        "verifier_sha256":binary_pins,"transaction_hashes":txhashes}


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bundle",type=Path)
    args=parser.parse_args()
    print(json.dumps(verify(args.bundle),indent=2))

if __name__ == "__main__": main()
