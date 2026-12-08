# /// script
# requires-python = ">=3.11"
# dependencies = ["eth-account==0.13.7", "xxhash==3.6.0"]
# ///
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Offline A publication verifier; no signing, sending or proof creation.

Trust assumption: the contract-stored publication timestamp and other seven
words proven at the justified state root are authoritative under the pinned
runtime and immutable contract bytecode. This does not separately reconstruct
or authenticate an Ethereum header timestamp. No A publication is authorized.
"""
import argparse
import hashlib
import json
import tempfile
from pathlib import Path

import native_deployment_receipt as receipt
import native_deposit_outcome as outcome
import native_publication_a_preliminary as pre
import native_settlement as native
import private_settlement as core
import retrospective_deposit_bundle as deposits


def sha(data): return hashlib.sha256(data).hexdigest()


def _report_publication(publication):
    """Expose only fields validated against pins and the seven proven words."""
    fields=("chain_id", "inbox", "ordered_inputs", "predecessor", "epoch", "input_count", "mode",
        "visible_count", "eligible_count", "height", "timestamp", "cutoff")
    return {name:publication[name] for name in fields}


def _receipt(result, ev, claimed, txhash):
    check=core.run.check
    check(result["block_hash"] == ev["block_hash"] and result["transaction_hash"] == txhash
        and result["substrate_index"] == ev["extrinsic_index"]
        and result["ethereum_block_hash"] == claimed["blockHash"]
        and result["ethereum_index"] == int(claimed["transactionIndex"],16)
        and result["status"] == 1 and result["logs"] == [] and claimed["logs"] == [],
        "publication receipt mismatch")


def _accounts(before, after):
    a=core.decode_account_info_v498(before); b=core.decode_account_info_v498(after)
    check=core.run.check
    check(a["nonce"] == 4 and b["nonce"] == 5, "publication signer nonce mismatch")
    check(all(a[k] == b[k] for k in ("consumers","providers","sufficients","reserved","frozen","flags")),
        "publication signer metadata mismatch")


def verify(publication_bundle, deposit_bundle, chain_dir=native.RUN_DIR):
    """All inputs are snapshotted before verifier subprocesses; errors fail closed."""
    publication_bundle,deposit_bundle,chain_dir=map(Path,(publication_bundle,deposit_bundle,chain_dir))
    keys=deposits._keys()
    deposit_names=["manifest.json","finality/capture.json","finality/export.bin"]
    deposit_names += [f"deposit-{i}-{kind}.json" for i in range(2) for kind in ("intent","tx")]
    deposit_names += [f"receipt-{i}.json" for i in range(2)]
    deposit_names += [f"{stage}-proofs/{name}.json" for stage in ("parent","first","second-parent","post") for name in keys]
    names=["finality/capture.json","finality/export.bin","publication.json","intent.json","tx.json","receipt.json","deposit-input.bcs"]
    names += [f"{stage}-proofs/{name}.json" for stage in ("parent","post") for name in keys]
    names += [f"publication-proofs/{i}.json" for i in range(7)]
    ds={name:(deposit_bundle/name).read_bytes() for name in deposit_names}
    ps={name:(publication_bundle/name).read_bytes() for name in names}
    binary_pins={"frontier-receipt-f48e25c":receipt.RECEIPT_BIN_SHA256,
        "subtensor-grandpa-finality-qualification":core.GRANDPA_VERIFY_SHA256,
        "alias_absence-6a0dbff":core.ALIAS_VERIFY_SHA256,"read_proof":core.TRIE_VERIFY_SHA256,
        "read_proof_optional":core.OPTIONAL_TRIE_VERIFY_SHA256}
    binaries={name:core.read_pinned_binary(chain_dir,name,digest) for name,digest in binary_pins.items()}
    check=core.run.check
    expected_input,_,_=core.deposit_input([(core.OWNER,outcome.ALITH_ACCOUNT,100_000),
        (core.SPONSOR,outcome.ALITH_ACCOUNT,1_000_000_000)])
    check(ps["deposit-input.bcs"] == expected_input, "deposit input mismatch")
    ordered=hashlib.sha3_256(expected_input).digest()
    txhash=pre.check_journal(ps["intent.json"],ordered)
    publication=json.loads(ps["publication.json"]); tx_record=json.loads(ps["tx.json"])
    ev=json.loads(ps["receipt.json"]); meta=json.loads(ps["finality/capture.json"])
    target=meta["finalized_head"]
    check(meta["genesis"] == core.L1_GENESIS and ev["finalized_hash"] == target
        and ev["transaction_hash"] == txhash and ev["allowed_transaction_hashes"] == [txhash],
        "publication capture or receipt input mismatch")
    tx,claimed=tx_record["transaction"],tx_record["receipt"]
    calldata=core.run.data("publish(bytes32,uint64,bytes32,uint64,uint8)",ordered,2,bytes(32),core.EPOCH,0)
    check(tx_record["hash"] == txhash and tx["hash"] == claimed["transactionHash"] == txhash
        and tx["from"].lower() == claimed["from"].lower() == core.run.ALITH.address.lower()
        and tx["to"].lower() == claimed["to"].lower() == outcome.INBOX.lower()
        and int(tx["chainId"],16) == 42 and int(tx["nonce"],16) == 4 and int(tx["value"],16) == 0
        and tx["input"].lower() == calldata.lower() and int(claimed["status"],16) == 1
        and tx["blockHash"] == claimed["blockHash"] and tx["blockNumber"] == claimed["blockNumber"]
        and tx["transactionIndex"] == claimed["transactionIndex"], "publication journal mismatch")
    with tempfile.TemporaryDirectory(prefix="ranvier-publication-a-") as tmp:
        scratch=Path(tmp); (scratch/"verifier-binaries").mkdir()
        for name,data in binaries.items(): (scratch/"verifier-binaries"/name).write_bytes(data)
        db=scratch/"deposit"; db.mkdir()
        for name,data in ds.items():
            path=db/name; path.parent.mkdir(parents=True,exist_ok=True); path.write_bytes(data)
        deposit_result=deposits.verify(db,scratch)
        dep=json.loads(ds["manifest.json"])
        check(deposit_result["post_snapshot"]["block_hash"] == deposit_result["blocks"][3], "bad deposit anchor")
        result,_=receipt.verify_snapshot(binaries["frontier-receipt-f48e25c"],ev,ps["finality/export.bin"])
        _receipt(result,ev,claimed,txhash)
        block=result["block_hash"]; parent=result["parent_hash"]
        heights=[int(json.loads(ds[f"deposit-{i}-tx.json"])["receipt"]["blockNumber"],16) for i in range(2)]
        ancestry=[]; values=[]
        capture=(ps["finality/capture.json"],ps["finality/export.bin"])
        # The deposit post-block must also be an ancestor of this newer export.
        old=core.verify_ancestor(scratch,scratch,deposit_result["blocks"][3],outcome.VAULT,
            db/"post-proofs/vault_alias.json",db/"post-proofs/runtime.json",capture)
        check(old["ancestor"]["state_root"] == deposit_result["post_snapshot"]["state_root"]
            and old["ancestor"]["block_number"] == deposit_result["post_snapshot"]["block_number"], "deposit ancestry mismatch")
        for stage,current in (("parent",parent),("post",block)):
            folder=scratch/(stage+"-proofs"); folder.mkdir()
            for name in keys: (folder/(name+".json")).write_bytes(ps[f"{stage}-proofs/{name}.json"])
            anc=core.verify_ancestor(scratch,scratch,current,outcome.VAULT,folder/"vault_alias.json",folder/"runtime.json",capture)
            check(anc["finalized_hash"] == target and anc["ancestor"]["block_hash"] == current, "publication ancestry mismatch")
            ancestry.append(anc["ancestor"]); root=anc["ancestor"]["state_root"]
            values.append({name:core.optional_proved(scratch,root,current,key,folder/(name+".json"))[0] for name,key in keys.items()})
        check(ancestry[0]["block_number"] >= old["ancestor"]["block_number"]
            and ancestry[0]["block_number"]+1 == ancestry[1]["block_number"]
            and ancestry[1]["block_number"] == publication["height"]
            and int(claimed["blockNumber"],16) == publication["height"]
            and result["parent_state_root"] == ancestry[0]["state_root"]
            and result["state_root"] == ancestry[1]["state_root"], "publication parent/root mismatch")
        for stage_values in values: deposits._check_state(stage_values,2,heights,dep)
        source=deposit_result["post_snapshot"]["value_sha256"]
        check(all((None if value is None else sha(value)) == source[name] for name,value in values[0].items()),
            "state changed since deposit")
        check(all(values[0][name] == values[1][name] for name in keys if name != "alith_account"),
            "unexpected state change during publication")
        _accounts(values[0]["alith_account"],values[1]["alith_account"])
        pubid="0x"+pre.wire.publication_id(42,outcome.INBOX,"0x"+core.INSTANCE.hex(),publication).hex()
        pubkeys=core.inbox_publication_keys(outcome.INBOX,pubid)
        pubfolder=scratch/"publication-proofs"; pubfolder.mkdir()
        slots=[]
        for i,key in enumerate(pubkeys):
            path=pubfolder/f"{i}.json"; path.write_bytes(ps[f"publication-proofs/{i}.json"])
            slots.append(core.optional_proved(scratch,ancestry[1]["state_root"],block,key,path)[0])
        details=pre.candidate(publication,ordered,heights,bytes(32),slots)
        check(details["publication_id"] == pubid, "publication ID mismatch")
    return {"scope":"authenticated retrospective publication under pinned runtime and contract semantics; not proof acceptance or authorization",
        "timestamp_assumption":"justified contract storage is authoritative under pinned contract bytecode and runtime semantics; no separate Ethereum-header timestamp binding",
        "publication_id":pubid,"publication":_report_publication(publication),"transaction_hash":txhash,
        "block":block,"parent":parent,"deposit_post":deposit_result["post_snapshot"],
        "input_sha256":{name:sha(data) for name,data in ps.items()},
        "deposit_input_sha256":{name:sha(data) for name,data in ds.items()},"verifier_sha256":binary_pins}


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("publication_bundle",type=Path); parser.add_argument("deposit_bundle",type=Path)
    args=parser.parse_args(); print(json.dumps(verify(args.publication_bundle,args.deposit_bundle),indent=2))

if __name__ == "__main__": main()
