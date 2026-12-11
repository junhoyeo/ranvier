# /// script
# requires-python = ">=3.11"
# dependencies = ["eth-account==0.13.7", "xxhash==3.6.0"]
# ///
# SPDX-License-Identifier: AGPL-3.0-or-later
import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import native_submission_a_sender as sender


def fixture(root):
    (root/"inputs").mkdir(); (root/"check-receipts").mkdir()
    inputs={"proof":b"synthetic-proof","proof.solidity":b"synthetic-solidity",
        "expected":b"synthetic-public","elf":b"synthetic-elf"}
    manifest={"inputs":{k:{"size":len(v),"sha256":hashlib.sha256(v).hexdigest()} for k,v in inputs.items()}}
    raw=json.dumps(manifest).encode(); (root/"snapshot-manifest.json").write_bytes(raw)
    digest=hashlib.sha256(raw).hexdigest()
    for k,v in inputs.items(): (root/"inputs"/k).write_bytes(v)
    for k in ("sdk","rust","forge","native"):
        (root/"check-receipts"/(k+".json")).write_text(json.dumps({"check":k,"snapshot_manifest_sha256":digest,
            "valid":"PASS","mutated_public":"REJECTED","mutated_proof":"REJECTED","evidence_sha256":"aa"*32}))
    return inputs,digest


class SenderTests(unittest.TestCase):
    def test_snapshots_and_all_four_receipts_are_required(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp); inputs,digest=fixture(root)
            with patch.object(sender,"PROOF_DIR",root),patch.object(sender,"MANIFEST_SHA256",digest), \
                    patch.object(sender,"INPUT_SIZES",{k:len(v) for k,v in inputs.items()}), \
                    patch.object(sender.core,"ELF_SHA256",hashlib.sha256(inputs["elf"]).hexdigest()):
                self.assertEqual(sender.proof_inputs(),inputs)
                for name in ("sdk","rust","forge","native"):
                    path=root/"check-receipts"/(name+".json"); original=path.read_bytes()
                    row=json.loads(original); row["mutated_proof"]="PASS"; path.write_text(json.dumps(row))
                    with self.assertRaisesRegex(ValueError,"receipt"): sender.proof_inputs()
                    path.write_bytes(original)
                path=root/"inputs/proof.solidity"; path.write_bytes(b"tampered")
                with self.assertRaisesRegex(ValueError,"snapshot"): sender.proof_inputs()

    def test_receipt_symlink_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp); inputs,digest=fixture(root)
            path=root/"check-receipts/sdk.json"; target=root/"copied.json"
            target.write_bytes(path.read_bytes()); path.unlink(); path.symlink_to(target)
            with patch.object(sender,"PROOF_DIR",root),patch.object(sender,"MANIFEST_SHA256",digest), \
                    patch.object(sender,"INPUT_SIZES",{k:len(v) for k,v in inputs.items()}), \
                    patch.object(sender.core,"ELF_SHA256",hashlib.sha256(inputs["elf"]).hexdigest()):
                with self.assertRaises(OSError): sender.proof_inputs()

    def test_dry_run_binds_every_state_call_and_submission_to_one_head(self):
        head="0x"+"aa"*32
        class Node:
            def __init__(self,drift=False,error=False): self.calls=[]; self.drift=drift; self.error=error
            def rpc(self,method,*args):
                self.calls.append((method,args)); self.assert_rpc=(method,args)
                return {"hash":head}
            def batch(self,calls):
                self.calls.append(("batch",calls))
                encode=lambda typ,value:"0x"+sender.core.encode([typ],[value]).hex()
                results=["0x11",encode("bytes32",bytes(32)),encode("uint64",0),
                    encode("bytes32",sender.core.GENESIS),encode("uint64",0),
                    encode("bytes32",sender.outcome.VAULT_ACCOUNT),"0x","0x5","0x5",
                    {"hash":"0x"+"bb"*32 if self.drift else head}]
                rows=[{"jsonrpc":"2.0","id":i,"result":x} for i,x in enumerate(results)]
                if self.error: rows[2]={"jsonrpc":"2.0","id":2,"error":{"code":-1}}
                return rows
        dep={"vault_runtime_sha256":hashlib.sha256(bytes.fromhex("11")).hexdigest()}
        with patch.object(sender,"_check_calldata"):
            n=Node(); self.assertEqual(sender._dry_run(n,"0x1234",dep),head)
            calls=n.calls[-1][1]; selector={"blockHash":head,"requireCanonical":True}
            self.assertEqual(len(calls),10)
            self.assertTrue(all(params[-1] == selector for method,params in calls[:7]))
            request=calls[6][1][0]
            self.assertEqual(request["to"],sender.outcome.VAULT)
            self.assertEqual(request["data"],"0x1234")
            self.assertEqual(request["value"],"0x0")
            with self.assertRaisesRegex(ValueError,"head changed"): sender._dry_run(Node(drift=True),"0x1234",dep)
            with self.assertRaisesRegex(ValueError,"batch"): sender._dry_run(Node(error=True),"0x1234",dep)

    def test_final_head_nonce_recheck_batches_and_rejects_drift(self):
        head="0x"+"aa"*32
        class Node:
            def __init__(self,results): self.results=results; self.calls=[]
            def batch(self,calls):
                self.calls.append(calls)
                return [{"jsonrpc":"2.0","id":i,"result":x} for i,x in enumerate(self.results)]
        n=Node(["0x5","0x5",{"hash":head}]); sender._recheck_head_nonce(n,head)
        self.assertEqual(len(n.calls),1); self.assertEqual(len(n.calls[0]),3)
        with self.assertRaisesRegex(ValueError,"head or signer nonce"):
            sender._recheck_head_nonce(Node(["0x5","0x6",{"hash":head}]),head)
        with self.assertRaisesRegex(ValueError,"head or signer nonce"):
            sender._recheck_head_nonce(Node(["0x5","0x5",{"hash":"0x"+"bb"*32}]),head)

    def test_calldata_pin_rejects_mutation_wrong_length_selector_and_encoding(self):
        data=bytes.fromhex("18b4d61d")+bytes(range(32))
        with patch.multiple(sender,CALLDATA_SIZE=len(data),CALLDATA_SHA256=hashlib.sha256(data).hexdigest()):
            self.assertEqual(sender._check_calldata("0x"+data.hex()),data)
            for bad in (data[:-1],data+b"x",bytes([data[0]^1])+data[1:],data[:-1]+b"x"):
                with self.subTest(bad=bad), self.assertRaisesRegex(ValueError,"calldata pin"):
                    sender._check_calldata("0x"+bad.hex())
            with self.assertRaisesRegex(ValueError,"invalid submission calldata"):
                sender._check_calldata("0xNOTHEX")
            class NoNode:
                def rpc(self,*args): raise AssertionError("untrusted calldata reached RPC")
            with self.assertRaisesRegex(ValueError,"calldata pin"):
                sender._dry_run(NoNode(),"0x"+data[:-1].hex(),{})
            with self.assertRaisesRegex(ValueError,"calldata pin"):
                sender._validate_intent("0x"+data[:-1].hex())

    def test_transport_consumes_authority_even_when_validation_fails(self):
        with patch.object(sender,"_validate_intent",side_effect=ValueError("bad journal")):
            node=sender._OneShot(None,"0x11","0x22")
            with self.assertRaisesRegex(ValueError,"bad journal"): node.send("0x00")
            with self.assertRaisesRegex(ValueError,"already attempted"): node.send("0x00")

    def test_observation_checks_event_and_every_accepted_state_field(self):
        public=b"synthetic public"; head=hashlib.sha256(public).digest()
        digest="0x"+"aa"*32; block="0x"+"bb"*32; post=b"x"*32
        boundary={"deposits_count":2,"deposits_digest":"11"*32,"deposits_cumulative":123,
            "supply":123,"issued_withdrawals":0,"issued_deposit_refunds":0,"fee_account_transferred":0,
            "escrow_deposited":0,"escrow_refunded":0}
        statement={"epoch":7,"outbox_count":0,"outbox_root":"00"*32,"post_state_root":post.hex(),
            "post_version":2,"new":boundary}
        prepared={"public_hex":public.hex(),"statement":statement,"submit_calldata":"0x1234", "publication_id":"0xpub"}
        topic="0x"+sender.core.keccak(text="HeadAccepted(uint64,bytes32,uint64,uint64,bytes32,bytes32,uint64,uint128)").hex()
        data=sender.core.encode(["bytes32","uint64","uint64","bytes32","bytes32","uint64","uint128"],
            (head,7,0,bytes(32),post,2,123))
        receipt={"transactionHash":digest,"from":sender.core.run.ALITH.address,"to":sender.outcome.VAULT,
            "blockHash":block,"blockNumber":"0x10","transactionIndex":"0x0","status":"0x1",
            "logs":[{"address":sender.outcome.VAULT,"topics":[topic,"0x"+(1).to_bytes(32,"big").hex()],
                "transactionHash":digest,"blockHash":block,"blockNumber":"0x10","transactionIndex":"0x0",
                "removed":False,"data":"0x"+data.hex()}]}
        tx={"hash":digest,"from":sender.core.run.ALITH.address,"to":sender.outcome.VAULT,"chainId":"0x2a",
            "nonce":"0x5","value":"0x0","gas":hex(sender.GAS),"gasPrice":hex(sender.GAS_PRICE),
            "input":"0x1234","blockHash":block,"blockNumber":"0x10","transactionIndex":"0x0"}
        parent="0x"+"cc"*32
        class Node:
            def rpc(self,method,*args):
                if method=="eth_getBlockByHash":
                    if args[0]==block: return {"hash":block,"parentHash":parent,"number":"0x10","transactions":[digest]}
                    return {"hash":parent,"number":"0xf","transactions":[]}
                if method=="chain_getBlockHash": return "0xsubstrate" if args[0]==16 else "0xparent"
                raise AssertionError(method)
        def mapping(node,number,evm):
            if number==16: return "0xsubstrate",{"transaction_hashes":[digest],"substrate_parent":"0xparent"}
            return "0xparent",{"substrate_hash":"0xparent","number":15}
        values={"acceptedHead()":(head,),"acceptedHeight()":(1,),"acceptedRoot()":(post,),
            "acceptedVersion()":(2,),"acceptedEpoch()":(7,),"outboxOf(uint64)":(0,bytes(32)),
            "acceptedBoundary()":sender.core.boundary_tuple(boundary),
            "boundaryAt(uint64)":(sender.core.boundary_tuple(boundary),)}
        result={"hash":digest,"receipt":receipt,"transaction":tx}
        with patch.object(sender.deposit,"_mapped_block",side_effect=mapping), \
                patch.object(sender.core,"call",side_effect=lambda node,addr,sig,args,types,selector:values[sig]):
            observed=sender._observe(Node(),result,prepared,digest)
            self.assertEqual(observed["accepted_head"],"0x"+head.hex())
            self.assertEqual(observed["publication_id"],"0xpub")
            self.assertEqual(observed["substrate_parent_mapping"]["number"],15)
            self.assertEqual(observed["boundary"],boundary)
            for malformed in (data[:-1],data+b"\0"):
                receipt["logs"][0]["data"]="0x"+malformed.hex()
                with self.assertRaisesRegex(ValueError,"wrong HeadAccepted data length"):
                    sender._observe(Node(),result,prepared,digest)
            noncanonical=bytearray(data); noncanonical[32]=1
            receipt["logs"][0]["data"]="0x"+noncanonical.hex()
            from eth_abi.exceptions import NonEmptyPaddingBytes
            with self.assertRaises(NonEmptyPaddingBytes):
                sender._observe(Node(),result,prepared,digest)
            receipt["logs"][0]["data"]="0x"+data.hex()
            values["boundaryAt(uint64)"]=(tuple([0]+list(sender.core.boundary_tuple(boundary)[1:])),)
            with self.assertRaisesRegex(ValueError,"accepted state mismatch"):
                sender._observe(Node(),result,prepared,digest)
        with patch.object(sender.deposit,"_mapped_block",side_effect=lambda n,num,evm:
                ("0xsubstrate",{"transaction_hashes":[digest],"substrate_parent":"0xwrong"}) if num==16
                else ("0xparent",{"number":15})):
            with self.assertRaisesRegex(ValueError,"block mapping mismatch"):
                sender._observe(Node(),result,prepared,digest)

    def test_existing_intent_only_recovers_never_simulates_or_sends(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp); (root/"alith-signer.lock").touch()
            (root/"deployment.json").write_bytes(b"{}")
            (root/"submission-a-intent.json").write_text("{}")
            result={"hash":"0xfake"}
            with patch.object(sender,"RUN",root),patch.object(sender,"EVIDENCE",root), \
                    patch.object(sender.outcome,"MANIFEST_SHA256",hashlib.sha256(b"{}").hexdigest()), \
                    patch.object(sender,"proof_inputs",return_value={"expected":b"public"}), \
                    patch.object(sender.publication,"verify",return_value={}), \
                    patch.object(sender,"prepare",return_value={"submit_calldata":"0x1234"}), \
                    patch.object(sender.native,"load_pinned_runner",return_value=(None,None)), \
                    patch.object(sender.native,"CheckedNode",return_value=object()), \
                    patch.object(sender,"_validate_intent",return_value=("0x00","0xfake")), \
                    patch.object(sender.deposit,"_receipt_result",return_value=result) as recover, \
                    patch.object(sender,"_dry_run") as dry,patch.object(sender._OneShot,"send") as send, \
                    patch.object(sender,"_observe",return_value={"ok":True}):
                self.assertEqual(sender.execute(),{"ok":True})
                recover.assert_called_once(); dry.assert_not_called(); send.assert_not_called()
                self.assertEqual(json.loads((root/"submission-a-tx.json").read_text()),result)


if __name__ == "__main__": unittest.main()
