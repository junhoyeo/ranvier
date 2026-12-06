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

import native_submission_b_sender as b


def pins(root, data):
    return {"proof_dir":root,"manifest_sha256":"aa"*32,"proof_size":1,"leaf_sha256":"bb"*32,
        "calldata_selector":"18b4d61d","calldata_size":1732,"calldata_sha256":hashlib.sha256(data).hexdigest()}


class BSenderTests(unittest.TestCase):
    def test_unpinned_sender_fails_before_lock_verification_or_node(self):
        with patch.object(b,"B_PROOF_CONFIG",None),patch.object(b.publication_b,"verify") as verify, \
                patch.object(b.native,"load_pinned_runner") as runner:
            with self.assertRaisesRegex(ValueError,"pins unavailable"): b.execute()
            verify.assert_not_called(); runner.assert_not_called()

    def test_each_receipt_is_manifest_bound_and_negative_controls_required(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp); (root/"inputs").mkdir(); (root/"check-receipts").mkdir()
            inputs={"proof":b"p","proof.solidity":bytes(356),"expected":bytes(873),"elf":bytes(26914064)}
            manifest={"inputs":{name:{"size":len(value),"sha256":hashlib.sha256(value).hexdigest()}
                for name,value in inputs.items()}}
            manifest_bytes=json.dumps(manifest).encode(); digest=hashlib.sha256(manifest_bytes).hexdigest()
            (root/"snapshot-manifest.json").write_bytes(manifest_bytes)
            for name,value in inputs.items(): (root/"inputs"/name).write_bytes(value)
            leaf=b"{}"; (root/"candidate-withdrawal-leaf.json").write_bytes(leaf)
            for name in ("sdk","rust","forge","native"):
                row={"check":name,"snapshot_manifest_sha256":digest,"valid":"PASS", "mutated_public":"REJECTED",
                    "mutated_proof":"REJECTED","evidence_sha256":"bb"*32}
                (root/"check-receipts"/(name+".json")).write_text(json.dumps(row))
            cfg=pins(root,bytes.fromhex("18b4d61d")+bytes(1728)); cfg["manifest_sha256"]=digest
            cfg["leaf_sha256"]=hashlib.sha256(leaf).hexdigest()
            with patch.object(b,"B_PROOF_CONFIG",cfg),patch.object(b,"B_PUBLICATION_BUNDLE",root/"publication"), \
                    patch.object(b.core,"ELF_SHA256",hashlib.sha256(inputs["elf"]).hexdigest()):
                actual=b.proof_inputs(); self.assertEqual(actual["expected"],inputs["expected"])
                for name in ("sdk","rust","forge","native"):
                    path=root/"check-receipts"/(name+".json"); original=path.read_bytes()
                    row=json.loads(original); row["mutated_public"]="PASS"; path.write_text(json.dumps(row))
                    with self.assertRaisesRegex(ValueError,"B verification receipt"): b.proof_inputs()
                    path.write_bytes(original)
                path=root/"check-receipts/sdk.json"; other=root/"copy.json"
                other.write_bytes(path.read_bytes()); path.unlink()
                with self.assertRaises(FileNotFoundError): b.proof_inputs()
                path.symlink_to(other)
                with self.assertRaises(OSError): b.proof_inputs()

    def test_pinned_calldata_and_mutations(self):
        data=bytes.fromhex("18b4d61d")+bytes(1728)
        with tempfile.TemporaryDirectory() as tmp, patch.object(b,"B_PROOF_CONFIG",pins(Path(tmp),data)), \
                patch.object(b,"B_PUBLICATION_BUNDLE",Path(tmp)/"publication"):
            self.assertEqual(b._check_calldata("0x"+data.hex()),data)
            for bad in (data[:-1], data+b"x", bytes([data[0]^1])+data[1:],data[:-1]+b"x"):
                with self.subTest(size=len(bad)),self.assertRaisesRegex(ValueError,"calldata pin"):
                    b._check_calldata("0x"+bad.hex())

    def test_prepared_b_requires_a_predecessor_and_original_beneficiary(self):
        data=bytes.fromhex("18b4d61d")+bytes(1728); leaf={"amount":40000,"index":0,"beneficiary":"01"*32}
        old=b._expected_a_boundary(); new=dict(old,supply=1_000_060_000,issued_withdrawals=40000,fee_account_transferred=191400)
        statement={"ordered_inputs":b.publication_profile.APPROVED_B_ORDERED.hex(),
            "predecessor":b.publication_profile.A_HEAD.hex(),"pre_state_root":b.publication_profile.A_ROOT.hex(),
            "pre_version":2,"post_version":4,"old":old,"new":new,"height":2,"epoch":7,"mode":0,"input_count":2,"outbox_count":1}
        authenticated={"publication_id":b.publication_b.OBSERVED_ID,"capability_expiry_verified":True,
            "predecessor":"0x"+b.publication_profile.A_HEAD.hex(),
            "ordered_inputs":"0x"+b.publication_profile.APPROVED_B_ORDERED.hex()}
        prepared={"statement":statement,"publication_id":b.publication_b.OBSERVED_ID,
            "submit_calldata":"0x"+data.hex(),"leaf":leaf}
        inputs={"leaf.json":json.dumps(leaf).encode(),"expected":b"synthetic", "proof.solidity":b"synthetic"}
        with tempfile.TemporaryDirectory() as tmp,patch.object(b,"B_PROOF_CONFIG",pins(Path(tmp),data)), \
                patch.object(b,"B_PUBLICATION_BUNDLE",Path(tmp)/"publication"), \
                patch.object(b.core,"prepare_submission",return_value=prepared):
            self.assertIs(b.prepare(inputs,authenticated,{}),prepared)
            authenticated["capability_expiry_verified"]=False
            with self.assertRaisesRegex(ValueError,"B public"): b.prepare(inputs,authenticated,{})
            authenticated["capability_expiry_verified"]=True
            statement["predecessor"]="00"*32
            with self.assertRaisesRegex(ValueError,"B public"): b.prepare(inputs,authenticated,{})
            statement["predecessor"]=b.publication_profile.A_HEAD.hex()
            leaf["beneficiary"]="02"*32; inputs["leaf.json"]=json.dumps(leaf).encode()
            with self.assertRaisesRegex(ValueError,"B public"): b.prepare(inputs,authenticated,{})
            leaf["beneficiary"]="01"*32; inputs["leaf.json"]=json.dumps(leaf).encode()
            new["fee_account_transferred"]=191401
            with self.assertRaisesRegex(ValueError,"B public"): b.prepare(inputs,authenticated,{})

    def test_one_shot_consumed_before_validation_failure(self):
        with patch.object(b,"_validate_intent",side_effect=ValueError("invalid")):
            transport=b._OneShot(None,"0x00","0x00")
            with self.assertRaisesRegex(ValueError,"invalid"): transport.send("0x00")
            with self.assertRaisesRegex(ValueError,"already attempted"): transport.send("0x00")

    def test_b_event_and_state_reject_wrong_height_and_outbox(self):
        public=b"synthetic B"; head=hashlib.sha256(public).digest(); outbox=b"r"*32; post=b"p"*32
        digest="0x"+"aa"*32; block="0x"+"bb"*32; parent="0x"+"cc"*32
        boundary=dict(b._expected_a_boundary(),supply=1_000_060_000,issued_withdrawals=40_000)
        statement={"epoch":7,"outbox_count":1,"outbox_root":outbox.hex(),"post_state_root":post.hex(),
            "post_version":4,"new":boundary}
        leaf={"amount":40_000,"beneficiary":"01"*32,"index":0}
        prepared={"public_hex":public.hex(),"statement":statement,"submit_calldata":"0x1234", "publication_id":"0xpub", "leaf":leaf}
        topic="0x"+b.core.keccak(text="HeadAccepted(uint64,bytes32,uint64,uint64,bytes32,bytes32,uint64,uint128)").hex()
        data=b.core.encode(["bytes32","uint64","uint64","bytes32","bytes32","uint64","uint128"],
            (head,7,1,outbox,post,4,boundary["supply"]))
        receipt={"transactionHash":digest,"from":b.core.run.ALITH.address,"to":b.outcome.VAULT,
            "blockHash":block,"blockNumber":"0x10","transactionIndex":"0x0","status":"0x1",
            "logs":[{"address":b.outcome.VAULT,"topics":[topic,"0x"+(2).to_bytes(32,"big").hex()],
                "transactionHash":digest,"blockHash":block,"blockNumber":"0x10","transactionIndex":"0x0",
                "removed":False,"data":"0x"+data.hex()}]}
        tx={"hash":digest,"from":b.core.run.ALITH.address,"to":b.outcome.VAULT,"chainId":"0x2a",
            "nonce":"0x7","value":"0x0","gas":hex(b.GAS),"gasPrice":hex(b.GAS_PRICE),
            "input":"0x1234","blockHash":block,"blockNumber":"0x10","transactionIndex":"0x0"}
        class Node:
            def rpc(self,method,*args):
                if method=="eth_getBlockByHash":
                    return {"hash":block,"parentHash":parent,"number":"0x10","transactions":[digest]} if args[0]==block else {"hash":parent,"number":"0xf","transactions":[]}
                if method=="chain_getBlockHash": return "0xsubstrate" if args[0]==16 else "0xparent"
                raise AssertionError(method)
        def mapping(node,number,evm):
            return ("0xsubstrate",{"transaction_hashes":[digest],"substrate_parent":"0xparent"}) if number==16 else ("0xparent",{"number":15})
        values={"acceptedHead()":(head,),"acceptedHeight()":(2,),"acceptedRoot()":(post,),
            "acceptedVersion()":(4,),"acceptedEpoch()":(7,),"outboxOf(uint64)":(1,outbox),
            "acceptedBoundary()":b.core.boundary_tuple(boundary),"boundaryAt(uint64)":(b.core.boundary_tuple(boundary),)}
        result={"hash":digest,"receipt":receipt,"transaction":tx}
        with patch.object(b.deposit,"_mapped_block",side_effect=mapping), \
                patch.object(b.core,"call",side_effect=lambda node,addr,sig,args,types,selector:values[sig]):
            observed=b._observe(Node(),result,prepared,digest)
            self.assertEqual(observed["withdrawal"],leaf)
            values["outboxOf(uint64)"]=(0,bytes(32))
            with self.assertRaisesRegex(ValueError,"accepted state mismatch"): b._observe(Node(),result,prepared,digest)
            values["outboxOf(uint64)"]=(1,outbox)
            receipt["logs"][0]["topics"][1]="0x"+(1).to_bytes(32,"big").hex()
            with self.assertRaisesRegex(ValueError,"HeadAccepted"): b._observe(Node(),result,prepared,digest)

    def test_recovery_does_not_simulate_or_send(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp); (root/"alith-signer.lock").touch(); (root/"deployment.json").write_bytes(b"{}")
            (root/"submission-b-intent.json").write_text("{}")
            with patch.object(b,"_pins",return_value={}),patch.object(b,"RUN",root),patch.object(b,"EVIDENCE",root), \
                    patch.object(b.outcome,"MANIFEST_SHA256",hashlib.sha256(b"{}").hexdigest()), \
                    patch.object(b,"proof_inputs",return_value={"expected":b"synthetic"}), \
                    patch.object(b.publication_b,"verify",return_value={}), \
                    patch.object(b,"prepare",return_value={"submit_calldata":"0x00"}), \
                    patch.object(b.native,"load_pinned_runner",return_value=(None,None)), \
                    patch.object(b.native,"CheckedNode",return_value=object()), \
                    patch.object(b,"_validate_intent",return_value=("0x00","0xfake")), \
                    patch.object(b.deposit,"_receipt_result",return_value={"hash":"0xfake"}) as recover, \
                    patch.object(b,"_dry_run") as dry,patch.object(b._OneShot,"send") as send, \
                    patch.object(b,"_observe",return_value={"ok":True}):
                self.assertEqual(b.execute(),{"ok":True})
                recover.assert_called_once(); dry.assert_not_called(); send.assert_not_called()


if __name__ == "__main__": unittest.main()
