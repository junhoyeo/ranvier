# /// script
# requires-python = ">=3.11"
# dependencies = ["eth-account==0.13.7", "xxhash==3.6.0"]
# ///
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Pure address/key derivation controls; not a chain or proof test."""
import unittest
import private_settlement as p

class PrivateSettlementTest(unittest.TestCase):
    def test_deposit_reentry_with_any_intent_is_read_only(self):
        import tempfile
        from pathlib import Path
        from unittest.mock import patch
        for index in range(2):
            with self.subTest(index=index), tempfile.TemporaryDirectory() as tmp:
                directory = Path(tmp)
                (directory / f"deposit-{index}-intent.json").write_text("{}")
                with patch.object(p, "verify_deployment_gate") as gate, patch.object(p, "tx") as send:
                    with self.assertRaisesRegex(ValueError, "read-only recovery"):
                        p.deposit_phase(None, directory, None, None, "unused")
                    gate.assert_not_called()
                    send.assert_not_called()

    def test_alias_key_matches_independently_qualified_vector(self):
        self.assertEqual(p.alias_key("0x"+"01"*20),
            "0x20d87d155b8660279cd539f3787891707f2c3d8844cf5f8061dabe50000f60e2e392a4a5e34b5797e64d765d73e9f903"+"01"*20)
        with self.assertRaises(ValueError): p.alias_key("0x01")
    def test_deposit_input_matches_native_witness_vector(self):
        fixture = p.run.ROOT.parents[1] / "fixtures/chain184-prepared-issuance/deposit-input.bcs"
        data = fixture.read_bytes()
        self.assertEqual(len(data), 329)
        offset = 185
        records = []
        for _ in range(2):
            receiver, refund = data[offset:offset+32], data[offset+32:offset+64]
            amount = int.from_bytes(data[offset+64:offset+72], "little")
            records.append((receiver, refund, amount)); offset += 72
        encoded, digest, total = p.deposit_input(records)
        self.assertEqual(encoded, data)
        self.assertEqual(digest, data[136:168])
        self.assertEqual(total, 1_000_100_000)
        with self.assertRaises(ValueError): p.deposit_input(records[:1])

    def test_scale_code_and_runtime_template_validation(self):
        import hashlib, json
        self.assertEqual(p.scale_vec(bytes([3 << 2]) + b"abc"), b"abc")
        with self.assertRaises(ValueError): p.scale_vec(b"\x05\x00x")
        refs = {"1":[{"start":0,"length":32},{"start":64,"length":32}],
                "2":[{"start":32,"length":32}]}
        template = bytes(97)
        artifact = {"deployedBytecode":{"object":"0x"+template.hex(), "immutableReferences":refs}}
        digest = hashlib.sha256(template).hexdigest()
        refdigest = hashlib.sha256(json.dumps(refs,sort_keys=True,separators=(",",":")).encode()).hexdigest()
        x,y = bytes([1])*32,bytes([2])*32
        actual = x+y+x+b"\0"
        expected = {"1":x,"2":y}
        p.verify_runtime(actual,artifact,digest,refdigest,expected)
        with self.assertRaises(ValueError): p.verify_runtime(x+y+bytes(32)+b"\0",artifact,digest,refdigest,expected)
        with self.assertRaises(ValueError): p.verify_runtime(x+y+x+b"\1",artifact,digest,refdigest,expected)
        with self.assertRaises(ValueError): p.verify_runtime(actual,artifact,digest,refdigest,{"1":y,"2":x})

    def test_ancestor_proof_block_binding_fails_closed(self):
        import hashlib, json, tempfile
        from pathlib import Path
        from unittest.mock import patch
        block = "0x"+"11"*32; root = "0x"+"22"*32; vault = "0x"+"33"*20
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp); capture = d/"capture"; capture.mkdir()
            (capture/"capture.json").write_text(json.dumps({"finalized_head":block}))
            (capture/"export.bin").write_bytes(b"export")
            alias = d/"alias.json"; code = d/"code.json"
            alias.write_text(json.dumps({"key":p.alias_key(vault),"result":{"at":block,"proof":[]}}))
            code.write_text(json.dumps({"key":"0x3a636f6465","result":{"at":block,"proof":[]}}))
            def fake(args, **_):
                if Path(args[0]).name == "grandpa": return json.dumps({"ancestor":{"block_hash":block,"state_root":root}})
                if Path(args[0]).name == "alias-verifier": return "storage_key="+p.alias_key(vault)+"\n"
                if Path(args[0]).name == "trie-verifier": return json.dumps({"value":"0x"+b"wasm".hex()})
                raise AssertionError(args)
            def binary(_,name,__):
                return {"subtensor-grandpa-finality-qualification":b"grandpa", "alias_absence-6a0dbff":b"alias", "read_proof":b"trie"}[name]
            # Mock only the independently tested verifiers; this checks the
            # host binding of block, root, key and pinned code bytes.
            with patch.object(p,"read_pinned_binary",side_effect=binary), patch.object(p.subprocess,"check_output",side_effect=fake), \
                 patch.object(p,"WASM_SHA256",hashlib.sha256(b"wasm").hexdigest()):
                self.assertEqual(p.verify_ancestor(d,capture,block,vault,alias,code)["ancestor"]["state_root"],root)
                alias.write_text(json.dumps({"key":p.alias_key(vault),"result":{"at":"0x"+"44"*32,"proof":[]}}))
                with self.assertRaises(ValueError): p.verify_ancestor(d,capture,block,vault,alias,code)

    def test_observed_private_runtime_matches_each_immutable(self):
        import json
        evidence = p.run.ROOT / "qualification/evidence/private-498-settlement"
        artifact_path = p.run.ROOT / "out/NativePublicationRedemption.sol/NativePublicationRedemption.json"
        if not artifact_path.exists(): self.skipTest("forge build required for artifact comparison")
        dep = json.loads((evidence/"deployment.json").read_text())
        vault = (evidence/"vault-code-rpc.bin").read_bytes()
        inbox = (evidence/"inbox-code-rpc.bin").read_bytes()
        va = p.artifact("NativePublicationRedemption.sol/NativePublicationRedemption.json","src/NativePublicationRedemption.sol")
        ia = p.artifact("NativePublicationInbox.sol/NativePublicationInbox.json","src/NativePublicationInbox.sol")
        p.verify_runtime(vault,va,p.VAULT_TEMPLATE_SHA256,p.VAULT_REFS_SHA256,
            p.vault_immutable_words(dep["verifier"],dep["inbox"],p.byte32(dep["execution_spec"]),p.keccak(inbox)))
        p.verify_runtime(inbox,ia,p.INBOX_TEMPLATE_SHA256,p.INBOX_REFS_SHA256,
            p.inbox_immutable_words(dep["verifier"],dep["vault"]))
        # The code came from RPC; this test does not authenticate its state root.

    def test_finality_verifier_uses_one_snapshot_per_input(self):
        import hashlib, json, tempfile
        from pathlib import Path
        from unittest.mock import patch
        block = "0x"+"11"*32; root = "0x"+"22"*32; vault = "0x"+"33"*20
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp); capture = d/"capture"; capture.mkdir()
            (capture/"capture.json").write_text(json.dumps({"finalized_head":block}))
            export = capture/"export.bin"; export.write_bytes(b"original-export")
            alias = d/"alias.json"; code = d/"code.json"
            alias.write_text(json.dumps({"key":p.alias_key(vault),"result":{"at":block,"proof":["0x01"]}}))
            code.write_text(json.dumps({"key":"0x3a636f6465","result":{"at":block,"proof":["0x02"]}}))
            original_export,original_alias,original_code = export.read_bytes(),alias.read_bytes(),code.read_bytes()
            def fake(args, **_):
                if Path(args[0]).name == "grandpa":
                    self.assertEqual(Path(args[2]).read_bytes(),original_export)
                    export.write_bytes(b"replacement-export"); alias.write_text("{}")
                    code.write_text("{}")
                    return json.dumps({"ancestor":{"block_hash":block,"state_root":root}})
                if Path(args[0]).name == "alias-verifier":
                    self.assertEqual(Path(args[3]).read_bytes(),original_alias)
                    return "storage_key="+p.alias_key(vault)+"\n"
                if Path(args[0]).name == "trie-verifier":
                    self.assertEqual(Path(args[4]).read_bytes(),original_code)
                    return json.dumps({"value":"0x"+b"wasm".hex()})
                raise AssertionError(args)
            def binary(_,name,__):
                return {"subtensor-grandpa-finality-qualification":b"grandpa", "alias_absence-6a0dbff":b"alias", "read_proof":b"trie"}[name]
            with patch.object(p,"read_pinned_binary",side_effect=binary), patch.object(p.subprocess,"check_output",side_effect=fake), \
                 patch.object(p,"WASM_SHA256",hashlib.sha256(b"wasm").hexdigest()):
                result = p.verify_ancestor(d,capture,block,vault,alias,code)
                self.assertEqual(result["grandpa_export_sha256"],hashlib.sha256(original_export).hexdigest())
                self.assertEqual(result["alias_proof_sha256"],hashlib.sha256(original_alias).hexdigest())
                self.assertEqual(result["code_proof_sha256"],hashlib.sha256(original_code).hexdigest())

    def test_both_ancestor_checks_share_capture_snapshot(self):
        import hashlib, json, tempfile
        from pathlib import Path
        from unittest.mock import patch
        one="0x"+"11"*32; two="0x"+"22"*32; tip="0x"+"33"*32; root="0x"+"44"*32; vault="0x"+"55"*20
        with tempfile.TemporaryDirectory() as tmp:
            d=Path(tmp); capture=d/"capture"; capture.mkdir()
            (capture/"capture.json").write_text(json.dumps({"finalized_head":tip}))
            (capture/"export.bin").write_bytes(b"first-export")
            snapshots=p.snapshot_capture(capture)
            original_hash=hashlib.sha256(snapshots[1]).hexdigest()
            alias=d/"alias.json"; code=d/"code.json"
            def write_proofs(block):
                alias.write_text(json.dumps({"key":p.alias_key(vault),"result":{"at":block,"proof":["0x01"]}}))
                code.write_text(json.dumps({"key":"0x3a636f6465","result":{"at":block,"proof":["0x02"]}}))
            def fake(args,**_):
                if Path(args[0]).name=="grandpa":
                    self.assertEqual(Path(args[2]).read_bytes(),b"first-export")
                    block=args[args.index("--ancestor-hash")+1]
                    return json.dumps({"ancestor":{"block_hash":block,"state_root":root}})
                if Path(args[0]).name=="alias-verifier": return "storage_key="+p.alias_key(vault)+"\n"
                if Path(args[0]).name=="trie-verifier": return json.dumps({"value":"0x"+b"wasm".hex()})
                raise AssertionError(args)
            with patch.object(p,"read_pinned_binary",return_value=b"verifier"), patch.object(p.subprocess,"check_output",side_effect=fake), \
                 patch.object(p,"WASM_SHA256",hashlib.sha256(b"wasm").hexdigest()):
                write_proofs(one)
                first=p.verify_ancestor(d,capture,one,vault,alias,code,snapshots)
                (capture/"export.bin").write_bytes(b"replacement-export")
                write_proofs(two)
                second=p.verify_ancestor(d,capture,two,vault,alias,code,snapshots)
                self.assertEqual(first["grandpa_export_sha256"],original_hash)
                self.assertEqual(second["grandpa_export_sha256"],original_hash)
                self.assertEqual(first["capture_metadata_sha256"],second["capture_metadata_sha256"])

    def test_optional_proof_verifies_and_hashes_same_bytes(self):
        import hashlib, json, tempfile
        from pathlib import Path
        from unittest.mock import patch
        block = "0x"+"11"*32; root = "0x"+"22"*32; key = "0x1234"
        with tempfile.TemporaryDirectory() as tmp:
            d=Path(tmp); proof=d/"proof.json"
            proof.write_text(json.dumps({"key":key,"result":{"at":block,"proof":["0x01"]}}))
            original=proof.read_bytes()
            def fake(args, **_):
                proof.write_text("{}")
                self.assertEqual(Path(args[4]).read_bytes(),original)
                return json.dumps({"value":"0x1234"})
            with patch.object(p,"read_pinned_binary",return_value=b"trie"), patch.object(p.subprocess,"check_output",side_effect=fake):
                value,digest=p.optional_proved(d,root,block,key,proof)
                self.assertEqual(value,bytes.fromhex("1234"))
                self.assertEqual(digest,hashlib.sha256(original).hexdigest())

    def test_signed_intent_is_synced_and_retry_reuses_same_bytes(self):
        import json, tempfile
        from pathlib import Path
        class FailingNode:
            def __init__(self): self.sent = []
            def rpc(self,method,*args):
                if method == "eth_getTransactionCount": return "0x0"
                if method in ("eth_getTransactionReceipt", "eth_getTransactionByHash"): return None
                if method == "eth_sendRawTransaction":
                    self.sent.append(args[0]); self.assert_journal()
                    raise RuntimeError("simulated send failure")
                raise AssertionError(method)
        with tempfile.TemporaryDirectory() as tmp:
            journal = Path(tmp)/"intent.json"
            node = FailingNode()
            node.assert_journal = lambda: self.assertTrue(journal.is_file())
            for _ in range(2):
                with self.assertRaisesRegex(RuntimeError,"simulated send failure"):
                    p.tx(node,None,"0x6000",0,0,journal)
            intent = json.loads(journal.read_text())
            raw = bytes.fromhex(intent["signed_raw"][2:])
            self.assertEqual(intent["signed_tx_hash"], "0x"+p.keccak(raw).hex())
            self.assertEqual(len(node.sent),2)
            self.assertEqual(node.sent[0],node.sent[1])
            with self.assertRaisesRegex(ValueError,"does not match"):
                p.tx(node,None,"0x6001",0,0,journal)
            self.assertEqual(len(node.sent),2)

    def test_inbox_storage_layout_and_keys(self):
        artifact_path = p.run.ROOT / "out/NativePublicationInbox.sol/NativePublicationInbox.json"
        if not artifact_path.exists(): self.skipTest("forge build required for storage layout")
        import json
        layout = json.loads(artifact_path.read_text())["storageLayout"]
        records = next(s for s in layout["storage"] if s["label"] == "records")
        pubs = next(s for s in layout["storage"] if s["label"] == "publications")
        self.assertEqual((records["slot"],pubs["slot"]),("0","1"))
        prefix_type = layout["types"][records["type"]]["base"]
        self.assertEqual([(m["label"],m["slot"]) for m in layout["types"][prefix_type]["members"]],
            [("digest","0"),("total","1"),("height","2")])
        publication_type = layout["types"][pubs["type"]]["value"]
        self.assertEqual([(m["label"],m["slot"],m["offset"]) for m in layout["types"][publication_type]["members"]],
            [("orderedInputs","0",0),("predecessor","1",0),("epoch","2",0),("inputCount","2",8),
             ("mode","2",16),("visibleCount","2",17),("eligibleCount","3",0),("height","4",0),
             ("timestamp","5",0),("cutoff","6",0)])
        address = "0x"+"11"*20
        keys = p.inbox_deposit_keys(address)
        self.assertEqual(len(keys),7)
        self.assertEqual(len(set(keys.values())),7)
        self.assertNotEqual(p.inbox_publication_keys(address,"0x"+"22"*32),
            p.inbox_publication_keys(address,"0x"+"23"*32))

    def test_public_values_to_contract_abi(self):
        import decode_public
        fixture = p.run.ROOT.parents[1] / "fixtures/chain184-prepared-issuance/synthetic-public.bin"
        parsed = decode_public.decode_public(fixture.read_bytes())
        values = (bytes.fromhex(parsed["publication_id"]),p.statement_tuple(parsed["statement"]))
        artifact_path = p.run.ROOT / "out/NativePublicationRedemption.sol/NativePublicationRedemption.json"
        if not artifact_path.exists(): self.skipTest("forge build required for ABI")
        abi = p.artifact("NativePublicationRedemption.sol/NativePublicationRedemption.json","src/NativePublicationRedemption.sol")["abi"]
        entry = next(e for e in abi if e.get("name") == "publicationValues")
        types = [p.collapse_if_tuple(x) for x in entry["inputs"]]
        call = bytes.fromhex(p.calldata(abi,"publicationValues",values)[2:])
        self.assertEqual(p.decode(types,call[4:]),values)
        self.assertEqual(values[1][6],1)  # statement height
        self.assertEqual(values[1][20][0],2)  # new deposit count

    def test_expected_inbox_words_match_fixture_prefix(self):
        fixture = p.run.ROOT.parents[1] / "fixtures/chain184-prepared-issuance/deposit-input.bcs"
        data = fixture.read_bytes(); offset = 185; records = []
        for height in (10,11):
            records.append((data[offset:offset+32],data[offset+32:offset+64],
                int.from_bytes(data[offset+64:offset+72],"little"),height)); offset += 72
        words = p.deposit_words(records)
        self.assertEqual(words["length"],(3).to_bytes(32,"big"))
        self.assertEqual(words["prefix_2_digest"],data[136:168])
        self.assertEqual(words["prefix_2_total"],(1_000_100_000).to_bytes(32,"big"))
        pub = dict(ordered_inputs="01"*32, predecessor="02"*32, epoch=7, input_count=2, mode=0,
            visible_count=2, eligible_count=2, height=20, timestamp=30, cutoff=18)
        values = p.publication_words(pub)
        self.assertEqual(len(values),7)
        self.assertEqual(int.from_bytes(values[2],"big"),7+(2<<64)+(2<<136))
        self.assertEqual(int.from_bytes(values[3],"big"),2)
        with self.assertRaises(ValueError): p.publication_words({**pub,"input_count":2**64})

    def test_prepared_submission_binds_profile_and_leaf(self):
        import copy, json
        import decode_public, encode as codec
        artifact_path = p.run.ROOT / "out/NativePublicationRedemption.sol/NativePublicationRedemption.json"
        if not artifact_path.exists(): self.skipTest("forge build required for ABI")
        fixture = p.run.ROOT.parents[1] / "fixtures/chain184-prepared-issuance"
        account = bytes([8])*32
        dep = {"vault_native":"0x"+account.hex(),
            "execution_spec":"0x"+p.unified_context.execution_spec(account.hex()).hex()}
        # Dummy proof exercises only byte construction; it is not a valid proof.
        proof = bytes.fromhex("4388a21c") + bytes(352)
        def adjusted(name):
            raw = (fixture/name).read_bytes(); parsed = decode_public.decode_public(raw)
            s = parsed["statement"]; s["vkey"] = p.VKEY.hex(); s["execution_spec"] = dep["execution_spec"][2:]
            return codec.PUBLIC + bytes.fromhex(parsed["publication_id"]) + codec.statement(s)
        a = adjusted("synthetic-public.bin")
        result = p.prepare_submission(dep,a,proof)
        self.assertEqual(result["statement"]["height"],1)
        b = adjusted("synthetic-signed-public.bin")
        leaf = json.loads((fixture/"synthetic-withdrawal.json").read_text())
        result = p.prepare_submission(dep,b,proof,leaf)
        self.assertEqual(result["statement"]["outbox_count"],1)
        self.assertTrue(result["claim_calldata"].startswith("0x"))
        wrong = copy.deepcopy(leaf); wrong["amount"] += 1
        with self.assertRaises(ValueError): p.prepare_submission(dep,b,proof,wrong)
        with self.assertRaises(ValueError): p.prepare_submission(dep,a,proof[:-1])

    def test_independent_negative_submission_calldata(self):
        import decode_public
        fixture = p.run.ROOT.parents[1] / "fixtures/chain184-prepared-issuance/synthetic-public.bin"
        artifact_path = p.run.ROOT / "out/NativePublicationRedemption.sol/NativePublicationRedemption.json"
        if not artifact_path.exists(): self.skipTest("forge build required for ABI")
        abi = p.artifact("NativePublicationRedemption.sol/NativePublicationRedemption.json","src/NativePublicationRedemption.sol")["abi"]
        proof = bytes.fromhex("4388a21c") + bytes(352)
        public = fixture.read_bytes(); parsed = decode_public.decode_public(public)
        entries = p.negative_submission_cases(abi,public,proof)
        self.assertEqual(len(entries),8)
        self.assertEqual(len({e["calldata"] for e in entries}),8)
        entry = next(e for e in abi if e.get("name") == "submitPublication")
        types = [p.collapse_if_tuple(x) for x in entry["inputs"]]
        decoded = {case["name"]:p.decode(types,bytes.fromhex(case["calldata"][2:])[4:]) for case in entries}
        self.assertNotEqual(decoded["wrong_vkey"][1][1],bytes.fromhex(parsed["statement"]["vkey"]))
        self.assertNotEqual(decoded["wrong_publication"][0],bytes.fromhex(parsed["publication_id"]))
        self.assertNotEqual(decoded["wrong_proof"][2],proof)
        self.assertEqual(decoded["wrong_parent_version"][1][16],parsed["statement"]["pre_version"]+1)

    def test_read_only_plan_binds_explicit_run_identity(self):
        import hashlib, json, tempfile
        from pathlib import Path
        from unittest.mock import patch
        class Node:
            def rpc(self, method, *args):
                self_method = method
                if self_method == "eth_getTransactionCount": return "0x0"
                raise AssertionError(method)
        verifier, vault = bytes([1]), bytes([2])
        def fake_artifact(name, _source):
            return {"bytecode":{"object":"0x"+(verifier if name.startswith("v6.1.0-498/") else vault).hex()}}
        with tempfile.TemporaryDirectory() as tmp, \
             patch.object(p,"artifact",side_effect=fake_artifact), \
             patch.object(p,"VERIFIER_INIT_SHA256",hashlib.sha256(verifier).hexdigest()), \
             patch.object(p,"VAULT_INIT_SHA256",hashlib.sha256(vault).hexdigest()):
            p.plan_deployment(Node(),Path(tmp),"native-test-identity")
            plan = json.loads((Path(tmp)/"plan.json").read_text())
            self.assertEqual(plan["run_identity"],"native-test-identity")
            self.assertEqual(plan["vault"],p.predicted_create(p.run.ALITH.address,1))

    def test_read_only_inspection_cannot_authorize_deposit(self):
        from unittest.mock import patch
        with patch.object(p,"inspect_deployment_state",return_value=({},{})):
            with self.assertRaisesRegex(ValueError,"inclusion verification not integrated"):
                p.verify_deployment_gate(None,None,None,None,"unused")

    def test_v498_native_account_key_and_layout(self):
        account=bytes.fromhex("435572c73d3fd6646057b592aec04fdb6f426e163679b9e8e2674e429e12ae86")
        self.assertEqual(p.system_account_key(account),
            "0x26aa394eea5630e07c48ae0c9558cef7b99d880ec681799c0cf30e8886371da9eab33126897eb0eb1a370258d26e0ee7435572c73d3fd6646057b592aec04fdb6f426e163679b9e8e2674e429e12ae86")
        raw=(2).to_bytes(4,"little")+(0).to_bytes(4,"little")+(1).to_bytes(4,"little")+(1).to_bytes(4,"little")
        raw+=(500).to_bytes(8,"little")+(0).to_bytes(8,"little")+(0).to_bytes(8,"little")+(2**127).to_bytes(16,"little")
        parsed=p.decode_account_info_v498(raw)
        self.assertEqual(parsed,{"nonce":2,"consumers":0,"providers":1,"sufficients":1,"free":500,"reserved":0,"frozen":0,"flags":2**127})
        with self.assertRaises(ValueError): p.decode_account_info_v498(raw[:-1])

    def test_create_journal_receipt_must_equal_pinned_manifest(self):
        import copy, json, tempfile
        from pathlib import Path
        evidence=p.run.ROOT/"qualification/evidence/native-498-settlement/deployment"
        dep=json.loads((evidence/"deployment.json").read_bytes())
        with tempfile.TemporaryDirectory() as tmp:
            directory=Path(tmp)
            for name,nonce,value in [("verifier",0,0),("vault",1,p.ED_RAO*p.WEI_PER_RAO)]:
                intent=(evidence/f"{name}-intent.json").read_bytes()
                expected=dep[f"{name}_tx"]
                init=bytes.fromhex(expected["transaction"]["input"][2:])
                (directory/f"{name}-intent.json").write_bytes(intent)
                path=directory/f"{name}-tx.json"
                path.write_text(json.dumps(expected))
                self.assertEqual(p.verify_signed_journal(directory,name,nonce,value,init,expected),expected)
                for field,changed in [("contractAddress","0x"+"99"*20),("blockNumber","0x7f"),
                    ("transactionIndex","0x1"),("blockHash","0x"+"ab"*32),("logs",[{}])]:
                    altered=copy.deepcopy(expected); altered["receipt"][field]=changed
                    path.write_text(json.dumps(altered))
                    with self.assertRaises(ValueError,msg=(name,field)):
                        p.verify_signed_journal(directory,name,nonce,value,init,expected)
                altered=copy.deepcopy(expected); altered["receipt"]["contractAddress"]="0x"+"99"*20
                path.write_text(json.dumps(altered))
                # Even if the caller supplied that wrong record, signature-derived
                # CREATE address still rejects it independently.
                with self.assertRaises(ValueError): p.verify_signed_journal(directory,name,nonce,value,init,altered)

    def test_pinned_executable_snapshot_uses_verified_bytes(self):
        import hashlib, tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory() as tmp:
            d=Path(tmp); (d/"verifier-binaries").mkdir(); source=d/"verifier-binaries/verify"
            source.write_bytes(b"first-verifier")
            verified=p.read_pinned_binary(d,"verify",hashlib.sha256(b"first-verifier").hexdigest())
            source.write_bytes(b"replacement")
            snapshot=Path(p.snapshot_executable(d,"private-verify",verified))
            self.assertEqual(snapshot.read_bytes(),b"first-verifier")
            with self.assertRaises(ValueError): p.read_pinned_binary(d,"verify",hashlib.sha256(b"first-verifier").hexdigest())

    def test_create_and_legacy_mapping(self):
        # Alith nonce zero is the first deployed address observed in the private 498 verifier control.
        address = p.predicted_create(p.run.ALITH.address, 0)
        self.assertEqual(address.lower(), "0xc01ee7f10ea4af4673cfff62710e1d7792aba8f3")
        self.assertEqual(p.legacy_account(address).hex(), "c075a6a1dcae43c88cd3b7ed4eeedddeea6a54530d396e20f7ea9f61c03acfe3")
        self.assertNotEqual(address, p.predicted_create(p.run.ALITH.address, 1))

if __name__ == "__main__":
    unittest.main()
