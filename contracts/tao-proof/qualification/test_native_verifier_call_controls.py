# /// script
# requires-python = ">=3.11"
# dependencies = ["eth-account==0.13.7", "xxhash==3.6.0"]
# ///
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Mock-only control-flow tests; no live RPC, signing or proof verification."""
import hashlib
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
import native_verifier_call_controls as c

class FakeNode:
    def __init__(self,code):self.code=code;self.calls=[];self.n=0;self.bad=None
    def batch(self,calls):
        method,params=calls[0]; self.calls.append((method,params))
        if method=="eth_getBlockByHash":return [{"result":{"hash":c.BLOCK,"number":hex(c.BLOCK_NUMBER)}}]
        if method=="eth_getCode":return [{"result":"0x"+self.code.hex()}]
        if method=="eth_call":
            self.n+=1
            if self.bad==self.n:return [{"error":{"data":"0x"}}]
            return [{"result":"0x"}] if self.n==1 else [{"error":{"data":c.INVALID_PROOF}}]
        raise AssertionError("unexpected RPC")

class VerifierCallTest(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup);root=Path(self.tmp.name)
        self.pub=root/"public.bin";self.proof=root/"proof.solidity"
        self.pub.write_bytes(bytes(range(256))*3+b"x"*105);self.proof.write_bytes(b"z"*356)
        self.config={"profile":"a","vkey":"0x"+c.core.VKEY.hex(),"public_path":str(self.pub),
            "public_sha256":hashlib.sha256(self.pub.read_bytes()).hexdigest(),"proof_path":str(self.proof),
            "proof_sha256":hashlib.sha256(self.proof.read_bytes()).hexdigest()}
        self.code=b"synthetic-code"; self.node=FakeNode(self.code)
        p=patch.object(c.core,"VERIFIER_HASH",c.core.keccak(self.code));p.start();self.addCleanup(p.stop)
    def test_a_controls_use_exact_canonical_selector(self):
        files,report=c.run(self.node,self.config)
        self.assertEqual([method for method,_ in self.node.calls],
            ["eth_getBlockByHash","eth_getCode","eth_call","eth_call","eth_call"])
        selector={"blockHash":c.BLOCK,"requireCanonical":True}
        for _,params in self.node.calls[1:]:self.assertEqual(params[1],selector)
        data=[bytes.fromhex(params[0]["data"][2:]) for method,params in self.node.calls if method=="eth_call"]
        self.assertEqual(data[0][:4],bytes.fromhex("41493c60"))
        self.assertEqual(data[0][4:36],c.core.VKEY)
        self.assertEqual(len(data[0]),len(data[1]));self.assertNotEqual(data[0],data[1]);self.assertNotEqual(data[0],data[2])
        self.assertNotIn("public.bin",files);self.assertNotIn("proof.solidity",files)
        self.assertEqual(report["public_sha256"],self.config["public_sha256"])
        self.assertNotIn(self.pub.read_bytes(),b"".join(files.values()))
        self.assertNotIn(self.proof.read_bytes(),b"".join(files.values()))
        self.assertIn("observations",report["scope"])
    def test_amm_profile_regression_and_fixed_pin(self):
        self.assertEqual(c.AMM_VKEY,"001319f86c7f1ab259c26e7fc7406c6f9476467c1541abd4ee1e24c1a5d01efd")
        cfg=dict(self.config,profile="amm",vkey="0x"+c.AMM_VKEY)
        with self.assertRaises(ValueError):c.run(self.node,cfg)
        with patch.object(c,"AMM_PUBLIC_SIZE",873), patch.object(c,"AMM_PUBLIC_SHA256",cfg["public_sha256"]),patch.object(c,"AMM_PROOF_SHA256",cfg["proof_sha256"]):
            _,report=c.run(self.node,cfg);self.assertEqual(report["profile"],"amm")
    def test_reject_wrong_inputs_before_network(self):
        for key,value in (("vkey","0x"+"ff"*32),("public_sha256","00"*32),
                ("proof_sha256","00"*32),("profile","other")):
            with self.subTest(key=key),self.assertRaises(Exception):c.run(self.node,dict(self.config,**{key:value}))
        self.assertEqual(self.node.calls,[])
    def test_symlink_and_wrong_size_rejected_before_network(self):
        for key,path in (("public_path",self.pub),("proof_path",self.proof)):
            link=path.with_name("linked"+path.suffix); link.symlink_to(path)
            with self.subTest(path=key),self.assertRaises(OSError):c.run(self.node,dict(self.config,**{key:str(link)}))
            link.unlink()
        for path in (self.pub,self.proof):
            original=path.read_bytes(); path.write_bytes(original+b"x")
            with self.subTest(file=path.name),self.assertRaises(ValueError):c.run(self.node,self.config)
            path.write_bytes(original)
        with self.assertRaises(ValueError):
            c._read_exact(self.pub.parent,873)
        self.assertEqual(self.node.calls,[])

    def test_failed_call_fails_closed(self):
        for bad in (1,2,3):
            node=FakeNode(self.code);node.bad=bad
            with self.subTest(call=bad),self.assertRaises(ValueError):c.run(node,self.config)
        node=FakeNode(b"wrong-code")
        with self.assertRaises(ValueError):c.run(node,self.config)
        self.assertEqual([x[0] for x in node.calls],["eth_getBlockByHash","eth_getCode"])

if __name__ == "__main__":unittest.main()
