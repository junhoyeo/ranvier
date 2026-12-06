# SPDX-License-Identifier: AGPL-3.0-or-later
"""Synthetic mocked-process tests; never execute the real guest or runner."""
import hashlib
import importlib.util
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock,patch

spec=importlib.util.spec_from_file_location("guard",Path(__file__).with_name("guarded_unified_execute.py"))
g=importlib.util.module_from_spec(spec); spec.loader.exec_module(g)

class GuardTest(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(); self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name).resolve(); self.input=self.root/"input"; self.input.mkdir()
        bodies={"runner":b"fake runner","elf":b"fake elf","witness":b"witness",
            "envelope":b"envelope","context":b"context","expected":b"e"*873}
        self.pins={}
        for name,body in bodies.items():
            path=self.input/name; path.write_bytes(body)
            self.pins[name]={"path":str(path),"size":len(body),"sha256":hashlib.sha256(body).hexdigest()}
        self.cfg={"mode":"positive","pins":self.pins}; self.config=self.root/"config.json"
        self.config.write_text(json.dumps(self.cfg)); self.attempt=self.root/"attempt"
        patches=[patch.object(g,"RUNNER_SHA",self.pins["runner"]["sha256"]),
            patch.object(g,"ELF_SHA",self.pins["elf"]["sha256"]),
            patch.object(g.sys,"argv",["guard",str(self.config),str(self.attempt)]),
            patch.object(g.signal,"signal"),patch.object(g.signal,"pthread_sigmask"),
            patch.object(g.ctypes,"CDLL",return_value=MagicMock()),patch.object(g,"kill_tree"),
            patch.object(g,"rows",return_value=[(999999,1,10)]),patch.object(g.time,"sleep")]
        for obj in patches: obj.start(); self.addCleanup(obj.stop)
    def fake(self,output=b"e"*873,guest=0,exit_code=0):
        def spawn(cmd,**kwargs):
            self.assertEqual(cmd[:3],["/usr/bin/sandbox-exec","-p","(version 1)(allow default)(deny network*)"])
            self.assertEqual(cmd[3:],[str(self.attempt/x) for x in ("runner","elf","guest.public","witness","envelope","context")])
            for name in self.pins:
                self.assertEqual((self.attempt/name).read_bytes(),(self.input/name).read_bytes())
                self.assertEqual((self.attempt/name).stat().st_mode & 0o777,0o500 if name=="runner" else 0o400)
            kwargs["stdout"].write(f"SP1 execution: exit={guest}, global_clk=123, elapsed_ms=5, public_bytes={len(output) if output is not None else 0}\n".encode())
            if guest: kwargs["stdout"].write(b"expected reject\n")
            kwargs["stdout"].flush()
            if output is not None: (self.attempt/"guest.public").write_bytes(output)
            proc=MagicMock(); proc.pid=999999; proc.returncode=exit_code; proc.poll.side_effect=[None,exit_code]
            return proc
        return spawn
    def test_positive_executes_only_mock_and_compares_all_bytes(self):
        with patch.object(g.subprocess,"Popen",side_effect=self.fake()): self.assertEqual(g.main(),0)
        receipt=json.loads((self.attempt/"receipt.json").read_bytes())
        self.assertTrue(receipt["success"]); self.assertEqual(receipt["guest_metrics"]["public_bytes"],873)
        self.assertEqual(receipt["input_sha256"]["runner"],self.pins["runner"]["sha256"])
        with self.assertRaises(FileExistsError): g.main()
    def test_wrong_output_fails_positive(self):
        with patch.object(g.subprocess,"Popen",side_effect=self.fake(b"x"*873)): self.assertEqual(g.main(),1)
    def test_guest_reject_and_public_mismatch_are_distinct_controls(self):
        self.assertTrue(g.evaluate("reject",1,(1,1,1,0),None,b"e"*873,"expected reject","expected reject"))
        self.assertFalse(g.evaluate("reject",-9,(1,1,1,0),None,b"e"*873,"expected reject","expected reject"))
        self.assertTrue(g.evaluate("mismatch",0,(0,1,1,873),b"x"*873,b"e"*873,"",""))
        self.assertFalse(g.evaluate("mismatch",0,(0,1,1,873),b"e"*873,b"e"*873,"",""))
        self.assertFalse(g.evaluate("positive",0,(0,1,1,873),b"e"*872,b"e"*873,"",""))
    def test_reject_mode_end_to_end_fake(self):
        self.cfg.update(mode="reject",reject_marker="expected reject"); self.config.write_text(json.dumps(self.cfg))
        with patch.object(g.subprocess,"Popen",side_effect=self.fake(None,guest=1,exit_code=1)):
            self.assertEqual(g.main(),0)
        self.assertFalse((self.attempt/"guest.public").exists())
    def test_bad_hash_and_symlink_fail_before_spawn(self):
        (self.input/"witness").write_bytes(b"mutated")
        with patch.object(g.subprocess,"Popen") as spawn:
            with self.assertRaises(ValueError): g.main()
            spawn.assert_not_called()
    def test_source_symlink_is_rejected_before_spawn(self):
        source=self.input/"witness"; replacement=self.input/"replacement"
        replacement.write_bytes(source.read_bytes()); source.unlink(); source.symlink_to(replacement)
        with patch.object(g.subprocess,"Popen") as spawn:
            with self.assertRaises(OSError): g.main()
            spawn.assert_not_called()

    def test_reject_requires_marker_and_zero_public(self):
        self.assertFalse(g.evaluate("reject",1,(1,1,1,0),None,b"e"*873,"wrong log","required"))
        self.assertFalse(g.evaluate("reject",1,(1,1,1,0),b"",b"e"*873,"required","required"))

    def test_elapsed_time_does_not_set_a_timeout(self):
        self.assertEqual(g.MEMORY_LIMIT,53_687_091_200)
        with patch.object(g.time,"monotonic",side_effect=[0,1_000_000,1_000_001]), \
             patch.object(g.subprocess,"Popen",side_effect=self.fake()):
            self.assertEqual(g.main(),0)

    def test_memory_violation_kills_and_fails(self):
        with patch.object(g,"rows",return_value=[(999999,1,50*2**20+1)]), \
             patch.object(g.subprocess,"Popen",side_effect=self.fake()), patch.object(g,"kill_tree") as kill:
            self.assertEqual(g.main(),1)
            kill.assert_called_once()
        result=json.loads((self.attempt/"receipt.json").read_bytes())
        self.assertIn("sampled memory limit",result["reason"])

if __name__ == "__main__": unittest.main()
