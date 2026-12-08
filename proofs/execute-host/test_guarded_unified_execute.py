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
            patch.object(g,"rows",side_effect=[[(999999,1,999999,10)],[]]),patch.object(g.time,"sleep")]
        for obj in patches: obj.start(); self.addCleanup(obj.stop)
    def fake(self,output=b"e"*873,guest=0,exit_code=0):
        def spawn(cmd,**kwargs):
            inputs=self.attempt/"inputs"; out=self.attempt/"output"
            self.assertEqual(cmd[:2],["/usr/bin/sandbox-exec","-p"])
            self.assertEqual(cmd[2],g.sandbox_profile(out,inputs/"runner"))
            self.assertEqual(cmd[3:],[str(inputs/"runner"),str(inputs/"elf"),str(out/"guest.public"),
                str(inputs/"witness"),str(inputs/"envelope"),str(inputs/"context")])
            self.assertEqual(inputs.stat().st_mode & 0o777,0o500)
            self.assertEqual(out.stat().st_mode & 0o777,0o700)
            for name in self.pins:
                self.assertEqual((inputs/name).read_bytes(),(self.input/name).read_bytes())
                self.assertEqual((inputs/name).stat().st_mode & 0o777,0o500 if name=="runner" else 0o400)
            kwargs["stdout"].write(f"SP1 execution: exit={guest}, global_clk=123, elapsed_ms=5, public_bytes={len(output) if output is not None else 0}\n".encode())
            if guest: kwargs["stdout"].write(b"expected reject\n")
            kwargs["stdout"].flush()
            if output is not None: (self.attempt/"output"/"guest.public").write_bytes(output)
            proc=MagicMock(); proc.pid=999999; proc.returncode=exit_code; proc.poll.side_effect=[None,exit_code]
            return proc
        return spawn
    def test_positive_executes_only_mock_and_compares_all_bytes(self):
        with patch.object(g.subprocess,"Popen",side_effect=self.fake()): self.assertEqual(g.main(),0)
        receipt=json.loads((self.attempt/"output"/"receipt.json").read_bytes())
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
        self.assertFalse((self.attempt/"output"/"guest.public").exists())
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

    def test_sandbox_profile_denies_writes_except_output_and_exec_except_runner(self):
        out=self.attempt/"output"; runner=self.attempt/"inputs"/"runner"
        profile=g.sandbox_profile(out,runner)
        self.assertIn("(deny network*)",profile)
        self.assertIn("(deny file-write*)",profile)
        self.assertIn(f'(subpath "{out}")',profile)
        self.assertIn('(literal "/dev/null")',profile)
        self.assertIn('(literal "/dev/tty")',profile)
        self.assertIn("(deny process-exec)",profile)
        self.assertIn(f'(allow process-exec (literal "{runner}"))',profile)
        self.assertNotIn(f'(subpath "{self.attempt}/inputs")',profile)
        self.assertIn('\\"',g.sandbox_profile(self.attempt/'quote"here',runner))
        with self.assertRaises(ValueError): g.sandbox_profile(self.attempt/"bad\npath",runner)

    @unittest.skipUnless(g.sys.platform == "darwin", "macOS sandbox required")
    def test_real_sandbox_with_synthetic_shell_enforces_write_and_exec_boundaries(self):
        import subprocess
        protected=self.root/"protected"; protected.mkdir(); output=self.root/"sandbox-output"; output.mkdir()
        target=protected/"expected"; target.write_text("original")
        # /bin/bash is synthetic here, not the SP1 runner or a real guest.
        profile=g.sandbox_profile(output,Path("/bin/bash"))
        script='printf allowed > "$2"; if printf tampered > "$1"; then exit 10; fi; if /usr/bin/true; then exit 11; fi; exit 0'
        result=subprocess.run(["/usr/bin/sandbox-exec","-p",profile,"/bin/bash","-c",script,
            "shell",str(target),str(output/"allowed")],capture_output=True,text=True)
        self.assertEqual(result.returncode,0,result.stderr)
        self.assertEqual(target.read_text(),"original")
        self.assertEqual((output/"allowed").read_text(),"allowed")

    def test_comparator_mutation_fails_before_comparison(self):
        base=self.fake()
        def mutate(cmd,**kwargs):
            proc=base(cmd,**kwargs)
            path=self.attempt/"inputs"/"expected"
            path.chmod(0o600); path.write_bytes(b"x"*873); path.chmod(0o400)
            return proc
        with patch.object(g.subprocess,"Popen",side_effect=mutate): self.assertEqual(g.main(),1)
        result=json.loads((self.attempt/"output"/"receipt.json").read_bytes())
        self.assertIn("snapshot hash changed",result["reason"])

    def test_every_snapshot_is_rehashed(self):
        inputs=self.root/"snapshots"; inputs.mkdir()
        for name in self.pins: g.snapshot(self.pins[name],inputs/name,executable=name=="runner")
        inputs.chmod(0o500)
        self.assertEqual(g.verify_snapshots(inputs,self.pins),b"e"*873)
        for name in self.pins:
            path=inputs/name; original=path.read_bytes(); mode=path.stat().st_mode & 0o777
            path.chmod(0o600); path.write_bytes(b"x"*len(original)); path.chmod(mode)
            with self.subTest(name=name), self.assertRaises(ValueError): g.verify_snapshots(inputs,self.pins)
            path.chmod(0o600); path.write_bytes(original); path.chmod(mode)

    def test_reject_does_not_treat_symlink_or_directory_as_absence(self):
        self.cfg.update(mode="reject",reject_marker="expected reject"); self.config.write_text(json.dumps(self.cfg))
        base=self.fake(None,guest=1,exit_code=1)
        def symlink(cmd,**kwargs):
            proc=base(cmd,**kwargs); (self.attempt/"output"/"guest.public").symlink_to(self.root/"missing")
            return proc
        with patch.object(g.subprocess,"Popen",side_effect=symlink): self.assertEqual(g.main(),1)
        with tempfile.TemporaryDirectory() as temp:
            path=Path(temp)/"public"; path.mkdir()
            with self.assertRaises(ValueError): g.read_public(path)
            self.assertIsNone(g.read_public(path/"absent"))

    def test_post_reap_detects_group_and_observed_reparenting(self):
        g.confirm_no_remaining(100,{100,101},[(200,1,200,1)])
        for table in ([(101,1,100,1)],[(101,1,101,1)],[(102,100,102,1)]):
            with self.assertRaises(ValueError): g.confirm_no_remaining(100,{100,101},table)

    def test_over_cap_kills_before_failing_telemetry_write(self):
        events=[]; real_new_file=g.new_file
        class BadTelemetry:
            def __init__(self,path): self.file=real_new_file(path)
            def __enter__(self): return self
            def __exit__(self,*args): self.file.close()
            def write(self,*args): events.append("telemetry-write"); raise OSError("disk full")
            def flush(self): self.file.flush()
        def open_file(path): return BadTelemetry(path) if path.name=="telemetry.jsonl" else real_new_file(path)
        with patch.object(g,"new_file",side_effect=open_file), \
             patch.object(g,"rows",side_effect=[[(999999,1,999999,50*2**20+1)],[]]), \
             patch.object(g.subprocess,"Popen",side_effect=self.fake()), \
             patch.object(g,"kill_tree",side_effect=lambda *args:events.append("kill")):
            self.assertEqual(g.main(),1)
        self.assertTrue(events and events[0]=="kill")
        self.assertNotIn("telemetry-write",events)
        result=json.loads((self.attempt/"output"/"receipt.json").read_bytes())
        self.assertIn("sampled memory limit",result["reason"])

    def test_memory_violation_kills_and_fails(self):
        with patch.object(g,"rows",side_effect=[[(999999,1,999999,50*2**20+1)],[]]), \
             patch.object(g.subprocess,"Popen",side_effect=self.fake()), patch.object(g,"kill_tree") as kill:
            self.assertEqual(g.main(),1)
            self.assertGreaterEqual(kill.call_count,1)
        result=json.loads((self.attempt/"output"/"receipt.json").read_bytes())
        self.assertIn("sampled memory limit",result["reason"])

if __name__ == "__main__": unittest.main()
