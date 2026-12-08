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

import native_deposit_witness_builder as b


def mock_verified(heights=(1188,1190)):
    return {"journal_bytes_hex":{f"deposit-{i}-tx.json":json.dumps(
        {"receipt":{"blockNumber":hex(height)}}).encode().hex() for i,height in enumerate(heights)},
        "input_sha256":{"test":"hash"},"transaction_hashes":["a","b"]}


class WitnessBuilderTest(unittest.TestCase):
    def test_failure_of_crypto_verifier_stops_all_output_and_commands(self):
        with tempfile.TemporaryDirectory() as tmp:
            out=Path(tmp)/"out"
            with patch.object(b.retrospective,"verify",side_effect=ValueError("proof failed")), \
                    patch.object(b,"run_example") as run:
                with self.assertRaisesRegex(ValueError,"proof failed"):
                    b.build("bundle","chain","genesis","setup","elf","sender","sponsor",2**40,out,"ab"*20)
                self.assertFalse(out.exists())
                run.assert_not_called()

    def test_cargo_resource_constraints(self):
        from types import SimpleNamespace
        with patch.object(b.subprocess,"run",return_value=SimpleNamespace(stdout="ok")) as run:
            self.assertEqual(b.run_example("test-example",["input"],Path("/tmp/attempt-target")),"ok")
        args,kwargs=run.call_args
        self.assertEqual(args[0][:8],["/usr/bin/sandbox-exec","-p",
            "(version 1)(allow default)(deny network*)","/usr/bin/nice","-n","10","cargo","+1.91.1"])
        self.assertIn("--offline",args[0])
        self.assertEqual(kwargs["env"]["CARGO_BUILD_JOBS"],"2")
        self.assertEqual(kwargs["env"]["CARGO_INCREMENTAL"],"0")
        self.assertEqual(kwargs["env"]["CARGO_TARGET_DIR"],"/tmp/attempt-target")
        self.assertEqual(kwargs["cwd"],b.EXECUTOR)

    def test_source_must_be_detached_clean_and_on_tracking_history(self):
        from types import SimpleNamespace
        commit="ab"*20
        with patch.object(b.subprocess,"run",side_effect=[SimpleNamespace(stdout=x) for x in
                ("HEAD",commit,"","")]) as run:
            b.check_source(commit)
        self.assertEqual(run.call_count,4)
        self.assertEqual(run.call_args.args[0], ["git","merge-base","--is-ancestor",commit,
            "refs/remotes/origin/feat/publication-withdrawal-v2"])
        with patch.object(b.subprocess,"run",return_value=SimpleNamespace(stdout="main")):
            with self.assertRaisesRegex(ValueError,"detached"):
                b.check_source(commit)
        with self.assertRaisesRegex(ValueError,"full source commit"):
            b.check_source("abc")

    def test_wrong_heights_rejected(self):
        with self.assertRaisesRegex(ValueError,"heights"):
            b.export_verified(mock_verified((1188,1191)))

    def test_independent_prefix_fold(self):
        payload=b.export_verified(mock_verified())
        self.assertEqual(len(payload),329)
        self.assertEqual(payload[136:168].hex(),b.PREFIX_2)
        with patch.object(b,"PREFIX_1","00"*32):
            with self.assertRaisesRegex(ValueError,"fold"):
                b.export_verified(mock_verified())

    def test_cryptographic_success_cannot_override_bad_pinned_inputs(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp); out=root/"out"; wrong=root/"wrong"; wrong.write_bytes(b"synthetic")
            with patch.object(b.retrospective,"verify",return_value=mock_verified()), \
                    patch.object(b,"check_source"), patch.object(b,"run_example") as run:
                with self.assertRaisesRegex(ValueError,"wrong pinned file"):
                    b.build("bundle","chain",wrong,wrong,wrong,wrong,wrong,2**40,out,"ab"*20)
                self.assertFalse(out.exists())
                run.assert_not_called()

    def test_build_uses_snapshots_and_publishes_only_after_replay(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp); out=root/"out"
            fixture={name:("synthetic-"+name).encode() for name in ("genesis","setup","elf","sender","sponsor")}
            for name,value in fixture.items(): (root/name).write_bytes(value)
            hashes={name:hashlib.sha256(value).hexdigest() for name,value in fixture.items()}
            order=[]
            def fake_run(name,args,target):
                order.append((name,target))
                if name == "chain184_prepared_issuance_witness":
                    Path(args[2]).write_bytes(b"synthetic-A")
                    return "wrote 11 bytes; final version=2 root="+"ab"*32
                if name == "chain184_prepared_batch_fixture":
                    folder=Path(args[5]); folder.mkdir()
                    (folder/"readback.json").write_text(json.dumps({"parent_root":"ab"*32,
                        "parent_version":2,"expiry_secs":2**40,"withdraw":40000}))
                    for file in ("parent.bcs","transactions.bcs","outputs.bcs","poststate.bcs"):
                        (folder/file).write_bytes(b"synthetic")
                    return "fixture"
                self.assertFalse(out.exists())
                Path(args[4]).write_bytes(b"synthetic-B")
                return "replay"
            with patch.object(b.retrospective,"verify",return_value=mock_verified()), \
                    patch.object(b,"check_source"), patch.object(b,"run_example",side_effect=fake_run), \
                    patch.multiple(b,GENESIS_SHA256=hashes["genesis"],SETUP_SHA256=hashes["setup"],
                        SENDER_SHA256=hashes["sender"],SPONSOR_SHA256=hashes["sponsor"]), \
                    patch.object(b,"pinned",side_effect=lambda p,d: Path(p).read_bytes() if str(p)==str(root/"elf") else checked(p,d)):
                def checked(path,digest):
                    value=Path(path).read_bytes()
                    if hashlib.sha256(value).hexdigest()!=digest: raise ValueError("wrong digest")
                    return value
                report=b.build("bundle","chain",*(root/n for n in ("genesis","setup","elf","sender","sponsor")),2**40,out,"ab"*20)
            self.assertEqual(len(order),3)
            self.assertEqual(len({target for _,target in order}),1)
            self.assertEqual(report["a_post_root"],"ab"*32)
            self.assertTrue((out/"witness-preparation.json").exists())
            self.assertEqual(out.stat().st_mode & 0o777,0o700)
            self.assertTrue(all((p.stat().st_mode & 0o777) == (0o700 if p.is_dir() else 0o600)
                for p in out.rglob("*")))
            self.assertFalse(any(p.name.endswith(".key") for p in out.rglob("*")))
            self.assertFalse(any(b"synthetic-sender" in p.read_bytes() for p in out.rglob("*") if p.is_file()))


if __name__ == "__main__":
    unittest.main()
