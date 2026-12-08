# /// script
# requires-python = ">=3.11"
# dependencies = ["eth-account==0.13.7", "xxhash==3.6.0"]
# ///
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Mock-only B CLI tests. No chain verifier, proof, signing or execution."""
import os
import stat
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
import native_publication_b_provisional_cli as cli

class ProvisionalCliTest(unittest.TestCase):
    def setUp(self):
        self.sample={"publication_id_claim":cli.reference.evidence_b.OBSERVED_ID,
            "context_bcs":bytes(550),"expected_public":bytes(873),"proof_launch_authorized":False,
            "submission_authorized":False,"source_sha256":{
                "native_observation":cli.NATIVE_OBSERVATION_SHA256,"native_outputs":cli.NATIVE_OUTPUTS_SHA256,
                "b_observation":"11"*32,"transactions":"22"*32}}
    def test_prepare_uses_direct_reference_and_is_provisional(self):
        with patch.object(cli.reference,"prepare_from_files",return_value=self.sample) as prepare:
            files,report=cli.prepare()
            prepare.assert_called_once_with(cli.A_BUNDLE,cli.PUBLICATION_A,cli.DEPOSITS,cli.RUN,
                cli.B_OBSERVATION,cli.NATIVE_OBSERVATION,cli.NATIVE_OUTPUTS)
            self.assertEqual(len(files["context.bcs"]),550);self.assertEqual(len(files["expected-public.bin"]),873)
            self.assertFalse(report["proof_launch_authorized"]);self.assertFalse(report["submission_authorized"])
            self.assertIn("UNVERIFIED",report["scope"])
    def test_tampered_snapshots_or_flags_fail(self):
        import copy
        for key,value in (("native_observation","00"*32),("native_outputs","00"*32)):
            bad=copy.deepcopy(self.sample);bad["source_sha256"][key]=value
            with self.subTest(key=key),patch.object(cli.reference,"prepare_from_files",return_value=bad),self.assertRaises(ValueError):cli.prepare()
        for key,value in (("context_bcs",bytes(549)),("expected_public",bytes(872)),
                          ("proof_launch_authorized",True),("submission_authorized",True)):
            bad=copy.deepcopy(self.sample);bad[key]=value
            with self.subTest(key=key),patch.object(cli.reference,"prepare_from_files",return_value=bad),self.assertRaises(ValueError):cli.prepare()
    def test_private_durable_writer_and_symlink_rejection(self):
        with tempfile.TemporaryDirectory() as t:
            base=Path(t).resolve(); output=base/"out"
            cli.write_private(output,{"context.bcs":b"a","expected-public.bin":b"b"},{"scope":"test"})
            self.assertEqual(stat.S_IMODE(output.stat().st_mode),0o700)
            self.assertEqual(stat.S_IMODE((output/"context.bcs").stat().st_mode),0o600)
            self.assertEqual((output/"context.bcs").read_bytes(),b"a")
            with self.assertRaises(ValueError):cli.write_private(output,{}, {})
            link=base/"link";link.symlink_to(base/"missing",target_is_directory=True)
            with self.assertRaises(ValueError):cli.write_private(link,{}, {})

if __name__=="__main__":unittest.main()
