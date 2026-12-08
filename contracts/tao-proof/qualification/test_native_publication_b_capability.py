# /// script
# requires-python = ">=3.11"
# dependencies = ["eth-account==0.13.7", "xxhash==3.6.0"]
# ///
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Mock-only capability replay controls, not executable provenance evidence."""
import copy
import hashlib
import json
import unittest
from pathlib import Path
from unittest.mock import patch
import native_publication_b_capability as c

class CapabilityTest(unittest.TestCase):
    def setUp(self):
        self.pub={"publication_id":c.PUBID,"predecessor":"0x"+c.b.A_HEAD.hex(),"timestamp":c.TIMESTAMP}
        self.out=b"synthetic native output"
        self.obs={"diagnostic_only":True,"pre_root":c.b.A_ROOT.hex(),"pre_version":2,
            "publication_timestamp_secs":c.TIMESTAMP,"post_version":4,"kept_count":2,
            "post_root":"b47f8cabee72a008d41a93ad06e21485865a808e717994e4cbd44f74ab8268db",
            "outputs_sha3":hashlib.sha3_256(self.out).hexdigest(),
            "expiration_timestamp_secs":[c.b.EXPIRY,c.b.EXPIRY],"capability_expirations":[2**64-1,2**64-1]}
    def test_missing_reviewed_binary_pin_fails_before_io(self):
        with patch.object(c,"EXPORTER_SHA256",None),patch.object(c,"_pinned",side_effect=AssertionError("unexpected read")):
            with self.assertRaisesRegex(ValueError,"executable pin unavailable"):c.replay_authenticated(self.pub)
    def test_exact_observation_checks(self):
        with patch.object(c,"OUTPUT_SHA256",hashlib.sha256(self.out).hexdigest()):
            self.assertEqual(c._check_observation(self.obs,self.out,self.pub)["capability_expirations"],[2**64-1]*2)
            for key,value in (("pre_root","00"*32),("post_root","00"*32),("post_version",3),
                    ("expiration_timestamp_secs",[c.TIMESTAMP,c.b.EXPIRY]),("capability_expirations",[c.TIMESTAMP-1,2**64-1])):
                altered=copy.deepcopy(self.obs);altered[key]=value
                with self.subTest(key=key),self.assertRaises(ValueError):c._check_observation(altered,self.out,self.pub)
            with self.assertRaises(ValueError):c._check_observation(self.obs,self.out,dict(self.pub,timestamp=c.TIMESTAMP+1))
    def test_unverified_publication_rejected_before_binary_execution(self):
        with patch.object(c,"_pinned",side_effect=AssertionError("must not read")), \
             patch.object(c.subprocess,"run",side_effect=AssertionError("must not run")):
            with self.assertRaises(ValueError):c.replay_authenticated(dict(self.pub,timestamp=c.TIMESTAMP+1))
    def test_symlinked_source_rejected(self):
        import tempfile
        with tempfile.TemporaryDirectory() as t:
            root=Path(t).resolve(); target=root/"target";target.write_bytes(b"x"); link=root/"link";link.symlink_to(target)
            with self.assertRaises(OSError):c._pinned(link,hashlib.sha256(b"x").hexdigest())

    def test_mock_fresh_replay_not_saved_json(self):
        encoded=json.dumps(self.obs).encode();calls=[]
        fake_inputs={key:(Path("/fake")/key,"00"*32,1) for key in c.INPUTS}
        manifest={"inputs":{key:{"sha256":"00"*32,"size":1} for key in fake_inputs},
            "authenticated_timestamp":c.TIMESTAMP,"source_commit":"7abc5cd7b9973552cdb4f2ca1ee5d8b704dffc26"}
        manifest["inputs"]["exporter"]={"sha256":"aa"*32,"size":1}
        def pinned(path,expected,size=None):
            if Path(path).name=="input-manifest.json":return json.dumps(manifest).encode()
            if Path(path).name=="replayed.bcs":return self.out
            if Path(path).name=="observation.json":return encoded
            return b"x"
        def run(command,**kwargs):
            calls.append((command,kwargs));Path(command[-2]).write_bytes(self.out);Path(command[-1]).write_bytes(encoded)
        with patch.object(c,"EXPORTER_SHA256","aa"*32),patch.object(c,"EXPORTER_SIZE",1),patch.object(c,"INPUTS",fake_inputs), \
             patch.object(c,"_pinned",side_effect=pinned),patch.object(c.subprocess,"run",side_effect=run), \
             patch.object(c,"OBS_SHA256",hashlib.sha256(encoded).hexdigest()), \
             patch.object(c,"OUTPUT_SHA256",hashlib.sha256(self.out).hexdigest()):
            result=c.replay_authenticated(self.pub)
        self.assertEqual(result["timestamp"],c.TIMESTAMP)
        self.assertEqual(result["capability_expirations"],[2**64-1]*2)
        self.assertEqual(len(calls),1);profile=calls[0][0][5]
        self.assertIn("(deny network*)",profile);self.assertIn("(deny file-write*)",profile)
        self.assertIn("(allow file-write* (subpath ",profile);self.assertNotIn("timeout",calls[0][1])

if __name__ == "__main__":unittest.main()
