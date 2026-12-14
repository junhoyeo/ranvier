# SPDX-License-Identifier: AGPL-3.0-or-later
"""Offline synthetic pipeline: make_case -> preflight -> compare_public, check_pair, measure."""
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

TOOLS = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(TOOLS))
from compare_public import vec  # noqa: E402

SCOPE = "witness-size-calibration-no-delayed-fields-lab"
GENERATOR = TOOLS.parent / "generate_witness_size_sources.py"


def sha3(data):
    return hashlib.sha3_256(data).digest()


def run(script, *args):
    return subprocess.run([sys.executable, str(script), *map(str, args)], capture_output=True, text=True)


class Pipeline(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.d = Path(t.name)
        os.chmod(self.d, 0o700)
        self.signed, self.outputs = b"signed-bytes", b"output-bytes"
        self.roots = [bytes([i]) * 32 for i in (1, 2, 3)]
        self.pub, self.caller, self.pool = bytes([4]) * 32, bytes([5]) * 32, bytes([6]) * 32
        export = self.d / "export"
        export.mkdir()
        (export / "transactions.bcs").write_bytes(self.signed)
        (export / "outputs.bcs").write_bytes(self.outputs)
        manifest = {"scope": SCOPE, "parent_root": self.roots[0].hex(), "parent_version": 9,
                    "publisher": self.pub.hex(), "caller": self.caller.hex(),
                    "roots_after": [self.roots[1].hex(), self.roots[2].hex()],
                    "blob": {"requested_bytes": 32}}
        (export / "manifest.json").write_text(json.dumps(manifest))
        self.export = export

    def make_case(self, **override):
        args = {"--export": self.export, "--out": self.d / f"case{len(list(self.d.glob('case*')))}",
                "--root": self.roots[0].hex(), "--version": 9, "--signed-sha3": sha3(self.signed).hex(),
                "--outputs-sha3": sha3(self.outputs).hex(), "--root-after-publish": self.roots[1].hex(),
                "--root-after-call": self.roots[2].hex(), "--publisher": self.pub.hex(),
                "--caller": self.caller.hex(), "--pool-sha3": self.pool.hex(), "--blob-bytes": 32,
                "--max-signed-bytes": 1000, "--max-output-bytes": 1000, "--max-manifest-bytes": 1000}
        args.update(override)
        flat = [x for kv in args.items() for x in kv]
        return args["--out"], run(TOOLS / "make_case.py", *flat)

    def test_positive_pipeline(self):
        case_path, r = self.make_case()
        self.assertEqual(r.returncode, 0, r.stderr)
        case = case_path.read_bytes()
        self.assertEqual(len(case), 280)
        witness, obs = b"w" * 50, b"observation"
        bundle = self.d / "bundle"
        bundle.mkdir()
        (bundle / "witness.bcs").write_bytes(witness)
        (bundle / "observations.bcs").write_bytes(obs)
        receipt = (vec(b"ranvier/amm-diagnostic-bundle/v1") + vec(case[:32]) + case[32:40]
                   + vec(sha3(self.signed)) + vec(sha3(witness)) + vec(sha3(obs)))
        (bundle / "receipt.bcs").write_bytes(receipt)
        (self.d / "signed.bcs").write_bytes(self.signed)
        (self.d / "outputs.bcs").write_bytes(self.outputs)
        (self.d / "guest.elf").write_bytes(b"elf")
        pre = self.d / "pre"
        pf = ["--case", case_path, "--signed", self.d / "signed.bcs", "--outputs", self.d / "outputs.bcs",
              "--bundle", bundle, "--elf", self.d / "guest.elf", "--out", pre,
              "--case-sha3", sha3(case).hex(), "--witness-sha3", sha3(witness).hex(),
              "--witness-bytes", len(witness), "--observations-sha3", sha3(obs).hex(),
              "--elf-sha256", hashlib.sha256(b"elf").hexdigest(), "--max-signed-bytes", 1000,
              "--max-output-bytes", 1000, "--max-observation-bytes", 1000, "--max-elf-bytes", 1000]
        r = run(TOOLS / "preflight.py", *pf)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual((pre / "case.bcs").read_bytes(), case)
        bad = list(pf)
        bad[bad.index("--out") + 1] = self.d / "pre-bad"
        bad[bad.index("--witness-sha3") + 1] = "00" * 32
        self.assertNotEqual(run(TOOLS / "preflight.py", *bad).returncode, 0)

        roots = bytes([2]) + vec(case[120:152]) + vec(case[152:184])
        public = vec(b"ranvier/lab-witness-size-amm/v1") + vec(case) + vec(self.outputs) + roots + obs
        (self.d / "public.bin").write_bytes(public)
        cp = ["--case", case_path, "--outputs", self.d / "outputs.bcs", "--observations",
              bundle / "observations.bcs", "--public", self.d / "public.bin",
              "--case-sha3", sha3(case).hex(), "--outputs-sha3", sha3(self.outputs).hex(),
              "--observations-sha3", sha3(obs).hex(), "--max-output-bytes", 1000,
              "--max-observation-bytes", 1000, "--max-public-bytes", 10000]
        r = run(TOOLS / "compare_public.py", *cp)
        self.assertEqual(r.returncode, 0, r.stderr)
        (self.d / "public.bin").write_bytes(public[:-1] + b"X")
        self.assertNotEqual(run(TOOLS / "compare_public.py", *cp).returncode, 0)

    def test_make_case_negative(self):
        _, r = self.make_case(**{"--signed-sha3": "00" * 32})
        self.assertNotEqual(r.returncode, 0)
        _, r = self.make_case(**{"--version": 10})
        self.assertNotEqual(r.returncode, 0)
        _, r = self.make_case(**{"--blob-bytes": 33})
        self.assertNotEqual(r.returncode, 0)
        _, r = self.make_case(**{"--max-signed-bytes": 3})
        self.assertNotEqual(r.returncode, 0)


class CheckPair(unittest.TestCase):
    def test_tracked_scope_pair_and_tampered_artifact(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            (d / "cc").write_bytes(b"cc")
            (d / "art").mkdir()
            (d / "art" / "m.mv").write_bytes(b"module")
            arts = {"m.mv": hashlib.sha256(b"module").hexdigest()}
            cfg = {"features.bcs": {"present": True, "sha256": "11" * 32, "sha3_256": "22" * 32},
                   "gas-v2.bcs": {"present": True, "sha256": "33" * 32, "sha3_256": "44" * 32},
                   "gas-v1.bcs": {"present": False}}
            enc = lambda o: hashlib.sha256(json.dumps(o, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
            argv, pins = [], {}
            for side, root, blob in (("left", "01", 10), ("right", "02", 20)):
                s = d / side
                s.mkdir()
                (s / "transactions.bcs").write_bytes(b"signed")
                (s / "reads.bcs").write_bytes(b"reads" + side.encode())
                manifest = {"scope": SCOPE, "parent_root": root * 32, "parent_version": 7,
                            "publisher": "aa" * 32, "caller": "bb" * 32, "chain_id": 4,
                            "transaction_count": 2, "prerequisite_count": 8, "parent_config": cfg,
                            "blob": {"requested_bytes": blob, "value_bytes": blob + 4, "caller_read": True,
                                     "state_key_bcs_hex": "0102", "value_sha3": "55" * 32}}
                compiler = {"version": "1", "compiler_sha256": hashlib.sha256(b"cc").hexdigest(),
                            "artifacts_sha256": arts}
                for name, obj in (("manifest.json", manifest), ("compiler.json", compiler)):
                    (s / name).write_text(json.dumps(obj))
                pins[side] = [sha3((s / n).read_bytes()).hex() for n in ("manifest.json", "compiler.json", "reads.bcs")]
            argv = [d / "left", d / "right", "--left-source-root", d / "art", "--right-source-root", d / "art",
                    "--signed-sha3", sha3(b"signed").hex(), "--left-root", "01" * 32, "--right-root", "02" * 32,
                    "--left-manifest-sha3", pins["left"][0], "--right-manifest-sha3", pins["right"][0],
                    "--left-compiler-record-sha3", pins["left"][1], "--right-compiler-record-sha3", pins["right"][1],
                    "--left-reads-sha3", pins["left"][2], "--right-reads-sha3", pins["right"][2],
                    "--compiler", d / "cc", "--compiler-sha256", hashlib.sha256(b"cc").hexdigest(),
                    "--artifact-map-sha256", enc(arts), "--parent-config-sha256", enc(cfg),
                    "--publisher", "aa" * 32, "--caller", "bb" * 32, "--parent-version", 7,
                    "--blob-key-bcs-hex", "0102", "--left-blob-bytes", 10, "--right-blob-bytes", 20,
                    "--max-signed-bytes", 100, "--max-json-bytes", 10000, "--max-reads-bytes", 100,
                    "--max-artifact-bytes", 100, "--max-compiler-bytes", 100]
            r = run(TOOLS / "check_pair.py", *argv)
            self.assertEqual(r.returncode, 0, r.stderr)
            (d / "art" / "m.mv").write_bytes(b"tamper")
            self.assertNotEqual(run(TOOLS / "check_pair.py", *argv).returncode, 0)


class Measure(unittest.TestCase):
    def cells(self, d, drop=None):
        out = []
        for name, size, pgu, root in (("w32", 772200, 239482675, "aa"), ("w4096", 776266, 239724163, "bb")):
            data = name.encode() * (size // len(name)) + b"x" * (size % len(name))
            (d / name).write_bytes(data)
            c = {"name": name, "witness": name, "witness_sha3": sha3(data).hex(), "pgu": pgu,
                 "root": root * 32, "version": 10, "signed_sha3": "cc" * 32,
                 "module_sha3": "dd" * 32, "blob_bytes": size, "elf_sha256": "ee" * 32}
            if drop:
                del c[drop]
            out.append(c)
        (d / "cells.json").write_text(json.dumps({"cells": out}))
        return d / "cells.json"

    def test_archived_secant_and_required_fields(self):
        sys.path.insert(0, str(TOOLS))
        import measure
        with tempfile.TemporaryDirectory() as t:
            s = measure.secants(measure.load_cells(self.cells(Path(t))))
            self.assertEqual(s[0]["delta_bytes"], 4066)
            self.assertAlmostEqual(s[0]["per_byte"], 59.392031, places=6)
            self.assertTrue(s[0]["confounded"])
            self.assertIn("root", s[0]["differs"])
        with tempfile.TemporaryDirectory() as t:
            with self.assertRaises(ValueError):
                measure.load_cells(self.cells(Path(t), drop="module_sha3"))

    def test_other_metric_is_required_when_selected(self):
        sys.path.insert(0, str(TOOLS))
        import measure
        with tempfile.TemporaryDirectory() as t:
            path = self.cells(Path(t))
            with self.assertRaises(ValueError):
                measure.load_cells(path, "clk")
            spec = json.loads(path.read_text())
            for cell, clk in zip(spec["cells"], (219780089, 219956789)):
                cell["clk"] = clk
            path.write_text(json.dumps(spec))
            s = measure.secants(measure.load_cells(path, "clk"), "clk")
            self.assertEqual((s[0]["metric"], s[0]["delta"]), ("clk", 176700))


class Generator(unittest.TestCase):
    def test_reserved_publishers_rejected(self):
        with tempfile.TemporaryDirectory() as t:
            for addr in ("0x0", "0x1", "0xf", "0xa11ce", "0x00000a11ce"):
                dest = Path(t) / addr
                r = run(GENERATOR, dest, addr, "--staging-source", Path(t) / "none")
                self.assertNotEqual(r.returncode, 0)
                self.assertIn("reserved", r.stderr, addr)
                self.assertFalse(dest.exists())


if __name__ == "__main__":
    unittest.main()
