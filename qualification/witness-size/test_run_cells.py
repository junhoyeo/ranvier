# SPDX-License-Identifier: AGPL-3.0-or-later
"""Offline checks for the parts of run_cells.py that need no VM, ELF or host binary."""
import importlib.util
import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("run_cells", HERE / "run_cells.py")
run_cells = importlib.util.module_from_spec(spec)
spec.loader.exec_module(run_cells)


class Address(unittest.TestCase):
    def test_matches_the_qualified_flows_receiver_for_seed_7(self):
        # RECEIVER in the retained qualification driver (qual/drive.py) for key [7; 32].
        self.assertEqual(
            run_cells.sender_address(7),
            "cc405722b15c00a19d37e51d9a756de1e61b780ad0935f3363bc7fce64edbdad",
        )


class HostOutput(unittest.TestCase):
    def test_parse_hosts(self):
        execute = SimpleNamespace(stderr="SP1 execution: exit=0, global_clk=123, elapsed_ms=5, public_bytes=906\n")
        gas = SimpleNamespace(stdout="pgu=77 instructions=99 exit=0 public_hex=abcd\nsyscall=KECCAK_PERMUTE count=3\n")
        matched = SimpleNamespace(stdout="Native/SP1 execution matched: public_bytes=906\n")
        row = run_cells.parse_hosts(execute, gas, matched)
        self.assertEqual((row["global_clk"], row["pgu"], row["instructions"]), (123, 77, 99))
        self.assertEqual(row["gas_host_public_hex"], "abcd")
        self.assertEqual(row["syscalls"], {"KECCAK_PERMUTE": 3})


class Report(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        module = "dd" * 32
        (self.root / "probe.json").write_text(json.dumps({"module_sha3": module}))
        self.cells = []
        for name, size, pgu in (("a", 100, 1000), ("b", 300, 1600)):
            cell, rv = self.root / f"cell-{name}", self.root / f"rv64-{name}"
            cell.mkdir()
            rv.mkdir()
            witness, request, public = cell / "witness.bcs", cell / "request.bcs", cell / "public-values.bin"
            witness.write_bytes(b"w" * size)
            request.write_bytes(name.encode() + witness.read_bytes())
            public.write_bytes(name.encode() * 906)
            (cell / "cold-public-values.bin").write_bytes(public.read_bytes())
            (cell / "cell.json").write_text(json.dumps({
                "seeded_bytes": size, "profile_sha3": "11" * 32,
                "measured": {
                    "module_sha3": module, "signed_sha3": "cc" * 32,
                    "public_values_sha3": run_cells.sha3(public),
                    "witness": {"sha3": run_cells.sha3(witness), "bytes": size, "rows": 5, "proof_nodes": 9},
                    "context": {"pre_root": "aa" * 32, "pre_version": 27},
                    "fee": {"execution_gas": 4, "io_gas": 7}, "proving_cost_total": "123456",
                },
            }))
            counters = {"pgu": pgu, "global_clk": pgu * 2, "instructions": pgu * 2,
                        "public_equal": {"retained_runner": True, "execute_host": True, "gas_host": True}}
            (rv / "rv64.json").write_text(json.dumps({
                "elf_sha256": "ff" * 32, "request_sha256": run_cells.sha256(request),
                "reference_public_sha256": run_cells.sha256(public),
                "identical_across_runs": True, "runs": [counters, counters],
            }))
            self.cells.append(f"{name}={cell}={rv}")
        self.args = SimpleNamespace(probe=self.root / "probe.json", cell=self.cells,
                                    cells_json=self.root / "cells.json", table=self.root / "table.md")

    def test_report_writes_measure_input(self):
        run_cells.cmd_report(self.args)
        written = json.loads(self.args.cells_json.read_text())["cells"]
        self.assertEqual([(c["name"], c["pgu"], c["clk"], c["blob_bytes"]) for c in written],
                         [("a", 1000, 2000, 100), ("b", 1600, 3200, 300)])
        self.assertIn("| a | 100 | 100 | 5 | 9 | 1,000 | 2,000 | 4 / 7 | 123,456 |", self.args.table.read_text())

    def test_report_refuses_another_cells_valid_run(self):
        self.args.cell = [f"a={self.root / 'cell-a'}={self.root / 'rv64-b'}"]
        with self.assertRaises(SystemExit):
            run_cells.cmd_report(self.args)
        self.assertFalse(self.args.cells_json.exists())

    def test_report_refuses_changed_reference_or_disagreeing_counters(self):
        path = self.root / "rv64-b" / "rv64.json"
        original = path.read_text()
        for field in ("public", "counter", "elf"):
            measured = json.loads(original)
            if field == "public":
                measured["reference_public_sha256"] = "00" * 32
            elif field == "counter":
                measured["runs"][1]["pgu"] += 1
            else:
                measured["elf_sha256"] = "00" * 32
            path.write_text(json.dumps(measured))
            with self.subTest(field=field), self.assertRaises(SystemExit):
                run_cells.cmd_report(self.args)
            self.assertFalse(self.args.cells_json.exists())


if __name__ == "__main__":
    unittest.main()
