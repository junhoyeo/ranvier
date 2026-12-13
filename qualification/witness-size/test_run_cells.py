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
    def test_report_writes_measure_input(self):
        with tempfile.TemporaryDirectory() as t:
            d = Path(t)
            (d / "probe.json").write_text(json.dumps({"module_sha3": "dd" * 32}))
            cells = []
            for name, size, pgu in (("a", 100, 1000), ("b", 300, 1600)):
                cell = d / f"cell-{name}"
                cell.mkdir()
                (cell / "witness.bcs").write_bytes(b"w" * size)
                (cell / "cell.json").write_text(json.dumps({
                    "seeded_bytes": size,
                    "measured": {
                        "signed_sha3": "cc" * 32,
                        "witness": {"sha3": "ee" * 32, "bytes": size, "rows": 5, "proof_nodes": 9},
                        "context": {"pre_root": "aa" * 32, "pre_version": 27},
                        "fee": {"execution_gas": 4, "io_gas": 7},
                        "proving_cost_total": "123456",
                    },
                }))
                rv = d / f"rv64-{name}"
                rv.mkdir()
                (rv / "rv64.json").write_text(json.dumps({
                    "elf_sha256": "ff" * 32,
                    "runs": [{"pgu": pgu, "global_clk": pgu * 2}],
                }))
                cells.append(f"{name}={cell}={rv}")
            args = SimpleNamespace(probe=d / "probe.json", cell=cells, cells_json=d / "cells.json", table=d / "table.md")
            run_cells.cmd_report(args)
            written = json.loads((d / "cells.json").read_text())["cells"]
            self.assertEqual([(c["name"], c["pgu"], c["clk"], c["blob_bytes"]) for c in written],
                             [("a", 1000, 2000, 100), ("b", 1600, 3200, 300)])
            self.assertIn("| a | 100 | 100 | 5 | 9 | 1,000 | 2,000 | 4 / 7 | 123,456 |", (d / "table.md").read_text())


if __name__ == "__main__":
    unittest.main()
