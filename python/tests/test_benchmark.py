"""Benchmark harness output and interval accounting."""

from __future__ import annotations

import json
from pathlib import Path

from ranvier.benchmark import Benchmark, BenchmarkConfig, main


def test_benchmark_runs_every_profile(tmp_path: Path) -> None:
    config = BenchmarkConfig(profiles=("independent_transfers", "policy_violation_traps"), size=4, rounds=1)
    with Benchmark(config, root=tmp_path / "run") as benchmark:
        report = benchmark.run()
    assert len(report.batches) == 2
    assert all(batch.accepted for batch in report.batches), [
        (batch.profile, batch.mismatches) for batch in report.batches
    ]
    assert all(batch.transactions == 4 for batch in report.batches)
    summary = report.interval_summary()
    assert summary["worker_execution_ms"]["count"] == 2
    assert summary["validator_replay_ms"]["total"] >= 0
    assert summary["baseline_serial_ms"]["max"] >= 0
    assert summary["checkpoint_inclusion_ms"]["mean"] == config.simulated_inclusion_ms
    assert summary["l1_finality_ms"]["mean"] == config.simulated_finality_ms


def test_benchmark_report_files(tmp_path: Path) -> None:
    config = BenchmarkConfig(profiles=("hot_object_updates",), size=3)
    with Benchmark(config, root=tmp_path / "run") as benchmark:
        report = benchmark.run()
    json_path, markdown_path = report.write(tmp_path / "out")
    payload = json.loads(json_path.read_text(encoding="utf-8"))
    assert payload["total_batches"] == 1
    assert payload["l1_values_simulated"] is True
    markdown = markdown_path.read_text(encoding="utf-8")
    assert "Interval summary in milliseconds" in markdown
    assert "simulated network parameters" in markdown


def test_benchmark_rounds_multiply_batches(tmp_path: Path) -> None:
    config = BenchmarkConfig(profiles=("read_heavy_queries",), size=2, rounds=2)
    with Benchmark(config, root=tmp_path / "run") as benchmark:
        report = benchmark.run()
    assert len(report.batches) == 2
    assert {batch.round for batch in report.batches} == {0, 1}
    assert report.batches[0].manifest_digest != report.batches[1].manifest_digest


def test_benchmark_cli_writes_reports(tmp_path: Path) -> None:
    exit_code = main(["--rounds", "1", "--size", "3", "--output", str(tmp_path / "cli")])
    assert exit_code in (0, 1)
    assert (tmp_path / "cli" / "benchmark_report.json").exists()
