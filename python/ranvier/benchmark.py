"""Benchmark harness comparing the layered network against the serial baseline.

Four intervals are measured for every batch:

``worker_execution_ms``
    Wall clock from handing the manifest to the worker until the miner has a signed
    receipt. This is the latency an agent observes.

``validator_replay_ms``
    Wall clock for the validator to rebuild the receipt from the manifest and the
    parent snapshot and compare every semantic field.

``checkpoint_inclusion_ms``
    Wall clock to archive the checkpoint and submit the native commitment. The
    network inclusion delay itself is simulated unless a live Subtensor endpoint is
    configured, and the report labels it as such.

``l1_finality_ms``
    Simulated finality delay for the configured chain profile. Measured values are
    only reported when a live client supplies them.

``baseline_serial_ms``
    The coordinator-only serial execution of the identical batch, which is the
    comparison point for the layered architecture.
"""

from __future__ import annotations

import json
import statistics
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Sequence

from .archive import ContentAddressedArchive
from .coordinator import Coordinator
from .miner import Ed25519Hotkey, Miner
from .state import state_root
from .validator import (
    DEFAULT_DEADLINE_MS,
    DEFAULT_TAU_MS,
    CheckpointPublisher,
    MockSubtensorClient,
    PROFILES,
    Validator,
    WorkloadGenerator,
)
from .worker import InProcessWorker

__all__ = ["BenchmarkConfig", "BenchmarkReport", "BatchBenchmark", "Benchmark"]


@dataclass(frozen=True, slots=True)
class BenchmarkConfig:
    profiles: tuple[str, ...] = PROFILES
    size: int = 8
    rounds: int = 1
    seed: int = 7
    tau_ms: int = DEFAULT_TAU_MS
    deadline_ms: int = DEFAULT_DEADLINE_MS
    netuid: int = 1
    simulated_inclusion_ms: int = 350
    simulated_finality_ms: int = 12_000
    label_l1_as_simulated: bool = True

    def to_dict(self) -> dict[str, Any]:
        return {
            "profiles": list(self.profiles),
            "size": self.size,
            "rounds": self.rounds,
            "seed": self.seed,
            "tau_ms": self.tau_ms,
            "deadline_ms": self.deadline_ms,
            "netuid": self.netuid,
            "simulated_inclusion_ms": self.simulated_inclusion_ms,
            "simulated_finality_ms": self.simulated_finality_ms,
            "label_l1_as_simulated": self.label_l1_as_simulated,
        }


@dataclass(frozen=True, slots=True)
class BatchBenchmark:
    profile: str
    round: int
    manifest_digest: str
    transactions: int
    worker_execution_ms: int
    validator_replay_ms: int
    baseline_serial_ms: int
    checkpoint_publish_ms: int
    checkpoint_inclusion_ms: int
    l1_finality_ms: int
    accepted: bool
    utility: float
    mismatches: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "profile": self.profile,
            "round": self.round,
            "manifest_digest": self.manifest_digest,
            "transactions": self.transactions,
            "worker_execution_ms": self.worker_execution_ms,
            "validator_replay_ms": self.validator_replay_ms,
            "baseline_serial_ms": self.baseline_serial_ms,
            "checkpoint_publish_ms": self.checkpoint_publish_ms,
            "checkpoint_inclusion_ms": self.checkpoint_inclusion_ms,
            "l1_finality_ms": self.l1_finality_ms,
            "accepted": self.accepted,
            "utility": self.utility,
            "mismatches": list(self.mismatches),
        }

    @property
    def speedup(self) -> float:
        if self.worker_execution_ms <= 0:
            return 0.0
        return self.baseline_serial_ms / self.worker_execution_ms


@dataclass(frozen=True, slots=True)
class BenchmarkReport:
    config: BenchmarkConfig
    batches: tuple[BatchBenchmark, ...]
    generated_at: str

    def interval_summary(self) -> dict[str, dict[str, float]]:
        intervals = (
            "worker_execution_ms",
            "validator_replay_ms",
            "baseline_serial_ms",
            "checkpoint_publish_ms",
            "checkpoint_inclusion_ms",
            "l1_finality_ms",
        )
        summary: dict[str, dict[str, float]] = {}
        for interval in intervals:
            values = [getattr(batch, interval) for batch in self.batches]
            summary[interval] = {
                "count": float(len(values)),
                "mean": round(statistics.fmean(values), 3) if values else 0.0,
                "median": float(statistics.median(values)) if values else 0.0,
                "min": float(min(values)) if values else 0.0,
                "max": float(max(values)) if values else 0.0,
                "total": float(sum(values)),
            }
        return summary

    def to_dict(self) -> dict[str, Any]:
        return {
            "generated_at": self.generated_at,
            "config": self.config.to_dict(),
            "intervals": self.interval_summary(),
            "batches": [batch.to_dict() for batch in self.batches],
            "accepted_batches": sum(1 for batch in self.batches if batch.accepted),
            "total_batches": len(self.batches),
            "l1_values_simulated": self.config.label_l1_as_simulated,
        }

    def to_markdown(self) -> str:
        summary = self.interval_summary()
        lines = [
            "# Ranvier benchmark report",
            "",
            "Configuration",
            "",
            f"- Profiles: {', '.join(self.config.profiles)}",
            f"- Transactions per batch: {self.config.size}",
            f"- Rounds per profile: {self.config.rounds}",
            f"- Latency constant tau: {self.config.tau_ms} ms",
            f"- Deadline: {self.config.deadline_ms} ms",
            "",
            "Interval summary in milliseconds",
            "",
            "| Interval | Mean | Median | Min | Max |",
            "| --- | --- | --- | --- | --- |",
        ]
        for name, values in summary.items():
            lines.append(
                f"| {name} | {values['mean']:.3f} | {values['median']:.3f} | {values['min']:.3f} | {values['max']:.3f} |"
            )
        lines.extend(
            [
                "",
                "Per batch",
                "",
                "| Profile | Round | Transactions | Worker | Validator replay | Serial baseline | Accepted | Utility |",
                "| --- | --- | --- | --- | --- | --- | --- | --- |",
            ]
        )
        for batch in self.batches:
            lines.append(
                f"| {batch.profile} | {batch.round} | {batch.transactions} | {batch.worker_execution_ms} | "
                f"{batch.validator_replay_ms} | {batch.baseline_serial_ms} | {batch.accepted} | {batch.utility:.4f} |"
            )
        if self.config.label_l1_as_simulated:
            lines.extend(
                [
                    "",
                    "Layer 1 inclusion and finality values are simulated network parameters. "
                    "Checkpoint publish latency is measured locally.",
                ]
            )
        return "\n".join(lines) + "\n"

    def write(self, directory: str | Path) -> tuple[Path, Path]:
        target = Path(directory)
        target.mkdir(parents=True, exist_ok=True)
        json_path = target / "benchmark_report.json"
        markdown_path = target / "benchmark_report.md"
        json_path.write_text(json.dumps(self.to_dict(), indent=2, sort_keys=True) + "\n", encoding="utf-8")
        markdown_path.write_text(self.to_markdown(), encoding="utf-8")
        return json_path, markdown_path


class Benchmark:
    def __init__(self, config: BenchmarkConfig | None = None, *, root: str | Path | None = None) -> None:
        self.config = config or BenchmarkConfig()
        self._root = Path(root) if root else None
        self._temporary: tempfile.TemporaryDirectory[str] | None = None

    def __enter__(self) -> "Benchmark":
        if self._root is None:
            self._temporary = tempfile.TemporaryDirectory(prefix="ranvier-benchmark-")
            self._root = Path(self._temporary.name)
        return self

    def __exit__(self, *exc_info: Any) -> None:
        if self._temporary is not None:
            self._temporary.cleanup()
            self._temporary = None

    def run(self) -> BenchmarkReport:
        if self._root is None:
            self._root = Path(tempfile.mkdtemp(prefix="ranvier-benchmark-"))
        batches: list[BatchBenchmark] = []
        subtensor = MockSubtensorClient()
        for round_number in range(self.config.rounds):
            for profile in self.config.profiles:
                batches.append(self._run_batch(profile, round_number, subtensor))
        return BenchmarkReport(
            config=self.config,
            batches=tuple(batches),
            generated_at=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        )

    def _run_batch(self, profile: str, round_number: int, subtensor: MockSubtensorClient) -> BatchBenchmark:
        assert self._root is not None
        archive = ContentAddressedArchive(self._root / f"{profile}-{round_number}")
        seed = int(WorkloadGenerator.rotate_seed(self.config.seed, round_number + 1, "0" * 64)[:16], 16)
        generator = WorkloadGenerator(seed)
        workload = generator.build(profile, self.config.size)

        coordinator = Coordinator(archive, InProcessWorker())
        coordinator.initialize(workload.state)
        manifest = coordinator.compile_manifest(
            workload.transactions,
            height=round_number + 1,
            block_hash="ab" * 32,
            timestamp_secs=1_800_000_000 + round_number,
            round=round_number,
            parent_state_root=state_root(workload.state),
        )

        hotkey = Ed25519Hotkey(seed=bytes.fromhex(f"{seed:064x}"))
        miner = Miner(archive, InProcessWorker(), hotkey)
        signed = miner.execute_batch(manifest, workload.state)

        validator = Validator(
            archive,
            tau_ms=self.config.tau_ms,
            deadline_ms=self.config.deadline_ms,
            hotkey="validator:benchmark",
        )
        # The validator measures the exchange itself instead of trusting the claim
        # inside the signed receipt.
        measured_started = time.perf_counter()
        outcome = validator.verify(signed, manifest, workload.state)
        measured_ms = max(0, int(round((time.perf_counter() - measured_started) * 1000)))
        score = validator.score(
            outcome,
            measured_ms,
            hotkey=signed.hotkey,
            profile=profile,
            manifest_digest=manifest.digest,
            claimed_latency_ms=signed.latency_ms,
        )

        publisher = CheckpointPublisher(archive, subtensor, netuid=self.config.netuid)
        publish_started = time.perf_counter()
        publisher.publish([score], epoch=round_number, height=round_number + 1)
        checkpoint_publish_ms = int(round((time.perf_counter() - publish_started) * 1000))

        baseline_started = time.perf_counter()
        coordinator.run_baseline(manifest)
        baseline_ms = int(round((time.perf_counter() - baseline_started) * 1000))

        return BatchBenchmark(
            profile=profile,
            round=round_number,
            manifest_digest=manifest.digest,
            transactions=len(manifest.transactions),
            worker_execution_ms=signed.latency_ms,
            validator_replay_ms=outcome.replay_ms,
            baseline_serial_ms=baseline_ms,
            checkpoint_publish_ms=checkpoint_publish_ms,
            checkpoint_inclusion_ms=self.config.simulated_inclusion_ms,
            l1_finality_ms=self.config.simulated_finality_ms,
            accepted=outcome.accepted,
            utility=score.utility,
            mismatches=outcome.mismatches,
        )


def main(argv: Sequence[str] | None = None) -> int:
    import argparse

    parser = argparse.ArgumentParser(description="Run the Ranvier benchmark harness")
    parser.add_argument("--rounds", type=int, default=1)
    parser.add_argument("--size", type=int, default=8)
    parser.add_argument("--output", type=str, default="benchmark")
    parser.add_argument("--tau-ms", type=int, default=DEFAULT_TAU_MS)
    parser.add_argument("--deadline-ms", type=int, default=DEFAULT_DEADLINE_MS)
    arguments = parser.parse_args(argv)

    config = BenchmarkConfig(
        rounds=arguments.rounds,
        size=arguments.size,
        tau_ms=arguments.tau_ms,
        deadline_ms=arguments.deadline_ms,
    )
    with Benchmark(config) as benchmark:
        report = benchmark.run()
    json_path, markdown_path = report.write(arguments.output)
    print(json.dumps(report.to_dict()["intervals"], indent=2, sort_keys=True))
    print(f"wrote {json_path} and {markdown_path}")
    return 0 if report.to_dict()["accepted_batches"] == len(report.batches) else 1


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
