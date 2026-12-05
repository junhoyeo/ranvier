<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# Offline checkpoint replay foundation

`archive_replay::replay` is a native execution primitive, not an L1 archive
client. The caller supplies a complete BCS snapshot, its independently trusted
root, version and chain ID, and ordered records with complete native batch
bytes and expected commitments. The starting snapshot is a **checkpoint**, not
proof that history was replayed from genesis. A caller must independently
establish that the checkpoint and every record are from the intended accepted,
finalized L1 history. This API does not verify a contract, proof, receipt,
publication, data availability or L1 finality. Comparing caller-supplied
commitments does not authenticate them.

For each record the primitive checks SHA-256 of the full batch, runs the real
serial signed Aptos executor against its current snapshot, rejects discarded
transactions, checks the derived SHA3-256 of the canonical outputs, post-root
and version, and applies the actual VM writes. It recomputes the post-root
again when rebuilding the next snapshot. A kept Move abort is allowed and
advances the version. No host clock is injected.

Only the existing native batch formats accepted by `execute_serial_transition`
are supported. In particular, the restricted chain-184 `RVLBAT01` payment
fixture and the publication-v2/v3 formats are not accepted by this API. System
deposit dispatch, forced queues, L1 timestamp authorization, proof/public-value
checking, and general VM settlement are not implemented. Do not use this
primitive as a settlement or recovery authorization.

The integration test constructs a local Aptos test checkpoint and three signed
batches, including a kept abort followed by the next sequence number. It derives
expected outputs and roots by directly executing and applying outputs to the
test state store, independently of this primitive. It also checks discarded
transactions, tampering and omitted-prefix rejection. Replay checks only the
records supplied; a valid prefix is not evidence of a complete L1 history.
The test is not a live L1 reconstruction or a cryptographic finality test.

From `crates/ranvier-aptos-executor`, run `cargo +1.91.1 test --locked
--offline --test archive_replay`. Rust 1.90.0 cannot build the current locked
SP1 6.10.0 dependencies, which require Rust 1.91.1.
