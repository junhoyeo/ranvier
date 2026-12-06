<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# Replay publication integration primitive

`ReplayPublication` is an abstract, nondeployable integration primitive, not a
vault, sequencer, proof verifier, settlement contract, or production protocol.
It stores the digest of exactly the calldata supplied to its internal method,
records the L1 inclusion block context separately, and emits the full bytes. The
hash is an abstract internal hook: no choice has been made between SHA3, Keccak,
or another benchmarked commitment. The Keccak implementation in the test is
only a test fixture, not a production choice.

The final vault must choose and pin a reviewed domain and commitment, constrain
the size using an immutable execution policy, validate predecessor and queue
cutoff, and bind the stored record and the guest-derived digest of exactly the
canonical bytes to its proof public values. It must verify the pinned guest proof
before atomically advancing the head and associating it with that publication.
All of these requirements are absent here. This component does not authenticate
an execution spec, decode or validate an envelope, check finality, or guarantee
long-term archival availability. It must not be deployed or funded as-is.

The canonical ExecutionSpec, replay envelope, publication ID/public-values
format, guest key and accepted proof association are not frozen. In particular,
this temporary sequential ID and Solidity struct are internal bookkeeping, not
a proposed cross-language wire encoding. Publication time and height are
captured by L1 and are not included in the caller's precomputed envelope.
