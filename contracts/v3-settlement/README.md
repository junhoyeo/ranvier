<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# V3 recursive settlement

`AggregateNativeJmtVaultV3` accepts one SP1 Groth16 proof over the canonical
1041-byte aggregate statement. The aggregate guest recursively verifies
compressed proofs from one source-pinned generic serial Move guest. L1 checks
each supplied child, its exact DA envelope, predecessor/root/version/boundary,
deposit prefix and forced checkpoint before the single verifier call advances
the head atomically. Individual child outboxes remain claimable by height.

The first accepted aggregate contains exactly one bind-only child rooted in the
instance-independent zero genesis. The inbox and forced queue remain closed
until it succeeds. Subsequent aggregates may contain one or more consecutive
children; multi-child qualification uses at least two.

`AggregateComposerV3` is a separate stateless codec contract. The vault pins its
address and code hash, and calls it through a view interface. This keeps the
vault within EIP-170 and its constructor within EIP-3860. Tests check both size
limits with constructor arguments. The composer does not verify proofs or own
funds. `TaoExitResolverV3` is constructed by the vault and implements the direct
JMT balance/recipient path with a pinned layout and exit-policy hash.

`ForcedQueueV3` enforces an immutable maximum signed-transaction byte length at
enqueue. Its maximum-size reservation must fit the outstanding and per-block
limits. Deployment tooling derives these values and `K` from the same guest
profile; a source hash or arbitrary constructor value alone is not evidence
that a deployment matches that profile.

TAO custody uses the actual Subtensor mapping, balance and transfer precompiles.
The inbox forwards exact native value and checks the vault increase before
publishing a deposit. Outbox, escape and unconsumed-deposit claims use separate
nullifiers and reconcile exact native balance changes and the existential
reserve. Queue fees are separate from deposit principal. Reentrancy, repeated
claims, failed transfers, mismatched checkpoints and failed verifier calls are
covered by local contract tests.

The direct-exit profile pins features 36, 50, 67 and 68 off, the inline primary
FA layout, no TaoCoin dispatch hooks, and the `0xa11ce::exit_recipient` resource.
Secondary stores and application-held balances are outside this narrow escape
resolver. The generic guest authenticates the corresponding framework, config,
accounting and zero-genesis inventory.

`AtomicAdmissionV3` and `NativeAtomicVaultV3` retain the earlier direct-child
prototype for regression tests. The concrete recursive vault exposes only
`submitAggregateV3` for head admission.

Run `forge test --root contracts/v3-settlement`. Contract unit tests use a mock
verifier and mock native transfers; they establish contract behavior, not
cryptographic or native-chain qualification. The real proof/deployment procedure
is in [../../tools/recursive-integration/README.md](../../tools/recursive-integration/README.md).
The local profile still uses provisional cost and exit parameters. Production
policy finalization and external audit remain separate work.
