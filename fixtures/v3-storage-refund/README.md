# Native v3 refund diagnostic fixture

This is local diagnostic test data, not an admitted profile or proof. Never use
these public deterministic test keys with real funds. The Move fixture must be
signed-published by a fresh key-derived address. The template leaves `ranvier`
unassigned; `0xa11ce` has a zero key and an immutable existing package.

The draft `v3_refund_fixture` example starts from the exact independently
measured `8a6d2b9` diagnostic genesis, executes synthetic issuance and a real
signed publication, then writes the resulting parent and six signed inputs. It
has not been compiled or run. It requires the patched VM and an isolated
materialized framework. Inputs specify mint amount, gas price, max gas, OOG max
gas and expiration; no production values are implied.

The ignored test replays setup from that fixed genesis, checks the committed
outputs and compares incremental scratchpad roots against full-snapshot roots.
These are two uses of the same hash implementation, not an independent JMT
proof. The caller supplies `RANVIER_ESCROW_TEST_FIXTURE`,
`RANVIER_ESCROW_PARENT_SHA3`, `RANVIER_ESCROW_PARENT_ROOT`,
`RANVIER_ESCROW_FIXTURE_MODULE` and `RANVIER_ESCROW_FIXTURE_MODULE_SHA3`.
These local pins are not a production trust anchor. Fixture-source to compiled
bytecode binding still needs an independently produced pinned module digest.

The test compares E against all live metadata and checks distinct creator and
creation/deletion sponsors, separate Coin and FA supplies, signed rollback and
an OOG same-budget mutation control. The OOG control is meaningful only after
fixture source-to-bytecode binding and deterministic VM metering are checked.
The test does not yet compare pre/post VM `StorageFootprint` from `8971a74`.
It must remain ignored until the VM integration, pinned fixture and review exist.
