<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# Synthetic precommit-order test workspace

This test-only workspace exercises the pinned local block executor as a real
workspace member, so its own test-only dependencies are available. It does not
create a signer, prove a transaction, or establish production admission.

Use a clean detached snapshot of the exact revision being tested; the preparer
does not authenticate local source modifications. First prepare `.chain184-guest`
using the verified settlement overlay preparer. Then run
`python3 qualification/precommit-order/prepare.py` from that snapshot.
The preparer copies the tracked executor overlay and lockfile into a fresh
`.precommit-order-test` directory and refuses to overwrite it. From that new
workspace, run the narrow `unit_tests::precommit_publish_tests` filter with
`cargo test --offline --locked -p aptos-block-executor --lib`.

The mock module writes and candidates are synthetic. The separate real signed
Ranvier-profile reserved-key fixture is needed to test transaction behavior.
