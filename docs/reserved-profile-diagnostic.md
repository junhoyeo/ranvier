<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# Reserved publisher diagnostic (work in progress)

This is a test-only diagnostic, not a production genesis, authority proof, or
settlement proof. It is separate from synthetic precommit fault injection.

The existing Ranvier local-test genesis creates `0xa11ce` with a public test
key and gives the test sponsor a test TAO allocation. The diagnostic will use
signed transactions and pin its own resulting parent root and configuration,
with delayed fields disabled. It must not modify production genesis or silently
change the framework. It will report the exact VM status and check that no
reserved module was written. If the upstream VM or Move framework rejects the
transaction before the output guard, that does not test the guard.

A source-only generator creates the checked-in, dependency-free fixture in a new package directory. It reports actual module write keys separately from submitted module IDs. Its output has not been observed or pinned.
It does not yet test the precommit gate or establish sparse or guest parity.
No build or validation result is claimed.
