# aptos-vm-types overlay

Based on aptos-core revision `e33e3c1b9e8c4780b488df66fed58ee990de8b16`
under Apache-2.0. The manifest pins workspace dependencies for standalone use.
The zkVM layout check matches the existing guest overlay used by the settlement
draft: it checks the invariant deterministically instead of sampling it.

This copy is not selected by any Cargo root until explicitly patched there.
