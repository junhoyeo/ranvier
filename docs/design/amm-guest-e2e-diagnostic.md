# AMM native and RV64 diagnostic fixture

This work is in progress. It is a local diagnostic, not a proof or a production
admission path. It builds on the scoped publishing experiment in #224 and must
not change the existing chain-83 or settlement profile guards.

The planned corpus uses separately key-derived publisher and caller accounts,
created and funded through signed framework transactions, and compiles the AMM
and its dependencies for the publisher address. The ordered transaction batch
must publish, call, upgrade compatible code, and call again. A cold native
execution supplies full output and post-state data for comparison with scoped
native and RV64 executions. Separate controls cover reserved-address publishing,
incompatible upgrade, candidate/output mismatch and wrong verifier configuration.

An export is not evidence of success until the native and RV64 gates execute and
compare complete outputs and state roots. The artifact format is being coordinated
with the shared execution adapter and guest work.

Refs #225
