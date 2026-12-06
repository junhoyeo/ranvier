# V3 cold sequential execution diagnostic (source only)

This isolated guest package is not a v3 transition or an admission program. It
uses its own staged graph, keeping legacy guest dependencies unchanged. Its
small execution adapter follows `AptosExecutor`'s cold sequential block path:
signature-verifying transactions, one worker, no fallback or framework prefetch,
and the v3-patched manager with the full compiled spec verifier config. This
thin adapter duplicates the block-executor setup because the shared executor's
v3 constructor is native-only and legacy guest overlays do not contain that
manager API. Parity with the shared native executor is not established.

The embedded chain-4 spec is synthetic and unqualified. A caller supplies a
local BCS `DiagnosticInput` (parent root/version and two ordered canonical signed
transactions, expected output SHA3 and expected post root) and one sparse
witness. Expected values are diagnostic host comparisons, not authority. The
root authenticates openings only relative to the caller's root; it does not
establish any genesis, queue, or L1 history. This is **not** the final DA
envelope. The code compares the witness's chain ID, full Features bytes and
gas-schedule hash to the compiled spec, requires two successful kept outputs,
derives fee/authenticator cost inputs from each actual output and signed
transaction, compares output BCS hash and sparse post root, and emits no public
values. Output BCS omits Aptos TransactionAuxiliaryData. It
does not yet enforce a work policy, distinguish publish from call, bind a queue,
check a full boundary or establish parent ancestry. Its fixed input bounds are
uncalibrated diagnostic limits, not deployed policy.

The spec cannot finalize. Do not register the ELF, use it as a proof program,
or interpret a successful diagnostic execution as an accepted transition.
No build or execution is claimed. To prepare the isolated graph, use
`python3 proofs/v3-execution-diagnostic/prepare.py APTOS_CHECKOUT REGISTRY_CACHE [RANVIER_REPO]`.
The Cargo graph explicitly uses the local #271 patched Move verifier, matching
the native standalone graph. The build guard checks all 19 generated tree
hashes, not just the block executor; the hashes come from the retained #279
observer's prepared graph and still require reconstruction from this exact
snapshot. Cargo lock, staged graph, execution adapter, and fixture remain
unverified until reviewed and tested from an exact detached snapshot.
