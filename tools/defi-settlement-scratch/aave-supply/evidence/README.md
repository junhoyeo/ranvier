# Local Aave diagnostic evidence

These are local diagnostic execution logs and input/output SHA-256 manifests,
not fixtures, proofs, or production evidence. The actual private key, input
transactions, state snapshots, witnesses and compiled binaries are excluded.
All logged guest exits were zero, and each decoded public output exactly
matched its independently generated native expected bytes. The guest commits
SHA3-256 of canonical BCS `Vec<TransactionOutput>`, not the full output bytes.
Thus this is hash-based evidence covering the serialized gas, writes, events,
status and other fields, not direct guest-output byte parity. Native capture
separately checked full/sparse output and root parity and missing, extra,
altered, and wrong-root witness controls. Verifier invocation and cache-miss
counts were not instrumented or measured in the original measurement guest;
cycle counts do not establish them. A separate stronger instrumented guest
later emitted full output bytes and module-verifier miss lists for supply and
borrow; its cold and warm outputs matched native byte-for-byte. Results and
lists are in `scoped-strong-summary.json`, with full log hashes in the manifest.
Its ELF and cycle costs differ from the earlier measurement guest.

Cold means un-warmed original guest. Warm means legacy process-global module
hash warm-up; it assumes the parent modules had been verified and is **not**
the newly scoped verify-once implementation. Separate `scoped-*` logs report
the committed scoped diagnostic, using the same guest ELF, authenticated
witness, signed bytes and root/version context; only the mode byte differs.
Both scoped modes read verifier identity and reject module/verifier-config
writes. The older `scoped-*` logs used a live dependency tree that changed during the
build; an initial HEAD of `34409c4a2c73c04fb40a96ac622bbc0a4c9d57f3` does not
identify the compiled source. An independent reviewer also reported a requested-
storage-ID gap at that revision. Those logs remain exploratory and unattributed.
The later `scoped-fixed-*` logs rerun supply and borrow from owned, tracked-clean
detached snapshot `40b48b34ba9ea12f4f40f6d2b31b3547fd4a6294`; guest harness
and hashed compatibility overlays are separate inputs. The snapshot was clean
and overlay hashes unchanged before/after build. These are still diagnostics,
not proof of parent provenance or a production qualification. The
claimed parent verification remains an assumption. PGU, cycles, and native Aptos gas are
distinct measures; neither diagnostic is a proof-generation cost.

Supply, withdraw, borrow and repay are local mock-asset transactions. The
liquidation uses a separate liquidator, a 1-second simulated genesis clock,
two mock reserves, a signed borrower supply and borrow, and a signed local
oracle price drop. The liquidation request was 50,000,000 raw debt units;
independent event decoding reported 9,523,810 actually covered, 40,476,190
remaining deficit, and 100,000,000 collateral units in the liquidation event.
These are raw fixture units, not real assets. The original source worker did
not independently perform that event decoding; preserve the separate audit
and its evidence when integrating.

Sources use Aptos 7.11.1, #195 package port, and an Aptos local simulated
account model with feature 36 disabled. No accepted chain head, production
oracle, lending-effect proof, settlement or safety property is established.
