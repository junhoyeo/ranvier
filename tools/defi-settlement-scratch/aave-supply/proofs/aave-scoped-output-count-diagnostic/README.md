# Output and verifier-call diagnostic (source only)

Built after coordinated approval; run results are in `evidence/scoped-strong-summary.json`. Same four input records and same
cold/warm selector as the scoped fixed diagnostic; both modes share one ELF.
The guest emits the existing 171-byte projection followed by canonical BCS
`(Vec<u8>, Vec<[u8;32]>, u64)`: complete serialized `Vec<TransactionOutput>`,
local module-verifier miss hash list, and number whose hash occurs among the
root-authenticated witness module rows. Compare the first tuple field byte for
byte against the other mode and independently exported native `supply-output.bcs`.
The guest requires cold misses > 0, authenticated warm misses = 0, and recorded
list length < 4096. It also preserves module/config write rejection and root
and witness checks.

No scoped runtime change is required: fixed `40b48b3` already exposes
`take_verified_module_cache_misses`. `build_locally_verified_module_for_publish`
records a hash immediately before `verify_module_with_config` and
`check_natives`, including ordinary cold module verification. This list is
bounded at 4096 and is sampled instrumentation: list length below 4096 ensures
it did not saturate, but this does not count dependency linking verification or
script verifier calls. Hash membership is not a separate module-ID proof;
requested-ID enforcement remains the scoped runtime's responsibility.

This guest instrumentation changes the ELF and its cycle costs. Keep all prior
metrics separately; do not compare as if the binary were unchanged. Parent
verification provenance remains assumed, not proven. The temporary absolute
Cargo paths point to the owned detached snapshot and copied, separately hashed
compatibility overlays. No files in that snapshot were edited for this source.
