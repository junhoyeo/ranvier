# SP1 precompile coverage in the guest graphs

Every guest under `proofs/` runs the pinned Aptos stack on the SP1 RV64 target
(`riscv64im-succinct-zkvm-elf`: `target_os = "zkvm"`, `target_arch = "riscv64"`).
Cargo honours a `[patch]` table only at the root of the package being built, and
each guest is its own workspace, so the overlays have to be selected in every
guest manifest that needs them. This note records what is redirected today, what
still runs software code inside the guest, and why.

## Overlays

Three overlays in [`patches/`](../../patches/README.md) move work off the RV64
interpreter. All three keep the upstream algorithm for every other target, so
native builds and host tests are unchanged.

| Crate | Version | Source | Guest behaviour |
| --- | --- | --- | --- |
| `keccak` | 0.1.6 | `patches/keccak` | `keccak::f1600` calls `sp1_zkvm::syscalls::syscall_keccak_permute` under `target_os = "zkvm"`. The permutation is the precompile; the sponge, suffixes and byte order are upstream. |
| `tiny-keccak` | 2.0.2 | `patches/tiny-keccak` | The `KeccakF` permutation takes the same syscall, and absorption XORs aligned words eight bytes at a time (`bfb0604`). |
| `ed25519-dalek` | 1.0.1 | `patches/ed25519-dalek` | `PublicKey::verify_strict` calls `ranvier_ed25519_core::verify`, the first-party strict verifier in `patches/ed25519-verify`. That crate reads `curve25519-dalek` from `sp1-patches/curve25519-dalek` at revision `9fad7289094280e236796f1743a008dc081a09ba` (tag `patch-4.1.3-sp1-6.10.0-r1`) with the `digest` feature. |

`verify` (the `signature::Verifier` implementation) is not redirected; only
`verify_strict` is. The pinned Aptos authenticator path calls `verify_strict`
(see [`proofs/ed25519-precheck`](../../proofs/ed25519-precheck/README.md)).

`sha3` 0.9.1 needs no patch of its own. It reaches the permutation through
`keccak` 0.1.6, which is redirected, so SHA3-256 inside the guest is already on
the precompile once a guest selects the `keccak` overlay.

## Published SP1 forks that are not used here

- `sp1-patches/tiny-keccak` tag `patch-2.0.2-sp1-6.10.0` (`8fca2536`) is the
  published equivalent of `patches/tiny-keccak`. The repository keeps its own
  copy because it also carries the bulk absorption path. `keccak-qualification`
  measured the published fork; the copy under `patches/` is a different tree
  added later in PR #188.
- `sp1-patches/ed25519-dalek` tag `patch-ed25519-v1.0.1` (`fea2820`) only
  rewrites the dependency to the `sp1-patches` curve25519 branch. It contains no
  guest code, so it does not redirect verification.

## Which manifests select them

Added in this change (the chain-184 guests already selected all three):

| Manifest | `keccak` | `tiny-keccak` | `ed25519-dalek` |
| --- | --- | --- | --- |
| `proofs/aggregator-v1-native` | yes | yes | |
| `proofs/aggregator-v1-native/qualification` | yes | yes | yes |
| `proofs/authenticated-module-catalog` | yes | | |
| `proofs/authenticated-module-read` | yes | | |
| `proofs/authenticated-signer-gas` | yes | | yes |
| `proofs/chain184-batch-draft` | yes | yes | yes |
| `proofs/chain184-settlement-draft` | yes | yes | yes |
| `proofs/ed25519-precheck` | yes | | yes |
| `proofs/hash-native-bench` | yes | | |
| `proofs/legacy-production-meter` | yes | | yes |
| `proofs/move-core-session` | yes | | yes |
| `proofs/object-native` | yes | yes | |
| `proofs/pinned-state-row` | | yes | |
| `proofs/signed-account-precheck` | yes | | yes |
| `proofs/signed-transition-check` | yes | yes | yes |
| `proofs/signer-native-factory` | yes | | |
| `proofs/table-native` | yes | | |
| `proofs/transaction-prologue` | yes | yes | yes |
| `proofs/type-info-native` | yes | | |
| `proofs/work-gas-bench` | yes | | yes |
| `crates/ranvier-aptos-executor` | yes | yes | yes |

`crates/ranvier-aptos-executor` is the native adapter, not a guest. Its own
patch table applies only when it is built from its directory, because Cargo
ignores the patch tables of path dependencies; guests that link it need the same
entries in their own manifests. The crypto entries keep the adapter's standalone
graph identical to the graphs the guests resolve.

## Guests kept on the software path

These directories exist to compare against the redirected code or to reproduce a
recorded run, so they keep upstream crates:

| Directory | Why |
| --- | --- |
| `proofs/keccak-qualification/stock` | unpatched control for the `tiny-keccak` comparison |
| `proofs/wallet-auth-cost/stock` | unpatched control for the `k256` comparison |
| `proofs/da-hash-bench/candidate` | takes `sp1-patches/RustCrypto-hashes` `sha2` 0.10.9 as a direct Git dependency; the A mode stays software by design |
| `proofs/chain184-settlement-draft/tiny-keccak-parity` | takes `patches/tiny-keccak` as a direct path dependency, so no `[patch]` entry is needed |
| `proofs/chain184-settlement-draft/ed25519-parity/{guest,legacy}` | parity pair: the guest calls `ranvier-ed25519-core` directly, `legacy` reproduces the unpatched `ed25519-dalek` path |

`proofs/signed-transition-check/guest-graph/guest/Cargo.toml` resolves inside a
stage written by `prepare.py`, not inside the repository, and its overlay
directories are staged siblings. It is left unchanged because a repository
relative `patches/` path would not resolve there.

## Crates that still run software code in the guest

| Crate | Version | Reached from | Why it is not redirected |
| --- | --- | --- | --- |
| `sha2` | 0.9.9 | `ed25519-dalek` 1.0.1 (SHA-512 of the nonce and message) | Every published `sp1-patches/RustCrypto-hashes` branch for 0.9.x (`patch-sha2-v0.9.8`, `patch-sha2-v0.9.9`, `gautham-sha2-v0.9.9-patch-v1`) gates on `target_arch = "riscv32"` and passes a `[u32; 64]` schedule to `syscall_sha256_extend(*mut u32)`. SP1 6.10 on RV64 declares `syscall_sha256_extend(*mut [u64; 64])`. The schedule layout differs, so those branches do not run on this target. Redirecting 0.9.9 needs a new fork against the RV64 ABI and a parity run. |
| `curve25519-dalek` | 3.2.0 | `ed25519-dalek` 1.0.1, `ranvier-signed-account-precheck` | The published `curve25519_dalek-v3.2.0-patch-v1` (`dd90b0d2`) depends on `sp1-lib` 3.0.0 and calls the v3 `sp1_lib::ed25519` and `syscall_ed_decompress` surface. It has not been validated against the 6.10 syscall set, and no SP1 compiler is available to build and execute an RV64 test here. The strict verification path Aptos uses does not go through this crate after the `ed25519-dalek` overlay, so the remaining software use is signing and point arithmetic on keys and signatures outside `verify_strict`. |
| `sha2` | 0.10.9 | `sp1-zkvm`, `sp1-primitives` | Owned by SP1 itself. A guest patch would change SP1's own hashing, not the guest program. |
| `k256` | 0.13.4 | `proofs/wallet-auth-cost/k256` only | Already pinned to `sp1-patches/elliptic-curves` tag `patch-k256-13.4-sp1-6.10.0` (`cd63f2b5`). No guest links `k256`. |

## Machine-local manifests

`proofs/chain184-derived-no-public`, `proofs/chain184-payment-qualification`,
`proofs/chain184-sparse-qualification` and `proofs/chain83-rv64-no-output` commit
absolute `/Users/...` paths. They do not resolve from a clean clone, so their
patch tables were left as committed. Add the three crypto entries when those
manifests are given portable paths.

## How this was checked

For every manifest listed above:

```
cargo +1.100.1 metadata --manifest-path <manifest> --format-version 1
cargo +1.100.1 check --manifest-path <manifest>
```

`metadata` resolves the patched graph and reports no unused patch. `check`
compiles every host target. Guests whose `src/main.rs` reads `sp1_zkvm::io`
cannot be checked for the host, because `sp1-zkvm` is a `cfg(target_os =
"zkvm")` dependency; those guests were checked with `--lib`, and their bins fail
with the same `cannot find module or crate sp1_zkvm` error before and after this
change.

The RV64 guest objects were not rebuilt. That needs the pinned SP1 compiler
(`succinct-1.96.0-64bit-v3`), which this environment does not have. The
`zkvm`-only branches of the overlays therefore compile in no run recorded here;
`proofs/chain184-settlement-draft` remains the place where they were built.
