# SP1 proof version control

`sp1-sdk` and `sp1-verifier` are pinned to crate **6.10.0** in
`proofs/core-only-probe/Cargo.lock`. Their circuit version is **v6.1.0**,
not v6.0.0. The 6.10.0 verifier crate embeds `vk-artifacts/groth16_vk.bin`
with SHA-256 `4388a21c687fdd5f218d7e3d13190cac4c5355818d3605fd5fb811df468ee696`.
The 492-byte [upstream file at SP1 commit d83ed91](https://github.com/succinctlabs/sp1/blob/d83ed91f96701209613720708f36ffce0e98ed33/crates/verifier/vk-artifacts/groth16_vk.bin)
has the same SHA-256; check the local crate copy with
`shasum -a 256 ~/.cargo/registry/src/*/sp1-verifier-6.10.0/vk-artifacts/groth16_vk.bin`.
The pinned upstream v6.1.0 Solidity wrapper reports exactly this verifier hash;
its recursion VK root is
`002f850ee998974d6cc00e50cd0814b098c05bfade466d28573240d057f25352`.
The existing v6.0.0 wrapper reports verifier hash
`0e78f4db7a6771a3a6a7d9c3b0de6fe73d58781368967a7fe84d87aefffec896`.
Version identity here is not proof acceptance.

Run the offline standard-EVM tests with Foundry and solc 0.8.30:

```sh
cd contracts/tao-proof
forge test --offline --match-contract VersionControlTest -vv
forge test --offline --match-contract UpstreamPinsTest -vv
```

The genuine archived upstream v6.0 Fibonacci proof accepts under v6.0;
changing its public bytes or program key rejects. It rejects under the v6.1
wrapper at the selector, and changing the selector alone reaches rejection at
the recursion VK root. These are cross-version negative controls, not a
positive v6.1 proof and not a Ranvier transition proof. The observed revert selectors are `0x7fcdd1f4` (`ProofInvalid()` for the
v6.0 mutated inputs), `0x988066a1` (`WrongVerifierSelector(bytes4,bytes4)`),
and `0xd58aec58` (`InvalidVkRoot()`). The v6.1 Solidity
files are byte-pinned upstream files, not yet qualified on Subtensor spec 498.
In particular, do not deploy the standard EVM code there without separately
qualifying the target precompile mapping.

## Pipeline-specific runtime pins

The deployed runtime a codehash pin binds depends on the compiler pipeline,
not just the pinned sources. This package's committed pipeline is solc 0.8.30,
Paris, `via_ir = true` with the optimizer at 200 runs (the IR pipeline is
required by the redemption constructor's born-pinned inbox pass-through). The historical stock-pin pair had 55,304
bytes of unoptimized creation code, exceeding the 49,152-byte target limit,
and deployed with 28,565 bytes under the optimizer. These sizes do not describe
the current pair; remeasure its initcode including constructor arguments.
The profile requests `storageLayout` as extra output for the qualification
capture tooling. The 498 vault pins the adapted runtime below; the recorded paired
run predates this pin and deployed the stock runtime. The two builds are not
interchangeable:

| Runtime | Keccak-256 | Bytes | Qualification |
| --- | --- | ---: | --- |
| v6.1 498 port, committed via-ir + optimizer pipeline | `0xaaf10f2e6718e4ed6bfb84b14a5f6f4fab73179c111d9c5fa06d48b271ab15cc` | 5,851 | local build only; positive target proof pending |
| v6.1 stock wrapper, committed via-ir + optimizer pipeline | `0x6479470b833ac335e2ea06600fd6734f01a8f14d9dd780cd3a8ecd716c45f703` | 5,851 | deployed, code-identity checked on the private 498 chain |
| v6.1 wrapper, via-ir without optimizer | `0x27b3d6e3988a70b75b669589bc0b56816ca89fd9a6a86c71991b204bbc822ad5` | 13,175 | none |
| v6.1 wrapper, legacy pipeline | `0xc9f81481555174516efd6ccdebed19296ec74c3c9b6f21b4e4989fe9fa9def0c` | 12,146 | none |
| v6.0.0 wrapper, legacy pipeline (capture) | `0x67ef7021a6aa5a8f7b0e921c764641f7bfaf0799b875c287f087f6904e50355a` | 12,147 | private-chain capture only |
| v6.0.0 standard port (498 input) | `0x495f7d79cc0579ec61c788490eb785d3c1a567c420f8053bad5fbd846763b8f4` | - | replayed control |
| v6.0.0 `PRECOMPILE_ADD 0x09` port | `0x15d7660480242b0bbf155e1a250f2e697c2f89613c3bedbee2d04c24a5dfb90e` | 6,910 | target replay |

`VersionControlTest.testV61RuntimePinMatchesCommittedPipeline` checks both
first rows, so any compiler or pipeline change fails the suite until the pin is
re-derived deliberately. The capture row is `verifier_code_hash` in
`qualification/evidence/capture.json`: the v6.0.0 wrapper that
`qualification/publication_capture.py` deployed from
`out/SP1VerifierGroth16.sol/SP1Verifier.json` (the v6.0.0 artifact path) on
the private chain, built with the legacy pipeline. That capture authenticates
those bytes relative to its node roots; it is not a proof qualification, and
it transfers to no other runtime — in particular to no v6.1 runtime under
either pipeline. The 498 port rows are built by `qualification/sp1-groth16`'s
own profile (optimizer on, 200 runs, no via-ir) and are unaffected by this
package's pipeline; see its README for the replay.

## The 0x09 precompile mapping in v6.1

Subtensor spec 498 reserves precompile `0x06` for dispatch and serves
addition at `0x09`. Both vendored verifiers keep the port shape: exactly one
`uint256 constant PRECOMPILE_ADD = 0x06;` declaration, and all twelve
`staticcall` sites (MODEXP 0x05, ADD 0x06, MUL 0x07, VERIFY 0x08) route
through the four named constants with no raw precompile literals. A v6.1 port
to the 498 target is the single-constant change in `upstream/src/v6.1.0-498`.
`UpstreamPinsTest` checks both source digests and the one-byte difference.
The historical standalone port (`0x9ad75e83…`) used a different, non-via-IR
pipeline and deployed on the private chain, but did not verify a v6.1 proof.
The vault pins the local via-IR build, not that historical hash. No positive
v6.1 proof has yet qualified the vault-pinned runtime. Because these contracts
are specific to the 498 native precompiles, there is no stock deployment
profile: the stock verifier remains only a standard-EVM control. A different
chain requires a separately reviewed contract and pin, not a runtime switch.

The arithmetic core proof described in `proofs/core-only-probe/README.md` is
not a Groth16 proof. In pinned SP1, recursion compression precedes shrink and
wrap; `run_shrink_wrap` verifies both results, and `run_groth16` consumes the
wrap proof and obtains the Groth16 circuit artifacts. The production artifact
path can install missing circuit artifacts; development mode may download or
build different artifacts. The local machine had no `~/.sp1/circuits` cache
when inspected. The pinned release path is `~/.sp1/circuits/groth16/v6.1.0`;
without its `.complete` marker the installer fetches the release archive. A
HEAD-only request on 2026-12-03 to
`https://sp1-circuits.s3-us-east-2.amazonaws.com/v6.1.0-groth16.tar.gz`
reported `Content-Length: 6211807514` bytes (compressed; unpacked size is
unknown). No archive download, trusted-setup substitution, or wrap was attempted.
The SDK controller manages compression internally; no supported, tested
resume path from the independently saved core proof was identified here.
The earlier standard CPU setup exceeded the documented 6 GiB sampled limit;
there is no evidence here that compression or wrap fits the local budget.

A future end-to-end control needs the matching trusted v6.1.0 artifacts from a
verified provenance, a budgeted local run of the same arithmetic program through
compression, shrink, wrap and Groth16, and an independently pinned program key
and expected public bytes. Verify its genuine proof and mutations with the
v6.1 wrapper, then separately qualify the target-specific verifier. Neither
that control nor a program-key mismatch alone establishes a valid Ranvier
payment transition or authorizes settlement. The current statement domain is
v6.0.0; migration requires an explicit versioned deployment and review, not a
silent verifier swap. Independently authenticate the target-specific verifier
runtime codehash. Never change a funded instance in place.
