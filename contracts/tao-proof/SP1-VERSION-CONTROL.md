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
