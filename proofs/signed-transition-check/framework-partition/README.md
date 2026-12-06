# Framework host-only compilation split (diagnostic)

This patch is an experimental, target-only overlay for Aptos revision
`e33e3c1b9e8c4780b488df66fed58ee990de8b16`. It is not a guest program,
a proof, or a statement that signed execution is ready. It applies to the
**resolved** `aptos-framework` overlay produced by the transport partition
preparer; PR #146 supplies that prerequisite. The patch was applied
successfully to a fresh overlay produced by PR #146 at `06aa5eb`.

The `aptos-vm` and `aptos-vm-environment` runtime references are to
`aptos_framework::natives`: `all_natives`, `PublishRequest`, and native
context types. These remain intact. The adapter uses `BuiltPackage`,
`BuildOptions`, and release tooling in host examples, not its runtime
library. Compiler, prover, documentation, package-build, and proposal
creation APIs are gated only on zkVM. `ReleaseBundle`, `ReleasePackage`,
`PackageMetadata`, their serialized fields, native functions and bytecode
loading are retained unchanged. Native targets retain the original APIs.

Apply after preparing the overlay, from any directory:

```sh
proofs/signed-transition-check/framework-partition/apply.sh /path/to/prepared-overlay
```

The script refuses a second application through `patch`'s normal error; use a
fresh overlay. This does not include the DKG split (#143), the ring RV64 port,
Move layout eligibility guard, executor diagnostic guards, or a configured
full signed-transaction manifest. Those additional overlays are required for
the measured full-guest check; an application of this patch alone is not a
reproduction of that check. Some were unpublished at the time of this change.

Measured on the SP1 RV64 compiler with the full scratch graph: the framework
crate passed target type checking, and the complete signed diagnostic guest
`cargo check` exited 0 only after additional fail-closed panic guards were
inserted for delayed-field ID entropy, layered-map family entropy, and proof
sampling. These guards are **not suitable for execution or proof output**.
A first actual diagnostic build failed at link: the cached `ring` archive
was empty, and a fresh build of the published RSA-only overlay contains no
P-256 or X25519 implementation. This is not an ELF or a replay. No crypto primitive or
consensus check was replaced in this patch. Consult the separate build/link
and layout-control evidence before making stronger claims.
