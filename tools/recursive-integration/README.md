# Native recursive integration

These tools drive one generic serial Move program and the SP1 6.10.0
compressed-child → recursive Groth16 → private Subtensor path. They do not
replace a proof with a native execution result or install mock precompiles.

`public_values.py` independently decodes exact 906-byte child and 1041-byte
aggregate statements. `next_context.py` advances root, version, predecessor,
accounting and forced cursor from a child while retaining its L1 anchor.

`run_proof.py` runs the SP1 host binary with explicit worker, memory, disk and
time bounds. On macOS it denies outbound network. It retains input hashes,
process telemetry and the exit receipt in a new directory. An execute-only
receipt establishes native/guest agreement; it is not proof-generation evidence.

`implementation_pins.py` fingerprints the materialized VM, verifier,
deserializer and precompile sources. Generate pins after finalizing all
overlays, build the profile using `tools/v3-integration-native`, and embed the
profile and its hash in `proofs/general-move-v3/profile`. Any subsequent source
change requires rebuilding the ELF and rederiving the child verification key.

`native_settlement.py` takes a run directory created by
`qualification/subtensor-grandpa-finality/native_chain.py`, checks the running
node and supervisor identity, genesis, spec 498, chain 42, peer isolation and
actual chain-ID precompile, then uses only the public Alith development key.
It provides `deploy`, `context`, `deposit`, `submit` and `claim` stages, each
requiring a new output path. A submitted transaction journal prevents automatic
resubmission. Deployment uses the native `v6.1.0-498` verifier artifact, an
independently deployed aggregate composer, and the concrete JMT vault.

The fresh private chain starts with an empty contract-deployment allowlist.
Its development Alice sudo account must register the public Alith deployment
address through `EVM.set_whitelist`; preserve the extrinsic and resulting
storage observation. This step belongs only to that isolated development chain.

Build the native verifier with:

```sh
forge build --root contracts/tao-proof \
  --contracts upstream/src/v6.1.0-498 --out out-native-326
```

The precise artifact is
`out-native-326/v6.1.0-498/SP1VerifierGroth16.sol/SP1Verifier.json`.
Foundry also produces similarly named artifacts for other versions; these are
not interchangeable. Vault deployment enforces EIP-170 and EIP-3860 size limits.
The queue and envelope configuration is derived from the guest's profile.

`verify_groth16_evm.py` checks an exported proof through an actual deployed
verifier and requires mutations of its public values and proof to revert.
Transport failures do not count as rejection. `claim` checks the exact native
beneficiary increase and vault decrease; use a development beneficiary distinct
from the account paying transaction fees. RPC inclusion/finality observations
must be supplemented with stored GRANDPA evidence before asserting verified
native-chain finality.

The execution profile retains provisional cost coefficients. Local integration
evidence does not finalize production policy or establish an external audit.

Deposit maturity is checked at the child's anchor. `context` selects the latest
block minus one, so wait until the chain is at least three blocks beyond the
deposit's receipt block before capturing the application context. Waiting only
before submission does not repair an immature anchor already bound by a proof.

For the main multi-child qualification, `settlement-inputs` in the native tool
combines the actual L1 deposit record with signed application transactions:
child A consumes the deposit and executes publish/open; child B executes
increase, kept abort, deletion/refund and a nested TAO withdrawal. They use
one generic ELF and consecutive authenticated states. The bind-only bootstrap
is a separate one-child aggregate that opens intake before the deposit.

`verify_native_controls.py` uses read-only calls for valid admission, changed
proof/envelope, reordered/missing/duplicated children, accepted-head replay,
claim replay and native reserve checks. It exits nonzero on a failed applicable
control; transport errors never count as proof rejection.
