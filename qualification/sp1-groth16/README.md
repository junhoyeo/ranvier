# Local control: an upstream Fibonacci proof on Subtensor spec 498

The same genuine SP1 **v6.0.0 circuit** proof verifies on a standard Foundry EVM and on an isolated Subtensor spec 498 runtime, both with temporary code and with a deployed no-custody verifier. On both, changing one bit of the public values or program key rejects the proof. The public values are the ABI words `20`, `6765`, `10946`. This is an upstream verifier control, **not** a Ranvier Move proof, SP1 v6.1.0 qualification, public deployment, accepted head, or authorization to move funds.

## Replay the standard control

Use Python 3, Foundry `1.5.1-stable` (`b0a9dd9ceda36f63e2326ce530c10e6916f4b8a2`) and an installed `solc` 0.8.30 (`73712a01`). Compiler settings: Paris, optimizer on, 200 runs. Run from the repo root:

```sh
cd qualification/sp1-groth16
python3 fetch_inputs.py
forge test --offline -vvvv
```

The first command after `cd` checks the SHA-256 digests of four local files, fetching missing files from pinned GitHub commits. No package installation, RPC, FFI, verifier mock or fork is used in the Foundry test. The cheatcodes read the pinned JSON only. The [verifier](https://github.com/succinctlabs/sp1-contracts/tree/d3629729c3216eb51bd4859d027a8eb729399fa4/contracts/src/v6.0.0) and the [fixture](https://github.com/succinctlabs/sp1-project-template/blob/d1b0924587efd7f4b6c2797d6fdd8282da71d088/contracts/src/fixtures/groth16-fixture.json) are the two upstream inputs. The fixture also appears in the contracts repo's [v6.0.0 verifier test](https://github.com/succinctlabs/sp1-contracts/blob/d3629729c3216eb51bd4859d027a8eb729399fa4/contracts/test/SP1VerifierGroth16V6.sol). Using this archive avoids any claim of local proving or reproducing a proving key. No circuits or proving keys are installed by these commands.

## Replay on the isolated target

The node uses a **fresh synthetic dev genesis**, not the public testnet database, addresses, or account state. Use the ARM64 image below and the published [v498 Wasm](https://github.com/RaoFoundation/subtensor/releases/download/v498/subtensor.wasm) from [Subtensor 24df82f](https://github.com/RaoFoundation/subtensor/tree/24df82f16984c684f0380344c27c3715995cb1dd). The v498 precompile map reserves `0x06` for dispatch and uses `0x09` for addition. The target runner changes only `PRECOMPILE_ADD` in a temporary copy of the digest-checked `Groth16Verifier.sol`. It does not call the dispatch precompile. The wrapper, equation, verification key and proof remain unmodified.

With these artifacts already local, `WASM` set to the absolute path of `subtensor.wasm` and `NODE` set to a **new, unused** test container name:

```sh
IMAGE=ghcr.io/raofoundation/subtensor-localnet@sha256:fbe5ff50a1e9ced01aaa39f53d9e4661612c333469caad6fe12717df15d29422
printf '%s  %s\n' 7521dae347c93a9d380c9216afc260ff7a272afd10331f734305c9eb95f04f1e "$WASM" | shasum -a 256 -c - && docker run -d --name "$NODE" --rm --pull=never --network none --no-healthcheck \
  --read-only --tmpfs /tmp:size=512m --memory=3g --cpus=2 --pids-limit=256 \
  -v "$WASM:/qual/runtime.wasm:ro" -e SUBTENSOR_LOCALNET_RUNTIME_WASM=/qual/runtime.wasm \
  --entrypoint /target/non-fast-runtime/release/node-subtensor "$IMAGE" \
  --dev --base-path /tmp/qual-chain --rpc-methods unsafe --sealing manual \
  --no-mdns --no-telemetry --no-prometheus
# Once local RPC is ready:
python3 check_spec498.py "$NODE"
# Stop only your own disposable node once finished:
docker stop "$NODE"
```

The runner rejects other genesis, runtime code, chain ID, image or network mode. It uses `docker exec` and loopback inside that container; there is no RPC endpoint option. It uses EIP-1898 `eth_call` at the canonical EVM genesis, supplying temporary **code only** at two unused addresses: the verifier and a test-only `gasleft()` meter. Nothing is signed, broadcast, deployed or persisted. The runner checks empty on-chain bytecode before and after, checks `VERSION()` to rule out an empty-account success, and checks both negative controls for the exact `ProofInvalid()` selector.

## Observed results

| Measurement | Value |
|---|---|
| Node identity | spec 498, chain ID 42, 0 peers |
| Substrate genesis | `0x3b583a9dd0bc8348551c8595b88b0b9da166f2c6a78383cd2a268abd61133650` |
| EVM genesis | `0x81327987f57b71253d7a5807c018344a8b4c9ff797ed71716d7f4502084e0212` |
| Runtime `:code` Blake2b-256 | `0x40d46b2ecf0242659b043822302ba9a9932ef7839bf65ef349706747c911121d` |
| Standard verifier runtime Keccak-256 | `0x495f7d79cc0579ec61c788490eb785d3c1a567c420f8053bad5fbd846763b8f4` |
| Target verifier runtime Keccak-256 | `0x15d7660480242b0bbf155e1a250f2e697c2f89613c3bedbee2d04c24a5dfb90e` |
| Program key | `0x004a55ed3c7a07d0233a027278a8b7ff8681ffbd5d1ec4795c18966f6e693090` |
| Proof / public values / verifyProof calldata | 356 / 96 / 644 bytes |
| Positive result on target | `0x` (success; verifier returns no data) |
| Changed public values / changed program key on target | Both reverted with `0x7fcdd1f4` (`ProofInvalid()`) |
| Foundry trace, verifier call only | 219,135 gas; includes five ECADD/ECMUL pairs and one four-pair pairing check |
| Target, one positive call | 223,555 EVM gas around `staticcall`, including call and meter overhead; 1,000,000 outer gas limit |

The two figures above use different measurement boundaries. Neither is total transaction gas. The code-override test did not author a block. One proof is not an audit of the port.

## Separate local deployment and receipt

In a second run with a fresh copy of the **same isolated dev genesis and runtime**, we deployed the target verifier and verified the genuine proof in a transaction. Neither transaction involved a vault, signer from a wallet, real assets, payment or application state. Only the upstream test genesis's publicly documented [Alith dev signer](https://github.com/RaoFoundation/subtensor/blob/24df82f16984c684f0380344c27c3715995cb1dd/vendor/frontier/ts-tests/tests/util.ts) paid local synthetic gas. The node was stopped after the run. The read-only runner above **does not** sign or send these transactions.

| Local receipt (both status `0x1`, value zero) | EVM gas used | Runtime `ref_time` | Runtime `proof_size` |
|---|---:|---:|---:|
| Block 1: create verifier | 1,545,432 | 61,817,280,000 | 10,506 |
| Block 2: `verifyProof` | 246,731 | 9,869,240,000 | 15,131 |

[Local receipts, hashes, inputs and SCALE event bytes](local-deployment.json). To reconstruct these two EIP-155 legacy transactions on a disposable network-isolated dev chain, use Alith's nonce `0` with the target init code (`SP1Verifier.json` → `bytecode.object` from the port build). For nonce `1`, use the fixture's ABI-encoded `verifyProof(bytes32,bytes,bytes)` calldata and the address in the first receipt. The artifact records the chain ID, gas limits, price and zero values. Seal one local block per transaction. EVM block hashes may change with the timestamp.

At block 1 `eth_getCode` at `0xc01ee7f10ea4af4673cfff62710e1d7792aba8f3` matched all 6,910 bytes of the rebuilt target runtime code. Ordinary `eth_call`, **without any override**, accepted the genuine proof and returned `ProofInvalid()` for either changed input. The separate block 2 receipt gives full verification transaction gas, including intrinsic gas. Both Substrate blocks ended with `System.ExtrinsicSuccess` for extrinsic index 2. The recorded SCALE tails encode the post-dispatch [weight including the base extrinsic weight](https://github.com/RaoFoundation/polkadot-sdk/blob/cacb4310f20c7cac83eb3ccd8ed5a5ad4212608a/substrate/frame/system/src/lib.rs#L2243-L2256): two [compact unsigned fields](https://github.com/RaoFoundation/polkadot-sdk/blob/cacb4310f20c7cac83eb3ccd8ed5a5ad4212608a/substrate/primitives/weights/src/weight_v2.rs#L39-L46). The `proof_size` weight component is not a measured block PoV payload or the Groth16 proof length. No block witness was collected.

A transition proof with a pinned Ranvier guest, application statement and matching verifier/circuit, and an acceptance test against a persisted no-value head, are still needed.
