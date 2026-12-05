# Calldata publication measurement control

This is a standalone experiment, **not** a production DA implementation. It does
not modify or authorize either immutable publication contract. The controls emit
only the calldata hash and length, comparing Keccak-256 and SHA-256. A hypothetical direct transaction to the control would carry the batch in its
outer transaction input. The Foundry test instead reads the fixture and makes an
internal call; its outer test transaction does not publish the batch. A reader of
an actual publication needs access to its transaction input and a separately
authenticated link from the accepted head to the batch. Neither long-term archival availability,
finality nor that binding is established here.

The input is the exact `fixtures/chain184-payment-envelope/signed.bcs`: two
locally signed transactions (payment and budget abort) from the documented
chain-184 fixture, SHA-256
`0a205f72cc49f074d794dab17adf5b893eac8aeca43da189f4ec1b0aa9f7fd33`.
They are one small local sample, not a representative distribution, throughput
claim or proof that arbitrary batches have the same cost.

Run `cd contracts/tao-proof/da-measurement && forge test -vv`. The test reports
full ABI input bytes, zero/nonzero byte counts and the calculated Ethereum
4/16 gas-per-byte component. This calculation includes selector, offsets,
length and padding, but not transaction base gas, execution, other fork rules,
or a target-chain fee conversion. The two measurements appear in Keccak, SHA-256 order. Its internal CALL gas is **not** transaction
receipt gas. Guest proving cycles are not measured here. The actual target chain's intrinsic and execution gas rules must
be measured from a receipt on that chain; this test does not establish them.
Costs per transaction must be divided by two for this particular batch, with no
claim about other workloads. There is no verified alternative DA mechanism or
cost comparison in this experiment.

## Isolated SHA3-256 precompile check

`sha3-498-evidence.json` records the separate `sha3_498.py` run at pushed
commit `6342f9d` against a disposable network-none local spec-498 development
chain. Its latest local EVM block reported a 75,000,000 gas limit. `eth_call` at `0x0400` returned the SHA3-256 known answers for the empty
message, `abc` and 200 bytes of `0xa3`. Separate direct transactions succeeded;
their receipt gas was 21,060, 21,120 and 24,344 respectively. These are whole
transaction receipts, including base and calldata, not precompile-only gas.
The output bytes are from `eth_call`, not transaction receipts. This local Wasm
run does not establish which runtime is deployed in production and does not
measure guest proving cycles or batch publication gas. To reproduce with the
pinned image already cached and the pinned v498 Wasm locally available:

```sh
cd contracts/tao-proof/da-measurement
uv run --offline --script sha3_498.py /absolute/path/to/subtensor.wasm /absolute/path/to/new-report.json
```

The output path must not exist. The script starts and stops its own disposable
container; it accepts no remote RPC endpoint or operator key.

`finney-sha3-readonly.json` records a separate read-only public Finney RPC
observation, not the isolated local run. At the endpoint-reported finalized
Substrate block 9,658,364, the runtime reported spec 498 and a `:code` storage
hash matching the BLAKE2b-256 hash of the pinned local Wasm. At the corresponding
EVM height, `eth_call` at `0x0400` matched the same three SHA3-256 vectors. This
is one endpoint's report, not an independently verified finality proof or a
production transaction receipt. Runtime upgrades may change the result.

## JMT membership primitive receipt

`jmt-498-evidence.json` records runner commit `115d75f`, using JMT harness
commit `bac60f1e51ca0c7b464a7f55055bcdba3e798ea5`. On the isolated spec-498
chain, each `eth_call` returned true and a separate transaction succeeded:

| Case | Transaction gas | ABI calldata bytes |
| --- | ---: | ---: |
| Native exported 14-sibling inclusion | 59,261 | 964 |
| Locally derived 14-sibling neighbor absence against the native root | 57,184 | 932 |
| Synthetic 256-sibling zero-hash absence stress | 433,648 | 8,612 |

The derived absence is not independently exported or cross-checked by native
Aptos code. The 256-sibling case is synthetic: it does not demonstrate a real
state or the feasibility of grinding such a path. Its gas is not a worst-case
bound; nonzero sibling bytes change calldata gas. Harness deployment used
733,680 gas. Each receipt measures **one primitive**, not full balance
resolution, recipient authorization, multiproof, withdrawal or exit cost.
The report records artifact, creation code and runtime code hashes. The code
accepts no public RPC endpoint or operator key. To repeat, with the two
committed checkouts, pinned Wasm and exact verifier artifact built offline:

```sh
cd contracts/tao-proof/da-measurement
uv run --offline --script jmt_498.py /absolute/path/to/subtensor.wasm /absolute/path/to/new-jmt-report.json /absolute/path/to/jmt-checkout
```

The JMT checkout must be at the pinned commit and its artifact must match the
tracked sources. The output path must not already exist.
