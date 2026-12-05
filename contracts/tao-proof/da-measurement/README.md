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
