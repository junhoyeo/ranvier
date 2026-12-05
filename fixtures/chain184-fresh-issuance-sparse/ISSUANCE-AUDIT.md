# Fresh issuance effect audit — incomplete

Scope: two local system deposits from the pinned v0 root, no publication or
L1 admission. The native sparse/full differential and negative controls are
recorded in README.md. These are executable observations, not an SP1 proof.

`wire/sparse_deposit_transition.rs` recomputes each deposit prefix, checks
pre/post authenticated `Consumed`, pre/post tracked Coin plus FA supply, and
receiver balance. With the initially zero prefix and supply, these imply each
observed total supply increases by the deposit amount, the credited receiver
increases by the same amount, and the final prefix has two records and
1,000,100,000 rao. Every accessed key and applied write uses the sparse witness;
extra openings fail. This statement relies on the supply and balance readers'
layout assumptions, authenticated genesis root and Move framework code. It
does not authenticate native-chain finality or inbox eligibility.

`tao_system_dispatch.rs` invokes the private `0x1::tao_deposit::consume` with
visibility bypass, no signer and an unmetered system session; it rejects V2
delayed changes and uses an empty module write set and zero fee statement.
A proposed `check_system_output` in the retained worktree requires successful
zero-gas output and rejects module writes. That guard is not integrated or
tested on this branch and was not part of the previous native differential.

The exact BCS vector of both outputs is pinned by SHA3-256
`26f366ddb91bd36fb78ff6c18d30c92c6fd9f5978326ded5b9928fc8aab72f52`.
The two retained output vectors are byte-identical to the earlier chain83
corpus. A digest fixes bytes, not their meaning or a proof. The sibling's
ASCII identifier scan is useful triage only: a `Consumed` string can be a
resource key, not necessarily an event. The Move patch declares `Consumed` as
a resource; do not assert it is an event based on that scan.

`move-profiles/taocoin-combined-experiment/combined.patch` says `consume`
checks an installed mint capability, index and positive amount, mints and
deposits TaoCoin, and advances the consumed prefix. The refund address is
included in the prefix, not paid in this method. This source description is
not itself a bytecode equivalence proof. Caller bypass of visibility is an
authority boundary; it must not become a general public entrypoint.

The retained output vector was decoded by `fresh_issuance_typed_inventory`
using Rust 1.91.1. Its focused test passed (1/1), and the fixture run produced
`typed-inventory.json`. Each of the two outputs is `Keep(Success)`, uses zero
gas, emits one `0x1::fungible_asset::Deposit` event, and writes four keys:
the `Consumed` resource, the `0xa` object group, a recipient object group,
and one shared table item. This describes these two outputs only.

`execute_chain184_genesis_deposits_sparse` now invokes a narrow typed guard:
one matched deposit event, exactly four identified writes with expected operation
kinds, authenticated CoinInfo supply key, unchanged unrelated metadata-group
members, and a new receiver object containing only the expected two resource
kinds with the expected owner and TAO metadata. At frozen commit `957b9af`,
the retained sparse fixture and receiver/amount/supply-key mutations passed
one focused test each. This is a diagnostic path, not yet the unified guest.

**Unresolved:** the guard's coverage and code authority must be independently
reviewed before it can characterize all withdrawal/refund and Alpha effects. Zero net TAO supply discrepancy and a pinned
output hash alone do not exclude intra-session mint/burn, other asset effects,
or hidden obligations. Any empty outbox/Alpha statement needs a complete
verified code and event/write authority audit, not an identifier search. The
sparse root authenticates the code and state actually read but does not itself
establish their source correspondence, finality, or L1 inbox history. Do not
assign a new execution-spec or fee-policy identity or emit publication-v2
values until their semantics and these checks are agreed.
