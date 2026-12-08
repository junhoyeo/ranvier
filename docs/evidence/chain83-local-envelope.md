# Chain-83 local offline envelope qualification

**In short.** This note asks how the two measured chain-83 windows (payment and withdrawal) get a single canonical `ordered_inputs` digest in the sense of the #123 statement. It defines a restricted `RVQBAT01` envelope, pins its identity to digests recomputed from the actual parent state, and records the two envelope digests (989 and 524 bytes of envelope). The envelope binds the parent and the ordered signed inputs only. It proves no execution, verifies no signatures and authorizes nothing. *Last checked against commit `63def1e` (2026-12-06).*

Local-only, offline evidence for the `RVQBAT01` chain-83 signed-user batch
envelope (`crates/ranvier-aptos-executor/src/wire/chain83_local.rs`). This is
a restricted diagnostic profile for deriving the #123 `ordered_inputs`
digest of the two measured chain-83 windows. It is not generic ledger
admission, funded activation, a proof, a verifier key, or L1 authority, and
it synthesizes no accepted VK, old state, or chain identity.

## Frozen qualification identity

The envelope reuses the established canonical batch BCS layout (8-byte tag,
String build identity, u8 chain, u64 parent version, 32-byte parent root,
Vec of canonical signed transactions) under the tag `RVQBAT01`, verified
unique in the repository. The build identity is never witness-selected: it
must equal the frozen execution-spec identity, recomputed from actual parent
state, and the same check applies to the caller-held anchor.

Domain-separated SHA3-256 preimages (all documented in the module and
re-derived by the Python vectors):

- `fee_policy_id` = SHA3-256 of `"ranvier/chain83-local/fee-policy/v1\0" ||
  bcs((fee policy label, gas preimage SHA3, features preimage SHA3))`:
  `e263283b25dd6fd19082cd785e4afa1209c4aefa171fcb415aa95d5e0797cae2`.
- `execution_spec_id` = SHA3-256 of
  `"ranvier/chain83-local/execution-spec/v1\0" || bcs((schema version, Aptos
  pin, chain 83, local-only scope, strict zero genesis root, framework
  digest, module bytecode digest, fee policy id))`:
  `db55ac6c83770408454d6d5f23ad4f2523db1d834194ef2adda3c1c0818d8efb`.

Independently pinned inputs and their measured values, recomputed from both
qualified window parents and from the committed v9 snapshot:

| input | value |
| --- | --- |
| Aptos pin | `e33e3c1b9e8c4780b488df66fed58ee990de8b16` |
| strict zero genesis root (#137) | `16e2eb2733faf566a735bb0bb3be14b15cb749a24e9877008bde1919d44b9da2` |
| framework digest | `1f6d96bafcb1d187fd16239cfe130f5cd7f3743cef08a96c89d65f6f6f91bebf` |
| module bytecode digest (all 164 modules) | `60e21b193bc4df2b91137043ce292420637fe8b4e38435c43e1e4bb812e0956a` |
| gas preimage SHA3 | `55ac7ee133effe7a0072e93301aee3be5a1adc6b0ee778b5ae8f838434219bbc` |
| features preimage SHA3 | `6dfb77183d283a1bec48419a2b2b32a0d53678204e2a2ce400a1b0302aea935e` |
| fee policy | `ranvier/chain83-local/fee/v1/holding-store-zero-refund` |
| chain / scope / schema | `83` / `local-only-diagnostic` / `1` |

The fee policy label records the measured corpus semantics: charges transfer
into the fee holding store and every storage refund observed in the qualified
window outputs is zero. The genesis root is an ancestry pin from the #137
measured manifest (all three native supply views `Some(0)`), not re-derivable
from a window parent. Wrong chain, framework, module bytecode, gas schedule
or features each produce a different identity and fail closed.

## Measured windows

`ordered_inputs` is SHA3-256 of the full canonical envelope bytes, exactly the
#123 `batch_digest` semantics. Dual independent native encodings agree
byte-for-byte: the payment window was encoded from the two independent local
runs' v7 parents and transaction batches; the withdrawal window from the
committed v9 snapshot and two independent signed-batch copies.

| window | parent | root | envelope | `ordered_inputs` |
| --- | --- | --- | --- | --- |
| payment v7->v9 | v7, SHA3 `8006f2c12dd61b953819a29ba17fd2daf54204af426f75a639459ec189a60402` | `8e8c7a4f42c3aaeb36bf2a13677845422836a2d075e57802d48d43da30fad57c` | 989 bytes | `75bf86f6558aea4de735c4e1af94147db62173f190b82576734111d278af102e` |
| withdrawal v9->v10 | v9, SHA3 `5bd0ca74603fc0a90875cad32febe4b873e66b63a9f63e45d861f44a77a3dabe` | `4f55acbfa2b1dd186832341099cc6fd947d4b884847402dba3b935deac66aac9` | 524 bytes | `1768e20fc64f1f71766d08cf4ca724f8defa24e7aed8ace342017c58e33fe886` |

The envelope's before/after classification is explicit: the envelope and the
state-derived qualification bind the before-state (parent root and version)
and the ordered signed inputs only. No post-state root, version or output is
claimed, derived, or embedded. Because the semantics of arbitrary other
signed inputs are not qualified, the profile is pinned as a restricted
local-only diagnostic, never a funded execution policy.

## Scope and cross-domain rejection

- `wire::execute`, `execute_native` and the node's native backend are
  unchanged and reject `RVQBAT01` batches outright; chain-79 `RVRBAT01`
  behavior is untouched. An `RVRBAT01`-tagged batch with a chain-83 field is
  rejected by the existing chain check, and with the chain-79 field it is
  rejected against any chain-83 parent.
- `verify_chain83_local_batch` rejects every other tag, any build identity
  other than the frozen qualification (including the chain-79 test-Tao
  identity), and any anchor that disagrees on chain, version, root, count or
  digest. The chain-79 and chain-83 identities cannot be swapped crosswise.
- No arbitrary module, gas or feature bytes can qualify: the identity is a
  digest over the actual state values and both pinned IDs are constants.

## Vectors and gates

`fixtures/chain83-local-envelope/` carries the two envelope byte files
(989 and 524 bytes; no parent snapshots are duplicated), `vectors.json` with
the anchors and measured digests, and an independent Python decoder with
negative tests. The Rust side re-encodes the withdrawal envelope from the
committed v9 snapshot and the corpus transaction and requires byte equality,
verifies both windows against their anchors and against the committed parent
state, and fails closed on domain swap, wrong root, version, chain,
framework, gas, features, count and transaction order. The #123 808-byte
statement codec in `ranvier-core` is untouched.

Local gates run offline and locked: executor crate tests (5 new, all prior
suites pass), `cargo fmt --check`, clippy clean for the new code, Python
`verify.py` plus 9 pytest cases over 26 subtests, and the workspace test
suite. The two large payment-window parents and the local run artifacts stay
outside the repository under
`/Users/junhoyeo/ranvier-worktrees/tao-proof-settlement-dec3/`
(machine-local, unpublished evidence; not in this repository).

## Not established

No execution is proven here, no signatures are verified by the envelope
validation itself (that belongs to actual execution), no intermediate or
final state is authenticated, no cumulative counters, escrow or issued
obligations are established, and nothing authorizes settlement, payout, or
L1 claims. The build identity is deliberately distinct from any future
funded deployment identity, whose qualification would require its own
independently pinned inputs.
