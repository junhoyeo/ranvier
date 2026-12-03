# Private Subtensor 498 GRANDPA finality capture (development only)

This is a **new disposable authority dev chain**, not a relabel of the manual-seal
chain captured for #180. It runs the pinned localnet image with the pinned
release runtime, GRANDPA enabled, and interval sealing, so a real single-authority
GRANDPA voter (the development Alice ed25519 key from the pinned dev chain spec
patch) actually prevotes, precommits and finalizes blocks. The driver stops the
node and exports the node database's `SignedBlock` records (`export-blocks
--binary`), which carry the stored `FRNK` justifications. No transaction is sent.

## What the offline verifier establishes

`cargo test --locked --manifest-path qualification/subtensor-grandpa-finality/Cargo.toml`
(offline after the first fetch; the pinned SDK checkout and locked registry
crates are cached on this machine) verifies, using only pinned fixtures:

1. The genesis block hash and GRANDPA authority set are **derived from the pinned
   genesis spec**, never from the node: the trie root of the raw genesis top
   (state version 1, `sp-trie` `LayoutV1`/`Blake2Hasher`) plus the empty-trie
   extrinsics root reproduces the pinned genesis `0x3b583a9d...`, the `:code`
   SHA-256 matches the pinned release Wasm, and the `Grandpa.Authorities`
   genesis storage decodes to one authority (Alice ed25519, weight 1) with set
   id 0 (genesis set; `CurrentSetId` absent from the raw genesis).
2. Every captured `FRNK` justification verifies against that spec-derived
   anchor: full SCALE decode with no trailing bytes, each precommit signed by an
   authority from the set over the pinned `sp-consensus-grandpa` localized
   payload `(Message::Precommit(precommit), round, set_id)` with set id 0, dedup
   by authority, weighted commit strictly above two thirds, every precommit
   target an ancestor of or equal to the commit target, and no unused
   votes-ancestry headers (mirroring `verify_with_voter_set` in the pinned
   SDK's `sc-finality-grandpa`).
3. The exported header chain links block 1 to the spec-derived genesis by parent
   hashes and recomputed blake2-256 header hashes, the commit target is a real
   exported header, and the RPC-observed finalized head and headers match the
   exported bytes (cross-checks only; they are not trust anchors).
4. Tampered evidence is rejected: corrupted signature, wrong set id, unknown
   authority, emptied commit, trailing bytes, and a target outside the exported
   chain all fail.

## Exact finality API availability on the pinned node

The pinned image binary (SHA-256 digest `fbe5ff50...`, node source per image
labels; runtime Wasm `7521dae...`) does **not** expose
`grandpa_proveFinality`, `grandpa_roundState`, or
`grandpa_subscribeJustifications` (absent from the binary and from the pinned
Python SDK: `bittensor==11.3.7` trusts `chain_getFinalizedHead` at
`bittensor/_transport/interface.py`, `get_chain_finalised_head`). The runtime
APIs `GrandpaApi_grandpa_authorities` and `GrandpaApi_current_set_id` are
available over `state_call` and are recorded as witness cross-checks. Real
justifications are therefore captured from the node database via
`export-blocks --binary` (`SignedBlock` includes `Option<Justifications>`),
not from any finality RPC. The binary contains `grandpa_genWarpSyncCheckpoint`
(behind `--enable-warp-sync-checkpoint-rpc`), which is a node-claimed
(unverified) checkpoint, so it is not used as a trust anchor.

## Reproduce

With the image already cached locally and more than 13 GiB free:

```sh
cd qualification/subtensor-grandpa-finality
uv run --offline --script capture_grandpa.py /Users/junhoyeo/ranvier-worktrees/alpha-qualification-5ze850zl/native/subtensor.wasm
cargo test --locked
```

The driver refuses an existing `fixtures/evidence.json`, checks the Docker
socket, cached image digest, Wasm SHA-256, spec code hash, spec authority set,
container isolation (`--network none`, no ports, image id), and disk space
before each start. It uses `--pull=never`, temporary database storage, and no
wallet or operator key. The container is stopped and removed at the end; the
disposable chain state is discarded after the export is written.

## Scope guards

- **Bounded database budget.** The driver watches the chain-database
  directory: a quota (default 512 MiB, `--db-quota-mb`) and the 13 GiB
  physical-free stop line stop the node and fail the run. The block export is
  additionally bounded by `--to <finalized number>` and a size check.
- **Evidence preservation.** `fixtures/evidence.json` is written in every
  outcome, including failures, before cleanup. Fixtures are only written when
  real justifications were captured.
- **Narrow, hand-written verifier.** `src/lib.rs` is a hand-written verifier
  for exactly this fixture shape (one genesis authority set at set id 0, FRNK
  justifications, Substrate headers). It is **not** an upstream or general
  GRANDPA verifier/light client, and is not called one. It fails closed on
  unsupported input: unknown digest variants, non-`FRNK` engines, equivocating
  (duplicated) authorities, unknown authorities, `FRNK` authority-set digest
  logs anywhere in the exported chain, non-canonical compacts, trailing bytes,
  and targets that do not descend from the spec-derived genesis.
- **No old-root finality.** The only accepted finality anchor is the genesis
  block hash derived in the verifier from the pinned spec (trie root of the
  raw top plus empty-trie extrinsics root). No previously captured root, no
  node-supplied root, and no #180 manual-seal header is accepted as an anchor.
- **Test-only keys.** The single authority is the public development Alice
  ed25519 key embedded in the pinned dev chain spec patch. It is a development
  fixture key, not a production authority.

## Limitations

This is a single-authority development chain: real GRANDPA cryptography and
justifications, but not a decentralized quorum. It is not Bittensor mainnet or
Testnet finality, not a settlement, not a funded instance, and not a zk proof.
The authority set is the pinned dev genesis patch, so this exercises the
verification machinery, not trust in a production authority set. `set_id` stays
0 because no authority change is scheduled on the fresh chain; any authority
signal in the headers fails closed. The exported justifications are read from
the node's own database; the verifier's role is to check them against the
spec-derived anchor so that nothing but the pinned spec is trusted.
Manual-seal evidence from #180 is unchanged and separate: this capture does
not re-label it, and #180's headers remain non-finality evidence.

## Current status

Static review stage. Neither the isolated node run nor the verifier build has
been executed yet: physical free disk is below the 13 GiB stop line, and the
warm target at
`/Users/junhoyeo/ranvier-worktrees/tao-proof-settlement-dec3/substrate-proof-verifier/target`
(from #178) must be shared exclusively with the `l1-record-proof` and
`verified-deposit-to-move` workers, matching their rustflags, lockfile and
features, before any incremental build. The pinned subtensor node service
source is not available locally, so whether interval or manual sealing starts
the GRANDPA voter on this binary remains an open question that the authorized
run answers empirically (the binary contains the grandpa voter machinery and
`--no-grandpa` exists; `sc-finality-grandpa-rpc` method names are absent).
