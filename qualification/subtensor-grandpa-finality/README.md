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

- **Bounded database budget (real bound).** The chain database runs on a
  size-capped tmpfs (`--db_quota_mb`, default 512 MiB): a kernel-level hard
  cap with no host-disk footprint (tmpfs is RAM-backed and its pages are
  charged to the container's memory cgroup, so it cannot pressure host disk or
  exceed `--memory`). A fail-closed probe writes one MiB more than the quota
  into the tmpfs *before* the node starts: if the write succeeds the cap is
  not enforced and the run aborts; the probe's ENOSPC evidence is preserved in
  the report. A sampled watchdog additionally reports tmpfs usage and stops
  the node if host free disk reaches the 13 GiB stop line (it is a *sampled*
  guard, not a quota). The exported bytes are bounded by `--to <finalized
  number>` at the source and by a hard 4 MiB acceptance check: an oversized
  export fails the run and no fixtures are written.
- **BlockNumber confirmed from the pinned runtime.** The justification's
  target numbers are plain `u32` because the runtime's `BlockNumber` is `u32`
  — confirmed, not assumed, from the pinned runtime's own V14 metadata
  (`contracts/tao-proof/qualification/evidence/capture.json` on the #180
  branch's chain run, whose `release_sha256` matches the pinned Wasm):
  decoding it with the pinned SDK (`bittensor._transport.codec.RuntimeCodec`,
  the installed bittensor 11.3.7 / bittensor-core 0.1.14) reports
  `System.Number -> u32`, and `frame_system::Number` is
  `StorageValue<_, BlockNumberFor<T>>` at the pinned SDK's
  `substrate/frame/system/src/lib.rs:1034`. The record and its reproduce
  script are committed as `blocknumber-evidence.json` and
  `check_blocknumber.py` in this directory; reproduce with an interpreter
  that has the pinned SDK installed, e.g.
  `<pinned-sdk-venv>/bin/python check_blocknumber.py <capture.json>`.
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
  precommits that do not target the commit target, and targets that do not
  descend from the spec-derived genesis.
- **Commit scope.** Upstream only requires each precommit target to be a
  descendant-or-equal of the commit target (the precommit must support the
  commit target). This narrow one-authority verifier requires equality: each
  signed precommit must name the commit target itself, with the number
  matching the exported header.
- **No old-root finality.** The only accepted finality anchor is the genesis
  block hash derived in the verifier from the pinned spec (trie root of the
  raw top plus empty-trie extrinsics root). No previously captured root, no
  node-supplied root, and no #180 manual-seal header is accepted as an anchor.
- **Pinned SCALE types.** Integer encodings follow the pinned
  `parity-scale-codec` 3.7.5: plain `u64`/`u32` are fixed little-endian
  (`impl_endians!` in `src/codec.rs`) and `Compact` only where the upstream
  types use it (`Vec` lengths; the header's `#[codec(compact)] number`).
  `finality_grandpa::GrandpaJustification` fields (`round`, commit and
  precommit numbers) and the `export-blocks` block count (`len.encode()` for
  `u64`) are plain, not compact. The verifier decodes those with the pinned
  `codec` crate rather than a second hand-encoder.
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
(from #178) must be used exclusively — the `l1-record-proof` invocation is
`CARGO_TARGET_DIR=<that target> CARGO_BUILD_JOBS=2 cargo test --offline
--locked`, git SDK deps, no RUSTFLAGS override, trie-db kept no-std, and the
tree `.cargo/config.toml` sets `--cfg tokio_unstable` which the sibling
confirmed is part of the git-unit fingerprint — with family start/end
announcements, before/after disk measurements and no cleanup of shared
artifacts. The pinned subtensor node service source is not available locally,
so whether interval or manual sealing starts the GRANDPA voter on this binary
remains an open question that the authorized run answers empirically (the
binary contains the grandpa voter machinery and `--no-grandpa` exists;
`sc-finality-grandpa-rpc` method names are absent). Until the verifier is
built and run on the exact tested tip, it must not be used as finality
evidence, and the first pushed commit (7ca0ccb) is unqualified and will be
superseded by the tested tip before any PR.
