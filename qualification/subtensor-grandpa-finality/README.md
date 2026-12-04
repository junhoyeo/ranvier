# Private Subtensor 498 GRANDPA finality capture (development only)

This is a **new disposable authority dev chain**, not a relabel of the manual-seal
chain captured for #180. It runs the pinned localnet image with the pinned
release runtime, GRANDPA enabled, and interval sealing, so a real single-authority
GRANDPA voter (the development Alice ed25519 key from the pinned dev chain spec
patch) actually prevotes, precommits and finalizes blocks. The driver stops the
node and exports the node database's `SignedBlock` records (`export-blocks
--binary`), which carry the stored `FRNK` justifications when the node persists
any (see the justification-persistence blocker below). No transaction is sent.

**Justification-persistence blocker (empirical).** The node source pinned by
the image labels (subtensor `24df82f…`, which pins the SDK fork at
`cacb4310…`) sets `GRANDPA_JUSTIFICATION_PERIOD = 512` in
`node/src/service.rs` and passes it as the grandpa voter config's
`justification_generation_period`, and the fork's `sc-consensus-grandpa`
`environment.rs` stores `Some(FRNK, …)` with a commit target that crosses that
boundary or enacts an authority change. The executed capture contradicts that
expectation for the pinned binary: fresh interval-sealed chains finalized past
block 512 and the node database still held no FRNK justification anywhere —
`chain_getBlock` reports none for blocks 1-3 and 505-519 and the
`export-blocks --binary` bytes carry none (see
`fixtures/evidence-blocked-no-justification-513-blocks.json`,
`fixtures/evidence-blocked-no-justification-4-blocks.json` and
`fixtures/evidence-probe-chain-get-block-no-justifications.json`). The pinned
binary is treated as ground truth: on it, dev-chain GRANDPA finality advances
(`chain_getFinalizedHead` moves) but no justification bytes are stored or
exposed, so the driver's outcome is `blocked-no-justification` and the offline
verifier has no justification to verify. The default run still crosses the 512
boundary to keep testing that hypothesis, and an authority-set change would
force a justification but is outside this no-transaction capture (and the
verifier fails closed on FRNK authority-set logs).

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
`bittensor/_transport/interface.py`, `get_chain_finalised_head`; the executed
capture records the exact probe responses — all three answer
`-32601 Method not found`). The runtime
APIs `GrandpaApi_grandpa_authorities` and `GrandpaApi_current_set_id` are
available over `state_call` and are recorded as witness cross-checks. Real
justifications would therefore have to come from the node database via
`export-blocks --binary` (`SignedBlock` includes `Option<Justifications>`),
not from any finality RPC; on the pinned binary the node stores none (see the
justification-persistence blocker above). The binary contains `grandpa_genWarpSyncCheckpoint`
(behind `--enable-warp-sync-checkpoint-rpc`), which is a node-claimed
(unverified) checkpoint, so it is not used as a trust anchor.

## Reproduce

With the image already cached locally and more than 13 GiB free:

```sh
cd qualification/subtensor-grandpa-finality
uv run --offline --script capture_grandpa.py /Users/junhoyeo/ranvier-worktrees/alpha-qualification-5ze850zl/native/subtensor.wasm
cargo test --locked
```

The default run seals past block 512 at a 250 ms interval, so expect a few
minutes and ~512 `chain_getHeader` round trips before the export. The driver
refuses an existing `fixtures/evidence.json`, checks the Docker socket, cached
image digest, Wasm SHA-256, spec code hash, spec authority set, container
isolation (`--network none`, no ports, image id), and disk space before each
start. It uses `--pull=never`, temporary database storage, and no
wallet or operator key. The container is stopped and removed at the end; the
disposable chain state is discarded after the export is written. On the
current pinned image the capture ends `blocked-no-justification`, so the
verifier fixtures are not written and `cargo test` fails on the missing
fixtures — that is the recorded blocker, not a silent success.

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

This is a single-authority development chain: real GRANDPA voting and
cryptography, but not a decentralized quorum. It is not Bittensor mainnet or
Testnet finality, not a settlement, not a funded instance, and not a zk proof.
The authority set is the pinned dev genesis patch, so this exercises the
verification machinery, not trust in a production authority set. `set_id` stays
0 because no authority change is scheduled on the fresh chain; any authority
signal in the headers fails closed. The exported justifications are read from
the node's own database; the verifier's role is to check them against the
spec-derived anchor so that nothing but the pinned spec is trusted.
Manual-seal evidence from #180 is unchanged and separate: this capture does
not re-label it, and #180's headers remain non-finality evidence.

## Same-history authentication of deposit records at a finalized header

No deposit record exists on the chain this driver captures: it sends no
transaction. The historical deposit datasets — #178's loop, ordered and
forwarded-inbox deposits and #180's publication fixture — were captured on
disposable chains sealed with `--sealing manual`, no justification was
captured for any of their headers, and those chains are discarded. This
capture shares only the pinned genesis with them: after genesis every block
differs, so the #178/#180 headers, state roots and deposit storage are not on
this history, and a storage proof for a #178/#180 record against this
capture's roots would fail. Relabeling those records as finalized at a header
of this chain would conflate two histories. The rule this qualification keeps:
a deposit record is authenticated at a finalized header only when the record,
the header and the justification come from one chain run and one export.

The run that satisfies the rule must (design; not executed here):

1. Start the isolated authority dev chain exactly as this driver does
   (interval sealing, GRANDPA voter, `--network none`, `--pull=never`, no
   operator key) and submit the deposit transactions with the public
   development fixture key, as the #178/#180 drivers did on their
   manual-seal chains.
2. Wait until the block containing the deposit is finalized
   (`chain_getFinalizedHead` numbering at or above the deposit block):
   finality observed after inclusion, not before.
3. Capture `state_getReadProof` for the deposit-record storage rows at that
   block with the #180 publication-capture machinery (twox-128-addressed EVM
   `AccountStorages` keys, `System.Account`, and the Frontier post-log in the
   header digest that binds the EVM block and transaction hashes), keeping
   the proof capture and the export from this single run.
4. Stop the node and export the database's `SignedBlock` records with
   justifications to the finalized number.
5. Verify offline on those bytes only: the FRNK justification against the
   spec-derived genesis and authority set (this verifier) anchors the header
   hash; that header carries the state root and extrinsics root; the
   deposit-record storage read proof verifies against that state root
   (`sp-trie` `LayoutV1`/`Blake2Hasher`, the #178/#180 trie verifier), and
   the signed deposit extrinsic authenticates against the extrinsics-root
   tree if transaction-level inclusion is needed.

GRANDPA finalizes the node's best chain regardless of how blocks were
authored; what was missing on #178/#180 was never the authoring method —
those chains are gone, so their histories can no longer be finalized at all.
Same-history authentication therefore requires one new run containing both
the deposits and the finality. This no-transaction capture records that
run's finality machinery as far as the pinned image allows: the voter runs
and the finalized head advances, but no justification bytes are persisted
(see the blocker above), so a same-history run on this image would still
lack verifiable finality evidence.

## Current status

The isolated node run is **executed** (2026-12-04, this worktree): the driver
now runs end to end on the pinned image with the pinned Wasm, and every
attempt's raw report is preserved without overwrites in
`fixtures/evidence-run1-failed-sealing-argument.json`,
`fixtures/evidence-failed-latest-head-freshness.json`,
`fixtures/evidence-failed-container-exited-before-export.json`,
`fixtures/evidence-failed-docker-cp-tmpfs.json`,
`fixtures/evidence-blocked-no-justification-4-blocks.json`,
`fixtures/evidence-blocked-no-justification-513-blocks.json` and
`fixtures/evidence-probe-chain-get-block-no-justifications.json`. The final
outcome is **blocked-no-justification**: the GRANDPA voter runs and finalizes
(the observed finalized head advanced to #519 across runs) but the node
database holds no FRNK justification, so there is nothing for the offline
verifier to verify yet (see the justification-persistence blocker above).

Executing the staged driver found and fixed five defects, each fixed only
after its failure was recorded:

1. `ROOT` resolved to the parent `qualification/` directory, so `FIXTURES`
   pointed at `qualification/fixtures` and the driver aborted before any
   check; it now resolves to the script's own directory.
2. `--sealing interval=<ms>` is rejected by the pinned binary (clap accepts
   `manual`, `instant`, or a bare millisecond count, even though `--help`
   prints `interval=<ms>`); the driver passes the bare value and records the
   effective interval.
3. The freshness check compared the chain head to genesis, but interval
   sealing authors block 1 immediately; it now pins block 0 to the
   spec-derived genesis.
4. The supervisor shell exited with the node (`wait` returned), stopping the
   container and losing the tmpfs database before the export; it now
   `exec sleep infinity` after `wait` so the export runs in place after a
   clean node shutdown.
5. `docker cp` cannot read files on a running container's tmpfs (the daemon
   sees only the container's root filesystem; verified directly on this
   Docker setup), so the export is size-checked with `stat` and streamed out
   over `docker exec cat` in binary mode.

Also verified on the executed runs (recorded in the evidence files): the
fail-closed tmpfs cap probe trips (dd ENOSPC one MiB past the 512 MiB quota);
the container is `--network none` with no ports and the pinned image id; the
node attempts drand HTTPS fetches and every attempt fails closed under the
network isolation; `grandpa_proveFinality`, `grandpa_roundState` and
`grandpa_subscribeJustifications` answer `-32601 Method not found`; and
`GrandpaApi_grandpa_authorities` / `GrandpaApi_current_set_id` answer over
`state_call` (the Alice authority set, set id 0, at genesis and at the
finalized head).

The offline verifier build has **not** been executed: native Cargo slots on
this machine are occupied by other qualification builds, so this worktree
took no Cargo slot and spiked no disk. When a slot is free, the build must
use the family-warm target
`/Users/junhoyeo/ranvier-worktrees/tao-proof-settlement-dec3/substrate-proof-verifier/target`
exclusively — `CARGO_TARGET_DIR=<that target> CARGO_BUILD_JOBS=2 cargo test
--offline --locked`, git SDK deps, no RUSTFLAGS override, trie-db kept
no-std, and the tree `.cargo/config.toml` sets `--cfg tokio_unstable` which
the sibling confirmed is part of the git-unit fingerprint — with family
start/end announcements, before/after disk measurements and no cleanup of
shared artifacts. Until that build runs on the exact tested tip, nothing here
is verified finality evidence, and the first pushed commit (7ca0ccb) remains
unqualified and will be superseded by the tested tip before any PR. The
branch push stays held until then.
