# Private Subtensor 498 GRANDPA finality capture (development only)

## Offline verifier CLI

The verifier accepts a `SignedBlock` SCALE export and an independently chosen
finalized hash, without contacting a node:

```sh
cargo run --release -- --export /path/to/export.bin --finalized-hash 0x<64-hex-digits>
```

The export starts with a little-endian `u64` block count followed by that many
SCALE `SignedBlock` records, as in `export-blocks --binary`. An RPC capture may
produce the same bytes. It must include a contiguous chain from block 1 through
the claimed final block, and the final block must carry a GRANDPA `FRNK`
justification targeting that block. Success prints JSON with `block_number`,
`block_hash`, and `state_root` authenticated by the finalized header. The
command exits nonzero on failure. To authenticate an exported ancestor's state
root, add `--ancestor-hash 0x<64-hex-digits>`. The output then includes an
`ancestor` object with the same three fields. An unknown hash is rejected;
the genesis header is not in the export and cannot be selected.

The genesis state and authority are derived from this crate's existing
`fixtures/genesis-top.json` and `fixtures/subtensor.wasm`, with pinned hash
checks. These files must remain present at the crate's build-time manifest path.
The verifier supports only the pinned genesis authority set and rejects
`FRNK` digest logs, authority-set changes, and precommits to descendants of the
commit target. The node-supplied hash is a claim, not a trust anchor. A valid
proof establishes finality for that claimed hash under this restricted model;
it does not establish freshness or that the claim is the latest finalized block.


This is a **new disposable authority dev chain**, not a relabel of the manual-seal
chain captured for #180. It runs the pinned localnet image with the pinned
release runtime and the node's **real authority configuration**: no
`--sealing` flag, so the service starts the actual GRANDPA voter, and real
Aura authoring by the dev chain's authority (the development fixture keys from
`authority_keys_from_seed("One")` in the pinned node's localnet chain spec:
sr25519 `//One` for Aura, ed25519 `//One` for GRANDPA). The driver inserts
exactly those two public keys into an isolated keystore, runs the node as a
validator, waits for GRANDPA to finalize, and exports the node database's
`SignedBlock` records (`export-blocks --binary`), which carry the stored
`FRNK` justifications. No transaction is sent.

**Root cause of the earlier blocked runs (empirical, source-pinned).** The
pinned node's `node/src/service.rs` gates the GRANDPA voter with
`let enable_grandpa = !config.disable_grandpa && sealing.is_none();` — every
`--sealing` value (manual, instant, or an interval in milliseconds) selects
the manual-seal worker instead and leaves `enable_grandpa` false. The
"finality" those runs observed (`chain_getFinalizedHead` advancing) was the
manual-seal worker's own finalization, which never stores a GRANDPA
justification; that is why the 4-block and 513-block interval runs exported
zero justifications (`fixtures/evidence-blocked-no-justification-4-blocks.json`,
`fixtures/evidence-blocked-no-justification-513-blocks.json`, and the live
`chain_getBlock` cross-check
`fixtures/evidence-probe-chain-get-block-no-justifications.json`). With no
`--sealing` flag, real Aura authoring needs the `aura` sr25519 key and the
voter needs the `gran` ed25519 key in the node keystore; the fork only
inserts dev keys on the manual-seal path, so the driver inserts them itself
via `key insert`. In the passing configuration the voter finalizes ~2 blocks
behind the best chain (~35 s to the first finalization on this image) and
persists an FRNK justification with the **first** finalized block, then at
every `justification_generation_period` 512 boundary (the node pins
`GRANDPA_JUSTIFICATION_PERIOD = 512`), so a short run suffices. The capture
cuts the export at the last justification-bearing block: blocks finalized
after it are finalized by commits whose justifications the node did not
persist, so they are not justification-backed evidence (the walk-back is
recorded as `node_finalized_head`/`node_finalized_number` vs the exported
`finalized_head`/`finalized_number`).


## What the offline verifier establishes

`cargo test --locked --manifest-path qualification/subtensor-grandpa-finality/Cargo.toml`
(offline after the first fetch; the pinned SDK checkout and locked registry
crates are cached on this machine) verifies, using only pinned fixtures:

1. The genesis block hash and GRANDPA authority set are **derived from the pinned
   genesis spec**, never from the node: the trie root of the raw genesis top
   (state version 1, `sp-trie` `LayoutV1`/`Blake2Hasher`) plus the empty-trie
   extrinsics root reproduces the pinned genesis `0x3b583a9d...`, the `:code`
   SHA-256 matches the pinned release Wasm, and the `Grandpa.Authorities`
   genesis storage decodes to one authority (ed25519 `//One`, weight 1) with set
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
justifications therefore come from the node database via `export-blocks
--binary` (`SignedBlock` includes `Option<Justifications>`), not from any
finality RPC — in the passing configuration the node does store them (the
captured fixture carries one; see the root-cause section above for why the
`--sealing` runs stored none). The binary contains
`grandpa_genWarpSyncCheckpoint` (behind
`--enable-warp-sync-checkpoint-rpc`), which requires a finalized authority
transition (it errors with "GRANDPA has no finalized authority transition" on
a fresh chain) and is a node-claimed (unverified) checkpoint, so it is not
used as a trust anchor.

## Reproduce

With the image already cached locally (and at least 2 GiB free; the owner has
waived the old 13 GiB blanket guard in favour of the per-job floor and the
5 GiB watchdog stop line):

```sh
cd qualification/subtensor-grandpa-finality
uv run --offline --script capture_grandpa.py /Users/junhoyeo/ranvier-worktrees/alpha-qualification-5ze850zl/native/subtensor.wasm
CARGO_TARGET_DIR=/Users/junhoyeo/ranvier-worktrees/tao-proof-settlement-dec3/substrate-proof-verifier/target CARGO_BUILD_JOBS=2 cargo test --offline --locked --manifest-path qualification/subtensor-grandpa-finality/Cargo.toml
```

The default run needs roughly 90 seconds (two `key insert` calls, first
GRANDPA finality after ~35 s, then the export). The driver refuses an
existing `fixtures/evidence.json`, checks the Docker socket, cached image
digest, Wasm SHA-256, spec code hash, spec authority set, container
isolation (`--network none`, no ports, image id), and disk space before each
start. It uses `--pull=never`, temporary database storage, and no wallet or
operator key. The container is stopped and removed, the temporary keystore
directory is deleted, and the disposable chain state is discarded after the
export is written. The verifier build uses the family-warm target directory
exclusively (`CARGO_BUILD_JOBS=2`, offline, locked); it compiles only the
qualification crate itself (the pinned git SDK units and registry crates are
already warm there).

## Scope guards

- **Bounded database budget (real bound).** The chain database runs on a
  size-capped tmpfs (`--db_quota_mb`, default 512 MiB): a kernel-level hard
  cap with no host-disk footprint (tmpfs is RAM-backed and its pages are
  charged to the container's memory cgroup, so it cannot pressure host disk or
  exceed `--memory`). A fail-closed probe writes one MiB more than the quota
  into the tmpfs *before* the node starts: if the write succeeds the cap is
  not enforced and the run aborts; the probe's ENOSPC evidence is preserved in
  the report. A sampled watchdog additionally reports tmpfs usage and stops
  the node if host free disk reaches the 5 GiB stop line (it is a *sampled*
  guard, not a quota). Space budgeting follows the owner's waiver of the old
  13 GiB blanket preflight: the run's host footprint is ~10 MiB (fixtures,
  evidence, the two-key keystore), the launch floor is 2 GiB and the
  watchdog's emergency stop is 5 GiB. The exported bytes are bounded by
  `--to <finalized number>` at the source and by a hard 4 MiB acceptance
  check: an oversized export fails the run and no fixtures are written.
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
- **Test-only keys.** The single authority is the public development
  ed25519 `//One` fixture key embedded in the pinned dev chain spec patch
  (pinned by `authority_keys_from_seed("One")`; its SS58 is
  5Caq1V1MnhfNNoGza9sqx1so37LNq2N5xMeR7xpVpv7Nqgnf). The Aura authoring key
  is the public development sr25519 `//One` fixture key. Both are
  development fixture keys, not production authorities, and are never read
  from wallets or the environment.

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
   (no `--sealing` flag, real Aura authoring, GRANDPA voter,
   `--network none`, `--pull=never`, no operator key) and submit the deposit
   transactions with the public development fixture key, as the #178/#180
   drivers did on their manual-seal chains.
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
the deposits and the finality. This no-transaction capture qualifies exactly
that machinery on the pinned image: the real Aura authoring, the running
GRANDPA voter, the stored FRNK justification and the offline verification
chain all work in the configuration this driver now pins, so a same-history
deposit run can use the same configuration and would carry verifiable
finality evidence at the deposit block.

## Current status

**Executed and passing (2026-12-04, this worktree).** The isolated node run
produced a real captured justification and the offline verifier passes on the
exact tested tip:

- `capture_grandpa.py` outcome `{"outcome": "pass", "finalized": 1,
  "justifications": 1}`: one FRNK justification (round 27, commit target
  block 1, one precommit by the ed25519 `//One` authority, set id 0) on a new
  network-isolated disposable chain with real Aura authoring and the real
  GRANDPA voter. The node's finalized head had reached #2; the capture cut
  the export at the last justification-bearing block (#1), recorded as
  `node_finalized_head`/`node_finalized_number` vs the exported
  `finalized_head`/`finalized_number`.
- The verifier, built and run offline with the family-warm target
  (`CARGO_TARGET_DIR=…/substrate-proof-verifier/target`,
  `CARGO_BUILD_JOBS=2`, `--offline --locked`, tree `.cargo/config.toml`
  `--cfg tokio_unstable`), passes 3/3: the genesis and authority set are
  re-derived from the pinned spec fixtures; every captured justification
  verifies (full SCALE decode with no trailing bytes, the authority's real
  ed25519 signature over the pinned GRANDPA precommit payload, threshold,
  ancestry, no FRNK authority-set logs, the exported chain linking block 1 to
  the spec-derived genesis); and tampered evidence is rejected.

Getting there found and fixed defects, each recorded before its fix. Five in
the driver (evidence preserved as
`fixtures/evidence-run1-failed-sealing-argument.json`,
`fixtures/evidence-failed-latest-head-freshness.json`,
`fixtures/evidence-failed-container-exited-before-export.json`,
`fixtures/evidence-failed-docker-cp-tmpfs.json`):

1. `ROOT` resolved to the parent `qualification/` directory, so `FIXTURES`
   pointed at `qualification/fixtures` and the driver aborted before any
   check.
2. `--sealing interval=<ms>` is rejected by the pinned binary (clap accepts
   `manual`, `instant`, or a bare millisecond count, even though `--help`
   prints `interval=<ms>`).
3. The freshness check compared the chain head to genesis, but sealing
   authors block 1 immediately; it now pins block 0 to the spec-derived
   genesis.
4. The supervisor shell exited with the node (`wait` returned), stopping the
   container and losing the tmpfs database before the export; it now
   `exec sleep infinity` after `wait`.
5. `docker cp` cannot read files on a running container's tmpfs, so the
   export is size-checked with `stat` and streamed over
   `docker exec cat` in binary mode.

Plus the root-cause fix for the blocked trials (the six attempted
`--sealing` runs, including the 4-block and 513-block exports, preserved as
`fixtures/evidence-blocked-no-justification-4-blocks.json`,
`fixtures/evidence-blocked-no-justification-513-blocks.json`,
`fixtures/evidence-probe-chain-get-block-no-justifications.json` and
`fixtures/evidence-probe-real-voter-justifications.json`): the GRANDPA voter
is gated on `sealing.is_none()` in the pinned node's service, so every
`--sealing` run had manual-seal finality and no voter. The driver now runs
with no `--sealing` flag and inserts the two `//One` authority keys itself.

Three in the staged verifier, found by the first build: the `codec` import
name (`parity_scale_codec`), `twox_128` needs byte literals, and the
chain-link loop compared block 1's parent against block 1's own hash instead
of the genesis.

Also verified on the executed runs (recorded in `fixtures/evidence.json`):
the fail-closed tmpfs cap probe trips (dd ENOSPC one MiB past the 512 MiB
quota); the container is `--network none` with no ports and the pinned image
id; the node attempts drand HTTPS fetches and every attempt fails closed
under the network isolation; `grandpa_proveFinality`, `grandpa_roundState`
and `grandpa_subscribeJustifications` answer `-32601 Method not found`; and
`GrandpaApi_grandpa_authorities` / `GrandpaApi_current_set_id` answer over
`state_call` (the `//One` authority set, set id 0, at genesis and at the
finalized head). Disk stayed bounded (build added ~10 MiB to the warm target;
free disk 11.6 GiB before and after; no caches or shared artifacts were
cleaned here).

This remains a single-authority development chain — real GRANDPA
cryptography, not a decentralized quorum — and not Bittensor mainnet or
testnet finality. Manual-seal evidence from #180 is unchanged and separate:
this capture does not re-label it, and #180's headers remain non-finality
evidence.

