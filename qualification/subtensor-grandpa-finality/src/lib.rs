//! Offline, independent GRANDPA finality verification for one disposable
//! spec-498 authority dev chain captured by `capture_grandpa.py`.
//!
//! This is a **narrow, hand-written verifier** for exactly this fixture shape:
//! one genesis authority set at set id 0, GRANDPA `FRNK` justifications and
//! Substrate headers with twox-128 addressed storage. It is not an upstream or
//! general GRANDPA light client and is not called one.
//!
//! Trust anchors are derived from the pinned fixtures only:
//! - the pinned raw genesis top (`fixtures/genesis-top.json` plus the pinned
//!   release Wasm as `:code`, SHA-256 checked here),
//! - the GRANDPA authority set read from the genesis `Grandpa.Authorities`
//!   storage item, and
//! - set id 0: the genesis authority set. `frame::grandpa::current_set_id`
//!   returns the `CurrentSetId` storage value whose genesis default is 0
//!   (`substrate/frame/grandpa/src/lib.rs`, pinned SDK revision
//!   `cacb4310f20c7cac83eb3ccd8ed5a5ad4212608a`); the raw genesis has no
//!   `Grandpa.CurrentSetId` key.
//!
//! Every claim of the node (headers via RPC, `chain_getFinalizedHead`, runtime
//! API answers) is only cross-checked against bytes that verify here. The only
//! accepted finality anchor is the genesis block hash derived here from the
//! pinned spec; no previously captured or node-supplied root is accepted (no
//! old-root finality), and the manual-seal #180 evidence stays out of scope.
//!
//! SCALE encoding follows the pinned crates (`parity-scale-codec` 3.7.5 as
//! resolved by the lock): plain `u64`/`u32` fields are fixed little-endian
//! (`impl_endians!` in `src/codec.rs`), `Compact` is used only where the
//! upstream types use it (`Vec` lengths and the header's `#[codec(compact)]
//! number` in `substrate/primitives/runtime/src/generic/header.rs`). The
//! justification layout is `sp_consensus_grandpa::GrandpaJustification` (plain
//! `round: u64`, `Commit` with plain `target_number`, `Vec` counts compact)
//! and the signed payload is `sp-consensus-grandpa`'s
//! `localized_payload_with_buffer`: `(Message::Precommit(precommit), round,
//! set_id)` with `Message::Precommit` variant index 1 per `finality-grandpa`
//! 0.16.3. Verification of real authority signatures is the empirical
//! confirmation of that encoding.
//!
//! Commit validation narrows the pinned
//! `substrate/client/consensus/grandpa/src/justification.rs`
//! (`verify_with_voter_set`): each precommit must sign the commit target
//! itself (equal hash and number, the safe restrictive scope for a
//! one-authority fixture — upstream only requires the commit target to be an
//! ancestor-or-equal of each precommit target), signatures on every precommit,
//! the weighted threshold strictly above two thirds, no equivocating
//! authorities, no unused votes-ancestry headers and no `FRNK` authority-set
//! digest logs anywhere in the exported chain. It fails closed on unknown
//! digest variants, non-`FRNK` engines, non-canonical compacts, trailing
//! bytes, unknown authorities and targets that do not descend from the
//! spec-derived genesis.
use parity_scale_codec::{Compact, Decode, Encode};
use sp_core::{
    crypto::Pair as _,
    ed25519::{Pair, Public, Signature},
    hashing::{blake2_256, sha2_256, twox_128},
    Blake2Hasher,
};
use sp_trie::{LayoutV0, LayoutV1, TrieConfiguration};
use std::collections::{HashMap, HashSet};
#[cfg(not(target_arch = "wasm32"))]
use std::path::PathBuf;

const RELEASE_SHA256: &str = "7521dae347c93a9d380c9216afc260ff7a272afd10331f734305c9eb95f04f1e";
const GENESIS: &str = "3b583a9dd0bc8348551c8595b88b0b9da166f2c6a78383cd2a268abd61133650";
// The dev chain's single GRANDPA authority: ed25519 development fixture key
// //One (16f97016…), pinned by `authority_keys_from_seed("One")` in the
// pinned node's localnet chain spec.
const AUTHORITY_GRANDPA_ED25519: &str =
    "16f97016bbea8f7b45ae6757b49efc1080accc175d8f018f9ba719b60b0815e4";
const GENESIS_SET_ID: u64 = 0;
const FRNK: [u8; 4] = *b"FRNK";

fn unhex(s: &str) -> Vec<u8> {
    hex::decode(s.trim_start_matches("0x")).unwrap()
}

#[cfg(not(target_arch = "wasm32"))]
fn fixture_path(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("fixtures")
        .join(name)
}

#[cfg(not(target_arch = "wasm32"))]
fn fixture_bytes(name: &str) -> Vec<u8> {
    std::fs::read(fixture_path(name)).unwrap()
}

fn fixture_str(name: &str) -> String {
    String::from_utf8(fixture_bytes(name)).unwrap()
}

/// Returns the pinned spec-498 runtime bytes after the caller has selected the
/// fixed qualification profile. This is deliberately not caller-controlled:
/// browser adapters use it only to expand the compact `@spec-498` proof node.
#[cfg(target_arch = "wasm32")]
pub fn spec_498_runtime_node() -> Vec<u8> {
    fixture_bytes("subtensor.wasm")
}

/// The browser verifier carries the two immutable spec-498 anchors in its
/// module, so verification never performs a filesystem read or accepts a
/// caller-provided genesis/runtime substitute. Native qualification continues
/// to load the same checked fixtures from disk.
#[cfg(target_arch = "wasm32")]
fn fixture_bytes(name: &str) -> Vec<u8> {
    match name {
        "subtensor.wasm" => include_bytes!("../fixtures/subtensor.wasm").to_vec(),
        "genesis-top.json" => include_bytes!("../fixtures/genesis-top.json").to_vec(),
        _ => panic!("unknown immutable finality fixture"),
    }
}

/// Decode one `Compact<u64>` and require the canonical re-encoding.
fn read_compact(data: &[u8], offset: &mut usize) -> Option<u64> {
    let mut input: &[u8] = &data[*offset..];
    let compact = Compact::<u64>::decode(&mut input).ok()?;
    let consumed = data.len() - *offset - input.len();
    let raw = data[*offset..*offset + consumed].to_vec();
    let value = compact.0;
    if Compact(value).encode() != raw {
        return None;
    }
    *offset += consumed;
    Some(value)
}

/// Decode one plain fixed-width little-endian integer (`impl_endians!`).
fn read_integer<T, F>(data: &[u8], offset: &mut usize, width: usize, cast: F) -> Option<T>
where
    F: Fn(u64) -> T,
{
    let raw = data.get(*offset..*offset + width)?;
    let mut buf = [0u8; 8];
    buf[..width].copy_from_slice(raw);
    *offset += width;
    Some(cast(u64::from_le_bytes(buf)))
}

fn read_u64(data: &[u8], offset: &mut usize) -> Option<u64> {
    read_integer(data, offset, 8, |v| v)
}

fn read_u32(data: &[u8], offset: &mut usize) -> Option<u32> {
    read_integer(data, offset, 4, |v| v as u32)
}

fn read_hash(data: &[u8], offset: &mut usize) -> Option<[u8; 32]> {
    let raw = data.get(*offset..*offset + 32)?;
    *offset += 32;
    Some(raw.try_into().ok()?)
}

fn compact_bytes(value: u64) -> Vec<u8> {
    Compact(value).encode()
}

struct Header {
    parent: [u8; 32],
    number: u64,
    state_root: [u8; 32],
    extrinsics_root: [u8; 32],
    scale: Vec<u8>,
}

impl Header {
    fn hash(&self) -> [u8; 32] {
        blake2_256(&self.scale)
    }
}

/// Digest item variant indices per the pinned SDK's `DigestItemType`
/// (`substrate/primitives/runtime/src/generic/digest.rs`): Other = 0,
/// Consensus = 4, Seal = 5, PreRuntime = 6, RuntimeEnvironmentUpdated = 8.
/// Each of Consensus/Seal/PreRuntime carries a 4-byte engine id plus a
/// compact-length payload; Other carries a compact-length payload.
fn parse_header(data: &[u8], offset: &mut usize) -> Option<Header> {
    let parent = read_hash(data, offset)?;
    let number = read_compact(data, offset)?;
    let state_root = read_hash(data, offset)?;
    let extrinsics_root = read_hash(data, offset)?;
    let log_count = read_compact(data, offset)? as usize;
    if log_count > data.len().saturating_sub(*offset) {
        return None;
    }
    let mut scale = Vec::new();
    scale.extend_from_slice(&parent);
    scale.extend_from_slice(&compact_bytes(number));
    scale.extend_from_slice(&state_root);
    scale.extend_from_slice(&extrinsics_root);
    scale.extend_from_slice(&compact_bytes(log_count as u64));
    for _ in 0..log_count {
        let variant = *data.get(*offset)?;
        *offset += 1;
        scale.push(variant);
        match variant {
            4 | 5 | 6 => {
                let engine: [u8; 4] = data.get(*offset..*offset + 4)?.try_into().ok()?;
                *offset += 4;
                scale.extend_from_slice(&engine);
                let length = read_compact(data, offset)? as usize;
                scale.extend_from_slice(&compact_bytes(length as u64));
                let payload = data.get(*offset..offset.checked_add(length)?)?;
                *offset = offset.checked_add(length)?;
                scale.extend_from_slice(payload);
            }
            0 => {
                let length = read_compact(data, offset)? as usize;
                scale.extend_from_slice(&compact_bytes(length as u64));
                let payload = data.get(*offset..offset.checked_add(length)?)?;
                *offset = offset.checked_add(length)?;
                scale.extend_from_slice(payload);
            }
            8 => {}
            _ => return None,
        }
    }
    Some(Header {
        parent,
        number,
        state_root,
        extrinsics_root,
        scale,
    })
}

struct SignedBlock {
    header: Header,
    // Each item is the complete SCALE encoding, including its compact length.
    extrinsics: Vec<Vec<u8>>,
    justifications: Vec<([u8; 4], Vec<u8>)>,
}

fn parse_signed_block(data: &[u8], offset: &mut usize) -> Option<SignedBlock> {
    let header = parse_header(data, offset)?;
    let extrinsic_count = read_compact(data, offset)? as usize;
    if extrinsic_count > data.len().saturating_sub(*offset) {
        return None;
    }
    let mut extrinsics = Vec::new();
    for _ in 0..extrinsic_count {
        let start = *offset;
        let length = u32::try_from(read_compact(data, offset)?).ok()? as usize;
        data.get(*offset..offset.checked_add(length)?)?;
        *offset = offset.checked_add(length)?;
        extrinsics.push(data[start..*offset].to_vec());
    }
    let option = *data.get(*offset)?;
    *offset += 1;
    let mut justifications = Vec::new();
    if option == 1 {
        let count = read_compact(data, offset)? as usize;
        if count > data.len().saturating_sub(*offset) {
            return None;
        }
        for _ in 0..count {
            let engine: [u8; 4] = data.get(*offset..*offset + 4)?.try_into().ok()?;
            *offset += 4;
            let length = read_compact(data, offset)? as usize;
            let blob = data.get(*offset..offset.checked_add(length)?)?.to_vec();
            *offset = offset.checked_add(length)?;
            justifications.push((engine, blob));
        }
    } else if option != 0 {
        return None;
    }
    Some(SignedBlock {
        header,
        extrinsics,
        justifications,
    })
}

struct Precommit {
    target_hash: [u8; 32],
    target_number: u32,
    signature: [u8; 64],
    authority: [u8; 32],
}

struct Justification {
    round: u64,
    target_hash: [u8; 32],
    target_number: u32,
    precommits: Vec<Precommit>,
    votes_ancestries: Vec<Header>,
}

/// `sp_consensus_grandpa::GrandpaJustification`: plain `round: u64`, then
/// `Commit` (target hash, plain `u32` number, `Vec` of signed precommits) and
/// `Vec` votes-ancestries headers. The whole blob must decode.
fn parse_justification(data: &[u8]) -> Option<Justification> {
    let mut offset = 0;
    let round = read_u64(data, &mut offset)?;
    let target_hash = read_hash(data, &mut offset)?;
    let target_number = read_u32(data, &mut offset)?;
    let count = read_compact(data, &mut offset)? as usize;
    if count > data.len().saturating_sub(offset) {
        return None;
    }
    let mut precommits = Vec::new();
    for _ in 0..count {
        let pre_target = read_hash(data, &mut offset)?;
        let pre_number = read_u32(data, &mut offset)?;
        let signature: [u8; 64] = data.get(offset..offset + 64)?.try_into().ok()?;
        offset += 64;
        let authority = read_hash(data, &mut offset)?;
        precommits.push(Precommit {
            target_hash: pre_target,
            target_number: pre_number,
            signature,
            authority,
        });
    }
    let ancestry_count = read_compact(data, &mut offset)? as usize;
    if ancestry_count > data.len().saturating_sub(offset) {
        return None;
    }
    let mut votes_ancestries = Vec::new();
    for _ in 0..ancestry_count {
        votes_ancestries.push(parse_header(data, &mut offset)?);
    }
    if offset != data.len() {
        return None;
    }
    Some(Justification {
        round,
        target_hash,
        target_number,
        precommits,
        votes_ancestries,
    })
}

/// The pinned `sp-consensus-grandpa` localized precommit payload:
/// `(Message::Precommit(Precommit), round, set_id)` SCALE-encoded, with the
/// message's variant index 1 and plain `u32`/`u64` fields.
fn precommit_payload(precommit: &Precommit, round: u64, set_id: u64) -> Vec<u8> {
    let mut out = vec![1u8];
    out.extend_from_slice(&precommit.target_hash);
    out.extend_from_slice(&precommit.target_number.encode());
    out.extend_from_slice(&round.encode());
    out.extend_from_slice(&set_id.encode());
    out
}

struct Anchors {
    authorities: Vec<([u8; 32], u64)>,
    genesis_hash: [u8; 32],
}

/// Derive the genesis block hash and the GRANDPA authority set from the pinned
/// spec fixtures alone: the trie root of the raw genesis top (state version 1,
/// `LayoutV1`/`Blake2Hasher`) plus the empty-trie extrinsics root, like
/// `construct_genesis_block` in the pinned SDK's chain-spec crate.
fn anchors() -> Anchors {
    let code = fixture_bytes("subtensor.wasm");
    assert_eq!(hex::encode(sha2_256(&code)), RELEASE_SHA256);
    let top_json: serde_json::Value =
        serde_json::from_str(&fixture_str("genesis-top.json")).unwrap();
    let mut top: Vec<(Vec<u8>, Vec<u8>)> = top_json
        .as_object()
        .unwrap()
        .iter()
        .map(|(k, v)| (unhex(k), unhex(v.as_str().unwrap())))
        .collect();
    top.push((b":code".to_vec(), code));
    let state_root = <LayoutV1<Blake2Hasher> as TrieConfiguration>::trie_root(top.clone());
    let extrinsics_root =
        <LayoutV1<Blake2Hasher> as TrieConfiguration>::trie_root(Vec::<(Vec<u8>, Vec<u8>)>::new());
    let mut genesis_scale = Vec::new();
    genesis_scale.extend_from_slice(&[0u8; 32]);
    genesis_scale.extend_from_slice(&compact_bytes(0));
    genesis_scale.extend_from_slice(state_root.as_bytes());
    genesis_scale.extend_from_slice(extrinsics_root.as_bytes());
    genesis_scale.extend_from_slice(&compact_bytes(0));
    let genesis_hash = blake2_256(&genesis_scale);
    assert_eq!(hex::encode(genesis_hash), GENESIS);
    let key = [twox_128(b"Grandpa"), twox_128(b"Authorities")].concat();
    let value = top
        .iter()
        .find(|(k, _)| *k == key)
        .map(|(_, v)| v.clone())
        .expect("grandpa authorities missing from genesis");
    let mut offset = 0;
    let count = read_compact(&value, &mut offset).unwrap() as usize;
    let mut authorities = Vec::new();
    for _ in 0..count {
        let id = read_hash(&value, &mut offset).unwrap();
        let weight = read_u64(&value, &mut offset).unwrap();
        authorities.push((id, weight));
    }
    assert_eq!(offset, value.len());
    assert_eq!(authorities.len(), 1);
    assert_eq!(hex::encode(authorities[0].0), AUTHORITY_GRANDPA_ED25519);
    assert_eq!(authorities[0].1, 1);
    Anchors {
        authorities,
        genesis_hash,
    }
}

struct Chain {
    by_hash: HashMap<[u8; 32], Header>,
}

fn parse_export(export: &[u8]) -> Result<(Vec<SignedBlock>, Chain), String> {
    let mut offset = 0;
    // `export_blocks` writes a plain u64 block count, not a Vec prefix.
    let count = read_u64(export, &mut offset).ok_or("missing block count")?;
    if count == 0 || count > export.len() as u64 {
        return Err("invalid block count".into());
    }
    let mut blocks = Vec::new();
    let mut by_hash = HashMap::new();
    for _ in 0..count {
        let block = parse_signed_block(export, &mut offset).ok_or("invalid signed block")?;
        if by_hash
            .insert(block.header.hash(), clone_header(&block.header))
            .is_some()
        {
            return Err("duplicate block".into());
        }
        blocks.push(block);
    }
    if offset != export.len() {
        return Err("trailing export bytes".into());
    }
    Ok((blocks, Chain { by_hash }))
}

#[cfg(test)]
fn export_chain() -> (Vec<SignedBlock>, Chain) {
    parse_export(&fixture_bytes("export.bin")).unwrap()
}

fn clone_header(header: &Header) -> Header {
    Header {
        parent: header.parent,
        number: header.number,
        state_root: header.state_root,
        extrinsics_root: header.extrinsics_root,
        scale: header.scale.clone(),
    }
}

/// Walk from `hash` up through parents until `stop`; true iff `stop` is an
/// ancestor of (or equal to) `hash`.
fn reaches(chain: &Chain, hash: &[u8; 32], stop: &[u8; 32]) -> bool {
    let mut current = *hash;
    for _ in 0..chain.by_hash.len() + 1 {
        if current == *stop {
            return true;
        }
        match chain.by_hash.get(&current) {
            Some(header) => current = header.parent,
            None => return false,
        }
    }
    false
}

/// True iff the header's digest contains any `FRNK` log item (authority-set
/// signal). Unknown variants were already rejected while parsing the header.
fn header_has_frnk_log(header: &Header) -> bool {
    let data = header.scale.as_slice();
    let mut offset = 32 + compact_bytes(header.number).len() + 64;
    let log_count = read_compact(data, &mut offset).unwrap_or(0) as usize;
    for _ in 0..log_count {
        let variant = data.get(offset).copied().unwrap_or(255);
        offset += 1;
        match variant {
            4 | 5 | 6 => {
                let engine: Option<[u8; 4]> =
                    data.get(offset..offset + 4).and_then(|s| s.try_into().ok());
                offset += 4;
                let length = read_compact(data, &mut offset).unwrap_or(0) as usize;
                offset += length;
                if engine == Some(FRNK) {
                    return true;
                }
            }
            0 => {
                let length = read_compact(data, &mut offset).unwrap_or(0) as usize;
                offset += length;
            }
            8 => {}
            _ => return false,
        }
    }
    false
}

fn verify_justification(
    anchors: &Anchors,
    chain: &Chain,
    engine: [u8; 4],
    data: &[u8],
    set_id: u64,
) -> Result<(), String> {
    if engine != FRNK {
        return Err("unsupported justification engine".into());
    }
    let justification = parse_justification(data).ok_or("justification did not decode")?;
    let target = chain
        .by_hash
        .get(&justification.target_hash)
        .ok_or("commit target not in exported chain")?;
    if target.number != justification.target_number as u64 {
        return Err("commit target number mismatch".into());
    }
    if !reaches(chain, &justification.target_hash, &anchors.genesis_hash) {
        return Err("commit target does not descend from the spec-derived genesis".into());
    }
    let mut weight = 0u64;
    let mut seen = HashSet::new();
    for precommit in &justification.precommits {
        // Fail closed on equivocations: a narrow verifier does not adjudicate
        // duplicate votes, it rejects them.
        if !seen.insert(precommit.authority) {
            return Err("equivocating precommit authority".into());
        }
        let anchor = anchors
            .authorities
            .iter()
            .find(|(id, _)| *id == precommit.authority)
            .ok_or("precommit authority not in the spec-derived set")?;
        // A precommit must support the commit target: upstream requires the
        // commit target to be an ancestor-or-equal of each precommit target;
        // this narrow one-authority scope requires equality.
        if precommit.target_hash != justification.target_hash
            || precommit.target_number != justification.target_number
        {
            return Err("precommit does not target the commit target".into());
        }
        let public = Public::from_raw(precommit.authority);
        let signature = Signature::from_raw(precommit.signature);
        let payload = precommit_payload(precommit, justification.round, set_id);
        if !Pair::verify(&signature, &payload, &public) {
            return Err("precommit signature verification failed".into());
        }
        weight += anchor.1;
    }
    let total: u64 = anchors.authorities.iter().map(|(_, w)| w).sum();
    if justification.precommits.is_empty() {
        return Err("empty commit".into());
    }
    // Strictly more than two thirds of the total weight (equivalent to
    // finality-grandpa's `VoterSet::threshold` for whole-number weights).
    if weight * 3 <= total * 2 {
        return Err("commit weight does not exceed two thirds".into());
    }
    // Fail closed on GRANDPA authority-set signals: this verifier only knows
    // the genesis set (set id 0), so any FRNK digest log anywhere in the
    // exported chain (scheduled change, pause or resume) is unsupported.
    for header in chain.by_hash.values() {
        if header_has_frnk_log(header) {
            return Err("FRNK authority-set digest log in the exported chain".into());
        }
    }
    // Every embedded votes-ancestry header must be a real, re-hashed export
    // header, and the justification's ancestry route must visit exactly the
    // embedded headers (no unused headers), like the pinned
    // `verify_with_voter_set`.
    for header in &justification.votes_ancestries {
        let exported = chain
            .by_hash
            .get(&header.hash())
            .ok_or("votes-ancestry header not in exported chain")?;
        if exported.scale != header.scale {
            return Err("votes-ancestry header differs from the export".into());
        }
    }
    let ancestry_hashes: HashSet<[u8; 32]> = justification
        .votes_ancestries
        .iter()
        .map(|h| h.hash())
        .collect();
    let mut visited: HashSet<[u8; 32]> = HashSet::new();
    let ancestry: HashMap<[u8; 32], &Header> = justification
        .votes_ancestries
        .iter()
        .map(|h| (h.hash(), h))
        .collect();
    for precommit in &justification.precommits {
        // Under the equality scope the base is the commit target itself; the
        // walk from the precommit target down to the base must still use
        // exactly the embedded headers.
        let mut current = precommit.target_hash;
        while current != justification.target_hash {
            match ancestry.get(&current) {
                Some(header) => {
                    visited.insert(current);
                    current = header.parent;
                }
                None => return Err("precommit ancestry route broken".into()),
            }
        }
    }
    if visited != ancestry_hashes {
        return Err("unused votes-ancestry headers".into());
    }
    Ok(())
}

/// Verify an export ending at the claimed finalized hash against the pinned
/// spec-derived genesis and its genesis GRANDPA authority set. This accepts
/// only a contiguous chain beginning at block 1 and a valid FRNK justification
/// attached to the claimed final block. Authority-set changes are unsupported.
pub struct VerifiedHeader {
    pub block_number: u64,
    pub block_hash: [u8; 32],
    pub state_root: [u8; 32],
    pub extrinsics_root: [u8; 32],
}

pub struct VerifiedFinality {
    pub block_number: u64,
    pub block_hash: [u8; 32],
    pub state_root: [u8; 32],
    pub extrinsics_root: [u8; 32],
    pub ancestor: Option<VerifiedHeader>,
}

pub fn verify_export(export: &[u8], finalized_hash: [u8; 32]) -> Result<VerifiedFinality, String> {
    verify_export_with_ancestor(export, finalized_hash, None)
}

/// Also authenticate one requested header from the contiguous finalized chain.
/// The pinned genesis itself is not in the export and cannot be selected.
pub fn verify_export_with_ancestor(
    export: &[u8],
    finalized_hash: [u8; 32],
    ancestor_hash: Option<[u8; 32]>,
) -> Result<VerifiedFinality, String> {
    let anchors = anchors();
    let (blocks, chain) = parse_export(export)?;
    let mut previous = anchors.genesis_hash;
    for (index, block) in blocks.iter().enumerate() {
        if block.header.number != index as u64 + 1 || block.header.parent != previous {
            return Err("export is not contiguous from the pinned genesis".into());
        }
        previous = block.header.hash();
    }
    if previous != finalized_hash {
        return Err("finalized hash does not match export tip".into());
    }
    let tip = blocks.last().ok_or("empty export")?;
    let mut found = false;
    for block in &blocks {
        for (engine, blob) in &block.justifications {
            let proof = parse_justification(blob).ok_or("justification did not decode")?;
            if proof.target_hash != block.header.hash()
                || proof.target_number as u64 != block.header.number
            {
                return Err("justification target differs from its block".into());
            }
            verify_justification(&anchors, &chain, *engine, blob, GENESIS_SET_ID)?;
            if proof.target_hash == finalized_hash {
                found = true;
            }
        }
    }
    if !found {
        return Err("finalized block has no verified justification".into());
    }
    let ancestor = match ancestor_hash {
        Some(hash) => {
            let header = chain
                .by_hash
                .get(&hash)
                .ok_or("ancestor hash not in export")?;
            Some(VerifiedHeader {
                block_number: header.number,
                block_hash: hash,
                state_root: header.state_root,
                extrinsics_root: header.extrinsics_root,
            })
        }
        None => None,
    };
    Ok(VerifiedFinality {
        block_number: tip.header.number,
        block_hash: finalized_hash,
        state_root: tip.header.state_root,
        extrinsics_root: tip.header.extrinsics_root,
        ancestor,
    })
}

/// Authenticate and return the complete block body in `block_hash`.
///
/// Each extrinsic includes its compact byte-length prefix, as in `chain_getBlock`
/// and the exported `OpaqueExtrinsic`. This authenticates bytes and positions,
/// not their meaning or their relationship to an Ethereum transaction.
/// The complete exported block body is needed to recompute the ordered trie.
/// The pinned runtime's system version 1 uses V0 for the extrinsics trie:
/// see `RuntimeVersion::extrinsics_root_state_version`, `frame_system::
/// extrinsics_root` and `sp_io` in SDK revision cacb431. A future incompatible
/// layout fails closed on the root comparison rather than being inferred.
pub fn verify_block_body(
    export: &[u8],
    finalized_hash: [u8; 32],
    block_hash: [u8; 32],
) -> Result<(VerifiedHeader, Vec<Vec<u8>>), String> {
    let verified = verify_export_with_ancestor(export, finalized_hash, Some(block_hash))?;
    let header = verified.ancestor.ok_or("missing verified block")?;
    let (blocks, _) = parse_export(export)?;
    let block = blocks
        .into_iter()
        .find(|block| block.header.hash() == block_hash)
        .ok_or("block hash not in export")?;
    let root = <LayoutV0<Blake2Hasher> as TrieConfiguration>::ordered_trie_root(
        block.extrinsics.iter().map(|xt| xt.as_slice()),
    );
    if root.as_bytes() != &header.extrinsics_root {
        return Err("extrinsics root mismatch".into());
    }
    Ok((header, block.extrinsics))
}

/// Authenticate one complete SCALE extrinsic at the specified index.
pub fn verify_extrinsic_inclusion(
    export: &[u8],
    finalized_hash: [u8; 32],
    block_hash: [u8; 32],
    index: usize,
    extrinsic: &[u8],
) -> Result<VerifiedHeader, String> {
    let (header, extrinsics) = verify_block_body(export, finalized_hash, block_hash)?;
    if extrinsics.get(index).map(Vec::as_slice) != Some(extrinsic) {
        return Err("extrinsic bytes or index mismatch".into());
    }
    Ok(header)
}

#[test]
fn reusable_export_verifier_checks_tip_and_input() {
    let export = fixture_bytes("export.bin");
    let evidence: serde_json::Value = serde_json::from_str(&fixture_str("evidence.json")).unwrap();
    let hash: [u8; 32] = unhex(evidence["finalized_head"].as_str().unwrap())
        .try_into()
        .unwrap();
    assert_eq!(
        verify_export(&export, hash).unwrap().block_number,
        evidence["finalized_number"].as_u64().unwrap()
    );
    let verified = verify_export(&export, hash).unwrap();
    let (blocks, _) = parse_export(&export).unwrap();
    assert_eq!(
        verified.state_root,
        blocks.last().unwrap().header.state_root
    );
    let first = &blocks.first().unwrap().header;
    let with_ancestor = verify_export_with_ancestor(&export, hash, Some(first.hash())).unwrap();
    let ancestor = with_ancestor.ancestor.unwrap();
    assert_eq!(ancestor.block_hash, first.hash());
    assert_eq!(ancestor.block_number, first.number);
    assert_eq!(ancestor.state_root, first.state_root);
    assert!(verify_export_with_ancestor(&export, hash, Some([0; 32])).is_err());
    let tip = blocks.last().unwrap();
    let mut suffix = vec![1];
    suffix.extend_from_slice(&compact_bytes(tip.justifications.len() as u64));
    for (engine, blob) in &tip.justifications {
        suffix.extend_from_slice(engine);
        suffix.extend_from_slice(&compact_bytes(blob.len() as u64));
        suffix.extend_from_slice(blob);
    }
    assert!(export.ends_with(&suffix));
    let mut no_tip_proof = export[..export.len() - suffix.len()].to_vec();
    no_tip_proof.push(0);
    assert!(verify_export(&no_tip_proof, hash).is_err());
    assert!(verify_export(&export, [0; 32]).is_err());
    assert!(verify_export(&export[..export.len() - 1], hash).is_err());
    let mut trailing = export.clone();
    trailing.push(0);
    assert!(verify_export(&trailing, hash).is_err());
}

#[test]
fn extrinsic_inclusion_authenticates_full_scale_bytes_and_body() {
    let export = fixture_bytes("export.bin");
    let evidence: serde_json::Value = serde_json::from_str(&fixture_str("evidence.json")).unwrap();
    let finalized: [u8; 32] = unhex(evidence["finalized_head"].as_str().unwrap())
        .try_into()
        .unwrap();
    let (blocks, _) = parse_export(&export).unwrap();
    for block in &blocks {
        let root = <LayoutV0<Blake2Hasher> as TrieConfiguration>::ordered_trie_root(
            block.extrinsics.iter().map(|xt| xt.as_slice()),
        );
        assert_eq!(root.as_bytes(), &block.header.extrinsics_root);
    }
    let block = blocks
        .iter()
        .find(|b| b.extrinsics.len() >= 2)
        .expect("fixture has a block with at least two extrinsics");
    let xt = &block.extrinsics[0];
    let hash = block.header.hash();
    let (verified_header, verified_body) = verify_block_body(&export, finalized, hash).unwrap();
    assert_eq!(verified_header.block_hash, hash);
    assert_eq!(verified_body, block.extrinsics);
    assert!(verify_block_body(&export, finalized, [0; 32]).is_err());
    assert_eq!(
        verify_extrinsic_inclusion(&export, finalized, hash, 0, xt)
            .unwrap()
            .extrinsics_root,
        block.header.extrinsics_root
    );
    assert!(
        verify_extrinsic_inclusion(&export, finalized, hash, block.extrinsics.len(), xt).is_err()
    );
    let mut changed = xt.clone();
    *changed.last_mut().unwrap() ^= 1;
    assert!(verify_extrinsic_inclusion(&export, finalized, hash, 0, &changed).is_err());
    assert!(verify_extrinsic_inclusion(&export, finalized, [0; 32], 0, xt).is_err());
    // Mutating the body without touching the signed header must fail the root check.
    let mut corrupt = export.clone();
    let start = corrupt
        .windows(block.header.scale.len())
        .position(|w| w == block.header.scale)
        .unwrap();
    let body_start =
        start + block.header.scale.len() + compact_bytes(block.extrinsics.len() as u64).len();
    assert_eq!(&corrupt[body_start..body_start + xt.len()], xt);
    let other = &block.extrinsics[1];
    let other_start = body_start + xt.len();
    assert_eq!(&corrupt[other_start..other_start + other.len()], other);
    corrupt[other_start + other.len() - 1] ^= 1;
    assert_eq!(
        verify_block_body(&corrupt, finalized, hash)
            .err()
            .as_deref(),
        Some("extrinsics root mismatch")
    );
    assert_eq!(
        verify_extrinsic_inclusion(&corrupt, finalized, hash, 0, xt)
            .err()
            .as_deref(),
        Some("extrinsics root mismatch")
    );
    // Omitting the SCALE length prefix cannot authenticate the item.
    let mut prefix = 0;
    read_compact(xt, &mut prefix).unwrap();
    assert!(verify_extrinsic_inclusion(&export, finalized, hash, 0, &xt[prefix..]).is_err());
}

#[test]
fn spec_derives_genesis_and_authority_set() {
    let anchors = anchors();
    assert_eq!(hex::encode(anchors.genesis_hash), GENESIS);
    assert_eq!(anchors.authorities.len(), 1);
    assert_eq!(anchors.authorities[0].1, 1);
}

#[test]
fn captured_justifications_verify_against_spec_genesis() {
    let anchors = anchors();
    let (blocks, chain) = export_chain();
    // The exported chain links back to the independently derived genesis.
    let first = &blocks[0].header;
    assert_eq!(first.number, 1);
    assert_eq!(first.parent, anchors.genesis_hash);
    // The exported chain links block N's parent to block N-1's recomputed
    // hash, with block 1 linking to the independently derived genesis.
    let mut previous = anchors.genesis_hash;
    for (index, block) in blocks.iter().enumerate() {
        assert_eq!(block.header.number, index as u64 + 1);
        assert_eq!(block.header.parent, previous);
        previous = block.header.hash();
    }
    let evidence: serde_json::Value = serde_json::from_str(&fixture_str("evidence.json")).unwrap();
    let finalized = unhex(evidence["finalized_head"].as_str().unwrap());
    let finalized_number = evidence["finalized_number"].as_u64().unwrap();
    assert_eq!(blocks.len(), finalized_number as usize);
    assert_eq!(blocks.last().unwrap().header.hash(), finalized.as_slice());
    let justifications = evidence["justifications"].as_array().unwrap();
    assert!(!justifications.is_empty(), "no captured justification");
    for entry in justifications.iter() {
        let blob = unhex(entry["hex"].as_str().unwrap());
        let block_number = entry["block_number"].as_u64().unwrap();
        let block_hash = unhex(entry["block_hash"].as_str().unwrap());
        let justification = parse_justification(&blob).expect("justification decodes");
        assert_eq!(justification.target_hash.as_slice(), block_hash.as_slice());
        assert_eq!(justification.target_number as u64, block_number);
        assert!(verify_justification(&anchors, &chain, FRNK, &blob, GENESIS_SET_ID).is_ok());
        // Each justification must also be attached to its block in the export.
        assert!(blocks[block_number as usize - 1]
            .justifications
            .iter()
            .any(|(engine, data)| *engine == FRNK && data.as_slice() == blob.as_slice()));
        // RPC-observed headers must match the exported headers byte for byte.
        let rpc = evidence["rpc_headers"][block_number.to_string()]["header"]
            .as_object()
            .unwrap();
        let exported = &blocks[block_number as usize - 1].header;
        assert_eq!(
            rpc["parentHash"].as_str().unwrap().trim_start_matches("0x"),
            hex::encode(exported.parent)
        );
        assert_eq!(
            rpc["stateRoot"].as_str().unwrap().trim_start_matches("0x"),
            hex::encode(exported.state_root)
        );
        assert_eq!(
            rpc["extrinsicsRoot"]
                .as_str()
                .unwrap()
                .trim_start_matches("0x"),
            hex::encode(exported.extrinsics_root)
        );
    }
    let last = justifications.last().unwrap();
    assert_eq!(unhex(last["block_hash"].as_str().unwrap()), finalized);
    // The node-reported authority set and set id are cross-checks, not anchors.
    let runtime = &evidence["runtime_api_probes"]["GrandpaApi_grandpa_authorities@finalized"];
    assert_eq!(
        runtime["decoded"][0]["id"].as_str().unwrap(),
        AUTHORITY_GRANDPA_ED25519
    );
    assert_eq!(runtime["decoded"][0]["weight"].as_u64().unwrap(), 1);
    let set_id = &evidence["runtime_api_probes"]["GrandpaApi_current_set_id@finalized"];
    assert_eq!(set_id["decoded"].as_u64().unwrap(), GENESIS_SET_ID);
}

#[test]
fn tampered_or_misanchored_evidence_is_rejected() {
    let anchors = anchors();
    let (_, chain) = export_chain();
    let evidence: serde_json::Value = serde_json::from_str(&fixture_str("evidence.json")).unwrap();
    let entry = evidence["justifications"]
        .as_array()
        .unwrap()
        .first()
        .unwrap();
    let blob = unhex(entry["hex"].as_str().unwrap());

    assert!(verify_justification(&anchors, &chain, FRNK, &blob, GENESIS_SET_ID).is_ok());

    // Wrong set id must fail signature verification.
    assert!(verify_justification(&anchors, &chain, FRNK, &blob, GENESIS_SET_ID + 1).is_err());

    // Offset of the first precommit's signature: 8-byte round, target hash,
    // 4-byte target number, compact count, then the precommit's target hash
    // and 4-byte target number.
    let justification = parse_justification(&blob).unwrap();
    let sig_offset =
        8 + 32 + 4 + compact_bytes(justification.precommits.len() as u64).len() + 32 + 4;

    // A corrupted precommit signature must fail.
    let mut corrupted = blob.clone();
    corrupted[sig_offset] ^= 1;
    assert!(verify_justification(&anchors, &chain, FRNK, &corrupted, GENESIS_SET_ID).is_err());

    // An unknown authority must fail even with a well-formed signature.
    let mut foreign = blob.clone();
    foreign[sig_offset + 64] ^= 1;
    assert!(verify_justification(&anchors, &chain, FRNK, &foreign, GENESIS_SET_ID).is_err());

    // A duplicated (equivocating) authority must fail closed.
    let mut duplicated = blob[..sig_offset].to_vec();
    let count = justification.precommits.len() as u64 + 1;
    duplicated.truncate(8 + 32 + 4);
    duplicated.extend_from_slice(&compact_bytes(count));
    for _ in 0..count {
        duplicated.extend_from_slice(&justification.precommits[0].target_hash);
        duplicated.extend_from_slice(&justification.precommits[0].target_number.encode());
        duplicated.extend_from_slice(&justification.precommits[0].signature);
        duplicated.extend_from_slice(&justification.precommits[0].authority);
    }
    let ancestry_prefix = blob.len()
        - justification
            .votes_ancestries
            .iter()
            .map(|h| h.scale.len())
            .sum::<usize>()
        - compact_bytes(justification.votes_ancestries.len() as u64).len();
    duplicated.extend_from_slice(&blob[ancestry_prefix..]);
    assert!(verify_justification(&anchors, &chain, FRNK, &duplicated, GENESIS_SET_ID).is_err());

    // Emptying the precommits must fail the threshold check.
    let mut emptied = blob[..8 + 32 + 4].to_vec();
    emptied.extend_from_slice(&compact_bytes(0u64));
    emptied.extend_from_slice(&blob[ancestry_prefix..]);
    assert!(verify_justification(&anchors, &chain, FRNK, &emptied, GENESIS_SET_ID).is_err());

    // Trailing bytes must be rejected (decode must consume the whole blob).
    let mut trailing = blob.clone();
    trailing.push(0);
    assert!(verify_justification(&anchors, &chain, FRNK, &trailing, GENESIS_SET_ID).is_err());

    // An unknown justification engine must be rejected before any decoding.
    assert!(verify_justification(&anchors, &chain, *b"BEEF", &blob, GENESIS_SET_ID).is_err());

    // A justification whose target is not in the exported chain must fail.
    let mut ghost = blob[..8].to_vec();
    ghost.extend_from_slice(&[0xaa; 32]);
    ghost.extend_from_slice(&justification.target_number.encode());
    ghost.extend_from_slice(&blob[8 + 32 + 4..]);
    assert!(verify_justification(&anchors, &chain, FRNK, &ghost, GENESIS_SET_ID).is_err());

    // A precommit that targets a different block than the commit target must
    // fail (it neither matches the target nor re-verifies its signature).
    let mut diverged = blob[..sig_offset].to_vec();
    diverged.extend_from_slice(&[0xbb; 32]);
    diverged.extend_from_slice(&justification.target_number.encode());
    diverged.extend_from_slice(&blob[sig_offset + 36..]);
    assert!(verify_justification(&anchors, &chain, FRNK, &diverged, GENESIS_SET_ID).is_err());
}
