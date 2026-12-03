//! Offline, independent GRANDPA finality verification for one disposable
//! spec-498 authority dev chain captured by `capture_grandpa.py`.
//!
//! The trust anchors are derived from the pinned fixtures only:
//! - the pinned raw genesis top (`fixtures/genesis-top.json` plus the pinned
//!   release Wasm as `:code`, SHA-256 checked here),
//! - the GRANDPA authority set read from the genesis `Grandpa.Authorities`
//!   storage item (twox-128 addressed like every other storage item), and
//! - set id 0: the genesis authority set. `frame::grandpa::current_set_id`
//!   returns the `CurrentSetId` storage value, whose genesis default is 0
//!   (`substrate/frame/grandpa/src/lib.rs` at the pinned SDK revision
//!   `cacb4310f20c7cac83eb3ccd8ed5a5ad4212608a`, `current_set_id` and
//!   `CurrentSetId`); the spec's `Grandpa.CurrentSetId` genesis key is absent.
//!
//! Every claim of the node (headers via RPC, `chain_getFinalizedHead`, runtime
//! API answers) is only cross-checked against bytes that verify here.
//!
//! The GRANDPA message encoding follows the pinned SDK's
//! `sp-consensus-grandpa`: `localized_payload_with_buffer` encodes
//! `(message, round, set_id)` (`substrate/primitives/consensus/grandpa/src/
//! lib.rs`, `localized_payload_with_buffer`), where `message` is a
//! `finality_grandpa::Message` (crate version 0.16.3, the version the pinned
//! SDK workspace resolves) and `Message::Precommit(Precommit { target_hash,
//! target_number })` is variant index 1. Verification of real authority
//! signatures is the empirical confirmation of that encoding.
//!
//! The commit validation mirrors
//! `substrate/client/consensus/grandpa/src/justification.rs`
//! (`verify_with_voter_set`) at the same revision: signatures on every
//! precommit, weighted threshold, precommit targets equal to or ancestors of
//! the commit target, and no unused votes-ancestry headers.
//!
//! This is a **narrow, hand-written verifier** for exactly this fixture shape:
//! one genesis authority set at set id 0, GRANDPA `FRNK` justifications,
//! Substrate headers with twox-128 storage. It is not an upstream or general
//! GRANDPA light client. It fails closed on unsupported input: unknown digest
//! variants, non-`FRNK` justification engines, equivocating (duplicated)
//! authorities, unknown authorities, authority-set signals (`FRNK` digest
//! logs) anywhere in the exported chain, non-canonical compact encodings,
//! trailing bytes, and commit targets that do not descend from the
//! spec-derived genesis. The only accepted finality anchor is the genesis
//! block hash derived here from the pinned spec; no previously captured or
//! node-supplied root is accepted (no old-root finality).
#![cfg(test)]
use sp_core::{
    crypto::Pair as _,
    ed25519::{Pair, Public, Signature},
    hashing::{blake2_256, sha2_256, twox_128},
    Blake2Hasher,
};
use sp_trie::{LayoutV1, TrieConfiguration};
use std::collections::{HashMap, HashSet};

const RELEASE_SHA256: &str = "7521dae347c93a9d380c9216afc260ff7a272afd10331f734305c9eb95f04f1e";
const GENESIS: &str = "3b583a9dd0bc8348551c8595b88b0b9da166f2c6a78383cd2a268abd61133650";
const ALICE_GRANDPA_ED25519: &str =
    "16f97016bbea8f7b45ae6757b49efc1080accc175d8f018f9ba719b60b0815e4";
const GENESIS_SET_ID: u64 = 0;
const FRNK: [u8; 4] = *b"FRNK";

fn unhex(s: &str) -> Vec<u8> {
    hex::decode(s.trim_start_matches("0x")).unwrap()
}

fn read_compact(data: &[u8], offset: &mut usize) -> Option<u64> {
    if *offset >= data.len() {
        return None;
    }
    let mode = data[*offset] & 3;
    let size = match mode {
        0 | 1 | 2 => (1, 2, 4)[mode as usize],
        _ => ((data[*offset] >> 2) + 5) as usize,
    };
    let raw = data.get(*offset..*offset + size)?;
    let value = match mode {
        0 | 1 | 2 => {
            u64::from_le_bytes({
                let mut buf = [0u8; 8];
                buf[..size].copy_from_slice(raw);
                buf
            }) >> 2
        }
        _ => u64::from_le_bytes({
            let mut buf = [0u8; 8];
            buf[..size - 1].copy_from_slice(&raw[1..]);
            buf
        }),
    };
    if encode_compact(value) != raw {
        return None;
    }
    *offset += size;
    Some(value)
}

fn encode_compact(value: u64) -> Vec<u8> {
    if value < 1 << 6 {
        vec![(value as u8) << 2]
    } else if value < 1 << 14 {
        ((value << 2) | 1).to_le_bytes()[..2].to_vec()
    } else if value < 1 << 30 {
        ((value << 2) | 2).to_le_bytes()[..4].to_vec()
    } else {
        let raw = value.to_le_bytes();
        let len = raw
            .iter()
            .rposition(|b| *b != 0)
            .map(|i| i + 1)
            .unwrap_or(1);
        let mut out = vec![(((len - 4) as u8) << 2) | 3];
        out.extend_from_slice(&raw[..len]);
        out
    }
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
fn parse_header(data: &[u8], offset: &mut usize) -> Option<Header> {
    let parent: [u8; 32] = data.get(*offset..*offset + 32)?.try_into().ok()?;
    *offset += 32;
    let number = read_compact(data, offset)?;
    let state_root: [u8; 32] = data.get(*offset..*offset + 32)?.try_into().ok()?;
    *offset += 32;
    let extrinsics_root: [u8; 32] = data.get(*offset..*offset + 32)?.try_into().ok()?;
    *offset += 32;
    let log_count = read_compact(data, offset)? as usize;
    let mut scale = Vec::new();
    scale.extend_from_slice(&parent);
    scale.extend_from_slice(&encode_compact(number));
    scale.extend_from_slice(&state_root);
    scale.extend_from_slice(&extrinsics_root);
    scale.extend_from_slice(&encode_compact(log_count as u64));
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
                scale.extend_from_slice(&encode_compact(length as u64));
                let payload = data.get(*offset..*offset + length)?;
                *offset += length;
                scale.extend_from_slice(payload);
            }
            0 => {
                let length = read_compact(data, offset)? as usize;
                scale.extend_from_slice(&encode_compact(length as u64));
                let payload = data.get(*offset..*offset + length)?;
                *offset += length;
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
    justifications: Vec<([u8; 4], Vec<u8>)>,
}

fn parse_signed_block(data: &[u8], offset: &mut usize) -> Option<SignedBlock> {
    let header = parse_header(data, offset)?;
    let extrinsic_count = read_compact(data, offset)? as usize;
    for _ in 0..extrinsic_count {
        let length = read_compact(data, offset)? as usize;
        data.get(*offset..*offset + length)?;
        *offset += length;
    }
    let option = *data.get(*offset)?;
    *offset += 1;
    let mut justifications = Vec::new();
    if option == 1 {
        let count = read_compact(data, offset)? as usize;
        for _ in 0..count {
            let engine: [u8; 4] = data.get(*offset..*offset + 4)?.try_into().ok()?;
            *offset += 4;
            let length = read_compact(data, offset)? as usize;
            let blob = data.get(*offset..*offset + length)?.to_vec();
            *offset += length;
            justifications.push((engine, blob));
        }
    } else if option != 0 {
        return None;
    }
    Some(SignedBlock {
        header,
        justifications,
    })
}

struct Precommit {
    target_hash: [u8; 32],
    target_number: u64,
    signature: [u8; 64],
    authority: [u8; 32],
}

struct Justification {
    round: u64,
    target_hash: [u8; 32],
    target_number: u64,
    precommits: Vec<Precommit>,
    votes_ancestries: Vec<Header>,
}

/// `finality_grandpa::GrandpaJustification` layout: round, commit
/// (target_hash, target_number, precommits) and votes_ancestries, as decoded
/// by `sc-finality-grandpa` (`decode_and_verify_finalizes` requires the whole
/// blob to decode).
fn parse_justification(data: &[u8]) -> Option<Justification> {
    let mut offset = 0;
    let round = read_compact(data, &mut offset)?;
    let target_hash: [u8; 32] = data.get(offset..offset + 32)?.try_into().ok()?;
    offset += 32;
    let target_number = read_compact(data, &mut offset)?;
    let count = read_compact(data, &mut offset)? as usize;
    let mut precommits = Vec::new();
    for _ in 0..count {
        let pre_target: [u8; 32] = data.get(offset..offset + 32)?.try_into().ok()?;
        offset += 32;
        let pre_number = read_compact(data, &mut offset)?;
        let signature: [u8; 64] = data.get(offset..offset + 64)?.try_into().ok()?;
        offset += 64;
        let authority: [u8; 32] = data.get(offset..offset + 32)?.try_into().ok()?;
        offset += 32;
        precommits.push(Precommit {
            target_hash: pre_target,
            target_number: pre_number,
            signature,
            authority,
        });
    }
    let ancestry_count = read_compact(data, &mut offset)? as usize;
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
/// `(Message::Precommit(Precommit), round, set_id)` SCALE-encoded.
fn precommit_payload(precommit: &Precommit, round: u64, set_id: u64) -> Vec<u8> {
    let mut out = vec![1u8];
    out.extend_from_slice(&precommit.target_hash);
    out.extend_from_slice(&encode_compact(precommit.target_number));
    out.extend_from_slice(&encode_compact(round));
    out.extend_from_slice(&encode_compact(set_id));
    out
}

fn fixture_str(name: &str) -> String {
    String::from_utf8(include_bytes!(concat!("../fixtures/", name)).to_vec()).unwrap()
}

fn fixture_bytes(name: &str) -> Vec<u8> {
    include_bytes!(concat!("../fixtures/", name)).to_vec()
}

struct Anchors {
    top: Vec<(Vec<u8>, Vec<u8>)>,
    authorities: Vec<([u8; 32], u64)>,
    genesis_hash: [u8; 32],
}

/// Derive the genesis block hash and the GRANDPA authority set from the pinned
/// spec fixtures alone: the trie root of the raw genesis top (state version 1,
/// `LayoutV1` with `Blake2Hasher`) plus the empty-trie extrinsics root, exactly
/// like `construct_genesis_block` in the pinned SDK's chain-spec crate.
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
    genesis_scale.extend_from_slice(&encode_compact(0));
    genesis_scale.extend_from_slice(state_root.as_bytes());
    genesis_scale.extend_from_slice(extrinsics_root.as_bytes());
    genesis_scale.extend_from_slice(&encode_compact(0));
    let genesis_hash = blake2_256(&genesis_scale);
    assert_eq!(hex::encode(genesis_hash), GENESIS);
    let key = [twox_128("Grandpa"), twox_128("Authorities")].concat();
    let value = top
        .iter()
        .find(|(k, _)| *k == key)
        .map(|(_, v)| v.clone())
        .expect("grandpa authorities missing from genesis");
    let mut offset = 0;
    let count = read_compact(&value, &mut offset).unwrap() as usize;
    let mut authorities = Vec::new();
    for _ in 0..count {
        let id: [u8; 32] = value[offset..offset + 32].try_into().unwrap();
        offset += 32;
        let weight = read_compact(&value, &mut offset).unwrap();
        authorities.push((id, weight));
    }
    assert_eq!(offset, value.len());
    assert_eq!(hex::encode(authorities[0].0), ALICE_GRANDPA_ED25519);
    assert_eq!(authorities[0].1, 1);
    assert_eq!(authorities.len(), 1);
    Anchors {
        top,
        authorities,
        genesis_hash,
    }
}

struct Chain {
    by_hash: HashMap<[u8; 32], Header>,
}

fn export_chain() -> (Vec<SignedBlock>, Chain) {
    let export = fixture_bytes("export.bin");
    let mut offset = 0;
    let count = read_compact(&export, &mut offset).unwrap() as usize;
    let mut blocks = Vec::new();
    for _ in 0..count {
        blocks.push(parse_signed_block(&export, &mut offset).unwrap());
    }
    assert_eq!(offset, export.len());
    let mut by_hash = HashMap::new();
    for block in &blocks {
        by_hash.insert(block.header.hash(), parse_header_cloned(&block.header));
    }
    let chain = Chain { by_hash };
    (blocks, chain)
}

fn parse_header_cloned(header: &Header) -> Header {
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

/// True iff the header's digest contains any FRNK log item. The raw scale
/// bytes are re-parsed: an engine id can appear as a Consensus, PreRuntime or
/// Seal log; unknown variants were already rejected while parsing.
fn header_has_frnk_log(header: &Header) -> bool {
    let data = header.scale.as_slice();
    // parent (32), compact number, state root (32), extrinsics root (32).
    let mut offset = 32 + encode_compact(header.number).len() + 64;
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
    if target.number != justification.target_number {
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
        let public = Public::from_raw(precommit.authority);
        let signature = Signature::from_raw(precommit.signature);
        let payload = precommit_payload(precommit, justification.round, set_id);
        if !Pair::verify(&signature, &payload, &public) {
            return Err("precommit signature verification failed".into());
        }
        // Each precommit target must be an ancestor of (or equal to) the commit
        // target; checked against the full exported header chain, which is a
        // superset of the justification's own votes_ancestries.
        if !reaches(chain, &justification.target_hash, &precommit.target_hash) {
            return Err("precommit target is not an ancestor of the commit target".into());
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
            return Err("FRANK authority-set digest log in the exported chain".into());
        }
    }
    // Every embedded votes-ancestry header must be a real, re-hashed export
    // header (the node's RPC headers are cross-checked separately).
    for header in &justification.votes_ancestries {
        let exported = chain
            .by_hash
            .get(&header.hash())
            .ok_or("votes-ancestry header not in exported chain")?;
        if exported.scale != header.scale {
            return Err("votes-ancestry header differs from the export".into());
        }
    }
    // The justification's own ancestry route, like the SDK's
    // `verify_with_voter_set`: walking each non-base precommit target down to
    // the lowest precommit target must visit exactly the votes_ancestries set.
    let base = justification
        .precommits
        .iter()
        .min_by_key(|p| p.target_number)
        .ok_or("empty commit")?;
    let mut visited: HashSet<[u8; 32]> = HashSet::new();
    let ancestry: HashMap<[u8; 32], &Header> = justification
        .votes_ancestries
        .iter()
        .map(|h| (h.hash(), h))
        .collect();
    for precommit in &justification.precommits {
        if precommit.target_hash == base.target_hash {
            continue;
        }
        let mut current = precommit.target_hash;
        for _ in 0..justification.votes_ancestries.len() + 1 {
            match ancestry.get(&current) {
                Some(header) => {
                    visited.insert(current);
                    current = header.parent;
                }
                None => return Err("precommit ancestry route broken".into()),
            }
            if current == base.target_hash {
                break;
            }
        }
        if current != base.target_hash {
            return Err("precommit ancestry route did not reach the base".into());
        }
    }
    let ancestry_hashes: HashSet<[u8; 32]> = justification
        .votes_ancestries
        .iter()
        .map(|h| h.hash())
        .collect();
    if visited != ancestry_hashes {
        return Err("unused votes-ancestry headers".into());
    }
    Ok(())
}

#[test]
fn spec_derives_genesis_and_authority_set() {
    let anchors = anchors();
    assert_eq!(hex::encode(anchors.genesis_hash), GENESIS);
    assert_eq!(anchors.authorities.len(), 1);
    // The raw top is fully covered by the pinned Wasm plus the fixture JSON.
    assert!(anchors.top.iter().any(|(k, _)| k.as_slice() == b":code"));
}

#[test]
fn captured_justifications_verify_against_spec_genesis() {
    let anchors = anchors();
    let (blocks, chain) = export_chain();
    // The exported chain links back to the independently derived genesis.
    let first = &blocks[0].header;
    assert_eq!(first.number, 1);
    assert_eq!(first.parent, anchors.genesis_hash);
    let mut previous = first.hash();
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
    for (index, entry) in justifications.iter().enumerate() {
        let blob = unhex(entry["hex"].as_str().unwrap());
        let block_number = entry["block_number"].as_u64().unwrap();
        let block_hash = unhex(entry["block_hash"].as_str().unwrap());
        let justification = parse_justification(&blob).expect("justification decodes");
        assert_eq!(justification.target_hash.as_slice(), block_hash.as_slice());
        assert_eq!(justification.target_number, block_number);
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
        let _ = index;
    }
    let last = justifications.last().unwrap();
    assert_eq!(unhex(last["block_hash"].as_str().unwrap()), finalized);
    // The node-reported authority set and set id are cross-checks, not anchors.
    let runtime = &evidence["runtime_api_probes"]["GrandpaApi_grandpa_authorities@finalized"];
    assert_eq!(
        runtime["decoded"][0]["id"].as_str().unwrap(),
        ALICE_GRANDPA_ED25519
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

    let justification = parse_justification(&blob).unwrap();
    // Offset of the first precommit's signature: round, target hash, target
    // number, precommit count, then target hash and target number of the
    // first precommit.
    let number_size = encode_compact(justification.precommits[0].target_number).len();
    let sig_offset = encode_compact(justification.round).len()
        + 32
        + encode_compact(justification.target_number).len()
        + encode_compact(justification.precommits.len() as u64).len()
        + 32
        + number_size;
    // A corrupted precommit signature must fail.
    let mut corrupted = blob.clone();
    corrupted[sig_offset] ^= 1;
    assert!(verify_justification(&anchors, &chain, FRNK, &corrupted, GENESIS_SET_ID).is_err());

    // An unknown authority must fail even with a well-formed signature.
    let mut foreign = blob.clone();
    foreign[sig_offset + 64] ^= 1;
    assert!(verify_justification(&anchors, &chain, FRNK, &foreign, GENESIS_SET_ID).is_err());

    // A duplicated (equivocating) authority must fail closed.
    let justification = parse_justification(&blob).unwrap();
    let mut duplicated = encode_compact(justification.round);
    duplicated.extend_from_slice(&justification.target_hash);
    duplicated.extend_from_slice(&encode_compact(justification.target_number));
    duplicated.extend_from_slice(&encode_compact(2u64));
    for _ in 0..2 {
        duplicated.extend_from_slice(&justification.precommits[0].target_hash);
        duplicated.extend_from_slice(&encode_compact(justification.precommits[0].target_number));
        duplicated.extend_from_slice(&justification.precommits[0].signature);
        duplicated.extend_from_slice(&justification.precommits[0].authority);
    }
    duplicated.extend_from_slice(&encode_compact(justification.votes_ancestries.len() as u64));
    for header in &justification.votes_ancestries {
        duplicated.extend_from_slice(&header.scale);
    }
    assert!(verify_justification(&anchors, &chain, FRNK, &duplicated, GENESIS_SET_ID).is_err());

    // Emptying the precommits must fail the threshold check.
    let mut emptied = encode_compact(justification.round);
    emptied.extend_from_slice(&justification.target_hash);
    emptied.extend_from_slice(&encode_compact(justification.target_number));
    emptied.extend_from_slice(&encode_compact(0u64));
    emptied.extend_from_slice(&encode_compact(justification.votes_ancestries.len() as u64));
    for header in &justification.votes_ancestries {
        emptied.extend_from_slice(&header.scale);
    }
    assert!(verify_justification(&anchors, &chain, FRNK, &emptied, GENESIS_SET_ID).is_err());

    // Trailing bytes must be rejected (decode must consume the whole blob).
    let mut trailing = blob.clone();
    trailing.push(0);
    assert!(verify_justification(&anchors, &chain, FRNK, &trailing, GENESIS_SET_ID).is_err());

    // An unknown justification engine must be rejected before any decoding.
    assert!(verify_justification(&anchors, &chain, *b"BEEF", &blob, GENESIS_SET_ID).is_err());

    // A justification whose target is not in the exported chain must fail.
    let mut ghost = encode_compact(justification.round);
    ghost.extend_from_slice(&[0xaa; 32]);
    ghost.extend_from_slice(&encode_compact(justification.target_number));
    ghost.extend_from_slice(&encode_compact(justification.precommits.len() as u64));
    let mut body = blob[sig_offset..].to_vec();
    ghost.append(&mut body);
    assert!(verify_justification(&anchors, &chain, FRNK, &ghost, GENESIS_SET_ID).is_err());
}
