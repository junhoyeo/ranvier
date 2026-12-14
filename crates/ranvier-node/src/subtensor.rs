//! Unsigned Subtensor call encoding and read-only RPC inspection. No chain
//! submission or signing API is implemented. Conformance tests use immutable
//! public SDK vectors from finalized testnet block 8573787.
//!
//! A submission hash, even from a real `author_submitExtrinsic`, is at most a
//! pool acknowledgement. It proves neither block inclusion nor successful
//! dispatch. Finalized events and same-block storage readback are separate checks.

use crate::error::{Error, Result};
use crate::scale::{bytes as scale_bytes, Decoder, Encoder};
use ranvier_core::json::{self, Json};
#[cfg(test)]
use ranvier_core::sha256::{hex, hex_decode};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;

/// The source revision the pallet and call indices were read from.
pub const SOURCE_PIN: &str = "opentensor/subtensor@24e1fc7b12ea7ce9d390925dac602ba961997824";

/// `MaxCommitFields` in the runtime. The commitment payload can span this many
/// fields, each up to [`MAX_COMMITMENT_FIELD_BYTES`] bytes.
pub const MAX_COMMITMENT_FIELDS: usize = 3;
pub const MAX_COMMITMENT_FIELD_BYTES: usize = 512;

/// SignedPayload tuples above this length are signed over their Blake2-256 hash.
pub const EXTRINSIC_SIGNING_THRESHOLD: usize = 256;

/// Source-derived indices for unsigned call encoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CallIndices {
    pub subtensor_pallet: u8,
    pub commitments_pallet: u8,
    pub set_weights: u8,
    pub commit_weights: u8,
    pub reveal_weights: u8,
    pub set_commitment: u8,
}

impl Default for CallIndices {
    fn default() -> Self {
        Self {
            subtensor_pallet: 7,
            commitments_pallet: 18,
            set_weights: 0,
            commit_weights: 96,
            reveal_weights: 97,
            set_commitment: 0,
        }
    }
}

impl CallIndices {
    pub fn to_json(&self) -> Json {
        let mut map = BTreeMap::new();
        map.insert("source".to_string(), Json::Str(SOURCE_PIN.to_string()));
        map.insert(
            "subtensor_pallet".to_string(),
            Json::Int(self.subtensor_pallet as i64),
        );
        map.insert(
            "commitments_pallet".to_string(),
            Json::Int(self.commitments_pallet as i64),
        );
        map.insert(
            "set_weights".to_string(),
            Json::Int(self.set_weights as i64),
        );
        map.insert(
            "commit_weights".to_string(),
            Json::Int(self.commit_weights as i64),
        );
        map.insert(
            "reveal_weights".to_string(),
            Json::Int(self.reveal_weights as i64),
        );
        map.insert(
            "set_commitment".to_string(),
            Json::Int(self.set_commitment as i64),
        );
        Json::Object(map)
    }
}

/// One unsigned call the node can encode.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Call {
    SetWeights {
        netuid: u16,
        dests: Vec<u16>,
        weights: Vec<u16>,
        version_key: u64,
    },
    CommitWeights {
        netuid: u16,
        commit_hash: [u8; 32],
    },
    RevealWeights {
        netuid: u16,
        uids: Vec<u16>,
        values: Vec<u16>,
        salt: Vec<u16>,
        version_key: u64,
    },
    SetCommitment {
        netuid: u16,
        payload: Vec<u8>,
    },
}

impl Call {
    pub fn name(&self) -> &'static str {
        match self {
            Call::SetWeights { .. } => "subtensor.set_weights",
            Call::CommitWeights { .. } => "subtensor.commit_weights",
            Call::RevealWeights { .. } => "subtensor.reveal_weights",
            Call::SetCommitment { .. } => "commitments.set_commitment",
        }
    }

    pub fn netuid(&self) -> u16 {
        match self {
            Call::SetWeights { netuid, .. }
            | Call::CommitWeights { netuid, .. }
            | Call::RevealWeights { netuid, .. }
            | Call::SetCommitment { netuid, .. } => *netuid,
        }
    }

    /// Encode `pallet index || call index || arguments` in SCALE.
    pub fn encode(&self, indices: &CallIndices) -> Result<Vec<u8>> {
        let encoded = match self {
            Call::SetWeights {
                netuid,
                dests,
                weights,
                version_key,
            } => {
                if dests.len() != weights.len() {
                    return Err(Error::validation(format!(
                        "set_weights: {} destinations against {} weights",
                        dests.len(),
                        weights.len()
                    )));
                }
                Encoder::new()
                    .u8(indices.subtensor_pallet)
                    .u8(indices.set_weights)
                    .u16(*netuid)
                    .u16_list(dests)
                    .u16_list(weights)
                    .u64(*version_key)
                    .finish()
            }
            Call::CommitWeights {
                netuid,
                commit_hash,
            } => Encoder::new()
                .u8(indices.subtensor_pallet)
                .u8(indices.commit_weights)
                .u16(*netuid)
                .hash(commit_hash)
                .finish(),
            Call::RevealWeights {
                netuid,
                uids,
                values,
                salt,
                version_key,
            } => {
                if uids.len() != values.len() {
                    return Err(Error::validation(format!(
                        "reveal_weights: {} uids against {} values",
                        uids.len(),
                        values.len()
                    )));
                }
                Encoder::new()
                    .u8(indices.subtensor_pallet)
                    .u8(indices.reveal_weights)
                    .u16(*netuid)
                    .u16_list(uids)
                    .u16_list(values)
                    .u16_list(salt)
                    .u64(*version_key)
                    .finish()
            }
            Call::SetCommitment { netuid, payload } => {
                let fields = encode_commitment_fields(payload)?;
                Encoder::new()
                    .u8(indices.commitments_pallet)
                    .u8(indices.set_commitment)
                    .u16(*netuid)
                    .raw(&fields)
                    .finish()
            }
        };
        Ok(encoded)
    }
}

/// Encode `CommitmentInfo { fields }` for `Commitments::set_commitment`.
///
/// The payload is split into `Data::BigRaw` fields of at most 512 bytes. The
/// runtime accepts at most three fields, so a payload above 1536 bytes needs a
/// different strategy (store the body in the archive and commit its digest).
pub fn encode_commitment_fields(payload: &[u8]) -> Result<Vec<u8>> {
    if payload.is_empty() {
        return Err(Error::validation(
            "set_commitment: the payload must not be empty",
        ));
    }
    let chunks: Vec<&[u8]> = payload.chunks(MAX_COMMITMENT_FIELD_BYTES).collect();
    if chunks.len() > MAX_COMMITMENT_FIELDS {
        return Err(Error::validation(format!(
            "set_commitment: {} bytes need {} fields and the runtime accepts {}",
            payload.len(),
            chunks.len(),
            MAX_COMMITMENT_FIELDS
        )));
    }
    let mut out = Encoder::new().compact(chunks.len() as u64).finish();
    for chunk in chunks {
        // The SCALE index is 0x88, not the position in the Rust variant list.
        out.push(0x88);
        out.extend_from_slice(&scale_bytes(chunk));
    }
    Ok(out)
}

/// Decode a `CommitmentInfo` payload back into bytes. Used by tests and by the
/// audit path that reads a submission journal.
pub fn decode_commitment_fields(encoded: &[u8]) -> Result<Vec<u8>> {
    let mut decoder = Decoder::new(encoded);
    let count = decoder.compact()?;
    if !(1..=MAX_COMMITMENT_FIELDS as u64).contains(&count) {
        return Err(Error::validation("commitment fields: invalid field count"));
    }
    let mut payload = Vec::new();
    for _ in 0..count {
        if decoder.u8()? != 0x88 {
            return Err(Error::validation(
                "commitment fields: expected offline BigRaw encoding",
            ));
        }
        let chunk = decoder.byte_string()?;
        if chunk.is_empty() || chunk.len() > MAX_COMMITMENT_FIELD_BYTES {
            return Err(Error::validation(
                "commitment fields: invalid offline field length",
            ));
        }
        payload.extend_from_slice(&chunk);
    }
    if decoder.remaining() != 0 {
        return Err(Error::validation("commitment fields: extra bytes"));
    }
    Ok(payload)
}

/// Assemble the explicit extension tuple for our offline v4 fixture.
#[cfg(test)]
fn signed_extra(nonce: u64, tip: u64) -> Vec<u8> {
    Encoder::new()
        .u8(0) // immortal era
        .compact(nonce)
        .compact(tip)
        .u8(0) // disabled metadata hash
        .finish()
}

#[cfg(test)]
fn signing_payload(call: &[u8], runtime: &RuntimeVersion, extra: &[u8]) -> Vec<u8> {
    // SignedPayload is (call, extra, additional_signed). An immortal era
    // contributes genesis again as CheckMortality's checkpoint hash.
    let mut payload = Encoder::new()
        .raw(call)
        .raw(extra)
        .u32(runtime.spec_version)
        .u32(runtime.transaction_version)
        .hash(&runtime.genesis_hash)
        .hash(&runtime.genesis_hash)
        .u8(0)
        .finish();
    if payload.len() > EXTRINSIC_SIGNING_THRESHOLD {
        payload = blake2_256(&payload).to_vec();
    }
    payload
}

/// Blake2b with a 256 bit output, the hash Substrate calls `BlakeTwo256`.
pub fn blake2_256(data: &[u8]) -> [u8; 32] {
    use blake2::digest::consts::U32;
    use blake2::{Blake2b, Digest};
    let mut hasher = Blake2b::<U32>::new();
    hasher.update(data);
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// The commit hash `SubtensorModule::get_commit_hash` recomputes on reveal.
///
/// The tuple is `(account, netuid storage index, uids, values, salt, version_key)`,
/// SCALE encoded and hashed with `BlakeTwo256`.
pub fn chain_commit_hash(
    account: &[u8; 32],
    netuid_index: u16,
    uids: &[u16],
    values: &[u16],
    salt: &[u16],
    version_key: u64,
) -> [u8; 32] {
    let preimage = Encoder::new()
        .hash(account)
        .u16(netuid_index)
        .u16_list(uids)
        .u16_list(values)
        .u16_list(salt)
        .u64(version_key)
        .finish();
    blake2_256(&preimage)
}

/// Normalize float weights to the `u16` vector Subtensor stores.
///
/// The vector sums to `u16::MAX`, which is the same normalization the Python
/// reference validator applies, so off chain scoring and on chain weights agree.
pub fn normalize_weights(weights: &BTreeMap<String, f64>) -> Result<BTreeMap<String, u16>> {
    if weights.is_empty() {
        return Ok(BTreeMap::new());
    }
    let mut cleaned: BTreeMap<String, u64> = BTreeMap::new();
    for (hotkey, value) in weights {
        if !value.is_finite() || *value < 0.0 {
            return Err(Error::validation(format!(
                "weights[{}]: expected a finite non negative weight",
                hotkey
            )));
        }
        cleaned.insert(hotkey.clone(), (value * u16::MAX as f64).round() as u64);
    }
    let total: u64 = cleaned.values().sum();
    if total == 0 {
        return Ok(cleaned.keys().map(|key| (key.clone(), 0u16)).collect());
    }
    let mut scaled: BTreeMap<String, u16> = BTreeMap::new();
    for (hotkey, value) in &cleaned {
        scaled.insert(hotkey.clone(), ((value * u16::MAX as u64) / total) as u16);
    }
    let assigned: u64 = scaled.values().map(|value| *value as u64).sum();
    let remainder = u16::MAX as u64 - assigned;
    if remainder > 0 {
        if let Some((hotkey, _)) = cleaned
            .iter()
            .max_by(|left, right| left.1.cmp(right.1).then_with(|| right.0.cmp(left.0)))
        {
            if let Some(value) = scaled.get_mut(hotkey) {
                *value = value.saturating_add(remainder as u16);
            }
        }
    }
    Ok(scaled)
}

// -- runtime version and RPC -------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg(test)]
struct RuntimeVersion {
    pub spec_version: u32,
    pub transaction_version: u32,
    pub genesis_hash: [u8; 32],
}

pub trait RpcTransport: Send + Sync + std::fmt::Debug {
    fn request(&self, method: &str, params: Json) -> Result<Json>;
}

/// A read-only blocking HTTP/1.1 JSON-RPC transport. It is not a signing transport.
///
/// Substrate nodes serve `http://host:port` when their RPC module is configured
/// for HTTP, which is the configuration a node operator runs behind a local
/// proxy. TLS endpoints (`https://`, `wss://`) need a TLS terminator in front, and
/// the transport says so instead of failing silently.
#[derive(Debug, Clone)]
pub struct HttpTransport {
    url: String,
    timeout: Duration,
}

impl HttpTransport {
    pub fn new(url: impl Into<String>) -> Result<Self> {
        let url = url.into();
        if url.starts_with("wss://") || url.starts_with("ws://") || url.starts_with("https://") {
            return Err(Error::subtensor(format!(
                "transport: {} needs TLS or a websocket client; point the node at an http endpoint behind a local terminator",
                url
            )));
        }
        if !url.starts_with("http://") {
            return Err(Error::subtensor(format!(
                "transport: expected an http url, received {}",
                url
            )));
        }
        Ok(Self {
            url,
            timeout: Duration::from_secs(10),
        })
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    fn split(&self) -> Result<(String, u16, String)> {
        let rest = self
            .url
            .strip_prefix("http://")
            .ok_or_else(|| Error::subtensor("transport: expected an http url"))?;
        let (authority, path) = match rest.find('/') {
            Some(position) => (&rest[..position], &rest[position..]),
            None => (rest, "/"),
        };
        let (host, port) = match authority.rsplit_once(':') {
            Some((host, port)) => (
                host.to_string(),
                port.parse::<u16>().map_err(|_| {
                    Error::subtensor(format!("transport: bad port in {}", self.url))
                })?,
            ),
            None => (authority.to_string(), 80u16),
        };
        Ok((host, port, path.to_string()))
    }
}

impl RpcTransport for HttpTransport {
    fn request(&self, method: &str, params: Json) -> Result<Json> {
        if !matches!(
            method,
            "chain_getBlockHash"
                | "chain_getFinalizedHead"
                | "state_getRuntimeVersion"
                | "state_getMetadata"
                | "system_accountNextIndex"
        ) {
            return Err(Error::subtensor(
                "HTTP transport: method not supported for read-only inspection",
            ));
        }
        let (host, port, path) = self.split()?;
        let mut request = BTreeMap::new();
        request.insert("jsonrpc".to_string(), Json::Str("2.0".to_string()));
        request.insert("id".to_string(), Json::Int(1));
        request.insert("method".to_string(), Json::Str(method.to_string()));
        request.insert("params".to_string(), params);
        let body = Json::Object(request).encode();

        let address = format!("{}:{}", host, port);
        let socket = address
            .to_socket_addrs()
            .map_err(|error| {
                Error::subtensor(format!("transport: cannot resolve {}: {}", address, error))
            })?
            .next()
            .ok_or_else(|| {
                Error::subtensor(format!("transport: {} resolved to no address", address))
            })?;
        let mut stream = TcpStream::connect_timeout(&socket, self.timeout).map_err(|error| {
            Error::subtensor(format!(
                "transport: cannot connect to {}: {}",
                address, error
            ))
        })?;
        stream.set_read_timeout(Some(self.timeout))?;
        stream.set_write_timeout(Some(self.timeout))?;

        let head = format!(
            "POST {} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            path,
            host,
            body.len()
        );
        stream
            .write_all(head.as_bytes())
            .and_then(|_| stream.write_all(body.as_bytes()))
            .map_err(|error| {
                Error::subtensor(format!("transport: cannot send the request: {}", error))
            })?;
        stream.flush()?;

        let mut response = Vec::new();
        stream.read_to_end(&mut response).map_err(|error| {
            Error::subtensor(format!("transport: cannot read the response: {}", error))
        })?;
        let split = response
            .windows(4)
            .position(|window| window == b"\r\n\r\n")
            .ok_or_else(|| Error::subtensor("transport: the response has no header terminator"))?;
        let header_text = String::from_utf8_lossy(&response[..split]).to_string();
        let mut lines = header_text.split("\r\n");
        let status_line = lines.next().unwrap_or_default();
        let status = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|code| code.parse::<u16>().ok())
            .ok_or_else(|| {
                Error::subtensor(format!("transport: bad status line {}", status_line))
            })?;
        let mut content_length: Option<usize> = None;
        let mut chunked = false;
        for line in lines {
            let Some((name, value)) = line.split_once(':') else {
                continue;
            };
            let name = name.trim().to_ascii_lowercase();
            let value = value.trim();
            if name == "content-length" {
                content_length = value.parse::<usize>().ok();
            } else if name == "transfer-encoding" && value.eq_ignore_ascii_case("chunked") {
                chunked = true;
            }
        }
        let raw_body = &response[split + 4..];
        let body_text = if chunked {
            decode_chunked(raw_body)?
        } else {
            match content_length {
                Some(length) if raw_body.len() >= length => raw_body[..length].to_vec(),
                _ => raw_body.to_vec(),
            }
        };
        let text = String::from_utf8(body_text).map_err(|error| {
            Error::subtensor(format!("transport: the response is not utf8: {}", error))
        })?;
        let parsed = json::parse(text.trim())?;
        if status >= 400 {
            return Err(Error::subtensor(format!(
                "transport: HTTP {} from {}: {}",
                status,
                self.url,
                parsed.encode()
            )));
        }
        if let Some(error) = parsed.get("error") {
            return Err(Error::subtensor(format!(
                "rpc: {} returned {}",
                method,
                error.encode()
            )));
        }
        Ok(parsed.get("result").cloned().unwrap_or(Json::Null))
    }
}

fn decode_chunked(input: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut position = 0usize;
    loop {
        let Some(end) = input[position..]
            .windows(2)
            .position(|window| window == b"\r\n")
            .map(|offset| position + offset)
        else {
            return Err(Error::subtensor("transport: truncated chunked body"));
        };
        let header = String::from_utf8_lossy(&input[position..end]).to_string();
        let size = usize::from_str_radix(header.split(';').next().unwrap_or("0").trim(), 16)
            .map_err(|_| Error::subtensor(format!("transport: bad chunk size {}", header)))?;
        position = end + 2;
        if size == 0 {
            return Ok(out);
        }
        if input.len() < position + size {
            return Err(Error::subtensor("transport: truncated chunk"));
        }
        out.extend_from_slice(&input[position..position + size]);
        position += size + 2;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn set_weights_encodes_pallet_call_and_arguments() {
        let call = Call::SetWeights {
            netuid: 1,
            dests: vec![3, 7],
            weights: vec![100, 200],
            version_key: 4_100_000_000,
        };
        let encoded = call.encode(&CallIndices::default()).unwrap();
        assert_eq!(encoded[0], 7);
        assert_eq!(encoded[1], 0);
        assert_eq!(&encoded[2..4], &[0x01, 0x00]);
        assert_eq!(encoded[4], 0x08);
        assert_eq!(&encoded[5..9], &[0x03, 0x00, 0x07, 0x00]);
        assert_eq!(encoded[9], 0x08);
        assert_eq!(&encoded[10..14], &[0x64, 0x00, 0xc8, 0x00]);
        assert_eq!(&encoded[14..], &4_100_000_000u64.to_le_bytes());
    }

    #[test]
    fn commit_weights_carries_a_32_byte_hash() {
        let call = Call::CommitWeights {
            netuid: 2,
            commit_hash: [0xaa; 32],
        };
        let encoded = call.encode(&CallIndices::default()).unwrap();
        assert_eq!(encoded[0], 7);
        assert_eq!(encoded[1], 96);
        assert_eq!(&encoded[2..4], &[0x02, 0x00]);
        assert_eq!(&encoded[4..], &[0xaa; 32]);
        assert_eq!(encoded.len(), 36);
    }

    #[test]
    fn set_weights_rejects_a_length_mismatch() {
        let call = Call::SetWeights {
            netuid: 1,
            dests: vec![1, 2],
            weights: vec![1],
            version_key: 0,
        };
        assert!(call.encode(&CallIndices::default()).is_err());
    }

    #[test]
    fn commitment_fields_split_and_round_trip() {
        let payload = vec![0x5au8; 700];
        let encoded = encode_commitment_fields(&payload).unwrap();
        assert_eq!(encoded[0], 0x08);
        assert_eq!(encoded[1], 0x88);
        let decoded = decode_commitment_fields(&encoded).unwrap();
        assert_eq!(decoded, payload);
    }

    #[test]
    fn commitment_fields_reject_a_payload_above_the_limit() {
        let payload = vec![0u8; MAX_COMMITMENT_FIELD_BYTES * MAX_COMMITMENT_FIELDS + 1];
        assert!(encode_commitment_fields(&payload).is_err());
    }

    #[test]
    fn set_commitment_layout_starts_with_the_commitments_pallet() {
        let call = Call::SetCommitment {
            netuid: 1,
            payload: b"checkpoint".to_vec(),
        };
        let encoded = call.encode(&CallIndices::default()).unwrap();
        assert_eq!(encoded[0], 18);
        assert_eq!(encoded[1], 0);
        assert_eq!(&encoded[2..4], &[0x01, 0x00]);
        assert_eq!(encoded[4], 0x04);
        assert_eq!(encoded[5], 0x88);
    }

    #[test]
    fn offline_encoding_matches_unsigned_sdk_vectors_at_finalized_block_8573787() {
        let fixture = json::parse(include_str!(
            "../../../fixtures/testnet-spec497-unsigned-vectors.json"
        ))
        .unwrap();
        let genesis = fixture.get("genesis_hash").unwrap().as_str().unwrap();
        let runtime = RuntimeVersion {
            spec_version: fixture.get("spec").unwrap().as_i64().unwrap() as u32,
            transaction_version: fixture.get("transaction").unwrap().as_i64().unwrap() as u32,
            genesis_hash: hex_decode(&genesis[2..]).unwrap().try_into().unwrap(),
        };
        for (name, call) in [
            (
                "commit_weights_zero",
                Call::CommitWeights {
                    netuid: 0,
                    commit_hash: [0; 32],
                },
            ),
            (
                "commitment_big_raw_abc",
                Call::SetCommitment {
                    netuid: 0,
                    payload: b"abc".to_vec(),
                },
            ),
        ] {
            let vector = fixture.get("vectors").unwrap().get(name).unwrap();
            let bytes = call.encode(&CallIndices::default()).unwrap();
            let extra = signed_extra(0, 0);
            assert_eq!(
                hex(&bytes),
                vector.get("call_hex").unwrap().as_str().unwrap()
            );
            assert_eq!(
                hex(&extra),
                vector.get("explicit_hex").unwrap().as_str().unwrap()
            );
            assert_eq!(
                hex(&signing_payload(&bytes, &runtime, &extra)),
                vector.get("signing_bytes_hex").unwrap().as_str().unwrap()
            );
        }
        // Independent RuntimeCodec result at the same block: the 188-byte
        // call fits in 256 bytes, but the 265-byte complete tuple must be hashed.
        let call = Call::SetCommitment {
            netuid: 0,
            payload: vec![b'x'; 180],
        };
        let bytes = call.encode(&CallIndices::default()).unwrap();
        assert_eq!(
            hex(&signing_payload(&bytes, &runtime, &signed_extra(3, 1))),
            "cd7f5fcded838384310cc8d5d058cb338ad7bafd4abced5de7e43234fce7bc8e"
        );
    }

    #[test]
    fn the_chain_commit_hash_binds_every_field() {
        let account = [1u8; 32];
        let base = chain_commit_hash(&account, 1, &[0, 1], &[100, 200], &[7], 9);
        assert_eq!(
            base,
            chain_commit_hash(&account, 1, &[0, 1], &[100, 200], &[7], 9)
        );
        assert_ne!(
            base,
            chain_commit_hash(&account, 2, &[0, 1], &[100, 200], &[7], 9)
        );
        assert_ne!(
            base,
            chain_commit_hash(&account, 1, &[0, 2], &[100, 200], &[7], 9)
        );
        assert_ne!(
            base,
            chain_commit_hash(&account, 1, &[0, 1], &[101, 200], &[7], 9)
        );
        assert_ne!(
            base,
            chain_commit_hash(&account, 1, &[0, 1], &[100, 200], &[8], 9)
        );
        assert_ne!(
            base,
            chain_commit_hash(&account, 1, &[0, 1], &[100, 200], &[7], 10)
        );
    }

    #[test]
    fn weights_normalize_to_the_u16_range() {
        let mut weights = BTreeMap::new();
        weights.insert("a".to_string(), 0.5);
        weights.insert("b".to_string(), 0.3);
        weights.insert("c".to_string(), 0.2);
        let normalized = normalize_weights(&weights).unwrap();
        let total: u32 = normalized.values().map(|value| *value as u32).sum();
        assert_eq!(total, u16::MAX as u32);
        assert!(normalized["a"] > normalized["b"]);
        assert!(normalized["b"] > normalized["c"]);
    }

    #[test]
    fn negative_weights_are_rejected() {
        let mut weights = BTreeMap::new();
        weights.insert("a".to_string(), -1.0);
        assert!(normalize_weights(&weights).is_err());
    }

    #[test]
    fn https_endpoints_are_refused_with_an_explanation() {
        let error = HttpTransport::new("wss://entrypoint-finney.opentensor.ai:443").unwrap_err();
        assert!(error.message.contains("TLS"));
        let read_only = HttpTransport::new("http://127.0.0.1:0").unwrap();
        let error = read_only
            .request("author_submitExtrinsic", Json::Array(vec![]))
            .unwrap_err();
        assert!(error.message.contains("read-only inspection"));
    }

    #[test]
    fn call_indices_report_their_provenance() {
        let encoded = CallIndices::default().to_json();
        assert_eq!(
            encoded.get("source").and_then(Json::as_str),
            Some(SOURCE_PIN)
        );
        assert_eq!(
            encoded.get("set_commitment").and_then(Json::as_i64),
            Some(0)
        );
        assert_eq!(
            encoded.get("commit_weights").and_then(Json::as_i64),
            Some(96)
        );
    }

    #[test]
    fn compressed_commitment_payloads_stay_within_one_field() {
        let mut checkpoint = crate::checkpoint::CheckpointManifest::new(1, 0, 1, "00".repeat(32));
        checkpoint.state_root = "11".repeat(32);
        let payload = checkpoint.commitment_bytes();
        assert!(payload.len() <= MAX_COMMITMENT_FIELD_BYTES);
        let encoded = encode_commitment_fields(&payload).unwrap();
        assert_eq!(decode_commitment_fields(&encoded).unwrap(), payload);
    }
}
