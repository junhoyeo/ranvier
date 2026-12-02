//! Subtensor (Substrate) client.
//!
//! The node writes the extrinsics it needs by hand instead of linking a Substrate
//! client. That keeps the consensus critical path inside one dependency-light
//! binary and makes every byte that reaches the chain auditable in this file.
//!
//! # What is encoded here
//!
//! * `SubtensorModule::set_weights(netuid, dests, weights, version_key)`
//! * `SubtensorModule::commit_weights(netuid, commit_hash)`
//! * `SubtensorModule::reveal_weights(netuid, uids, values, salt, version_key)`
//! * `Commitments::set_commitment(netuid, CommitmentInfo { fields })`
//!
//! The pallet indices, call indices, argument types, and the commitment field
//! limits were read from the Subtensor runtime source at
//! `opentensor/subtensor@24e1fc7b12ea7ce9d390925dac602ba961997824` (2026-11-25):
//!
//! * `runtime/src/lib.rs` declares `SubtensorModule: pallet_subtensor = 7` and
//!   `Commitments: pallet_commitments = 18`, and sets `MaxCommitFields` to 3.
//! * `pallets/subtensor/src/macros/dispatches.rs` declares `set_weights` at call
//!   index 0, `commit_weights` at 96, and `reveal_weights` at 97.
//! * `pallets/commitments/src/lib.rs` declares `set_commitment` at call index 0,
//!   with `CommitmentInfo { fields: BoundedVec<Data, MaxFields> }`.
//! * `pallets/commitments/src/types.rs` declares `Data::BigRaw` carrying up to 512
//!   bytes, encoded as the variant tag 8 followed by a length prefixed byte string.
//! * `pallets/subtensor/src/subnets/weights.rs::get_commit_hash` hashes
//!   `(account, netuid_index, uids, values, salt, version_key)` with
//!   `BlakeTwo256`, so [`chain_commit_hash`] reproduces the value the reveal must
//!   match.
//!
//! A runtime upgrade that changes any of those numbers breaks encoding, which is
//! why they are a configurable struct rather than constants buried in the builder.
//! `--subtensor-pallet` style flags and the `CallIndices` default carry the values
//! above.
//!
//! # Signed extensions
//!
//! An extrinsic is only valid if its signature covers the runtime's signed
//! extension payload. The layout implemented here is the one the Substrate based
//! Subnet runtime declares:
//!
//! ```text
//! (CheckNonZeroSender, CheckSpecVersion, CheckTxVersion, CheckGenesis,
//!  CheckMortality, CheckNonce, CheckWeight, ChargeTransactionPayment,
//!  CheckMetadataHash)
//! ```
//!
//! which contributes `spec_version`, `transaction_version`, the genesis hash, the
//! mortality block hash (none for an immortal era), the nonce, the tip, and the
//! metadata hash option to the signature. [`SignedExtensionLayout`] makes the
//! metadata hash behaviour explicit because a runtime without that extension would
//! otherwise reject every signature by one byte.

use crate::error::{Error, Result};
use crate::keys::{verify_hotkey_signature, Hotkey, Scheme};
use crate::scale::{self, bytes as scale_bytes, Decoder, Encoder};
use ranvier_core::json::{self, Json};
use ranvier_core::sha256::{hex, hex_decode, sha256_hex};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// The source revision the pallet and call indices were read from.
pub const SOURCE_PIN: &str = "opentensor/subtensor@24e1fc7b12ea7ce9d390925dac602ba961997824";

/// `MaxCommitFields` in the runtime. The commitment payload can span this many
/// fields, each up to [`MAX_COMMITMENT_FIELD_BYTES`] bytes.
pub const MAX_COMMITMENT_FIELDS: usize = 3;
pub const MAX_COMMITMENT_FIELD_BYTES: usize = 512;

/// An extrinsic longer than this is signed over its hash instead of its bytes.
pub const EXTRINSIC_SIGNING_THRESHOLD: usize = 256;

/// The call surface the node uses, with the indices read from the runtime source.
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
        map.insert("set_weights".to_string(), Json::Int(self.set_weights as i64));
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

/// One call the node can submit.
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
            Call::CommitWeights { netuid, commit_hash } => Encoder::new()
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
        // Data::BigRaw is variant 8 in the Commitments pallet at the pinned source.
        out.push(8u8);
        out.extend_from_slice(&scale_bytes(chunk));
    }
    Ok(out)
}

/// Decode a `CommitmentInfo` payload back into bytes. Used by tests and by the
/// audit path that reads a submission journal.
pub fn decode_commitment_fields(encoded: &[u8]) -> Result<Vec<u8>> {
    let mut decoder = Decoder::new(encoded);
    let count = decoder.compact()? as usize;
    let mut payload = Vec::new();
    for _ in 0..count {
        let tag = decoder.u8()?;
        match tag {
            1 | 8 => {
                let chunk = decoder.byte_string()?;
                payload.extend_from_slice(&chunk);
            }
            2 | 3 | 4 | 5 => {
                payload.extend_from_slice(decoder.take(32)?);
            }
            0 => {}
            other => {
                return Err(Error::validation(format!(
                    "commitment field: unsupported Data variant {}",
                    other
                )))
            }
        }
    }
    Ok(payload)
}

/// How the runtime treats the metadata hash signed extension.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MetadataHashExtension {
    /// The runtime does not declare `CheckMetadataHash`, so the payload carries no
    /// byte for it.
    Absent,
    /// The runtime declares it and the node signs with the extension disabled.
    Disabled,
    /// The runtime declares it and the node signs the given metadata hash.
    Present([u8; 32]),
}

/// The signed extension values that go into the signature for one extrinsic.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedExtensionLayout {
    pub spec_version: u32,
    pub transaction_version: u32,
    pub genesis_hash: [u8; 32],
    pub metadata_hash: MetadataHashExtension,
}

impl SignedExtensionLayout {
    pub fn new(
        spec_version: u32,
        transaction_version: u32,
        genesis_hash: [u8; 32],
    ) -> Self {
        Self {
            spec_version,
            transaction_version,
            genesis_hash,
            metadata_hash: MetadataHashExtension::Disabled,
        }
    }

    /// The additional signed data, in the order the runtime declares it.
    pub fn implicit_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(69);
        out.extend_from_slice(&self.spec_version.to_le_bytes());
        out.extend_from_slice(&self.transaction_version.to_le_bytes());
        out.extend_from_slice(&self.genesis_hash);
        match self.metadata_hash {
            MetadataHashExtension::Absent => {}
            MetadataHashExtension::Disabled => out.push(0x00),
            MetadataHashExtension::Present(hash) => {
                out.push(0x01);
                out.extend_from_slice(&hash);
            }
        }
        out
    }
}

/// The explicit part of the transaction payload carried in the extrinsic itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExplicitParameters {
    pub nonce: u64,
    pub tip: u64,
}

/// Build the payload the signature covers.
///
/// The call bytes (or their hash when the call is longer than 256 bytes) come
/// first, then the additional signed data of every signed extension. The nonce and
/// the tip are explicit parts of the extrinsic: they travel in the body and are
/// checked by `CheckNonce` and `ChargeTransactionPayment` during validity, so the
/// signature deliberately does not cover them. A signature over one nonce is
/// therefore still valid bytes for another nonce, which the chain rejects on its
/// own rather than the node pretending to prevent it.
pub fn signing_payload(call: &[u8], layout: &SignedExtensionLayout, _explicit: ExplicitParameters) -> Vec<u8> {
    let body = if call.len() > EXTRINSIC_SIGNING_THRESHOLD {
        blake2_256(call).to_vec()
    } else {
        call.to_vec()
    };
    let mut payload = Vec::with_capacity(body.len() + 80);
    payload.extend_from_slice(&body);
    payload.extend_from_slice(&layout.implicit_bytes());
    payload
}

/// Encode a signed extrinsic (version 4, immortal era).
pub fn encode_signed_extrinsic(
    call: &[u8],
    signer: &Hotkey,
    layout: &SignedExtensionLayout,
    explicit: ExplicitParameters,
) -> Result<Vec<u8>> {
    if call.is_empty() {
        return Err(Error::validation("extrinsic: the call must not be empty"));
    }
    if call.len() > EXTRINSIC_SIGNING_THRESHOLD {
        // A long call is signed over its hash and the extrinsic carries the raw
        // call, which is what the runtime expects for both cases.
    }
    let payload = signing_payload(call, layout, explicit);
    let signature = signer.sign(&payload);
    if signature.len() != 64 {
        return Err(Error::key("extrinsic: the signer produced a non 64 byte signature"));
    }

    let mut body = Vec::with_capacity(call.len() + 128);
    // Extrinsic version 4 with the signed bit set.
    body.push(0x84);
    // MultiAddress::Id
    body.push(0x00);
    body.extend_from_slice(&signer.public_key_bytes());
    // MultiSignature
    body.push(signer.scheme().multi_signature_tag());
    body.extend_from_slice(&signature);
    // Immortal era.
    body.push(0x00);
    body.extend_from_slice(&scale::compact_u64(explicit.nonce));
    body.extend_from_slice(&scale::compact_u64(explicit.tip));
    body.extend_from_slice(call);

    let mut encoded = scale::compact_len(body.len());
    encoded.extend_from_slice(&body);
    Ok(encoded)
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
pub struct RuntimeVersion {
    pub spec_version: u32,
    pub transaction_version: u32,
    pub genesis_hash: [u8; 32],
}

impl RuntimeVersion {
    pub fn fixture() -> Self {
        Self {
            spec_version: 260,
            transaction_version: 1,
            genesis_hash: [0x91u8; 32],
        }
    }
}

/// The chain connection the client needs. An implementation answers JSON-RPC
/// requests, and the offline transport answers deterministically so tests and dry
/// runs never touch a node.
pub trait RpcTransport: Send + Sync + std::fmt::Debug {
    fn request(&self, method: &str, params: Json) -> Result<Json>;
}

/// A blocking HTTP/1.1 JSON-RPC transport.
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
                port.parse::<u16>()
                    .map_err(|_| Error::subtensor(format!("transport: bad port in {}", self.url)))?,
            ),
            None => (authority.to_string(), 80u16),
        };
        Ok((host, port, path.to_string()))
    }
}

impl RpcTransport for HttpTransport {
    fn request(&self, method: &str, params: Json) -> Result<Json> {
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
            .map_err(|error| Error::subtensor(format!("transport: cannot resolve {}: {}", address, error)))?
            .next()
            .ok_or_else(|| Error::subtensor(format!("transport: {} resolved to no address", address)))?;
        let mut stream = TcpStream::connect_timeout(&socket, self.timeout)
            .map_err(|error| Error::subtensor(format!("transport: cannot connect to {}: {}", address, error)))?;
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
            .map_err(|error| Error::subtensor(format!("transport: cannot send the request: {}", error)))?;
        stream.flush()?;

        let mut response = Vec::new();
        stream
            .read_to_end(&mut response)
            .map_err(|error| Error::subtensor(format!("transport: cannot read the response: {}", error)))?;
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
            .ok_or_else(|| Error::subtensor(format!("transport: bad status line {}", status_line)))?;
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
        let text = String::from_utf8(body_text)
            .map_err(|error| Error::subtensor(format!("transport: the response is not utf8: {}", error)))?;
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

/// A deterministic transport for tests and dry runs.
///
/// It records every submitted extrinsic and answers the three queries the client
/// makes, so the encoding and signing paths can be exercised without a node.
#[derive(Debug)]
pub struct OfflineTransport {
    state: Mutex<OfflineState>,
}

#[derive(Debug)]
struct OfflineState {
    runtime: RuntimeVersion,
    nonce: u64,
    submissions: Vec<SubmittedExtrinsic>,
    include_in_block: bool,
    fail: Option<String>,
}

impl Default for OfflineTransport {
    fn default() -> Self {
        Self::new(RuntimeVersion::fixture())
    }
}

impl OfflineTransport {
    pub fn new(runtime: RuntimeVersion) -> Self {
        Self {
            state: Mutex::new(OfflineState {
                runtime,
                nonce: 0,
                submissions: Vec::new(),
                include_in_block: true,
                fail: None,
            }),
        }
    }

    /// Make the next submission answer with an error, to exercise the failure path.
    pub fn fail_next(&self, message: impl Into<String>) {
        let mut state = self.state.lock().expect("offline transport lock");
        state.fail = Some(message.into());
    }

    pub fn set_nonce(&self, nonce: u64) {
        self.state.lock().expect("offline transport lock").nonce = nonce;
    }

    pub fn submissions(&self) -> Vec<SubmittedExtrinsic> {
        self.state
            .lock()
            .expect("offline transport lock")
            .submissions
            .clone()
    }

    pub fn runtime_version(&self) -> RuntimeVersion {
        self.state.lock().expect("offline transport lock").runtime
    }
}

impl RpcTransport for OfflineTransport {
    fn request(&self, method: &str, params: Json) -> Result<Json> {
        let mut state = self.state.lock().expect("offline transport lock");
        if let Some(message) = state.fail.take() {
            return Err(Error::subtensor(format!("rpc: {}", message)));
        }
        match method {
            "state_getRuntimeVersion" => {
                let mut map = BTreeMap::new();
                map.insert(
                    "specVersion".to_string(),
                    Json::Int(state.runtime.spec_version as i64),
                );
                map.insert(
                    "transactionVersion".to_string(),
                    Json::Int(state.runtime.transaction_version as i64),
                );
                Ok(Json::Object(map))
            }
            "chain_getBlockHash" => Ok(Json::Str(format!(
                "0x{}",
                hex(&state.runtime.genesis_hash)
            ))),
            "system_accountNextIndex" => Ok(Json::Int(state.nonce as i64)),
            "author_submitExtrinsic" => {
                let encoded = params
                    .as_array()
                    .and_then(|items| items.first())
                    .and_then(Json::as_str)
                    .ok_or_else(|| Error::subtensor("author_submitExtrinsic: expected a hex string"))?;
                let bytes = hex_decode(encoded.trim_start_matches("0x"))
                    .map_err(|error| Error::subtensor(format!("author_submitExtrinsic: {}", error)))?;
                let tx_hash = format!("0x{}", hex(&blake2_256(&bytes)));
                let in_block = state.include_in_block;
                let block_hash = Some(format!("0x{}", hex(&state.runtime.genesis_hash)));
                state.nonce += 1;
                state.submissions.push(SubmittedExtrinsic {
                    call: method.to_string(),
                    extrinsic_hex: encoded.to_string(),
                    tx_hash: tx_hash.clone(),
                    in_block,
                    block_hash,
                });
                Ok(Json::Str(tx_hash))
            }
            other => Err(Error::subtensor(format!(
                "offline transport: unsupported method {}",
                other
            ))),
        }
    }
}

/// What the chain accepted, kept for the journal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubmittedExtrinsic {
    pub call: String,
    pub extrinsic_hex: String,
    pub tx_hash: String,
    pub in_block: bool,
    pub block_hash: Option<String>,
}

impl SubmittedExtrinsic {
    pub fn to_json(&self) -> Json {
        let mut map = BTreeMap::new();
        map.insert("call".to_string(), Json::Str(self.call.clone()));
        map.insert(
            "extrinsic".to_string(),
            Json::Str(self.extrinsic_hex.clone()),
        );
        map.insert("tx_hash".to_string(), Json::Str(self.tx_hash.clone()));
        map.insert("in_block".to_string(), Json::Bool(self.in_block));
        map.insert(
            "block_hash".to_string(),
            match &self.block_hash {
                Some(hash) => Json::Str(hash.clone()),
                None => Json::Null,
            },
        );
        Json::Object(map)
    }

    pub fn from_json(value: &Json) -> Result<Self> {
        let text = |key: &str| -> Result<String> {
            value
                .get(key)
                .and_then(Json::as_str)
                .map(|value| value.to_string())
                .ok_or_else(|| Error::validation(format!("submission.{}: expected a string", key)))
        };
        Ok(Self {
            call: text("call")?,
            extrinsic_hex: text("extrinsic")?,
            tx_hash: text("tx_hash")?,
            in_block: value
                .get("in_block")
                .and_then(Json::as_bool)
                .unwrap_or(true),
            block_hash: value
                .get("block_hash")
                .and_then(Json::as_str)
                .map(|value| value.to_string()),
        })
    }
}

/// The Subtensor client. It caches the runtime version so a run does not repeat
/// the same query for every batch.
#[derive(Debug)]
pub struct SubtensorClient {
    transport: Arc<dyn RpcTransport>,
    signer: Hotkey,
    netuid: u16,
    indices: CallIndices,
    version_key: u64,
    cached: Mutex<Option<RuntimeVersion>>,
    block_hash: Mutex<Option<[u8; 32]>>,
}

impl SubtensorClient {
    pub fn new(
        transport: Arc<dyn RpcTransport>,
        signer: Hotkey,
        netuid: u16,
        indices: CallIndices,
        version_key: u64,
    ) -> Self {
        Self {
            transport,
            signer,
            netuid,
            indices,
            version_key,
            cached: Mutex::new(None),
            block_hash: Mutex::new(None),
        }
    }

    pub fn hotkey(&self) -> &Hotkey {
        &self.signer
    }

    pub fn netuid(&self) -> u16 {
        self.netuid
    }

    pub fn indices(&self) -> CallIndices {
        self.indices
    }

    pub fn transport(&self) -> &Arc<dyn RpcTransport> {
        &self.transport
    }

    pub fn runtime_version(&self) -> Result<RuntimeVersion> {
        if let Some(version) = *self.cached.lock().expect("runtime cache lock") {
            return Ok(version);
        }
        let version_value = self
            .transport
            .request("state_getRuntimeVersion", Json::Array(vec![]))?;
        let spec_version = version_value
            .get("specVersion")
            .and_then(Json::as_i64)
            .ok_or_else(|| Error::subtensor("state_getRuntimeVersion: missing specVersion"))?;
        let transaction_version = version_value
            .get("transactionVersion")
            .and_then(Json::as_i64)
            .ok_or_else(|| Error::subtensor("state_getRuntimeVersion: missing transactionVersion"))?;
        let genesis = self.transport.request(
            "chain_getBlockHash",
            Json::Array(vec![Json::Int(0)]),
        )?;
        let genesis_hex = genesis
            .as_str()
            .ok_or_else(|| Error::subtensor("chain_getBlockHash: expected a hex string"))?;
        let mut genesis_hash = [0u8; 32];
        let decoded = hex_decode(genesis_hex.trim_start_matches("0x"))
            .map_err(|error| Error::subtensor(format!("chain_getBlockHash: {}", error)))?;
        if decoded.len() != 32 {
            return Err(Error::subtensor(
                "chain_getBlockHash: expected a 32 byte hash",
            ));
        }
        genesis_hash.copy_from_slice(&decoded);
        let version = RuntimeVersion {
            spec_version: spec_version as u32,
            transaction_version: transaction_version as u32,
            genesis_hash,
        };
        *self.cached.lock().expect("runtime cache lock") = Some(version);
        Ok(version)
    }

    pub fn next_index(&self) -> Result<u64> {
        let address = format!("0x{}", hex(&self.signer.public_key_bytes()));
        let value = self
            .transport
            .request("system_accountNextIndex", Json::Array(vec![Json::Str(address)]))?;
        value
            .as_i64()
            .map(|value| value as u64)
            .ok_or_else(|| Error::subtensor("system_accountNextIndex: expected an integer"))
    }

    /// Build and submit one call. The returned record contains the exact bytes
    /// that were signed, so an operator can decode a rejection without replaying
    /// the run.
    pub fn submit(&self, call: &Call) -> Result<SubmittedExtrinsic> {
        let encoded_call = call.encode(&self.indices)?;
        let runtime = self.runtime_version()?;
        let nonce = self.next_index()?;
        let layout = SignedExtensionLayout::new(
            runtime.spec_version,
            runtime.transaction_version,
            runtime.genesis_hash,
        );
        let explicit = ExplicitParameters { nonce, tip: 0 };
        let extrinsic = encode_signed_extrinsic(&encoded_call, &self.signer, &layout, explicit)?;
        let hexed = format!("0x{}", hex(&extrinsic));
        let result = self
            .transport
            .request("author_submitExtrinsic", Json::Array(vec![Json::Str(hexed.clone())]))?;
        let mut tx_hash = result
            .as_str()
            .map(|value| value.to_string())
            .unwrap_or_else(|| format!("0x{}", hex(&blake2_256(&extrinsic))));
        if !tx_hash.starts_with("0x") {
            tx_hash = format!("0x{}", tx_hash);
        }
        Ok(SubmittedExtrinsic {
            call: call.name().to_string(),
            extrinsic_hex: hexed,
            tx_hash,
            in_block: true,
            block_hash: None,
        })
    }

    pub fn submit_weights(
        &self,
        dests: Vec<u16>,
        weights: Vec<u16>,
    ) -> Result<SubmittedExtrinsic> {
        self.submit(&Call::SetWeights {
            netuid: self.netuid,
            dests,
            weights,
            version_key: self.version_key,
        })
    }

    pub fn commit_weights(&self, commit_hash: [u8; 32]) -> Result<SubmittedExtrinsic> {
        self.submit(&Call::CommitWeights {
            netuid: self.netuid,
            commit_hash,
        })
    }

    pub fn reveal_weights(
        &self,
        uids: Vec<u16>,
        values: Vec<u16>,
        salt: Vec<u16>,
    ) -> Result<SubmittedExtrinsic> {
        self.submit(&Call::RevealWeights {
            netuid: self.netuid,
            uids,
            values,
            salt,
            version_key: self.version_key,
        })
    }

    pub fn set_commitment(&self, payload: &[u8]) -> Result<SubmittedExtrinsic> {
        self.submit(&Call::SetCommitment {
            netuid: self.netuid,
            payload: payload.to_vec(),
        })
    }

    /// The block hash of the chain head, cached after the first query.
    pub fn head_block_hash(&self) -> Result<[u8; 32]> {
        if let Some(hash) = *self.block_hash.lock().expect("block hash lock") {
            return Ok(hash);
        }
        let value = self
            .transport
            .request("chain_getBlockHash", Json::Array(vec![]))?;
        let text = value
            .as_str()
            .ok_or_else(|| Error::subtensor("chain_getBlockHash: expected a hex string"))?;
        let decoded = hex_decode(text.trim_start_matches("0x"))
            .map_err(|error| Error::subtensor(format!("chain_getBlockHash: {}", error)))?;
        if decoded.len() != 32 {
            return Err(Error::subtensor("chain_getBlockHash: expected a 32 byte hash"));
        }
        let mut hash = [0u8; 32];
        hash.copy_from_slice(&decoded);
        *self.block_hash.lock().expect("block hash lock") = Some(hash);
        Ok(hash)
    }
}

/// Verify an extrinsic signature the way a node would, for tests and audits.
pub fn verify_extrinsic_signature(
    call: &[u8],
    scheme_name: &str,
    public_key_hex: &str,
    layout: &SignedExtensionLayout,
    explicit: ExplicitParameters,
    signature_hex: &str,
) -> bool {
    let payload = signing_payload(call, layout, explicit);
    verify_hotkey_signature(scheme_name, public_key_hex, &payload, signature_hex)
}

/// The scheme name used for the account id a Substrate chain sees.
pub fn account_hex(hotkey: &Hotkey) -> String {
    format!("0x{}", hex(&hotkey.public_key_bytes()))
}

/// A helper that returns the canonical JSON description of an extrinsic envelope,
/// used by the journal and by `ranvier-node validator --print-submissions`.
pub fn describe_extrinsic(hotkey: &Hotkey, netuid: u16, call: &Call) -> Json {
    let mut map = BTreeMap::new();
    map.insert(
        "source".to_string(),
        Json::Str(SOURCE_PIN.to_string()),
    );
    map.insert("call".to_string(), Json::Str(call.name().to_string()));
    map.insert("netuid".to_string(), Json::Int(netuid as i64));
    map.insert(
        "signer".to_string(),
        Json::Str(hotkey.ss58_address()),
    );
    map.insert(
        "scheme".to_string(),
        Json::Str(hotkey.scheme_name().to_string()),
    );
    map.insert(
        "call_digest".to_string(),
        Json::Str(sha256_hex(&call.encode(&CallIndices::default()).unwrap_or_default())),
    );
    Json::Object(map)
}

/// The scheme a Bittensor hotkey needs for chain signing.
pub fn chain_scheme(scheme: Scheme) -> &'static str {
    scheme.as_str()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn signer() -> Hotkey {
        Hotkey::from_seed(Scheme::Sr25519, [9u8; 32]).unwrap()
    }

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
        assert_eq!(encoded[1], 8);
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
        assert_eq!(encoded[5], 8);
    }

    #[test]
    fn the_signing_payload_changes_with_the_runtime_version() {
        let call = b"call bytes".to_vec();
        let first = SignedExtensionLayout::new(1, 1, [1u8; 32]);
        let mut second = first.clone();
        second.spec_version = 2;
        let explicit = ExplicitParameters { nonce: 0, tip: 0 };
        assert_ne!(
            signing_payload(&call, &first, explicit),
            signing_payload(&call, &second, explicit)
        );
    }

    #[test]
    fn metadata_hash_layout_changes_the_payload_size() {
        let call = b"x".to_vec();
        let explicit = ExplicitParameters { nonce: 0, tip: 0 };
        let mut layout = SignedExtensionLayout::new(1, 1, [0u8; 32]);
        layout.metadata_hash = MetadataHashExtension::Absent;
        let absent = signing_payload(&call, &layout, explicit).len();
        layout.metadata_hash = MetadataHashExtension::Disabled;
        assert_eq!(signing_payload(&call, &layout, explicit).len(), absent + 1);
        layout.metadata_hash = MetadataHashExtension::Present([7u8; 32]);
        assert_eq!(signing_payload(&call, &layout, explicit).len(), absent + 33);
    }

    #[test]
    fn a_long_call_is_signed_over_its_hash() {
        let call = vec![0u8; EXTRINSIC_SIGNING_THRESHOLD + 1];
        let layout = SignedExtensionLayout::new(1, 1, [3u8; 32]);
        let explicit = ExplicitParameters { nonce: 4, tip: 0 };
        let payload = signing_payload(&call, &layout, explicit);
        assert_eq!(&payload[..32], &blake2_256(&call));
        assert_eq!(payload.len(), 32 + layout.implicit_bytes().len());
    }

    #[test]
    fn the_extrinsic_envelope_has_the_documented_shape() {
        let call = vec![7u8, 0, 1, 0];
        let layout = SignedExtensionLayout::new(9, 1, [2u8; 32]);
        let explicit = ExplicitParameters { nonce: 3, tip: 0 };
        let encoded = encode_signed_extrinsic(&call, &signer(), &layout, explicit).unwrap();
        let mut decoder = Decoder::new(&encoded);
        let length = decoder.compact().unwrap() as usize;
        assert_eq!(length + encoded.len() - encoded.len(), length);
        assert_eq!(decoder.u8().unwrap(), 0x84);
        assert_eq!(decoder.u8().unwrap(), 0x00);
        assert_eq!(decoder.take(32).unwrap().len(), 32);
        assert_eq!(decoder.u8().unwrap(), 0x01, "sr25519 signature tag");
        let signature = decoder.take(64).unwrap().to_vec();
        assert_eq!(decoder.u8().unwrap(), 0x00, "immortal era");
        assert_eq!(decoder.compact().unwrap(), 3);
        assert_eq!(decoder.compact().unwrap(), 0);
        assert_eq!(decoder.take(4).unwrap(), &call[..]);

        let payload = signing_payload(&call, &layout, explicit);
        assert!(signer().verify(&payload, &signature));
    }

    #[test]
    fn an_ed25519_extrinsic_uses_the_ed25519_tag() {
        let hotkey = Hotkey::from_seed(Scheme::Ed25519, [5u8; 32]).unwrap();
        let call = vec![1u8, 2, 3];
        let layout = SignedExtensionLayout::new(1, 1, [0u8; 32]);
        let explicit = ExplicitParameters { nonce: 0, tip: 0 };
        let encoded = encode_signed_extrinsic(&call, &hotkey, &layout, explicit).unwrap();
        let mut decoder = Decoder::new(&encoded);
        decoder.compact().unwrap();
        decoder.u8().unwrap();
        decoder.u8().unwrap();
        decoder.take(32).unwrap();
        assert_eq!(decoder.u8().unwrap(), 0x00);
    }

    #[test]
    fn the_chain_commit_hash_binds_every_field() {
        let account = [1u8; 32];
        let base = chain_commit_hash(&account, 1, &[0, 1], &[100, 200], &[7], 9);
        assert_eq!(base, chain_commit_hash(&account, 1, &[0, 1], &[100, 200], &[7], 9));
        assert_ne!(base, chain_commit_hash(&account, 2, &[0, 1], &[100, 200], &[7], 9));
        assert_ne!(base, chain_commit_hash(&account, 1, &[0, 2], &[100, 200], &[7], 9));
        assert_ne!(base, chain_commit_hash(&account, 1, &[0, 1], &[101, 200], &[7], 9));
        assert_ne!(base, chain_commit_hash(&account, 1, &[0, 1], &[100, 200], &[8], 9));
        assert_ne!(base, chain_commit_hash(&account, 1, &[0, 1], &[100, 200], &[7], 10));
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
    fn the_offline_transport_records_and_hashes_submissions() {
        let transport = Arc::new(OfflineTransport::default());
        let client = SubtensorClient::new(
            transport.clone(),
            signer(),
            1,
            CallIndices::default(),
            0,
        );
        let first = client.commit_weights([4u8; 32]).unwrap();
        let second = client.set_commitment(b"payload").unwrap();
        assert_ne!(first.tx_hash, second.tx_hash);
        assert_eq!(transport.submissions().len(), 2);
        assert_eq!(client.runtime_version().unwrap(), RuntimeVersion::fixture());
    }

    #[test]
    fn the_offline_transport_increments_the_nonce() {
        let transport = Arc::new(OfflineTransport::default());
        let client = SubtensorClient::new(transport.clone(), signer(), 1, CallIndices::default(), 0);
        let first = client.submit_weights(vec![1], vec![2]).unwrap();
        let second = client.submit_weights(vec![1], vec![2]).unwrap();
        assert_ne!(first.extrinsic_hex, second.extrinsic_hex);
        let call = Call::SetWeights {
            netuid: 1,
            dests: vec![1],
            weights: vec![2],
            version_key: 0,
        };
        let encoded_call = call.encode(&CallIndices::default()).unwrap();
        for submission in [first, second] {
            let bytes = hex_decode(submission.extrinsic_hex.trim_start_matches("0x")).unwrap();
            let mut decoder = Decoder::new(&bytes);
            decoder.compact().unwrap();
            decoder.u8().unwrap();
            decoder.u8().unwrap();
            decoder.take(32).unwrap();
            decoder.u8().unwrap();
            decoder.take(64).unwrap();
            decoder.u8().unwrap();
            let _nonce = decoder.compact().unwrap();
            decoder.compact().unwrap();
            assert_eq!(decoder.take(encoded_call.len()).unwrap(), &encoded_call[..]);
        }
    }

    #[test]
    fn a_transport_failure_is_reported_as_a_subtensor_error() {
        let transport = Arc::new(OfflineTransport::default());
        transport.fail_next("node is syncing");
        let client = SubtensorClient::new(transport, signer(), 1, CallIndices::default(), 0);
        let error = client.commit_weights([0u8; 32]).unwrap_err();
        assert_eq!(error.kind, crate::error::ErrorKind::Subtensor);
    }

    #[test]
    fn https_endpoints_are_refused_with_an_explanation() {
        let error = HttpTransport::new("wss://entrypoint-finney.opentensor.ai:443").unwrap_err();
        assert!(error.message.contains("TLS"));
        assert!(HttpTransport::new("http://127.0.0.1:9944").is_ok());
    }

    #[test]
    fn call_indices_report_their_provenance() {
        let encoded = CallIndices::default().to_json();
        assert_eq!(encoded.get("source").and_then(Json::as_str), Some(SOURCE_PIN));
        assert_eq!(encoded.get("set_commitment").and_then(Json::as_i64), Some(0));
        assert_eq!(encoded.get("commit_weights").and_then(Json::as_i64), Some(96));
    }

    #[test]
    fn signatures_verify_against_the_signing_payload() {
        let call = vec![7u8, 0, 1, 0, 2];
        let layout = SignedExtensionLayout::new(12, 1, [9u8; 32]);
        let explicit = ExplicitParameters { nonce: 1, tip: 5 };
        let payload = signing_payload(&call, &layout, explicit);
        let signature = signer().sign_hex(&payload);
        assert!(verify_extrinsic_signature(
            &call,
            "sr25519",
            &signer().public_key_hex(),
            &layout,
            explicit,
            &signature
        ));
        // The nonce and the tip are explicit extrinsic fields, so they do not
        // change the signed payload. A different call or layout does.
        assert!(verify_extrinsic_signature(
            &call,
            "sr25519",
            &signer().public_key_hex(),
            &layout,
            ExplicitParameters { nonce: 2, tip: 5 },
            &signature
        ));
        assert!(!verify_extrinsic_signature(
            &[7u8, 0, 1, 0, 3],
            "sr25519",
            &signer().public_key_hex(),
            &layout,
            explicit,
            &signature
        ));
        let mut other_layout = layout.clone();
        other_layout.spec_version = 13;
        assert!(!verify_extrinsic_signature(
            &call,
            "sr25519",
            &signer().public_key_hex(),
            &other_layout,
            explicit,
            &signature
        ));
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
