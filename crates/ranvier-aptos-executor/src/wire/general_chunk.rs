// SPDX-License-Identifier: AGPL-3.0-or-later
//! Cold, serial replay of an arbitrary signed-Move chunk over an authenticated
//! sparse parent. This is a diagnostic primitive, not a v3 transition or a
//! production admission rule.
//!
//! The authenticated root binds state keys and values. The supplied parent
//! version is an external candidate used for state-slot timestamps and
//! post-version arithmetic; a sparse-Merkle witness does not authenticate it.
//! Neither root authentication nor that external version binds hotness or
//! storage usage: every state view used here reports
//! [`StateStorageUsage::Untracked`]. Consequently, a successful replay does not
//! establish storage-usage or fee equivalence with an Aptos ledger. It also does
//! not establish data availability, forced-inclusion handling, publication
//! lineage, verifier lineage, output accounting, or v3 settlement context.
//!
//! There is no publish-then-call sparse replay fixture for this diagnostic
//! primitive. The checked-in regression covers the captured payment fixture;
//! ordinary user module publication remains allowed by the output guard but is
//! not evidence of publication or verifier lineage.
//!
//! Execution always uses the cold VM path. In particular, this module does not
//! use the diagnostic assumed-verified-parent path: an authenticated module row
//! alone is not evidence that the module was verified under a bound config.

use crate::{
    authenticated_state::{CumulativeOverlay, WitnessState, MAX_WITNESS_BYTES},
    vm::CheckedForExecution,
    AptosExecutor, ExecutionSettings,
};
use anyhow::{ensure, Context, Result};
use aptos_crypto::HashValue;
use aptos_types::{
    chain_id::ChainId,
    on_chain_config::OnChainConfig,
    transaction::{SignedTransaction, TransactionOutput, TransactionStatus},
};
use ranvier_core::Mode;

/// Domain of [`Replay::diagnostic_bytes`]. These bytes are deliberately not a
/// v3 public-value record and must not be passed to a recursive settlement
/// verifier.
pub const DIAGNOSTIC_DOMAIN: &[u8] = b"ranvier/general-move-chunk/diagnostic/v1\0";

/// Local defensive input bounds. They are not consensus constants and do not
/// turn this diagnostic replay into a qualified execution profile.
pub const MAX_SIGNED_BCS_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_TRANSACTIONS: usize = 1024;
pub const MAX_OUTPUT_BCS_BYTES: usize = 8 * 1024 * 1024;
const REQUEST_FRAMING_BYTES: usize = 128;

/// Bounded request framing for a guest or host caller. The root is checked by
/// sparse-Merkle proofs in the witness. `parent_version` is an external
/// candidate carried into the cold state view; the witness does not authenticate
/// it.
#[derive(Clone, Debug, serde::Deserialize, serde::Serialize)]
pub struct Request {
    pub parent_root: HashValue,
    pub parent_version: u64,
    pub witness_bcs: Vec<u8>,
    /// Canonical BCS of `Vec<SignedTransaction>` in the exact execution order.
    pub signed_bcs: Vec<u8>,
}

impl Request {
    /// Canonically encode a bounded replay request.
    pub fn encode(&self) -> Result<Vec<u8>> {
        validate_request_sizes(self.witness_bcs.len(), self.signed_bcs.len())?;
        let bytes = bcs::to_bytes(self)?;
        ensure!(
            bytes.len() <= max_request_bytes(),
            "oversized general Move replay request"
        );
        Ok(bytes)
    }

    /// Decode one canonical bounded request. Size checks precede BCS decoding
    /// so an untrusted outer record cannot cause a large allocation here.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        ensure!(
            bytes.len() <= max_request_bytes(),
            "oversized general Move replay request"
        );
        let request: Self =
            bcs::from_bytes(bytes).context("invalid general Move replay request")?;
        ensure!(
            bcs::to_bytes(&request)? == bytes,
            "noncanonical general Move replay request"
        );
        validate_request_sizes(request.witness_bcs.len(), request.signed_bcs.len())?;
        Ok(request)
    }
}

/// Facts derived from a successful cold replay. `outputs_bcs` is canonical BCS
/// of the complete VM outputs. `diagnostic_bytes()` commits only facts derived
/// from the request and those outputs; it contains no caller-supplied result.
#[derive(Clone, Debug)]
pub struct Replay {
    pub parent_root: HashValue,
    pub parent_version: u64,
    pub post_root: HashValue,
    pub post_version: u64,
    pub input_count: u64,
    pub kept_count: u64,
    pub signed_sha3_256: HashValue,
    pub outputs_sha3_256: HashValue,
    pub outputs_bcs: Vec<u8>,
    witness_sha3_256: HashValue,
}

impl Replay {
    /// Fixed-width, domain-separated diagnostic facts. The layout is:
    /// `domain || parent_root || parent_version_be || witness_sha3 ||
    /// signed_sha3 || post_root || post_version_be || input_count_be ||
    /// kept_count_be || outputs_sha3`.
    pub fn diagnostic_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(DIAGNOSTIC_DOMAIN.len() + 32 * 5 + 8 * 4);
        bytes.extend_from_slice(DIAGNOSTIC_DOMAIN);
        bytes.extend_from_slice(self.parent_root.as_ref());
        bytes.extend_from_slice(&self.parent_version.to_be_bytes());
        bytes.extend_from_slice(self.witness_sha3_256.as_ref());
        bytes.extend_from_slice(self.signed_sha3_256.as_ref());
        bytes.extend_from_slice(self.post_root.as_ref());
        bytes.extend_from_slice(&self.post_version.to_be_bytes());
        bytes.extend_from_slice(&self.input_count.to_be_bytes());
        bytes.extend_from_slice(&self.kept_count.to_be_bytes());
        bytes.extend_from_slice(self.outputs_sha3_256.as_ref());
        bytes
    }
}

/// Verify the bounded canonical request and execute it through the cold,
/// one-worker VM. Any discard or retry output rejects the whole replay; every
/// `Keep`, including a kept Move abort or out-of-gas outcome, is preserved.
pub fn execute(request: &Request) -> Result<Replay> {
    validate_request_sizes(request.witness_bcs.len(), request.signed_bcs.len())?;
    let state = WitnessState::new(
        request.parent_root,
        request.parent_version,
        &request.witness_bcs,
    )?;
    execute_parts(
        &state,
        request.parent_root,
        request.parent_version,
        &request.witness_bcs,
        &request.signed_bcs,
    )
}

/// Decode one bounded canonical request and execute it. This is the suitable
/// entry point for a guest that receives one outer record.
pub fn execute_bytes(bytes: &[u8]) -> Result<Replay> {
    execute(&Request::decode(bytes)?)
}

fn execute_parts(
    state: &WitnessState,
    parent_root: HashValue,
    parent_version: u64,
    witness_bcs: &[u8],
    signed_bcs: &[u8],
) -> Result<Replay> {
    ensure!(
        state.root() == parent_root && state.version() == parent_version,
        "wrong authenticated parent"
    );
    validate_request_sizes(witness_bcs.len(), signed_bcs.len())?;

    let transactions = decode_signed(signed_bcs)?;
    let chain = ChainId::fetch_config(state).context("missing or invalid chain config")?;
    let checked = transactions
        .into_iter()
        .enumerate()
        .map(|(index, transaction)| {
            ensure!(
                transaction.chain_id() == chain,
                "transaction {index}: chain id mismatch"
            );
            CheckedForExecution::check(transaction)
                .with_context(|| format!("transaction {index}: invalid signature"))
        })
        .collect::<Result<Vec<_>>>()?;

    let input_count = u64::try_from(checked.len()).context("transaction count overflow")?;
    let executor = AptosExecutor::new_local_sparse_qualification(ExecutionSettings {
        concurrency_level: 1,
        max_gas_per_block: u64::try_from(MAX_TRANSACTIONS)?
            .checked_mul(2_000_000)
            .context("diagnostic block gas cap overflow")?,
    })?;
    let outputs = executor.execute_checked(state, checked, Mode::SequentialOnly)?;
    ensure!(
        outputs.len() == usize::try_from(input_count)?,
        "VM output count"
    );
    validate_keep_outputs(&outputs)?;

    // The guard sees the immediate post-state of preceding outputs; this is
    // necessary for resource-group member protection and any future stateful
    // output rule. `roots_after` separately authenticates old values and
    // derives the ordered roots.
    let mut overlay = CumulativeOverlay::new(state);
    for output in &outputs {
        super::general_user_output::check_user_output(&overlay, output, &[])?;
        overlay.apply(output)?;
    }
    let roots = state.roots_after(&outputs)?;
    state.ensure_no_extra()?;
    let post_root = *roots.last().context("no post root")?;
    let kept_count = u64::try_from(outputs.len())?;
    let post_version = parent_version
        .checked_add(kept_count)
        .context("post version overflow")?;
    let outputs_bcs = encode_outputs(&outputs)?;

    Ok(Replay {
        parent_root,
        parent_version,
        post_root,
        post_version,
        input_count,
        kept_count,
        signed_sha3_256: HashValue::sha3_256_of(signed_bcs),
        outputs_sha3_256: HashValue::sha3_256_of(&outputs_bcs),
        outputs_bcs,
        witness_sha3_256: HashValue::sha3_256_of(witness_bcs),
    })
}

fn decode_signed(bytes: &[u8]) -> Result<Vec<SignedTransaction>> {
    ensure!(
        !bytes.is_empty() && bytes.len() <= MAX_SIGNED_BCS_BYTES,
        "invalid signed BCS size"
    );
    let transactions: Vec<SignedTransaction> =
        bcs::from_bytes(bytes).context("invalid signed transaction vector")?;
    ensure!(
        !transactions.is_empty() && transactions.len() <= MAX_TRANSACTIONS,
        "invalid transaction count"
    );
    ensure!(
        bcs::to_bytes(&transactions)? == bytes,
        "noncanonical signed transaction vector"
    );
    Ok(transactions)
}

/// Reject outputs that cannot be committed by the authenticated-root path.
/// Kept execution failures are valid Aptos outcomes and remain part of the
/// encoded output vector.
fn validate_keep_outputs(outputs: &[TransactionOutput]) -> Result<()> {
    for (index, output) in outputs.iter().enumerate() {
        ensure!(
            matches!(output.status(), TransactionStatus::Keep(_)),
            "general Move replay requires transaction {index} to be kept"
        );
    }
    Ok(())
}

fn encode_outputs(outputs: &[TransactionOutput]) -> Result<Vec<u8>> {
    let size = bcs::serialized_size(&outputs)?;
    ensure!(size <= MAX_OUTPUT_BCS_BYTES, "oversized VM output BCS");
    Ok(bcs::to_bytes(&outputs)?)
}

fn validate_request_sizes(witness_len: usize, signed_len: usize) -> Result<()> {
    ensure!(
        witness_len > 0 && witness_len <= MAX_WITNESS_BYTES,
        "invalid witness size"
    );
    ensure!(
        signed_len > 0 && signed_len <= MAX_SIGNED_BCS_BYTES,
        "invalid signed BCS size"
    );
    let total = witness_len
        .checked_add(signed_len)
        .and_then(|value| value.checked_add(REQUEST_FRAMING_BYTES))
        .context("general Move replay request size overflow")?;
    ensure!(
        total <= max_request_bytes(),
        "oversized general Move replay request"
    );
    Ok(())
}

const fn max_request_bytes() -> usize {
    MAX_WITNESS_BYTES + MAX_SIGNED_BCS_BYTES + REQUEST_FRAMING_BYTES
}

#[cfg(test)]
mod tests {
    use super::*;
    use aptos_crypto::ed25519::Ed25519Signature;
    use aptos_types::{
        transaction::{
            authenticator::{AccountAuthenticator, TransactionAuthenticator},
            ExecutionStatus, TransactionAuxiliaryData,
        },
        write_set::WriteSet,
    };
    use move_core_types::vm_status::{AbortLocation, StatusCode};

    const ROOT: &str = "093ca30c7397760039de7f22b83946b4273a4684578219bf7d54eae3ed7ca9cc";
    const POST_ROOT: &str = "a160f32c073480cf59701d42b19d8fba39ca9f0e9ed02e6fa941cf215fdde480";

    fn request() -> Request {
        Request {
            parent_root: HashValue::from_hex(ROOT).unwrap(),
            parent_version: 7,
            witness_bcs: include_bytes!("../../fixtures/chain184-batch-warm/witness.bcs").to_vec(),
            signed_bcs: include_bytes!("../../fixtures/chain184-batch-warm/transactions.bcs")
                .to_vec(),
        }
    }

    #[test]
    fn replay_matches_cold_fixture_and_binds_all_observed_bytes() {
        let _guard = crate::VERIFIER_TEST_LOCK
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let request = trimmed_fixture_request();
        let replay = execute(&request).unwrap();
        assert_eq!(
            replay.outputs_bcs,
            include_bytes!("../../fixtures/chain184-batch-warm/outputs.bcs")
        );
        assert_eq!(replay.post_root, HashValue::from_hex(POST_ROOT).unwrap());
        assert_eq!(replay.post_version, 8);
        assert_eq!(replay.input_count, 1);
        assert_eq!(replay.kept_count, 1);
        let expected = {
            let mut bytes = DIAGNOSTIC_DOMAIN.to_vec();
            bytes.extend_from_slice(request.parent_root.as_ref());
            bytes.extend_from_slice(&7u64.to_be_bytes());
            bytes.extend_from_slice(HashValue::sha3_256_of(&request.witness_bcs).as_ref());
            bytes.extend_from_slice(HashValue::sha3_256_of(&request.signed_bcs).as_ref());
            bytes.extend_from_slice(replay.post_root.as_ref());
            bytes.extend_from_slice(&8u64.to_be_bytes());
            bytes.extend_from_slice(&1u64.to_be_bytes());
            bytes.extend_from_slice(&1u64.to_be_bytes());
            bytes.extend_from_slice(HashValue::sha3_256_of(&replay.outputs_bcs).as_ref());
            bytes
        };
        assert_eq!(replay.diagnostic_bytes(), expected);
    }

    /// The captured payment witness also carries rows used by its specialized
    /// qualification path. Generic replay deliberately refuses those surplus
    /// openings. Build a deterministic minimal fixture from the exact cold
    /// path's audited reads, then run the public entry point again below.
    fn trimmed_fixture_request() -> Request {
        let request = request();
        let state = WitnessState::new(
            request.parent_root,
            request.parent_version,
            &request.witness_bcs,
        )
        .unwrap();
        let error = execute_parts(
            &state,
            request.parent_root,
            request.parent_version,
            &request.witness_bcs,
            &request.signed_bcs,
        )
        .unwrap_err();
        assert!(format!("{error:#}").contains("unused witness row"));
        let used = state.accessed_keys().unwrap();
        let rows: Vec<crate::authenticated_state::WitnessRow> =
            bcs::from_bytes(&request.witness_bcs).unwrap();
        assert!(used.len() < rows.len(), "fixture must contain surplus rows");
        let rows: Vec<_> = rows
            .into_iter()
            .filter(|row| used.contains(&row.key))
            .collect();
        let witness_bcs = bcs::to_bytes(&rows).unwrap();
        assert!(witness_bcs.len() < request.witness_bcs.len());
        Request {
            witness_bcs,
            ..request
        }
    }

    #[test]
    fn rejects_captured_fixture_with_surplus_witness_rows() {
        let _guard = crate::VERIFIER_TEST_LOCK
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let error = format!("{:#}", execute(&request()).unwrap_err());
        assert!(error.contains("unused witness row"), "{error}");
    }

    #[test]
    fn rejects_wrong_parent_trailing_bytes_invalid_signature_and_oversize() {
        let _guard = crate::VERIFIER_TEST_LOCK
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let mut wrong = request();
        wrong.parent_root = HashValue::zero();
        assert!(execute(&wrong).is_err());

        let mut trailing = request();
        trailing.signed_bcs.push(0);
        assert!(execute(&trailing).is_err());

        let altered = request_with_invalid_signature();
        let error = format!("{:#}", execute(&altered).unwrap_err());
        assert!(
            error.contains("transaction 0: invalid signature"),
            "{error}"
        );

        let mut oversized = request();
        oversized.signed_bcs.resize(MAX_SIGNED_BCS_BYTES + 1, 0);
        assert!(execute(&oversized).is_err());
    }

    #[test]
    fn request_wire_is_canonical_and_bounded_before_decode() {
        let request = request();
        let bytes = request.encode().unwrap();
        assert_eq!(
            Request::decode(&bytes).unwrap().signed_bcs,
            request.signed_bcs
        );
        let mut trailing = bytes.clone();
        trailing.push(0);
        assert!(Request::decode(&trailing).is_err());
        assert!(Request::decode(&vec![0; max_request_bytes() + 1]).is_err());
    }

    fn request_with_invalid_signature() -> Request {
        let mut request = request();
        let mut transactions = decode_signed(&request.signed_bcs).unwrap();
        let original = transactions.pop().unwrap();
        let TransactionAuthenticator::FeePayer {
            sender,
            secondary_signer_addresses,
            secondary_signers,
            fee_payer_address,
            fee_payer_signer,
        } = original.authenticator()
        else {
            panic!("fixture transaction must use a fee payer");
        };
        let AccountAuthenticator::Ed25519 {
            public_key,
            signature,
        } = sender
        else {
            panic!("fixture sender must use Ed25519");
        };
        let mut signature_bytes = signature.to_bytes();
        // Alter the R component, which preserves BCS shape but cannot preserve
        // the signature for the original raw transaction and public key.
        signature_bytes[0] ^= 1;
        let bad_sender = AccountAuthenticator::ed25519(
            public_key,
            Ed25519Signature::try_from(signature_bytes.as_slice()).unwrap(),
        );
        transactions.push(SignedTransaction::new_fee_payer(
            original.into_raw_transaction(),
            bad_sender,
            secondary_signer_addresses,
            secondary_signers,
            fee_payer_address,
            fee_payer_signer,
        ));
        request.signed_bcs = bcs::to_bytes(&transactions).unwrap();
        request
    }

    fn output(status: TransactionStatus) -> TransactionOutput {
        TransactionOutput::new(
            WriteSet::default(),
            vec![],
            0,
            status,
            TransactionAuxiliaryData::None,
        )
    }

    #[test]
    fn non_keep_outputs_are_rejected_but_kept_failures_are_accepted() {
        let kept_abort = output(TransactionStatus::Keep(ExecutionStatus::MoveAbort {
            location: AbortLocation::Script,
            code: 7,
            info: None,
        }));
        let kept_out_of_gas = output(TransactionStatus::Keep(ExecutionStatus::OutOfGas));
        assert!(validate_keep_outputs(&[kept_abort, kept_out_of_gas]).is_ok());

        for rejected in [
            output(TransactionStatus::Discard(StatusCode::INVALID_SIGNATURE)),
            output(TransactionStatus::Retry),
        ] {
            let error = format!("{:#}", validate_keep_outputs(&[rejected]).unwrap_err());
            assert!(error.contains("transaction 0 to be kept"), "{error}");
        }
    }
}
