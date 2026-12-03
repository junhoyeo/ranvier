#[rustfmt::skip]
#[path = "upstream/lib.rs"]
mod upstream;
pub use upstream::*;

use move_core_types::account_address::AccountAddress;
use sha3::{Digest, Sha3_256};

/// Supported variants of the pinned `SessionId`, for sequence-number script transactions only.
#[repr(u8)]
pub enum SessionPhase {
    Txn = 0,
    Prologue = 3,
    Epilogue = 4,
}

/// Match `SessionId::{txn,prologue,epilogue}_meta(...).txn_hash()` for this transaction kind.
/// Call only with fields bound to the signed transaction, never an independently supplied hash.
pub fn sequence_script_session_hash(
    stage: SessionPhase,
    sender: AccountAddress,
    sequence_number: u64,
    script_code: &[u8],
) -> [u8; 32] {
    // Each supported enum index is a single ULEB128 byte. script_hash is a BCS vector.
    let script_hash = Sha3_256::digest(script_code);
    let session =
        bcs::to_bytes(&(stage as u8, sender, sequence_number, script_hash.as_slice())).unwrap();
    let mut hasher = Sha3_256::new();
    hasher.update(Sha3_256::digest(b"APTOS::SessionId"));
    hasher.update(session);
    hasher.finalize().into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sequence_script_phases_match_full_vm() {
        let sender = AccountAddress::from_hex_literal(
            "0x8fe00e46afcea09f642e0f71c73b7b8a853c49283494ec1401a463dffd463cdb",
        )
        .unwrap();
        let script = include_bytes!("../../move-core-session/fixture/payment-loader/agent_pay.mv");
        for (phase, expected) in [
            (
                SessionPhase::Prologue,
                "d085803eaee86ef24081508df69151d57c34b0289657399d37f89903bbf28adc",
            ),
            (
                SessionPhase::Txn,
                "a99615fc255c5e6fcaac8fdf71653fdf81e20c11fac9e0e3d4806ebb510de9b4",
            ),
            (
                SessionPhase::Epilogue,
                "c1715612b78f4ab6374ce65f33f2f588ae961e3fa839ab4e980a40e5e7e6c12b",
            ),
        ] {
            let bytes = sequence_script_session_hash(phase, sender, 1, script);
            let hex: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
            assert_eq!(hex, expected);
        }
    }
}
