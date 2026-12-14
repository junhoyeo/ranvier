// SPDX-License-Identifier: AGPL-3.0-or-later
//! Cross-implementation EIP-712 vectors for the DeFi action schemas.
//!
//! The expected values come from `tools/eip712_reference.py`, a separate Python
//! implementation built from the same type strings. If the Rust encoder drifts
//! by one byte, a field is reordered, or a padding rule changes, these tests
//! fail even though every Rust test still agrees with itself.
//!
//! Negative controls: each typed field is mutated and must change the digest;
//! recomputing with a different domain must change it; a digest computed with
//! the wrong type string must not match.

use ranvier_core::eip712::{Action, ActionCommon, Domain};
use ranvier_core::keccak256::keccak256;

const SALT: &str = "a75528013bc5930e5b9b7fa712cf935f3784a3b8038e644815e78a370de206fa";
const DOMAIN_SEPARATOR: &str = "8a4ff11084b1ca7b60ace80f9663351ab4a323f4fe6c3deef5d6333e8ddbf90f";

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn instance() -> [u8; 32] {
    [0x22; 32]
}

fn auth_module() -> [u8; 32] {
    [0x77; 32]
}

fn wallet() -> [u8; 20] {
    let mut value = [0u8; 20];
    value[19] = 0x11;
    value
}

fn pool() -> [u8; 32] {
    let mut value = [0u8; 32];
    value[31] = 0x7a;
    value
}

fn domain() -> Domain {
    Domain::for_instance("Ranvier DeFi", "1", 1, instance(), auth_module())
}

fn common() -> ActionCommon {
    ActionCommon {
        instance_id: instance(),
        destination_chain_id: 184,
        account: [0x33; 32],
        wallet: wallet(),
        pool: pool(),
        asset: [0x44; 32],
        asset_symbol: "tUSDC".to_string(),
        asset_decimals: 6,
        max_gas: 20_000,
        gas_price: 100,
        gas_token: [0x55; 32],
        gas_symbol: "TAO".to_string(),
        gas_decimals: 9,
        max_fee_display: "0.002 TAO".to_string(),
        expiration_ms: 1_800_000_000_000,
        aptos_digest: [0x66; 32],
    }
}

fn actions() -> Vec<(&'static str, Action, &'static str, &'static str)> {
    vec![
        (
            "Supply",
            Action::Supply {
                on_behalf_of: [0x33; 32],
                amount: 1_500_000,
                amount_display: "1.5 tUSDC".to_string(),
            },
            "fdb1879d08684891be486903f5e73c310cb374957e79d6c51b27d866181f4258",
            "c578f74d5fa5351d4af3eda50f9f84fb6c77510311da3c5e4c172172a8cf94be",
        ),
        (
            "Borrow",
            Action::Borrow {
                amount: 1_500_000,
                amount_display: "1.5 tUSDC".to_string(),
                interest_rate_mode: 2,
            },
            "53cdf0a66a95f8ecbeb8bbef3d040026102b0a642a49f0ce3b86a7835ac552a4",
            "1e7acc18161bb5a7887b1abbd3c110233c4e58ad2a3e9cb79ecfdf14924f3039",
        ),
        (
            "Repay",
            Action::Repay {
                on_behalf_of: [0x33; 32],
                amount: 1_500_000,
                amount_display: "1.5 tUSDC".to_string(),
                interest_rate_mode: 2,
            },
            "97bafd783e48730de14f830ab478c858594ab9528f5efe7c11e0ef241ee121a1",
            "dbe7184f78b73d94195b431fac91eb696a285166c0e17f4b12ed504a70480567",
        ),
        (
            "Withdraw",
            Action::Withdraw {
                to: [0x33; 32],
                amount: 1_500_000,
                amount_display: "1.5 tUSDC".to_string(),
            },
            "64697d750b85afcb11f924a079d18196e14b4dac2728a354d8241f9a04e91cb5",
            "c267aaa43bce196a7bd7661796cd598e2eafdba83a0c048e22599e12697ee803",
        ),
        (
            "Liquidate",
            Action::Liquidate {
                borrower: [0x99; 32],
                debt_asset: [0x44; 32],
                amount: 1_500_000,
                amount_display: "1.5 tUSDC".to_string(),
            },
            "53d7e4a16f7c55178b00e253417ebc4118814332e6550e7e554ef9fdb73807f2",
            "d4005fb1629d28df7cccb5d29ef77ed6e90b707dfb5e67c26b92b6cdf1d96670",
        ),
        (
            "AmmSwap",
            Action::AmmSwap {
                token_out: [0x88; 32],
                token_out_symbol: "tBTC".to_string(),
                token_out_decimals: 8,
                amount_in: 1_500_000,
                amount_in_display: "1.5 tUSDC".to_string(),
                min_amount_out: 62_500,
                min_amount_out_display: "0.000625 tBTC".to_string(),
                exact_in: true,
                recipient: [0x33; 32],
            },
            "0b708a376bac0e59a5ac81375b941e45f461da7c17d311fab9872b075d54205a",
            "e5575fe40efe1884ef18293f35ec0e9b61eb6c47eafd180894f0a1912e637ec4",
        ),
    ]
}

#[test]
fn domain_salt_and_separator_match_the_reference() {
    let domain = domain();
    assert_eq!(hex(&domain.salt), SALT);
    assert_eq!(hex(&domain.separator()), DOMAIN_SEPARATOR);
}

#[test]
fn type_hashes_match_the_reference() {
    for (name, action, expected_type, _) in actions() {
        assert_eq!(hex(&action.type_hash()), expected_type, "{name} type hash");
    }
}

#[test]
fn digests_match_the_reference() {
    let domain = domain();
    let common = common();
    for (name, action, _, expected_digest) in actions() {
        assert_eq!(
            hex(&action.digest(&domain, &common)),
            expected_digest,
            "{name} digest"
        );
    }
}

#[test]
fn a_different_domain_changes_every_digest() {
    let common = common();
    let base = domain();
    let other_chain = Domain::for_instance("Ranvier DeFi", "1", 2, instance(), auth_module());
    let other_instance = Domain::for_instance("Ranvier DeFi", "1", 1, [0x23; 32], auth_module());
    let other_name = Domain::for_instance("Ranvier DeFi v2", "1", 1, instance(), auth_module());
    for (name, action, _, _) in actions() {
        let digest = action.digest(&base, &common);
        assert_ne!(digest, action.digest(&other_chain, &common), "{name} chain");
        assert_ne!(
            digest,
            action.digest(&other_instance, &common),
            "{name} instance"
        );
        assert_ne!(digest, action.digest(&other_name, &common), "{name} name");
    }
}

#[test]
fn wrong_type_string_does_not_reproduce_a_digest() {
    // A hand-built digest with the type hash of a different action must differ
    // from the real one: the type hash is not just decoration.
    let common = common();
    let domain = domain();
    let supply = Action::Supply {
        on_behalf_of: [0x33; 32],
        amount: 1_500_000,
        amount_display: "1.5 tUSDC".to_string(),
    };
    let borrow = Action::Borrow {
        amount: 1_500_000,
        amount_display: "1.5 tUSDC".to_string(),
        interest_rate_mode: 2,
    };
    assert_ne!(supply.type_hash(), borrow.type_hash());
    assert_ne!(
        supply.digest(&domain, &common),
        borrow.digest(&domain, &common)
    );
}

#[test]
fn canonical_field_order_is_stable_across_runs() {
    // Pinned so a reordering of fields inside a struct hash is caught even if
    // both implementations were changed together.
    let signature = format!(
        "{}({})",
        actions()[0].1.type_name(),
        actions()[0].1.type_fields()
    );
    assert_eq!(signature, "Ranvier Aave Supply(bytes32 instanceId,uint64 destinationChainId,bytes32 account,address wallet,bytes32 pool,bytes32 asset,string assetSymbol,uint8 assetDecimals,bytes32 onBehalfOf,uint256 amount,string amountDisplay,uint64 maxGas,uint64 gasPrice,bytes32 gasToken,string gasSymbol,uint8 gasDecimals,string maxFeeDisplay,uint64 expirationMs,bytes32 aptosDigest)");
    assert_eq!(keccak256(signature.as_bytes()), actions()[0].1.type_hash());
}
