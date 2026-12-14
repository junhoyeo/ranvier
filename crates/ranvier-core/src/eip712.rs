//! EIP-712 typed DeFi actions.
//!
//! The wallet experiment in `wire::chain184_wallet` covers a TaoCoin transfer:
//! the wallet signs one typed `Transfer` message and the Move authenticator
//! rebuilds the transfer from the signed bytes. This module is the action
//! schema for the next step, a DeFi call that a wallet approves on screen and
//! the executor can bind to an exact Move entry function.
//!
//! It is deliberately dependency free so the digest can be reproduced byte for
//! byte by an independent implementation. The rules mirror
//! `docs/design/ETHEREUM-TYPED-ACTIONS.md`:
//!
//! * The domain salt commits to the instance and the authenticator module.
//! * The signed `aptosDigest` binds the whole Aptos transaction envelope.
//! * Every field the user sees is inside the struct, so no unsigned payload can
//!   drift from what was approved.
//! * Amount displays are exact decimals, never rounded.
//!
//! The module does not recover secp256k1 signatures; that stays with the
//! authenticator that already validates low-S and replay in the VM. It also
//! does not authorize funds: nothing here is admitted by a guest.

use crate::keccak256::keccak256;

/// Domain tag mixed into the EIP-712 salt.
pub const DOMAIN_SALT_TAG: &str = "ranvier.eip712.domain.v1";

/// Maximum decimals a display may carry. Base units stay `u128`, matching the
/// Move `u128` amount width used by the local Aave port.
pub const MAX_DECIMALS: u8 = 18;

fn push_u128(out: &mut Vec<u8>, value: u128) {
    out.extend_from_slice(&[0u8; 16]);
    out.extend_from_slice(&value.to_be_bytes());
}

fn push_u64(out: &mut Vec<u8>, value: u64) {
    out.extend_from_slice(&[0u8; 24]);
    out.extend_from_slice(&value.to_be_bytes());
}

fn push_u8(out: &mut Vec<u8>, value: u8) {
    out.extend_from_slice(&[0u8; 31]);
    out.push(value);
}

fn push_bool(out: &mut Vec<u8>, value: bool) {
    push_u8(out, u8::from(value));
}

fn push_address(out: &mut Vec<u8>, wallet: [u8; 20]) {
    out.extend_from_slice(&[0u8; 12]);
    out.extend_from_slice(&wallet);
}

fn push_string(out: &mut Vec<u8>, value: &str) {
    out.extend_from_slice(&keccak256(value.as_bytes()));
}

fn domain_type_hash() -> [u8; 32] {
    keccak256(b"EIP712Domain(string name,string version,uint256 chainId,bytes32 salt)")
}

/// An EIP-712 domain for one Ranvier instance.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Domain {
    pub name: String,
    pub version: String,
    pub chain_id: u64,
    pub salt: [u8; 32],
}

impl Domain {
    /// Domain for one deployed instance, bound to the authenticator module that
    /// decides the derived address.
    pub fn for_instance(
        name: &str,
        version: &str,
        chain_id: u64,
        instance_id: [u8; 32],
        auth_module: [u8; 32],
    ) -> Self {
        let mut preimage = Vec::with_capacity(DOMAIN_SALT_TAG.len() + 64);
        preimage.extend_from_slice(DOMAIN_SALT_TAG.as_bytes());
        preimage.extend_from_slice(&instance_id);
        preimage.extend_from_slice(&auth_module);
        Self {
            name: name.to_string(),
            version: version.to_string(),
            chain_id,
            salt: keccak256(&preimage),
        }
    }

    pub fn separator(&self) -> [u8; 32] {
        let mut encoded = Vec::with_capacity(160);
        encoded.extend_from_slice(&domain_type_hash());
        push_string(&mut encoded, &self.name);
        push_string(&mut encoded, &self.version);
        push_u64(&mut encoded, self.chain_id);
        encoded.extend_from_slice(&self.salt);
        keccak256(&encoded)
    }
}

/// Fields every action carries: who acts, on which instance, and the envelope
/// it is bound to.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ActionCommon {
    pub instance_id: [u8; 32],
    pub destination_chain_id: u64,
    /// The derived Move account, 32 bytes.
    pub account: [u8; 32],
    /// The signing EOA, 20 bytes.
    pub wallet: [u8; 20],
    /// The protocol pool or AMM pool address.
    pub pool: [u8; 32],
    /// The primary asset of the action, base-unit metadata follows.
    pub asset: [u8; 32],
    pub asset_symbol: String,
    pub asset_decimals: u8,
    pub max_gas: u64,
    pub gas_price: u64,
    pub gas_token: [u8; 32],
    pub gas_symbol: String,
    pub gas_decimals: u8,
    pub max_fee_display: String,
    pub expiration_ms: u64,
    /// The Aptos transaction digest the signature authorizes.
    pub aptos_digest: [u8; 32],
}

/// The DeFi action the wallet shows. Each variant has its own EIP-712 type.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Action {
    /// Aave V3 `supply(pool, asset, amount, on_behalf_of)`.
    Supply {
        on_behalf_of: [u8; 32],
        amount: u128,
        amount_display: String,
    },
    /// Aave V3 `borrow(pool, asset, amount, interest_rate_mode, on_behalf_of)`.
    Borrow {
        amount: u128,
        amount_display: String,
        interest_rate_mode: u8,
    },
    /// Aave V3 `repay(pool, asset, amount, interest_rate_mode, on_behalf_of)`.
    Repay {
        on_behalf_of: [u8; 32],
        amount: u128,
        amount_display: String,
        interest_rate_mode: u8,
    },
    /// Aave V3 `withdraw(pool, asset, amount, to)`.
    Withdraw {
        to: [u8; 32],
        amount: u128,
        amount_display: String,
    },
    /// Aave V3 `liquidation_call(pool, collateral, debt, user, debt_amount, receive_at)`.
    Liquidate {
        borrower: [u8; 32],
        debt_asset: [u8; 32],
        amount: u128,
        amount_display: String,
    },
    /// CLMM `swap(pool, token_in, token_out, amount, min_out, to)`.
    AmmSwap {
        token_out: [u8; 32],
        token_out_symbol: String,
        token_out_decimals: u8,
        amount_in: u128,
        amount_in_display: String,
        min_amount_out: u128,
        min_amount_out_display: String,
        exact_in: bool,
        recipient: [u8; 32],
    },
}

const COMMON_TYPE: &str = "bytes32 instanceId,uint64 destinationChainId,bytes32 account,address wallet,bytes32 pool,bytes32 asset,string assetSymbol,uint8 assetDecimals";
const COMMON_TAIL: &str = "uint64 maxGas,uint64 gasPrice,bytes32 gasToken,string gasSymbol,uint8 gasDecimals,string maxFeeDisplay,uint64 expirationMs,bytes32 aptosDigest";

impl Action {
    pub fn type_name(&self) -> &'static str {
        match self {
            Action::Supply { .. } => "Ranvier Aave Supply",
            Action::Borrow { .. } => "Ranvier Aave Borrow",
            Action::Repay { .. } => "Ranvier Aave Repay",
            Action::Withdraw { .. } => "Ranvier Aave Withdraw",
            Action::Liquidate { .. } => "Ranvier Aave Liquidate",
            Action::AmmSwap { .. } => "Ranvier CLMM Swap",
        }
    }

    /// The ordered EIP-712 type, without the `Name(...)` wrapper.
    pub fn type_fields(&self) -> String {
        let middle = match self {
            Action::Supply { .. } => "bytes32 onBehalfOf,uint256 amount,string amountDisplay",
            Action::Borrow { .. } => "uint256 amount,string amountDisplay,uint8 interestRateMode",
            Action::Repay { .. } => {
                "bytes32 onBehalfOf,uint256 amount,string amountDisplay,uint8 interestRateMode"
            }
            Action::Withdraw { .. } => "bytes32 to,uint256 amount,string amountDisplay",
            Action::Liquidate { .. } => {
                "bytes32 borrower,bytes32 debtAsset,uint256 amount,string amountDisplay"
            }
            Action::AmmSwap { .. } => concat!(
                "bytes32 tokenOut,string tokenOutSymbol,uint8 tokenOutDecimals,",
                "uint256 amountIn,string amountInDisplay,",
                "uint256 minAmountOut,string minAmountOutDisplay,bool exactIn,bytes32 recipient"
            ),
        };
        format!("{COMMON_TYPE},{middle},{COMMON_TAIL}")
    }

    pub fn type_hash(&self) -> [u8; 32] {
        let signature = format!("{}({})", self.type_name(), self.type_fields());
        keccak256(signature.as_bytes())
    }

    fn encode_action_fields(&self, encoded: &mut Vec<u8>) {
        match self {
            Action::Supply {
                on_behalf_of,
                amount,
                amount_display,
            } => {
                encoded.extend_from_slice(on_behalf_of);
                push_u128(encoded, *amount);
                push_string(encoded, amount_display);
            }
            Action::Borrow {
                amount,
                amount_display,
                interest_rate_mode,
            } => {
                push_u128(encoded, *amount);
                push_string(encoded, amount_display);
                push_u8(encoded, *interest_rate_mode);
            }
            Action::Repay {
                on_behalf_of,
                amount,
                amount_display,
                interest_rate_mode,
            } => {
                encoded.extend_from_slice(on_behalf_of);
                push_u128(encoded, *amount);
                push_string(encoded, amount_display);
                push_u8(encoded, *interest_rate_mode);
            }
            Action::Withdraw {
                to,
                amount,
                amount_display,
            } => {
                encoded.extend_from_slice(to);
                push_u128(encoded, *amount);
                push_string(encoded, amount_display);
            }
            Action::Liquidate {
                borrower,
                debt_asset,
                amount,
                amount_display,
            } => {
                encoded.extend_from_slice(borrower);
                encoded.extend_from_slice(debt_asset);
                push_u128(encoded, *amount);
                push_string(encoded, amount_display);
            }
            Action::AmmSwap {
                token_out,
                token_out_symbol,
                token_out_decimals,
                amount_in,
                amount_in_display,
                min_amount_out,
                min_amount_out_display,
                exact_in,
                recipient,
            } => {
                encoded.extend_from_slice(token_out);
                push_string(encoded, token_out_symbol);
                push_u8(encoded, *token_out_decimals);
                push_u128(encoded, *amount_in);
                push_string(encoded, amount_in_display);
                push_u128(encoded, *min_amount_out);
                push_string(encoded, min_amount_out_display);
                push_bool(encoded, *exact_in);
                encoded.extend_from_slice(recipient);
            }
        }
    }

    /// EIP-712 `hashStruct`: the type hash followed by the encoded fields.
    pub fn struct_hash(&self, common: &ActionCommon) -> [u8; 32] {
        let mut encoded = Vec::with_capacity(32 * 24);
        encoded.extend_from_slice(&self.type_hash());
        encoded.extend_from_slice(&common.instance_id);
        push_u64(&mut encoded, common.destination_chain_id);
        encoded.extend_from_slice(&common.account);
        push_address(&mut encoded, common.wallet);
        encoded.extend_from_slice(&common.pool);
        encoded.extend_from_slice(&common.asset);
        push_string(&mut encoded, &common.asset_symbol);
        push_u8(&mut encoded, common.asset_decimals);
        self.encode_action_fields(&mut encoded);
        push_u64(&mut encoded, common.max_gas);
        push_u64(&mut encoded, common.gas_price);
        encoded.extend_from_slice(&common.gas_token);
        push_string(&mut encoded, &common.gas_symbol);
        push_u8(&mut encoded, common.gas_decimals);
        push_string(&mut encoded, &common.max_fee_display);
        push_u64(&mut encoded, common.expiration_ms);
        encoded.extend_from_slice(&common.aptos_digest);
        keccak256(&encoded)
    }

    /// The 32-byte digest the wallet signs.
    pub fn digest(&self, domain: &Domain, common: &ActionCommon) -> [u8; 32] {
        let mut encoded = Vec::with_capacity(2 + 64);
        encoded.push(0x19);
        encoded.push(0x01);
        encoded.extend_from_slice(&domain.separator());
        encoded.extend_from_slice(&self.struct_hash(common));
        keccak256(&encoded)
    }

    /// Base-unit amount this action moves, for display cross-checks.
    pub fn amount(&self) -> u128 {
        match self {
            Action::Supply { amount, .. }
            | Action::Borrow { amount, .. }
            | Action::Repay { amount, .. }
            | Action::Withdraw { amount, .. }
            | Action::Liquidate { amount, .. } => *amount,
            Action::AmmSwap { amount_in, .. } => *amount_in,
        }
    }

    /// The display string the action commits to for its primary amount.
    pub fn amount_display(&self) -> &str {
        match self {
            Action::Supply { amount_display, .. }
            | Action::Borrow { amount_display, .. }
            | Action::Repay { amount_display, .. }
            | Action::Withdraw { amount_display, .. }
            | Action::Liquidate { amount_display, .. } => amount_display,
            Action::AmmSwap {
                amount_in_display, ..
            } => amount_in_display,
        }
    }
}

/// Exact decimal rendering: no rounding and no trailing fractional zeroes.
pub fn format_units(value: u128, decimals: u8) -> String {
    if decimals == 0 {
        return value.to_string();
    }
    let scale = 10u128.pow(decimals as u32);
    let whole = value / scale;
    let fraction = value % scale;
    if fraction == 0 {
        return whole.to_string();
    }
    let digits = format!("{fraction:0width$}", width = decimals as usize);
    let trimmed = digits.trim_end_matches('0');
    format!("{whole}.{trimmed}")
}

/// `amount` in base units with its authenticated symbol, e.g. `1.5 tUSDC`.
pub fn format_amount(value: u128, decimals: u8, symbol: &str) -> String {
    format!("{} {}", format_units(value, decimals), symbol)
}

/// Errors a wallet action must fail on before it can reach the executor.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ActionError {
    Expired { now_ms: u64, expiration_ms: u64 },
    ZeroAmount,
    ZeroWallet,
    ZeroAptosDigest,
    DecimalsTooLarge(u8),
    AmountDisplayMismatch { expected: String, signed: String },
    MaxFeeDisplayMismatch { expected: String, signed: String },
    OutputDisplayMismatch { expected: String, signed: String },
}

impl Action {
    /// Reject what must never be signed or admitted. `now_ms` must come from
    /// trusted chain time, never from the envelope.
    pub fn verify(&self, common: &ActionCommon, now_ms: u64) -> Result<(), ActionError> {
        if now_ms >= common.expiration_ms {
            return Err(ActionError::Expired {
                now_ms,
                expiration_ms: common.expiration_ms,
            });
        }
        if common.wallet == [0u8; 20] {
            return Err(ActionError::ZeroWallet);
        }
        if common.aptos_digest == [0u8; 32] {
            return Err(ActionError::ZeroAptosDigest);
        }
        for decimals in [common.asset_decimals, common.gas_decimals] {
            if decimals > MAX_DECIMALS {
                return Err(ActionError::DecimalsTooLarge(decimals));
            }
        }
        if self.amount() == 0 {
            return Err(ActionError::ZeroAmount);
        }
        let expected_amount =
            format_amount(self.amount(), common.asset_decimals, &common.asset_symbol);
        if self.amount_display() != expected_amount {
            return Err(ActionError::AmountDisplayMismatch {
                expected: expected_amount,
                signed: self.amount_display().to_string(),
            });
        }
        let max_fee = common.max_gas as u128 * common.gas_price as u128;
        let expected_fee = format_amount(max_fee, common.gas_decimals, &common.gas_symbol);
        if common.max_fee_display != expected_fee {
            return Err(ActionError::MaxFeeDisplayMismatch {
                expected: expected_fee,
                signed: common.max_fee_display.clone(),
            });
        }
        if let Action::AmmSwap {
            token_out_symbol,
            token_out_decimals,
            min_amount_out,
            min_amount_out_display,
            ..
        } = self
        {
            if *token_out_decimals > MAX_DECIMALS {
                return Err(ActionError::DecimalsTooLarge(*token_out_decimals));
            }
            let expected = format_amount(*min_amount_out, *token_out_decimals, token_out_symbol);
            if *min_amount_out_display != expected {
                return Err(ActionError::OutputDisplayMismatch {
                    expected,
                    signed: min_amount_out_display.clone(),
                });
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    fn pool() -> [u8; 32] {
        let mut value = [0u8; 32];
        value[31] = 0x7a;
        value
    }

    fn wallet() -> [u8; 20] {
        let mut value = [0u8; 20];
        value[19] = 0x11;
        value
    }

    fn common() -> ActionCommon {
        ActionCommon {
            instance_id: [0x22; 32],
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

    fn supply() -> Action {
        Action::Supply {
            on_behalf_of: [0x33; 32],
            amount: 1_500_000,
            amount_display: "1.5 tUSDC".to_string(),
        }
    }

    fn domain() -> Domain {
        Domain::for_instance("Ranvier Supply", "1", 1, [0x22; 32], [0x77; 32])
    }

    #[test]
    fn unit_formatting_is_exact() {
        assert_eq!(format_units(0, 6), "0");
        assert_eq!(format_units(1_500_000, 6), "1.5");
        assert_eq!(format_units(1, 6), "0.000001");
        assert_eq!(format_units(1_000_000, 6), "1");
        assert_eq!(format_units(123, 0), "123");
        assert_eq!(format_units(1_000_000_001, 9), "1.000000001");
    }

    #[test]
    fn type_hash_is_derived_from_the_ordered_type() {
        let action = supply();
        let signature = format!("{}({})", action.type_name(), action.type_fields());
        assert_eq!(action.type_hash(), keccak256(signature.as_bytes()));
        assert!(signature.starts_with("Ranvier Aave Supply(bytes32 instanceId,"));
        assert!(signature.contains("bytes32 onBehalfOf,uint256 amount,string amountDisplay"));
        assert!(signature.ends_with("bytes32 aptosDigest)"));
    }

    #[test]
    fn each_action_has_its_own_type_hash() {
        let actions = [
            supply(),
            Action::Borrow {
                amount: 1,
                amount_display: "1 tUSDC".into(),
                interest_rate_mode: 2,
            },
            Action::Repay {
                on_behalf_of: [0x33; 32],
                amount: 1,
                amount_display: "1 tUSDC".into(),
                interest_rate_mode: 2,
            },
            Action::Withdraw {
                to: [0x33; 32],
                amount: 1,
                amount_display: "1 tUSDC".into(),
            },
            Action::Liquidate {
                borrower: [0x99; 32],
                debt_asset: [0x44; 32],
                amount: 1,
                amount_display: "1 tUSDC".into(),
            },
            Action::AmmSwap {
                token_out: [0x88; 32],
                token_out_symbol: "tBTC".into(),
                token_out_decimals: 8,
                amount_in: 1,
                amount_in_display: "1 tUSDC".into(),
                min_amount_out: 1,
                min_amount_out_display: "0.00000001 tBTC".into(),
                exact_in: true,
                recipient: [0x33; 32],
            },
        ];
        let mut seen = std::collections::BTreeSet::new();
        for action in &actions {
            assert!(
                seen.insert(hex(&action.type_hash())),
                "duplicate {}",
                action.type_name()
            );
        }
        assert_eq!(seen.len(), 6);
    }

    #[test]
    fn domain_salt_commits_to_instance_and_authenticator() {
        let base = Domain::for_instance("Ranvier Supply", "1", 1, [0x22; 32], [0x77; 32]);
        let other_instance = Domain::for_instance("Ranvier Supply", "1", 1, [0x23; 32], [0x77; 32]);
        let other_module = Domain::for_instance("Ranvier Supply", "1", 1, [0x22; 32], [0x78; 32]);
        assert_ne!(base.salt, other_instance.salt);
        assert_ne!(base.salt, other_module.salt);
        assert_ne!(base.separator(), other_instance.separator());
    }

    #[test]
    fn every_signed_field_changes_the_digest() {
        let action = supply();
        let domain = domain();
        let base = common();
        let baseline = action.digest(&domain, &base);
        assert_eq!(baseline, action.digest(&domain, &base));

        let mutations: Vec<(&str, ActionCommon)> = vec![
            (
                "instance",
                ActionCommon {
                    instance_id: [0x23; 32],
                    ..base.clone()
                },
            ),
            (
                "destination",
                ActionCommon {
                    destination_chain_id: 185,
                    ..base.clone()
                },
            ),
            (
                "account",
                ActionCommon {
                    account: [0x34; 32],
                    ..base.clone()
                },
            ),
            (
                "wallet",
                ActionCommon {
                    wallet: [0x12; 20],
                    ..base.clone()
                },
            ),
            (
                "pool",
                ActionCommon {
                    pool: [0x7b; 32],
                    ..base.clone()
                },
            ),
            (
                "asset",
                ActionCommon {
                    asset: [0x45; 32],
                    ..base.clone()
                },
            ),
            (
                "symbol",
                ActionCommon {
                    asset_symbol: "tUSDCx".into(),
                    ..base.clone()
                },
            ),
            (
                "decimals",
                ActionCommon {
                    asset_decimals: 8,
                    ..base.clone()
                },
            ),
            (
                "maxGas",
                ActionCommon {
                    max_gas: 20_001,
                    ..base.clone()
                },
            ),
            (
                "gasPrice",
                ActionCommon {
                    gas_price: 101,
                    ..base.clone()
                },
            ),
            (
                "gasToken",
                ActionCommon {
                    gas_token: [0x56; 32],
                    ..base.clone()
                },
            ),
            (
                "gasSymbol",
                ActionCommon {
                    gas_symbol: "TAOx".into(),
                    ..base.clone()
                },
            ),
            (
                "gasDecimals",
                ActionCommon {
                    gas_decimals: 8,
                    ..base.clone()
                },
            ),
            (
                "maxFeeDisplay",
                ActionCommon {
                    max_fee_display: "0.003 TAO".into(),
                    ..base.clone()
                },
            ),
            (
                "expiration",
                ActionCommon {
                    expiration_ms: 1_800_000_000_001,
                    ..base.clone()
                },
            ),
            (
                "aptosDigest",
                ActionCommon {
                    aptos_digest: [0x67; 32],
                    ..base.clone()
                },
            ),
        ];
        for (name, mutated) in mutations {
            assert_ne!(
                baseline,
                action.digest(&domain, &mutated),
                "{name} must change"
            );
        }

        let altered_action = Action::Supply {
            on_behalf_of: [0x34; 32],
            amount: 1_500_000,
            amount_display: "1.5 tUSDC".to_string(),
        };
        assert_ne!(baseline, altered_action.digest(&domain, &base));
        let altered_amount = Action::Supply {
            on_behalf_of: [0x33; 32],
            amount: 1_500_001,
            amount_display: "1.5 tUSDC".to_string(),
        };
        assert_ne!(baseline, altered_amount.digest(&domain, &base));
    }

    #[test]
    fn expiry_is_exclusive_and_rejects_equal_time() {
        let base = common();
        let action = supply();
        assert!(action.verify(&base, base.expiration_ms - 1).is_ok());
        assert_eq!(
            action.verify(&base, base.expiration_ms),
            Err(ActionError::Expired {
                now_ms: base.expiration_ms,
                expiration_ms: base.expiration_ms
            })
        );
    }

    #[test]
    fn zero_amount_and_zero_digest_are_rejected() {
        let base = common();
        let zero = Action::Supply {
            on_behalf_of: [0x33; 32],
            amount: 0,
            amount_display: "0 tUSDC".into(),
        };
        assert_eq!(zero.verify(&base, 0), Err(ActionError::ZeroAmount));
        let mut no_digest = base.clone();
        no_digest.aptos_digest = [0u8; 32];
        assert_eq!(
            supply().verify(&no_digest, 0),
            Err(ActionError::ZeroAptosDigest)
        );
    }

    #[test]
    fn display_mismatches_are_rejected() {
        let base = common();
        let rounded = Action::Supply {
            on_behalf_of: [0x33; 32],
            amount: 1_500_001,
            amount_display: "1.5 tUSDC".into(),
        };
        assert!(matches!(
            rounded.verify(&base, 0),
            Err(ActionError::AmountDisplayMismatch { .. })
        ));
        let wrong_fee = ActionCommon {
            max_fee_display: "0.0021 TAO".into(),
            ..base.clone()
        };
        assert!(matches!(
            supply().verify(&wrong_fee, 0),
            Err(ActionError::MaxFeeDisplayMismatch { .. })
        ));
        let wrong_symbol = Action::Supply {
            on_behalf_of: [0x33; 32],
            amount: 1_500_000,
            amount_display: "1.5 USDC".into(),
        };
        assert!(matches!(
            wrong_symbol.verify(&base, 0),
            Err(ActionError::AmountDisplayMismatch { .. })
        ));
    }

    #[test]
    fn swap_output_display_is_checked() {
        let base = common();
        let swap = Action::AmmSwap {
            token_out: [0x88; 32],
            token_out_symbol: "tBTC".into(),
            token_out_decimals: 8,
            amount_in: 1_500_000,
            amount_in_display: "1.5 tUSDC".into(),
            min_amount_out: 62_500,
            min_amount_out_display: "0.00062501 tBTC".into(),
            exact_in: true,
            recipient: [0x33; 32],
        };
        assert_eq!(
            swap.verify(&base, 0),
            Err(ActionError::OutputDisplayMismatch {
                expected: "0.000625 tBTC".to_string(),
                signed: "0.00062501 tBTC".to_string(),
            })
        );
        let fixed = Action::AmmSwap {
            token_out: [0x88; 32],
            token_out_symbol: "tBTC".into(),
            token_out_decimals: 8,
            amount_in: 1_500_000,
            amount_in_display: "1.5 tUSDC".into(),
            min_amount_out: 62_500,
            min_amount_out_display: "0.000625 tBTC".into(),
            exact_in: true,
            recipient: [0x33; 32],
        };
        assert!(fixed.verify(&base, 0).is_ok());
    }
}
