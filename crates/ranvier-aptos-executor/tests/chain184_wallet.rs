// SPDX-License-Identifier: AGPL-3.0-or-later
//! Local experiment: an Ethereum wallet's EIP-712 signature moves TaoCoin on
//! the chain-184 wallet profile through native admission. Uses the committed
//! genesis of `move-profiles/taocoin-ethereum-wallet-experiment` and public
//! test keys. Nothing here is a proof, an accepted head or L1 authority.
use anyhow::{ensure, Context, Result};
use aptos_crypto::{
    ed25519::{Ed25519PrivateKey, Ed25519PublicKey},
    traits::signing_message,
    HashValue,
};
use aptos_transaction_simulation::{Account, InMemoryStateStore, SimulationStateStore};
use aptos_types::{
    chain_id::ChainId,
    state_store::StateView,
    transaction::{
        authenticator::{AASigningData, AccountAuthenticator},
        EntryFunction, ExecutionStatus, RawTransaction, SignedTransaction, TransactionOutput,
        TransactionStatus,
    },
    write_set::TransactionWrite,
};
use move_core_types::{account_address::AccountAddress, identifier::Identifier};
use ranvier_aptos_executor::{
    state_commitment,
    tao_system_dispatch::{dispatch, Deposit},
    wire::{
        chain184_batch::BatchTxStatus,
        chain184_wallet::{self, TransferAction, WalletPins},
        encode_parent,
    },
    AptosExecutor, ExecutionSettings, StateSnapshot,
};
use ranvier_core::Mode;
use serde_json::Value;
use std::collections::BTreeMap;
use tiny_keccak::{Hasher, Keccak};
/// The wallet node flow's world plus the retained named artifact bytes.
type NodeFlowResult = (World, Vec<(&'static str, Vec<u8>)>);

const GENESIS: &[u8] = include_bytes!("../fixtures/chain184-ethereum-wallet/genesis.bcs");
const GENESIS_SHA3: &str = "74ad27004067bb5c97fecdd4375355eb2a6be1a30c3ef9c6b3ab703a3490919a";
const GENESIS_ROOT: &str = "30b8a7132b0fe5a7fbf7c433db9fd67440eeec170ec5aa154d12f3d6f10600f1";
const INSTANCE: &str = "888aae7782d1d362495064d9e347b67ec10d21cffe8b5defa896286ab85b9bdb";
const TRANSFER_VECTOR: &str =
    include_str!("../../../examples/typed-actions/golden-chain184-transfer.json");
const SUPPLY_VECTOR: &str = include_str!("../../../examples/typed-actions/golden-chain184.json");
const WALLET_FUNDING: u64 = 1_000_000_000;
const EXPIRY_SECS: u64 = 1_900_000_000;

#[derive(serde::Deserialize)]
struct Parent {
    tag: [u8; 8],
    version: u64,
    values: StateSnapshot,
}

fn keccak(bytes: &[u8]) -> [u8; 32] {
    let mut hasher = Keccak::v256();
    hasher.update(bytes);
    let mut out = [0u8; 32];
    hasher.finalize(&mut out);
    out
}

fn unhex(value: &Value) -> Vec<u8> {
    let text = value.as_str().expect("hex string");
    let text = text.strip_prefix("0x").unwrap_or(text);
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("hex"))
        .collect()
}

fn word(n: u128) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[16..].copy_from_slice(&n.to_be_bytes());
    out
}

/// A secp256k1 key that signs EIP-712 typed data the way an Ethereum wallet
/// does. Written against the EIP-712 specification, independently of the Move
/// module and of the ethers vector generator.
struct EthWallet(libsecp256k1::SecretKey);

impl EthWallet {
    fn test_key(n: u8) -> Self {
        let mut bytes = [0u8; 32];
        bytes[31] = n;
        Self(libsecp256k1::SecretKey::parse(&bytes).expect("scalar"))
    }

    fn address(&self) -> Vec<u8> {
        let public = libsecp256k1::PublicKey::from_secret_key(&self.0).serialize();
        keccak(&public[1..])[12..].to_vec()
    }

    /// 65-byte r || s || v with v in {27, 28}.
    fn sign(&self, digest: &[u8; 32]) -> Vec<u8> {
        let (signature, recovery) =
            libsecp256k1::sign(&libsecp256k1::Message::parse(digest), &self.0);
        let mut out = signature.serialize().to_vec();
        out.push(27 + recovery.serialize());
        out
    }
}

fn eip712_transfer_digest(
    action: &TransferAction,
    aptos_digest: &[u8],
    evm_chain: u128,
) -> [u8; 32] {
    let mut salt = b"ranvier.eip712.domain.v1".to_vec();
    salt.extend_from_slice(action.instance_id.as_ref());
    salt.extend_from_slice(AccountAddress::ONE.as_ref());
    let mut domain =
        keccak(b"EIP712Domain(string name,string version,uint256 chainId,bytes32 salt)").to_vec();
    domain.extend_from_slice(&keccak(b"Ranvier Transfer"));
    domain.extend_from_slice(&keccak(b"1"));
    domain.extend_from_slice(&word(evm_chain));
    domain.extend_from_slice(&keccak(&salt));
    let mut data = keccak(b"Transfer(bytes32 instanceId,uint64 destinationChainId,bytes32 account,address wallet,bytes32 recipient,bytes32 asset,string assetSymbol,uint8 assetDecimals,uint64 amount,string amountDisplay,uint64 maxGas,uint64 gasPrice,string maxFeeDisplay,uint64 expirationMs,bytes32 aptosDigest)").to_vec();
    data.extend_from_slice(action.instance_id.as_ref());
    data.extend_from_slice(&word(action.destination_chain_id.into()));
    data.extend_from_slice(action.account.as_ref());
    data.extend_from_slice(&[0u8; 12]);
    data.extend_from_slice(&action.wallet);
    data.extend_from_slice(action.recipient.as_ref());
    data.extend_from_slice(action.asset.as_ref());
    data.extend_from_slice(&keccak(&action.asset_symbol));
    data.extend_from_slice(&word(action.asset_decimals.into()));
    data.extend_from_slice(&word(action.amount.into()));
    data.extend_from_slice(&keccak(&action.amount_display));
    data.extend_from_slice(&word(action.max_gas.into()));
    data.extend_from_slice(&word(action.gas_price.into()));
    data.extend_from_slice(&keccak(&action.max_fee_display));
    data.extend_from_slice(&word(action.expiration_ms.into()));
    data.extend_from_slice(aptos_digest);
    let mut message = vec![0x19, 0x01];
    message.extend_from_slice(&keccak(&domain));
    message.extend_from_slice(&keccak(&data));
    keccak(&message)
}

/// Exact decimal with trailing fractional zeroes removed, as the authenticator
/// recomputes it.
fn display(value: u128, decimals: u32, symbol: &str) -> Vec<u8> {
    let scale = 10u128.pow(decimals);
    let fraction = format!("{:0width$}", value % scale, width = decimals as usize);
    let fraction = fraction.trim_end_matches('0');
    let mut text = (value / scale).to_string();
    if !fraction.is_empty() {
        text.push('.');
        text.push_str(fraction);
    }
    format!("{text} {symbol}").into_bytes()
}

fn action(wallet: &EthWallet, recipient: AccountAddress, amount: u64) -> TransferAction {
    let address = wallet.address();
    TransferAction {
        instance_id: AccountAddress::from_hex(INSTANCE).unwrap(),
        destination_chain_id: 184,
        account: chain184_wallet::wallet_account(&address).unwrap(),
        wallet: address,
        recipient,
        asset: AccountAddress::TEN,
        asset_symbol: b"TAO".to_vec(),
        asset_decimals: 9,
        amount,
        amount_display: display(amount.into(), 9, "TAO"),
        max_gas: 20_000,
        gas_price: 100,
        max_fee_display: display(2_000_000, 9, "TAO"),
        expiration_ms: 1_900_000_000_000,
    }
}

fn raw_transfer(action: &TransferAction, sequence: u64, chain: u8) -> RawTransaction {
    let bytes = bcs::to_bytes(action).unwrap();
    RawTransaction::new_entry_function(
        action.account,
        sequence,
        EntryFunction::new(
            "0x1::eip712_account".parse().unwrap(),
            Identifier::new("transfer").unwrap(),
            vec![],
            vec![bcs::to_bytes(&bytes).unwrap()],
        ),
        action.max_gas,
        action.gas_price,
        EXPIRY_SECS,
        ChainId::new(chain),
    )
}

fn aptos_digest(raw: &RawTransaction) -> Vec<u8> {
    AASigningData::signing_message_digest(
        signing_message(raw).unwrap(),
        chain184_wallet::auth_function(),
    )
    .unwrap()
}

/// Assemble the wallet transaction from its parts so a test can change one
/// part without the others.
fn assemble(
    raw: RawTransaction,
    proof_action: &TransferAction,
    signature: Vec<u8>,
    wallet_address: &[u8],
) -> SignedTransaction {
    let digest = aptos_digest(&raw);
    let proof = bcs::to_bytes(&(bcs::to_bytes(proof_action).unwrap(), signature)).unwrap();
    SignedTransaction::new_single_sender(
        raw,
        AccountAuthenticator::derivable_abstraction(
            chain184_wallet::auth_function(),
            digest,
            proof,
            chain184_wallet::abstract_public_key(wallet_address).unwrap(),
        ),
    )
}

fn wallet_transfer(
    wallet: &EthWallet,
    action: &TransferAction,
    sequence: u64,
) -> SignedTransaction {
    let raw = raw_transfer(action, sequence, 184);
    let digest = eip712_transfer_digest(action, &aptos_digest(&raw), 1);
    assemble(raw, action, wallet.sign(&digest), &wallet.address())
}

fn ed25519(seed: u8) -> Account {
    let private = Ed25519PrivateKey::try_from(&[seed; 32][..]).unwrap();
    let public = Ed25519PublicKey::from(&private);
    Account::with_keypair(private, public)
}

fn sponsored_transfer(
    sender: &Account,
    sponsor: &Account,
    sequence: u64,
    recipient: AccountAddress,
    amount: u64,
) -> SignedTransaction {
    sender
        .transaction()
        .sequence_number(sequence)
        .chain_id(ChainId::new(184))
        .gas_unit_price(100)
        .max_gas_amount(20_000)
        .ttl(EXPIRY_SECS)
        .entry_function(EntryFunction::new(
            "0x1::aptos_account".parse().unwrap(),
            Identifier::new("transfer").unwrap(),
            vec![],
            vec![
                bcs::to_bytes(&recipient).unwrap(),
                bcs::to_bytes(&amount).unwrap(),
            ],
        ))
        .fee_payer(sponsor.clone())
        .sign_fee_payer()
}

struct World {
    state: InMemoryStateStore,
    /// Final value of every key the three funding deposits wrote.
    funding: BTreeMap<Vec<u8>, Option<Vec<u8>>>,
    parent: Vec<u8>,
    pins: WalletPins,
    wallet: EthWallet,
    sender: Account,
    sponsor: Account,
}

/// Genesis plus three system deposits: the wallet-derived account, an Ed25519
/// sender and its sponsor. The deposits are the profile's only issuance path.
fn world() -> Result<World> {
    ensure!(
        format!("{:x}", HashValue::sha3_256_of(GENESIS)) == GENESIS_SHA3,
        "unexpected genesis bytes"
    );
    let genesis: Parent = bcs::from_bytes(GENESIS)?;
    ensure!(
        genesis.tag == *b"RVAPAR01"
            && genesis.version == 0
            && format!("{:x}", state_commitment(&genesis.values)?) == GENESIS_ROOT,
        "unexpected genesis"
    );
    let state = InMemoryStateStore::new_with_state_values(genesis.values);
    let wallet = EthWallet::test_key(1);
    let sender = ed25519(7);
    let sponsor = ed25519(9);
    let instance: [u8; 32] = AccountAddress::from_hex(INSTANCE)?.into_bytes();
    let account = chain184_wallet::wallet_account(&wallet.address())?;
    let mut funding = BTreeMap::new();
    for (index, receiver, rao) in [
        (0, account, WALLET_FUNDING),
        (1, *sender.address(), 500_000_000),
        (2, *sponsor.address(), 500_000_000),
    ] {
        let output = dispatch(
            &state,
            &Deposit {
                instance,
                receiver,
                refund: receiver,
                index,
                rao,
            },
        )?;
        ensure!(
            output.status() == &TransactionStatus::Keep(ExecutionStatus::Success),
            "local issuance failed"
        );
        state.apply_write_set(output.write_set())?;
        for (key, op) in output.write_set().write_op_iter() {
            funding.insert(
                bcs::to_bytes(key)?,
                op.as_state_value()
                    .as_ref()
                    .map(bcs::to_bytes)
                    .transpose()?,
            );
        }
    }
    let values = state.to_btree_map();
    let pins = WalletPins {
        parent_version: 3,
        parent_root: state_commitment(&values)?,
        instance,
    };
    Ok(World {
        parent: encode_parent(3, values)?,
        state,
        funding,
        pins,
        wallet,
        sender,
        sponsor,
    })
}

/// `0x1::coin::balance<TaoCoin>` through the real Move view, independent of
/// the admission module's own balance reader.
fn balance(state: &impl StateView, address: AccountAddress) -> Result<u64> {
    let values = aptos_vm::AptosVM::execute_view_function(
        state,
        "0x1::coin".parse()?,
        Identifier::new("balance")?,
        vec!["0x1::tao_coin::TaoCoin".parse()?],
        vec![bcs::to_bytes(&address)?],
        2_000_000,
    )
    .values
    .map_err(|e| anyhow::anyhow!("balance view: {e:?}"))?;
    Ok(bcs::from_bytes(values.first().context("no balance")?)?)
}

fn store_of(parent: &[u8]) -> Result<InMemoryStateStore> {
    let parent: Parent = bcs::from_bytes(parent)?;
    Ok(InMemoryStateStore::new_with_state_values(parent.values))
}

/// The pinned VM with upstream signature checking and no Ranvier admission.
fn vm_only(state: &InMemoryStateStore, tx: SignedTransaction) -> Result<TransactionOutput> {
    let vm = AptosExecutor::new(ExecutionSettings {
        concurrency_level: 1,
        ..Default::default()
    })?;
    Ok(vm.execute(state, vec![tx], Mode::SequentialOnly)?.remove(0))
}

fn admit(world: &World, txns: &[SignedTransaction]) -> Result<chain184_wallet::WalletObservation> {
    chain184_wallet::execute(
        &world.parent,
        &bcs::to_bytes(&txns)?,
        &world.pins,
        Mode::SequentialOnly,
        1,
    )
}

fn rejected(world: &World, tx: SignedTransaction, expected: &str) {
    let error = match admit(world, &[tx]) {
        Ok(_) => panic!("accepted a transaction that must fail with: {expected}"),
        Err(error) => format!("{error:#}"),
    };
    assert!(
        error.contains(expected),
        "expected `{expected}`, got `{error}`"
    );
}

fn discarded(world: &World, tx: SignedTransaction) -> TransactionStatus {
    let output = vm_only(&world.state, tx).expect("VM ran");
    assert!(
        matches!(output.status(), TransactionStatus::Discard(_)) && output.write_set().is_empty(),
        "expected a discard with no writes, got {:?}",
        output.status()
    );
    output.status().clone()
}

#[test]
fn rust_signer_reproduces_the_ethers_transfer_vector() -> Result<()> {
    let vector: Value = serde_json::from_str(TRANSFER_VECTOR)?;
    let wallet = EthWallet::test_key(1);
    let action = action(
        &wallet,
        AccountAddress::from_hex_literal("0xb0b")?,
        250_000_000,
    );
    assert_eq!(wallet.address(), unhex(&vector["message"]["wallet"]));
    assert_eq!(
        action.account.to_vec(),
        unhex(&vector["message"]["account"])
    );
    assert_eq!(bcs::to_bytes(&action)?, unhex(&vector["actionBcs"]));
    let raw = raw_transfer(&action, 0, 184);
    assert_eq!(bcs::to_bytes(&raw)?, unhex(&vector["aptosRawTransaction"]));
    assert_eq!(aptos_digest(&raw), unhex(&vector["message"]["aptosDigest"]));
    // Independent Rust EIP-712 hashing equals ethers' TypedDataEncoder.
    let digest = eip712_transfer_digest(&action, &aptos_digest(&raw), 1);
    assert_eq!(digest.to_vec(), unhex(&vector["digest"]));
    // Both signers are RFC 6979 deterministic and low-S.
    assert_eq!(wallet.sign(&digest), unhex(&vector["signature"]));
    Ok(())
}

#[test]
fn genesis_authenticator_accepts_the_ethers_supply_vector_and_rejects_tampering() -> Result<()> {
    let world = world()?;
    let vector: Value = serde_json::from_str(SUPPLY_VECTOR)?;
    let raw: RawTransaction = bcs::from_bytes(&unhex(&vector["aptosRawTransaction"]))?;
    assert_eq!(
        raw.sender(),
        chain184_wallet::wallet_account(&world.wallet.address())?
    );
    let function = chain184_wallet::auth_function();
    let digest = AASigningData::signing_message_digest(signing_message(&raw)?, function.clone())?;
    assert_eq!(digest, unhex(&vector["message"]["aptosDigest"]));
    let build = |action: Vec<u8>, signature: Vec<u8>| {
        SignedTransaction::new_single_sender(
            raw.clone(),
            AccountAuthenticator::derivable_abstraction(
                function.clone(),
                digest.clone(),
                bcs::to_bytes(&(action, signature)).unwrap(),
                unhex(&vector["abstractPublicKey"]),
            ),
        )
    };
    let action = unhex(&vector["actionBcs"]);
    let signature = unhex(&vector["signature"]);
    // `authenticate` runs in the prologue of a real transaction on this
    // genesis, with the secp256k1 signature ethers produced.
    let good = vm_only(&world.state, build(action.clone(), signature.clone()))?;
    assert_eq!(
        good.status(),
        &TransactionStatus::Keep(ExecutionStatus::Success)
    );
    assert!(good.gas_used() > 0);
    let mut bad_signature = signature.clone();
    bad_signature[5] ^= 1;
    let mut bad_action = action.clone();
    let last = bad_action.len() - 1;
    bad_action[last] ^= 1;
    for tx in [
        build(action.clone(), bad_signature),
        build(bad_action, signature),
    ] {
        discarded(&world, tx);
    }
    Ok(())
}

#[test]
fn wallet_signed_transfer_is_admitted_executed_and_committed() -> Result<()> {
    let world = world()?;
    let vector: Value = serde_json::from_str(TRANSFER_VECTOR)?;
    let recipient = AccountAddress::from_hex_literal("0xb0b")?;
    let other = AccountAddress::from_hex_literal("0xc0c")?;
    let account = chain184_wallet::wallet_account(&world.wallet.address())?;
    let action = action(&world.wallet, recipient, 250_000_000);
    // The signature is the one ethers produced for this exact typed data.
    let wallet_tx = assemble(
        raw_transfer(&action, 0, 184),
        &action,
        unhex(&vector["signature"]),
        &world.wallet.address(),
    );
    assert_eq!(wallet_tx, wallet_transfer(&world.wallet, &action, 0));
    // One Ed25519 sponsored payment and one wallet payment in the same batch.
    let txns = vec![
        sponsored_transfer(&world.sender, &world.sponsor, 0, other, 1_000),
        wallet_tx.clone(),
    ];
    let signed = bcs::to_bytes(&txns)?;

    // The comparison the native service makes for an Ed25519 payment: a
    // Block-STM miner and a one-worker serial validator, compared on output
    // bytes, output digest and final root.
    let validator =
        chain184_wallet::execute(&world.parent, &signed, &world.pins, Mode::SequentialOnly, 1)?;
    let miner =
        chain184_wallet::execute(&world.parent, &signed, &world.pins, Mode::ParallelOnly, 2)?;
    assert_eq!(miner.outputs_bcs, validator.outputs_bcs);
    assert_eq!(miner.outputs_digest, validator.outputs_digest);
    assert_eq!(miner.final_root, validator.final_root);
    assert_eq!(miner.post_parent, validator.post_parent);
    assert_ne!(validator.final_root, validator.parent_root);
    assert_eq!(validator.final_version, 5);
    assert_eq!(
        validator.statuses,
        vec![BatchTxStatus::Success, BatchTxStatus::Success]
    );

    // Admission adds checks but does not change execution: the plain pinned
    // VM produces the same output bytes for the same ordered input.
    let vm = AptosExecutor::new(ExecutionSettings {
        concurrency_level: 1,
        max_gas_per_block: 4_000_000,
    })?;
    let plain = vm.execute(&world.state, txns.clone(), Mode::SequentialOnly)?;
    assert_eq!(bcs::to_bytes(&plain)?, validator.outputs_bcs);

    // Balances, read through the Move view on the committed state.
    let committed = store_of(&validator.post_parent)?;
    assert_eq!(
        format!("{:x}", state_commitment(&committed.to_btree_map())?),
        format!("{:x}", validator.final_root)
    );
    let wallet_effect = &validator.effects[1];
    assert!(wallet_effect.wallet_signed && wallet_effect.applied);
    assert_eq!(wallet_effect.payer, account);
    assert!(wallet_effect.fee_rao > 0 && wallet_effect.fee_rao <= 2_000_000);
    assert_eq!(balance(&world.state, account)?, WALLET_FUNDING);
    assert_eq!(balance(&world.state, recipient)?, 0);
    assert_eq!(
        balance(&committed, account)?,
        WALLET_FUNDING - 250_000_000 - wallet_effect.fee_rao
    );
    assert_eq!(balance(&committed, recipient)?, 250_000_000);
    let sponsored = &validator.effects[0];
    assert!(!sponsored.wallet_signed && sponsored.applied);
    assert_eq!(balance(&committed, other)?, 1_000);
    assert_eq!(
        balance(&committed, *world.sender.address())?,
        500_000_000 - 1_000
    );
    assert_eq!(
        balance(&committed, *world.sponsor.address())?,
        500_000_000 - sponsored.fee_rao
    );
    assert_eq!(
        validator.holding_inflow_rao,
        u128::from(wallet_effect.fee_rao + sponsored.fee_rao)
    );

    // Replay against the committed head: admission refuses the used sequence
    // and the VM itself discards it.
    let next = World {
        state: committed,
        funding: BTreeMap::new(),
        parent: validator.post_parent.clone(),
        pins: WalletPins {
            parent_version: validator.final_version,
            parent_root: validator.final_root,
            instance: world.pins.instance,
        },
        wallet: EthWallet::test_key(1),
        sender: world.sender.clone(),
        sponsor: world.sponsor.clone(),
    };
    rejected(&next, wallet_tx.clone(), "wrong sender sequence");
    discarded(&next, wallet_tx.clone());
    // The old head no longer extends: a stale parent is refused.
    assert!(chain184_wallet::execute(
        &validator.post_parent,
        &signed,
        &world.pins,
        Mode::SequentialOnly,
        1
    )
    .is_err());
    // The wallet's next sequence is admitted on the committed head.
    let second = action_with(&next.wallet, recipient, 5, |_| ());
    let followup = admit(&next, &[wallet_transfer(&next.wallet, &second, 1)])?;
    assert_eq!(followup.statuses, vec![BatchTxStatus::Success]);
    assert_eq!(
        balance(&store_of(&followup.post_parent)?, recipient)?,
        250_000_005
    );
    println!(
        "wallet transfer: gas_used={} fee_rao={}; sponsored Ed25519 transfer: fee_rao={}",
        wallet_effect.fee_rao / 100,
        wallet_effect.fee_rao,
        sponsored.fee_rao
    );
    Ok(())
}

fn action_with(
    wallet: &EthWallet,
    recipient: AccountAddress,
    amount: u64,
    change: impl FnOnce(&mut TransferAction),
) -> TransferAction {
    let mut action = action(wallet, recipient, amount);
    change(&mut action);
    action
}

#[test]
fn wrong_chain_id_is_rejected() -> Result<()> {
    let world = world()?;
    let recipient = AccountAddress::from_hex_literal("0xb0b")?;
    // A correctly signed message for another destination chain.
    let other = action_with(&world.wallet, recipient, 1_000, |a| {
        a.destination_chain_id = 83
    });
    let tx = wallet_transfer(&world.wallet, &other, 0);
    rejected(&world, tx.clone(), "wrong destination chain");
    discarded(&world, tx);
    // The whole transaction built and signed for chain 83.
    let raw = raw_transfer(&other, 0, 83);
    let digest = eip712_transfer_digest(&other, &aptos_digest(&raw), 1);
    let tx = assemble(
        raw,
        &other,
        world.wallet.sign(&digest),
        &world.wallet.address(),
    );
    rejected(&world, tx.clone(), "chain mismatch");
    discarded(&world, tx);
    // A signature made under another EVM signing chain id in the domain.
    let good = action(&world.wallet, recipient, 1_000);
    let raw = raw_transfer(&good, 0, 184);
    let digest = eip712_transfer_digest(&good, &aptos_digest(&raw), 5);
    let tx = assemble(
        raw,
        &good,
        world.wallet.sign(&digest),
        &world.wallet.address(),
    );
    rejected(&world, tx.clone(), "non-kept status in batch");
    discarded(&world, tx);
    Ok(())
}

#[test]
fn wrong_instance_is_rejected() -> Result<()> {
    let world = world()?;
    let recipient = AccountAddress::from_hex_literal("0xb0b")?;
    let other = action_with(&world.wallet, recipient, 1_000, |a| {
        a.instance_id = AccountAddress::from_hex_literal("0x1234").unwrap()
    });
    let tx = wallet_transfer(&world.wallet, &other, 0);
    rejected(&world, tx.clone(), "wrong settlement instance");
    // The Move authenticator compares the signed instance with the genesis
    // deposit cursor on its own.
    discarded(&world, tx);
    // A caller that trusts a different instance does not admit this chain.
    let good = wallet_transfer(&world.wallet, &action(&world.wallet, recipient, 1_000), 0);
    let mut pins = world.pins;
    pins.instance[0] ^= 1;
    let error = chain184_wallet::execute(
        &world.parent,
        &bcs::to_bytes(&vec![good])?,
        &pins,
        Mode::SequentialOnly,
        1,
    )
    .err()
    .context("wrong instance pin accepted")?;
    assert!(format!("{error:#}").contains("wrong local instance"));
    Ok(())
}

#[test]
fn replay_within_a_batch_is_rejected() -> Result<()> {
    let world = world()?;
    let recipient = AccountAddress::from_hex_literal("0xb0b")?;
    let tx = wallet_transfer(&world.wallet, &action(&world.wallet, recipient, 1_000), 0);
    let error = admit(&world, &[tx.clone(), tx.clone()])
        .err()
        .context("replayed transaction accepted")?;
    assert!(format!("{error:#}").contains("wrong sender sequence"));
    // A future sequence is not admitted either.
    let skipped = wallet_transfer(&world.wallet, &action(&world.wallet, recipient, 1_000), 1);
    rejected(&world, skipped, "wrong sender sequence");
    // Without admission the VM keeps the first and discards the copy.
    let vm = AptosExecutor::new(ExecutionSettings {
        concurrency_level: 1,
        ..Default::default()
    })?;
    let outputs = vm.execute(&world.state, vec![tx.clone(), tx], Mode::SequentialOnly)?;
    assert_eq!(
        outputs[0].status(),
        &TransactionStatus::Keep(ExecutionStatus::Success)
    );
    assert!(matches!(outputs[1].status(), TransactionStatus::Discard(_)));
    Ok(())
}

#[test]
fn tampered_amount_is_rejected() -> Result<()> {
    let world = world()?;
    let recipient = AccountAddress::from_hex_literal("0xb0b")?;
    let signed_action = action(&world.wallet, recipient, 1_000);
    let raw = raw_transfer(&signed_action, 0, 184);
    let signature = world.wallet.sign(&eip712_transfer_digest(
        &signed_action,
        &aptos_digest(&raw),
        1,
    ));
    let address = world.wallet.address();
    let larger = action_with(&world.wallet, recipient, 900_000_000, |_| ());

    // The executed payload asks for more than the wallet signed.
    let tx = assemble(
        raw_transfer(&larger, 0, 184),
        &signed_action,
        signature.clone(),
        &address,
    );
    rejected(
        &world,
        tx.clone(),
        "wallet proof does not match the executed action",
    );
    discarded(&world, tx);

    // Payload and proof both changed; only the secp256k1 signature is stale.
    // Admission cannot see that, the authenticator can.
    let tx = assemble(
        raw_transfer(&larger, 0, 184),
        &larger,
        signature.clone(),
        &address,
    );
    rejected(&world, tx.clone(), "non-kept status in batch");
    discarded(&world, tx);

    // The amount changed with a stale display string, signed by the wallet.
    let inconsistent = action_with(&world.wallet, recipient, 900_000_000, |a| {
        a.amount_display = display(1_000, 9, "TAO")
    });
    let tx = wallet_transfer(&world.wallet, &inconsistent, 0);
    rejected(&world, tx.clone(), "non-kept status in batch");
    discarded(&world, tx);

    // Another key signing for this wallet's account.
    let thief = EthWallet::test_key(2);
    let raw = raw_transfer(&larger, 0, 184);
    let stolen = thief.sign(&eip712_transfer_digest(&larger, &aptos_digest(&raw), 1));
    let tx = assemble(raw, &larger, stolen, &address);
    rejected(&world, tx.clone(), "non-kept status in batch");
    discarded(&world, tx);

    // Nothing above moved a balance.
    assert_eq!(balance(&world.state, recipient)?, 0);
    Ok(())
}

#[test]
fn other_envelopes_and_authenticators_are_not_admitted() -> Result<()> {
    let world = world()?;
    let recipient = AccountAddress::from_hex_literal("0xb0b")?;
    let good = action(&world.wallet, recipient, 1_000);
    let raw = raw_transfer(&good, 0, 184);
    let signature = world
        .wallet
        .sign(&eip712_transfer_digest(&good, &aptos_digest(&raw), 1));
    let proof = bcs::to_bytes(&(bcs::to_bytes(&good)?, signature))?;
    let key = chain184_wallet::abstract_public_key(&world.wallet.address())?;

    // The framework's other registered derivable authenticator.
    let siwe = aptos_types::function_info::FunctionInfo::new(
        AccountAddress::ONE,
        "ethereum_derivable_account".into(),
        "authenticate".into(),
    );
    let digest = AASigningData::signing_message_digest(signing_message(&raw)?, siwe.clone())?;
    let tx = SignedTransaction::new_single_sender(
        raw.clone(),
        AccountAuthenticator::derivable_abstraction(siwe, digest, proof.clone(), key.clone()),
    );
    rejected(&world, tx, "unsupported authentication function");

    // Non-derivable abstraction with the right function.
    let tx = SignedTransaction::new_single_sender(
        raw.clone(),
        AccountAuthenticator::abstraction(
            chain184_wallet::auth_function(),
            aptos_digest(&raw),
            proof.clone(),
        ),
    );
    rejected(&world, tx, "unsupported abstract authentication data");

    // A wallet sender inside a fee-payer envelope is not the wallet shape.
    let sponsor_signature = world.sponsor.privkey.clone();
    let _ = sponsor_signature;
    let single_ed25519 = world
        .sender
        .transaction()
        .sequence_number(0)
        .chain_id(ChainId::new(184))
        .gas_unit_price(100)
        .max_gas_amount(20_000)
        .ttl(EXPIRY_SECS)
        .entry_function(EntryFunction::new(
            "0x1::aptos_account".parse()?,
            Identifier::new("transfer")?,
            vec![],
            vec![bcs::to_bytes(&recipient)?, bcs::to_bytes(&1u64)?],
        ))
        .sign();
    rejected(&world, single_ed25519, "unsupported authenticator");

    // A sponsored Ed25519 sender may not call the wallet entry point here.
    let sponsored_wallet_entry = world
        .sender
        .transaction()
        .sequence_number(0)
        .chain_id(ChainId::new(184))
        .gas_unit_price(100)
        .max_gas_amount(20_000)
        .ttl(EXPIRY_SECS)
        .entry_function(EntryFunction::new(
            "0x1::eip712_account".parse()?,
            Identifier::new("transfer")?,
            vec![],
            vec![bcs::to_bytes(&bcs::to_bytes(&good)?)?],
        ))
        .fee_payer(world.sponsor.clone())
        .sign_fee_payer();
    rejected(
        &world,
        sponsored_wallet_entry,
        "unsupported sponsored entry",
    );
    Ok(())
}

#[test]
fn transfer_entry_only_moves_the_signers_own_balance() -> Result<()> {
    // `transfer` is a public entry function, so an Ed25519 account can call it
    // without the authenticator. It must not be able to name another account.
    let world = world()?;
    let recipient = AccountAddress::from_hex_literal("0xb0b")?;
    let victim = action(&world.wallet, recipient, 1_000);
    let tx = world
        .sender
        .transaction()
        .sequence_number(0)
        .chain_id(ChainId::new(184))
        .gas_unit_price(100)
        .max_gas_amount(20_000)
        .ttl(EXPIRY_SECS)
        .entry_function(EntryFunction::new(
            "0x1::eip712_account".parse()?,
            Identifier::new("transfer")?,
            vec![],
            vec![bcs::to_bytes(&bcs::to_bytes(&victim)?)?],
        ))
        .fee_payer(world.sponsor.clone())
        .sign_fee_payer();
    let output = vm_only(&world.state, tx)?;
    assert!(
        matches!(
            output.status(),
            TransactionStatus::Keep(ExecutionStatus::MoveAbort { code: 3, .. })
        ),
        "expected E_CONTEXT, got {:?}",
        output.status()
    );
    world.state.apply_write_set(output.write_set())?;
    assert_eq!(balance(&world.state, recipient)?, 0);
    assert_eq!(
        balance(
            &world.state,
            chain184_wallet::wallet_account(&world.wallet.address())?
        )?,
        WALLET_FUNDING
    );
    Ok(())
}

// ---- Node flow fixture -----------------------------------------------------
//
// `crates/ranvier-node/tests/native_wallet.rs` drives the coordinator, miner,
// validator and SQLite ledger with these files. They are built here, where the
// signers live, and every expected value comes from `chain184_wallet::execute`
// called directly, not from the node envelope under test.

const NODE_FLOW: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/fixtures/chain184-ethereum-wallet/node-flow"
);

fn node_flow() -> Result<NodeFlowResult> {
    let world = world()?;
    let vector: Value = serde_json::from_str(TRANSFER_VECTOR)?;
    let recipient = AccountAddress::from_hex_literal("0xb0b")?;
    let address = world.wallet.address();
    // Window A: one sponsored Ed25519 transfer and the wallet transfer whose
    // signature ethers produced.
    let first = action(&world.wallet, recipient, 250_000_000);
    let a = vec![
        sponsored_transfer(
            &world.sender,
            &world.sponsor,
            0,
            AccountAddress::from_hex_literal("0xc0c")?,
            1_000,
        ),
        assemble(
            raw_transfer(&first, 0, 184),
            &first,
            unhex(&vector["signature"]),
            &address,
        ),
    ];
    let after_a = admit(&world, &a)?;
    // Window B: the wallet's next sequence on the committed head.
    let b = vec![wallet_transfer(
        &world.wallet,
        &action(&world.wallet, recipient, 5),
        1,
    )];
    let a_pins = WalletPins {
        parent_version: after_a.final_version,
        parent_root: after_a.final_root,
        instance: world.pins.instance,
    };
    let after_b = chain184_wallet::execute(
        &after_a.post_parent,
        &bcs::to_bytes(&b)?,
        &a_pins,
        Mode::SequentialOnly,
        1,
    )?;
    // Another key signing a transfer out of the wallet's account.
    let stolen_action = action(&world.wallet, recipient, 900_000_000);
    let raw = raw_transfer(&stolen_action, 0, 184);
    let signature = EthWallet::test_key(2).sign(&eip712_transfer_digest(
        &stolen_action,
        &aptos_digest(&raw),
        1,
    ));
    let stolen = vec![assemble(raw, &stolen_action, signature, &address)];

    let head = |sequence: u64, version: u64, root: HashValue| serde_json::json!({"epoch": 0, "sequence": sequence, "version": version, "state_root": format!("{root:x}")});
    let genesis = world.pins.parent_root;
    let flow = serde_json::json!({
        "anchor": {
            "domain": chain184_wallet::ledger_domain(&world.pins.instance),
            "epoch": 0,
            "chain_id": 184,
            "genesis_version": 3,
            "genesis_root": format!("{genesis:x}"),
        },
        "genesis_head": head(0, 3, genesis),
        "a_head": head(1, after_a.final_version, after_a.final_root),
        "b_head": head(2, after_b.final_version, after_b.final_root),
    });
    let mut flow_bytes = serde_json::to_vec_pretty(&flow)?;
    flow_bytes.push(b'\n');
    let files = vec![
        ("funding.bcs", bcs::to_bytes(&world.funding)?),
        ("a.bcs", chain184_wallet::encode_batch(3, genesis, &a)?),
        ("a.out.bcs", after_a.outputs_bcs),
        (
            "b.bcs",
            chain184_wallet::encode_batch(after_a.final_version, after_a.final_root, &b)?,
        ),
        ("b.out.bcs", after_b.outputs_bcs),
        (
            "stolen.bcs",
            chain184_wallet::encode_batch(3, genesis, &stolen)?,
        ),
        ("flow.json", flow_bytes),
    ];
    Ok((world, files))
}

#[test]
fn node_flow_fixture_is_current_and_the_node_envelope_matches_direct_admission() -> Result<()> {
    let (world, files) = node_flow()?;
    for (name, bytes) in &files {
        let committed = std::fs::read(format!("{NODE_FLOW}/{name}"))
            .with_context(|| format!("missing committed {name}; run write_node_flow_fixture"))?;
        if name.ends_with(".json") {
            assert_eq!(
                serde_json::from_slice::<Value>(&committed)?,
                serde_json::from_slice::<Value>(bytes)?,
                "{name}"
            );
        } else {
            assert!(
                &committed == bytes,
                "{name} differs from the committed fixture"
            );
        }
    }
    let file = |name: &str| &files.iter().find(|(n, _)| *n == name).unwrap().1;
    let flow: Value = serde_json::from_slice(file("flow.json"))?;
    let instance = world.pins.instance;
    assert_eq!(
        chain184_wallet::ledger_instance(flow["anchor"]["domain"].as_str().unwrap())?,
        Some(instance)
    );
    assert_eq!(
        chain184_wallet::ledger_instance("ranvier-local-ledger-v1")?,
        None
    );
    assert!(
        chain184_wallet::ledger_instance("ranvier/chain184-ethereum-wallet-experiment/v1/00")
            .is_err()
    );

    // The node envelope is the same admission: a Block-STM miner and a serial
    // validator both reproduce the directly computed outputs and head.
    let rows = chain184_wallet::decode_snapshot(&world.parent, &instance)?;
    assert_eq!(rows.root, flow["genesis_head"]["state_root"]);
    for (mode, workers) in [(Mode::ParallelOnly, 2), (Mode::SequentialOnly, 1)] {
        let out = chain184_wallet::execute_native(
            &world.parent,
            file("a.bcs"),
            &instance,
            mode,
            workers,
        )?;
        assert!(&out.outputs_bcs == file("a.out.bcs"));
        assert_eq!(out.final_root, flow["a_head"]["state_root"]);
        assert_eq!(out.parent_root, flow["genesis_head"]["state_root"]);
        assert_eq!((out.parent_version, out.kept, out.chain_id), (3, 2, 184));
        assert!(!out.changes.is_empty());
    }
    let refused = |batch: &[u8], instance: &[u8; 32]| {
        chain184_wallet::execute_native(&world.parent, batch, instance, Mode::SequentialOnly, 1)
            .is_err()
    };
    // Another key, a window for a later head, another instance pin.
    assert!(refused(file("stolen.bcs"), &instance));
    assert!(refused(file("b.bcs"), &instance));
    let mut other = instance;
    other[0] ^= 1;
    assert!(refused(file("a.bcs"), &other));
    assert!(chain184_wallet::decode_snapshot(&world.parent, &other).is_err());
    // The profiles do not accept each other's batches or parents.
    for tag in [b"RVABAT01", b"RVRBAT01"] {
        let mut relabeled = file("a.bcs").clone();
        relabeled[..8].copy_from_slice(tag);
        assert!(refused(&relabeled, &instance));
        assert!(ranvier_aptos_executor::wire::execute_native(
            &world.parent,
            &relabeled,
            Mode::SequentialOnly,
            1
        )
        .is_err());
    }
    assert!(ranvier_aptos_executor::wire::execute_native(
        &world.parent,
        file("a.bcs"),
        Mode::SequentialOnly,
        1
    )
    .is_err());
    assert!(ranvier_aptos_executor::wire::decode_snapshot(&world.parent).is_err());
    Ok(())
}

#[test]
#[ignore = "rewrites the committed node-flow fixture"]
fn write_node_flow_fixture() -> Result<()> {
    std::fs::create_dir_all(NODE_FLOW)?;
    for (name, bytes) in node_flow()?.1 {
        std::fs::write(format!("{NODE_FLOW}/{name}"), bytes)?;
    }
    Ok(())
}
