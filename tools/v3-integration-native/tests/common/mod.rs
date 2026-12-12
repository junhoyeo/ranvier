// SPDX-License-Identifier: AGPL-3.0-or-later
//! Local v3 chain driver for signed-transaction tests. It runs every batch through
//! the production `v3_general` path, replays it from sparse openings and applies it.
//! The parent and profile are explicit inputs; nothing here authenticates them.
#![allow(dead_code)]
use anyhow::{ensure, Context, Result};
use aptos_crypto::{
    ed25519::{Ed25519PrivateKey, Ed25519PublicKey},
    HashValue,
};
use aptos_types::{
    account_address::create_derived_object_address,
    account_config::{AccountResource, FungibleStoreResource, ObjectGroupResource},
    state_store::{
        state_key::StateKey, state_slot::StateSlot, state_storage_usage::StateStorageUsage,
        StateViewResult, TStateView,
    },
    transaction::{
        authenticator::AuthenticationKey, EntryFunction, RawTransaction, SignedTransaction,
    },
};
use move_core_types::{
    account_address::AccountAddress, identifier::Identifier, move_resource::MoveStructType,
};
use ranvier_aptos_executor::{
    apply_outputs,
    proving_work_spec::Calibrated,
    sparse_openings::{self, CaptureLimits, RecordingView},
    state_commitment,
    wire::{
        v3_forced,
        v3_general::{
            self, Boundary, ContextV3, DepositRecord, Envelope, Execution, TrustedProfile,
        },
    },
    StateSnapshot,
};
use serde::{Deserialize, Serialize};
use std::{env, fs, path::PathBuf};

pub const CHAIN_ID: u8 = 184;
const LIMITS: CaptureLimits = CaptureLimits {
    max_rows: 4096,
    max_bytes: 2_097_152,
};

#[derive(Clone, Serialize, Deserialize)]
pub struct Parent {
    pub tag: [u8; 8],
    pub version: u64,
    pub values: StateSnapshot,
}
impl TStateView for Parent {
    type Key = StateKey;
    fn next_version(&self) -> u64 {
        self.version + 1
    }
    fn get_usage(&self) -> StateViewResult<StateStorageUsage> {
        Ok(StateStorageUsage::Untracked)
    }
    fn get_state_slot(&self, key: &StateKey) -> StateViewResult<StateSlot> {
        Ok(StateSlot::from_db_get(
            self.values.get(key).cloned().map(|v| (self.version, v)),
        ))
    }
}

/// A missing input is an error, never a skipped test.
fn required_path(name: &str) -> Result<PathBuf> {
    let value = env::var_os(name).with_context(|| {
        format!("{name} is required: point it at the generated v3 genesis input")
    })?;
    Ok(PathBuf::from(value))
}

pub fn load_parent() -> Result<Parent> {
    let path = required_path("RANVIER_V3_PARENT")?;
    let bytes = fs::read(&path).with_context(|| format!("read {}", path.display()))?;
    let parent: Parent = bcs::from_bytes(&bytes)?;
    ensure!(
        parent.tag == *b"RVAPAR01" && parent.version == 0 && bcs::to_bytes(&parent)? == bytes,
        "noncanonical or non-genesis parent"
    );
    Ok(parent)
}

pub fn load_profile() -> Result<TrustedProfile> {
    let path = required_path("RANVIER_V3_PROFILE")?;
    let bytes = fs::read(&path).with_context(|| format!("read {}", path.display()))?;
    TrustedProfile::from_bytes_owned(
        &bytes,
        include_bytes!("../../../../proofs/general-move-v3/profile/profile-sha3.bin"),
    )
}

pub fn value<T: Clone>(calibrated: &Calibrated<T>, name: &str) -> Result<T> {
    match calibrated {
        Calibrated::Value(v) => Ok(v.clone()),
        _ => anyhow::bail!("profile parameter {name} is not configured"),
    }
}

pub struct Actor {
    pub key: Ed25519PrivateKey,
    pub public: Ed25519PublicKey,
    pub address: AccountAddress,
}
impl Actor {
    pub fn from_seed(byte: u8) -> Self {
        let key = Ed25519PrivateKey::try_from(&[byte; 32][..]).unwrap();
        let public = Ed25519PublicKey::from(&key);
        let address = AuthenticationKey::ed25519(&public).account_address();
        Self {
            key,
            public,
            address,
        }
    }
}

pub fn entry(
    module: &str,
    function: &str,
    args: Vec<Vec<u8>>,
) -> Result<aptos_types::transaction::TransactionPayload> {
    Ok(aptos_types::transaction::TransactionPayload::EntryFunction(
        EntryFunction::new(module.parse()?, Identifier::new(function)?, vec![], args),
    ))
}

pub struct Gas {
    pub price: u64,
    pub max: u64,
}

/// Sign `payload` as `sender`, optionally with a distinct fee payer.
pub fn sign(
    sender: &Actor,
    sequence: u64,
    payload: aptos_types::transaction::TransactionPayload,
    gas: &Gas,
    sponsor: Option<&Actor>,
) -> Result<SignedTransaction> {
    let raw = RawTransaction::new(
        sender.address,
        sequence,
        payload,
        gas.max,
        gas.price,
        4_000_000_000,
        aptos_types::chain_id::ChainId::new(CHAIN_ID),
    );
    let signed = match sponsor {
        None => raw.sign(&sender.key, sender.public.clone())?.into_inner(),
        Some(s) => raw
            .sign_fee_payer(&sender.key, vec![], vec![], s.address, &s.key)?
            .into_inner(),
    };
    signed.verify_signature()?;
    Ok(signed)
}

pub fn users(txs: &[&SignedTransaction]) -> Result<Envelope> {
    Ok(Envelope::Execute {
        forced: vec![],
        deposits: vec![],
        users: txs
            .iter()
            .map(|t| bcs::to_bytes(t))
            .collect::<Result<_, _>>()?,
    })
}

pub fn fa_balance(state: &Parent, owner: AccountAddress) -> Result<u64> {
    let store = create_derived_object_address(owner, AccountAddress::TEN);
    let key = StateKey::resource_group(&store, &ObjectGroupResource::struct_tag());
    let Some(value) = state.values.get(&key) else {
        return Ok(0);
    };
    let group: ObjectGroupResource = bcs::from_bytes(value.bytes())?;
    let store: FungibleStoreResource = bcs::from_bytes(
        group
            .group
            .get(&FungibleStoreResource::struct_tag())
            .context("primary store missing")?,
    )?;
    Ok(store.balance)
}

pub fn sequence_number(state: &Parent, owner: AccountAddress) -> Result<u64> {
    let key = StateKey::resource_typed::<AccountResource>(&owner)?;
    let value = state.values.get(&key).context("account missing")?;
    Ok(bcs::from_bytes::<AccountResource>(value.bytes())?.sequence_number())
}

/// A bound local chain. The instance, queue and chain-id words are arbitrary
/// nonzero test constants.
pub struct Chain {
    pub parent: Parent,
    pub profile: TrustedProfile,
    pub boundary: Boundary,
    instance: [u8; 32],
    forced_from: [u8; 32],
    forced_acc: [u8; 32],
    height: u64,
    predecessor: [u8; 32],
}

const CHAIN_WORD: [u8; 32] = [0x18; 32];
const QUEUE: [u8; 20] = [0x42; 20];

impl Chain {
    /// Bind the genesis parent to a fresh instance.
    pub fn bind(parent: Parent, profile: TrustedProfile) -> Result<Self> {
        let mut chain = Self {
            parent,
            profile,
            boundary: Boundary::default(),
            instance: [0x99; 32],
            forced_from: [0; 32],
            forced_acc: v3_forced::initial_checkpoint(CHAIN_WORD, QUEUE),
            height: 1,
            predecessor: [0; 32],
        };
        chain.step(&Envelope::Bind {
            instance: chain.instance,
        })?;
        Ok(chain)
    }

    /// Issue `amount` rao to each receiver, indices continuing the cursor.
    pub fn deposit(&mut self, receivers: &[AccountAddress], amount: u64) -> Result<Execution> {
        let first = self.boundary.deposits_count;
        let deposits = receivers
            .iter()
            .enumerate()
            .map(|(i, receiver)| DepositRecord {
                receiver: receiver.into_bytes(),
                refund: [0x77; 32],
                index: first + i as u64,
                amount,
            })
            .collect();
        self.step(&Envelope::Execute {
            forced: vec![],
            deposits,
            users: vec![],
        })
    }

    fn context(&self) -> ContextV3 {
        ContextV3 {
            chain_id: CHAIN_WORD,
            vault: [0x24; 20],
            queue: QUEUE,
            instance: self.instance,
            predecessor: self.predecessor,
            height: self.height,
            epoch: 0,
            anchor_block: [0x01; 32],
            forced_from: self.forced_from,
            forced_start_accumulator: self.forced_acc,
            pre_root: *state_commitment(&self.parent.values).unwrap().as_ref(),
            pre_version: self.parent.version,
            old_boundary: self.boundary.clone(),
        }
    }

    pub fn forced_record(&self, signed: &SignedTransaction) -> Result<v3_forced::ForcedRecord> {
        Ok(v3_forced::ForcedRecord {
            index: self.forced_from,
            enqueuer: [0x33; 20],
            enqueue_block: self.context().anchor_block,
            signed_transaction: bcs::to_bytes(signed)?,
        })
    }

    /// Execute against the current state without committing the result.
    pub fn preview(&self, envelope: &Envelope) -> Result<Execution> {
        let context = self.context();
        let bytes = bcs::to_bytes(envelope)?;
        v3_general::execute_on_state(&self.parent, &context, &bytes, 0, &self.profile)
    }

    /// Execute through the full view, replay from sparse openings, compare, commit.
    pub fn step(&mut self, envelope: &Envelope) -> Result<Execution> {
        let context = self.context();
        let bytes = bcs::to_bytes(envelope)?;
        let recording = RecordingView::new(&self.parent);
        let full = v3_general::execute_on_state(&recording, &context, &bytes, 0, &self.profile)
            .context("full-view execution")?;
        let root = state_commitment(&self.parent.values)?;
        let witness = sparse_openings::export(
            &self.parent.values,
            root,
            recording.accessed_keys()?,
            &full.outputs,
            LIMITS,
        )?;
        let sparse = v3_general::execute(
            &v3_general::Request {
                context,
                witness_bcs: witness,
                envelope_bcs: bytes,
            },
            &self.profile,
        )
        .context("sparse replay")?;
        ensure!(
            sparse.outputs == full.outputs,
            "sparse replay outputs differ"
        );
        apply_outputs(&mut self.parent.values, &sparse.outputs);
        self.parent.version = sparse.transition.post_version;
        ensure!(
            state_commitment(&self.parent.values)?.as_ref() == &sparse.transition.post_root,
            "sparse post-root differs from the committed state"
        );
        self.boundary = sparse.transition.new_boundary.clone().into();
        self.forced_from = sparse.transition.forced_to;
        self.forced_acc = sparse.transition.forced_acc_to;
        self.predecessor = *HashValue::sha3_256_of(&sparse.transition.bytes()).as_ref();
        self.height += 1;
        Ok(sparse)
    }
}
