//! Export authenticated pre-state reads for the real sequential chain-83 deposit dispatch.
//! Usage: cargo run --example chain83_deposit_state_witness -- GENESIS.bcs WITNESS.bcs NEW_OUTPUT.bcs
//! Output is BCS Vec<Vec<WitnessRow>>, one row set per record. Local qualification only;
//! neither the input records nor the resulting proofs establish L1 eligibility.
use anyhow::{ensure, Context, Result};
use aptos_crypto::{
    hash::{CryptoHash, SPARSE_MERKLE_PLACEHOLDER_HASH},
    HashValue,
};
use aptos_types::{
    proof::{
        definition::NodeInProof, SparseMerkleInternalNode, SparseMerkleLeafNode,
        SparseMerkleProofExt,
    },
    state_store::{
        state_key::StateKey, state_slot::StateSlot, state_storage_usage::StateStorageUsage,
        StateViewResult, TStateView,
    },
};
use move_core_types::account_address::AccountAddress;
use ranvier_aptos_executor::{authenticated_state::WitnessRow, StateSnapshot};
use ranvier_core::tao_deposit_witness::DepositWitness;
use std::{cell::RefCell, collections::BTreeSet, fs::OpenOptions, io::Write};

#[allow(dead_code)]
#[path = "system_dispatch_qualification.rs"]
mod system;
use system::{Deposit, Parent};

struct RecordingView<'a> {
    parent: &'a Parent,
    reads: RefCell<BTreeSet<StateKey>>,
}
impl TStateView for RecordingView<'_> {
    type Key = StateKey;
    fn next_version(&self) -> u64 {
        self.parent.version + 1
    }
    fn get_usage(&self) -> StateViewResult<StateStorageUsage> {
        Ok(StateStorageUsage::Untracked)
    }
    fn get_state_slot(&self, key: &StateKey) -> StateViewResult<StateSlot> {
        self.reads.borrow_mut().insert(key.clone());
        Ok(StateSlot::from_db_get(
            self.parent
                .values
                .get(key)
                .cloned()
                .map(|v| (self.parent.version, v)),
        ))
    }
}

pub(crate) type Leaf = (HashValue, HashValue);
fn children(leaves: &[Leaf], depth: usize) -> (&[Leaf], &[Leaf]) {
    leaves.split_at(leaves.partition_point(|(k, _)| !k.bit(depth)))
}
fn subtree_hash(leaves: &[Leaf], depth: usize) -> HashValue {
    match leaves {
        [] => *SPARSE_MERKLE_PLACEHOLDER_HASH,
        [(k, v)] => SparseMerkleLeafNode::new(*k, *v).hash(),
        _ => {
            let (left, right) = children(leaves, depth);
            SparseMerkleInternalNode::new(
                subtree_hash(left, depth + 1),
                subtree_hash(right, depth + 1),
            )
            .hash()
        }
    }
}
pub(crate) fn leaves(snapshot: &StateSnapshot) -> Result<Vec<Leaf>> {
    let mut result: Vec<_> = snapshot.iter().map(|(k, v)| (k.hash(), v.hash())).collect();
    result.sort_unstable_by_key(|(k, _)| *k);
    ensure!(
        result.windows(2).all(|p| p[0].0 != p[1].0),
        "duplicate state key hash"
    );
    Ok(result)
}
pub(crate) fn opening(
    snapshot: &StateSnapshot,
    leaves: &[Leaf],
    root: HashValue,
    key: StateKey,
) -> Result<WitnessRow> {
    let key_hash = key.hash();
    let mut path = leaves;
    let mut siblings = Vec::new();
    let mut internal_children = Vec::new();
    while path.len() > 1 {
        let depth = siblings.len();
        ensure!(depth < 256, "invalid duplicate key hashes");
        let (left, right) = children(path, depth);
        let (next, sibling) = if key_hash.bit(depth) {
            (right, left)
        } else {
            (left, right)
        };
        let (node, sidecar) = match sibling {
            [] => (NodeInProof::Other(*SPARSE_MERKLE_PLACEHOLDER_HASH), None),
            [(k, v)] => (NodeInProof::Leaf(SparseMerkleLeafNode::new(*k, *v)), None),
            _ => {
                let (l, r) = children(sibling, depth + 1);
                let (lh, rh) = (subtree_hash(l, depth + 2), subtree_hash(r, depth + 2));
                (
                    NodeInProof::Other(SparseMerkleInternalNode::new(lh, rh).hash()),
                    Some((lh, rh)),
                )
            }
        };
        siblings.push(node);
        internal_children.push(sidecar);
        path = next;
    }
    let leaf = path.first().map(|(k, v)| SparseMerkleLeafNode::new(*k, *v));
    let proof = SparseMerkleProofExt::new(leaf, siblings);
    let value = snapshot.get(&key).cloned();
    proof.verify(root, key_hash, value.as_ref())?;
    Ok(WitnessRow {
        key,
        value,
        proof,
        internal_children,
    })
}
fn main() -> Result<()> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    ensure!(
        args.len() == 3,
        "usage: chain83_deposit_state_witness GENESIS.bcs WITNESS.bcs NEW_OUTPUT.bcs"
    );
    let genesis_bytes = std::fs::read(&args[0])?;
    let mut parent: Parent = bcs::from_bytes(&genesis_bytes)?;
    ensure!(
        parent.tag == *b"RVAPAR01"
            && parent.version == 0
            && bcs::to_bytes(&parent)? == genesis_bytes,
        "invalid genesis parent"
    );
    ensure!(
        format!("{:x}", HashValue::sha3_256_of(&genesis_bytes))
            == "5491cafe1ce26a742eb792078963523163336d12c8ed4db7f7bc2f74b3059eee",
        "wrong pinned genesis"
    );
    let witness_bytes = std::fs::read(&args[1])?;
    let witness = DepositWitness::decode(&witness_bytes)
        .map_err(|e| anyhow::anyhow!("invalid deposit witness: {e:?}"))?;
    ensure!(
        witness.encode() == witness_bytes && witness.verifies_fold(),
        "noncanonical witness or invalid prefix fold"
    );
    ensure!(witness.pre_version == parent.version, "version mismatch");
    let initial_root = ranvier_aptos_executor::state_commitment(&parent.values)?;
    ensure!(
        witness.pre_state_root.as_slice() == initial_root.as_ref(),
        "genesis root mismatch"
    );
    let mut result: Vec<Vec<WitnessRow>> = Vec::new();
    let mut extra_row = None;
    for (position, record) in witness.records.iter().enumerate() {
        let root = ranvier_aptos_executor::state_commitment(&parent.values)?;
        let sorted = leaves(&parent.values)?;
        ensure!(
            subtree_hash(&sorted, 0) == root,
            "independent full snapshot root mismatch"
        );
        let view = RecordingView {
            parent: &parent,
            reads: RefCell::new(BTreeSet::new()),
        };
        let deposit = Deposit {
            instance: witness.instance,
            receiver: AccountAddress::new(record.move_receiver),
            refund: AccountAddress::new(record.native_refund_account),
            index: witness
                .dispatch_index(position)
                .context("deposit index overflow")?,
            rao: record.amount_rao,
        };
        use ranvier_aptos_executor::wire::deposit_transition::{balance, move_prefix, supply};
        let before = (
            supply(&view)?,
            move_prefix(&view, &witness.instance)?,
            balance(&view, deposit.receiver)?,
        );
        let output = system::dispatch(&view, &deposit)?;
        let mut keys = view.reads.into_inner();
        let mut next = Parent {
            tag: parent.tag,
            version: parent.version.checked_add(1).context("version overflow")?,
            values: parent.values.clone(),
        };
        ranvier_aptos_executor::apply_outputs(&mut next.values, std::slice::from_ref(&output));
        let post_view = RecordingView {
            parent: &next,
            reads: RefCell::new(BTreeSet::new()),
        };
        let after = (
            supply(&post_view)?,
            move_prefix(&post_view, &witness.instance)?,
            balance(&post_view, deposit.receiver)?,
        );
        keys.extend(post_view.reads.into_inner());
        let read_count = keys.len();
        keys.extend(
            output
                .write_set()
                .write_op_iter()
                .map(|(key, _)| key.clone()),
        );
        if position == 0 {
            let extra_key = StateKey::module(
                &AccountAddress::ONE,
                move_core_types::ident_str!("irrelevant_sparse_control"),
            );
            ensure!(
                !keys.contains(&extra_key),
                "extra control unexpectedly used"
            );
            extra_row = Some(opening(&parent.values, &sorted, root, extra_key)?);
        }
        let rows = keys
            .into_iter()
            .map(|key| opening(&parent.values, &sorted, root, key))
            .collect::<Result<Vec<_>>>()?;
        println!(
            "record={position} version={} root={root:x} reads={read_count} opened={} writes={}",
            parent.version,
            rows.len(),
            output.write_set().write_op_iter().count()
        );
        let sparse = ranvier_aptos_executor::authenticated_state::WitnessState::new(
            root,
            parent.version,
            &bcs::to_bytes(&rows)?,
        )?;
        let sparse_before = (
            supply(&sparse)?,
            move_prefix(&sparse, &witness.instance)?,
            balance(&sparse, deposit.receiver)?,
        );
        ensure!(
            sparse_before == before,
            "witness-backed pre-state projections mismatch"
        );
        let sparse_output = system::dispatch(&sparse, &deposit)?;
        ensure!(sparse_output == output, "witness-backed output mismatch");
        let (overlay, sparse_root) =
            ranvier_aptos_executor::authenticated_state::OutputOverlay::new(
                &sparse,
                &sparse_output,
            )?;
        let sparse_after = (
            supply(&overlay)?,
            move_prefix(&overlay, &witness.instance)?,
            balance(&overlay, deposit.receiver)?,
        );
        ensure!(
            sparse_after == after,
            "witness-backed post-state projections mismatch"
        );
        sparse.ensure_no_extra()?;
        ensure!(
            sparse_root == ranvier_aptos_executor::state_commitment(&next.values)?,
            "witness-backed post root mismatch"
        );
        println!(
            "record={position} witness-backed output, projections, and root match: {sparse_root:x}"
        );
        result.push(rows);
        parent = next;
    }
    let bytes = bcs::to_bytes(&result)?;
    let sparse_public = ranvier_aptos_executor::wire::sparse_deposit_transition::execute_chain83_genesis_deposits_sparse(&witness_bytes, &bytes)?;
    let full_public = ranvier_aptos_executor::wire::execute_chain83_genesis_deposits(
        &genesis_bytes,
        &witness_bytes,
    )?;
    ensure!(
        sparse_public.encode() == full_public.encode(),
        "sparse and full public values differ"
    );
    ensure!(
        sparse_public.encode()
            == include_bytes!("../../../fixtures/chain83-deposit-witness/expected-public-v1.bin"),
        "independent native public values differ"
    );
    let mut missing = result.clone();
    missing[0].remove(0);
    ensure!(ranvier_aptos_executor::wire::sparse_deposit_transition::execute_chain83_genesis_deposits_sparse(&witness_bytes, &bcs::to_bytes(&missing)?).is_err(), "missing proof accepted");
    let mut extra = result.clone();
    extra[0].push(extra_row.context("no extra proof control")?);
    ensure!(ranvier_aptos_executor::wire::sparse_deposit_transition::execute_chain83_genesis_deposits_sparse(&witness_bytes, &bcs::to_bytes(&extra)?).is_err(), "extra proof accepted");
    let mut swapped = result.clone();
    swapped.swap(0, 1);
    ensure!(ranvier_aptos_executor::wire::sparse_deposit_transition::execute_chain83_genesis_deposits_sparse(&witness_bytes, &bcs::to_bytes(&swapped)?).is_err(), "stale intermediate root accepted");
    let mut corrupt = result.clone();
    let row = corrupt[0]
        .iter_mut()
        .find(|r| r.value.is_some())
        .context("no inclusion rows")?;
    row.value = None;
    ensure!(ranvier_aptos_executor::wire::sparse_deposit_transition::execute_chain83_genesis_deposits_sparse(&witness_bytes, &bcs::to_bytes(&corrupt)?).is_err(), "corrupted value accepted");
    let mut bad_child = result.clone();
    let children = bad_child[0]
        .iter_mut()
        .flat_map(|r| r.internal_children.iter_mut())
        .find_map(Option::as_mut)
        .context("no internal sibling control")?;
    children.0 = HashValue::zero();
    ensure!(ranvier_aptos_executor::wire::sparse_deposit_transition::execute_chain83_genesis_deposits_sparse(&witness_bytes, &bcs::to_bytes(&bad_child)?).is_err(), "forged sibling preimage accepted");
    println!(
        "full/sparse/independent public values match; missing, extra, stale, corrupt and forged-child openings reject"
    );
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&args[2])?;
    file.write_all(&bytes)?;
    println!(
        "wrote {} bytes; final version={} root={:x}",
        bytes.len(),
        parent.version,
        ranvier_aptos_executor::state_commitment(&parent.values)?
    );
    Ok(())
}
