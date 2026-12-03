//! Export Aptos-verified inclusion witnesses for every module in a native snapshot.
use anyhow::{ensure, Context, Result};
use aptos_crypto::{
    hash::{CryptoHash, SPARSE_MERKLE_PLACEHOLDER_HASH},
    HashValue,
};
use aptos_types::{
    access_path::Path,
    proof::{SparseMerkleInternalNode, SparseMerkleLeafNode, SparseMerkleProof},
    state_store::{
        state_key::{inner::StateKeyInner, StateKey},
        state_value::StateValue,
    },
};
use move_binary_format::CompiledModule;
use move_core_types::language_storage::ModuleId;
use ranvier_aptos_executor::wire::decode_snapshot;
use std::{env, fs, io::Write};

struct Leaf {
    key: HashValue,
    hash: HashValue,
    module: Option<(ModuleId, StateValue)>,
    siblings: Vec<HashValue>,
}

// Compute each subtree once; collect siblings leaf-to-root on the way back up.
fn build(leaves: &mut [Leaf], depth: usize) -> HashValue {
    match leaves {
        [] => *SPARSE_MERKLE_PLACEHOLDER_HASH,
        [leaf] => SparseMerkleLeafNode::new(leaf.key, leaf.hash).hash(),
        _ => {
            let mid = leaves.partition_point(|leaf| !leaf.key.bit(depth));
            let (left, right) = leaves.split_at_mut(mid);
            let l = build(left, depth + 1);
            let r = build(right, depth + 1);
            for (side, sibling) in [(left, r), (right, l)] {
                for leaf in side.iter_mut().filter(|leaf| leaf.module.is_some()) {
                    leaf.siblings.push(sibling);
                }
            }
            SparseMerkleInternalNode::new(l, r).hash()
        }
    }
}

fn main() -> Result<()> {
    let args: Vec<_> = env::args_os().skip(1).collect();
    let [parent, expected_root, out] = args.as_slice() else {
        anyhow::bail!("usage: export_module_witnesses PARENT.bcs ROOT_HEX NEW_CATALOG.bcs");
    };
    let rows = decode_snapshot(&fs::read(parent)?)?;
    ensure!(
        Some(rows.root.as_str()) == expected_root.to_str(),
        "unexpected parent root"
    );
    let root = HashValue::from_hex(&rows.root)?;
    let mut leaves = Vec::with_capacity(rows.entries.len());
    for (k, v) in rows.entries {
        let key: StateKey = bcs::from_bytes(&k)?;
        let value: StateValue = bcs::from_bytes(&v)?;
        let hash = value.hash();
        let module = match key.inner() {
            StateKeyInner::AccessPath(path) => match bcs::from_bytes(&path.path)? {
                Path::Code(id) => {
                    ensure!(key == StateKey::module_id(&id), "invalid module key");
                    let module =
                        CompiledModule::deserialize(value.bytes()).context("bad module")?;
                    ensure!(
                        module.self_id() == id,
                        "module self id differs from storage key"
                    );
                    Some((id, value))
                }
                _ => None,
            },
            _ => None,
        };
        leaves.push(Leaf {
            key: key.hash(),
            hash,
            module,
            siblings: Vec::new(),
        });
    }
    leaves.sort_unstable_by_key(|leaf| leaf.key);
    ensure!(
        leaves.windows(2).all(|p| p[0].key != p[1].key),
        "duplicate key hash"
    );
    ensure!(build(&mut leaves, 0) == root, "inconsistent tree root");
    let mut catalog = Vec::new();
    for leaf in leaves {
        let Some((id, value)) = leaf.module else {
            continue;
        };
        let mut siblings = leaf.siblings;
        siblings.reverse();
        let proof = SparseMerkleProof::new(
            Some(SparseMerkleLeafNode::new(leaf.key, leaf.hash)),
            siblings,
        );
        proof.verify(root, StateKey::module_id(&id).hash(), Some(&value))?;
        let siblings: Vec<[u8; 32]> = proof.siblings().iter().map(|s| *s.as_ref()).collect();
        catalog.push((id, (bcs::to_bytes(&value)?, siblings)));
    }
    catalog.sort_unstable_by(|a, b| a.0.cmp(&b.0));
    fs::File::create_new(out)?.write_all(&bcs::to_bytes(&catalog)?)?;
    eprintln!(
        "parent={root:x} version={} verified_module_count={}",
        rows.version,
        catalog.len()
    );
    Ok(())
}
