//! Create local rejection inputs from an exported sparse witness; no state authority.
use anyhow::{ensure, Context, Result};
use ranvier_aptos_executor::authenticated_state::WitnessRow;
use std::{fs, path::Path};
fn main() -> Result<()> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    ensure!(
        args.len() == 2,
        "usage: sparse_witness_controls WITNESS NEW_DIRECTORY"
    );
    let data = fs::read(&args[0])?;
    let original: Vec<Vec<WitnessRow>> = bcs::from_bytes(&data)?;
    ensure!(
        bcs::to_bytes(&original)? == data && original.len() == 2 && !original[0].is_empty(),
        "expected canonical two-record witness"
    );
    let dir = Path::new(&args[1]);
    fs::create_dir(dir)?;
    let mut missing = original.clone();
    missing[0].remove(0);
    fs::write(dir.join("missing.bcs"), bcs::to_bytes(&missing)?)?;
    let mut stale = original.clone();
    stale[1] = stale[0].clone();
    fs::write(dir.join("stale.bcs"), bcs::to_bytes(&stale)?)?;
    let mut altered = original;
    let row = altered[0]
        .iter_mut()
        .find(|row| row.value.is_some())
        .context("missing inclusion row")?;
    row.value = None;
    fs::write(dir.join("altered.bcs"), bcs::to_bytes(&altered)?)?;
    let mut relabeled: Vec<Vec<WitnessRow>> = bcs::from_bytes(&data)?;
    use aptos_crypto::hash::CryptoHash;
    use aptos_types::proof::{definition::NodeInProof, SparseMerkleProofExt};
    let row = relabeled[0]
        .iter_mut()
        .find(|row| {
            (1..=row.proof.bottom_depth())
                .any(|depth| matches!(row.proof.sibling_at_depth(depth), Ok(NodeInProof::Leaf(_))))
        })
        .context("no leaf sibling")?;
    let mut siblings: Vec<_> = (1..=row.proof.bottom_depth())
        .map(|depth| row.proof.sibling_at_depth(depth).cloned())
        .collect::<Result<_, _>>()?;
    let pos = siblings
        .iter()
        .position(|n| matches!(n, NodeInProof::Leaf(_)))
        .context("no leaf sibling")?;
    if let NodeInProof::Leaf(leaf) = &siblings[pos] {
        siblings[pos] = NodeInProof::Other(leaf.hash());
    }
    row.proof = SparseMerkleProofExt::new(row.proof.leaf(), siblings);
    fs::write(dir.join("relabeled.bcs"), bcs::to_bytes(&relabeled)?)?;
    Ok(())
}
