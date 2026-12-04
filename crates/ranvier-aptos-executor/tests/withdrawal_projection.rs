use anyhow::Result;
use ranvier_aptos_executor::wire::withdrawal_projection::{execute, ContextPin};
use ranvier_core::tao_statement::TaoBoundary;
use std::{fs, path::PathBuf};
fn hex(s: &str) -> [u8; 32] {
    let mut result = [0; 32];
    for (i, x) in result.iter_mut().enumerate() {
        *x = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).unwrap();
    }
    result
}
#[test]
fn local_withdraw_and_replay() -> Result<()> {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/tao-withdraw-linear");
    let parent = fs::read(dir.join("parent.bcs"))?;
    let tx = fs::read(dir.join("transaction.bcs"))?;
    // These counters and heights are test inputs, NOT an accepted head.
    let mut pin = ContextPin {
        root: hex("4f55acbfa2b1dd186832341099cc6fd947d4b884847402dba3b935deac66aac9"),
        version: 9,
        instance: hex("888aae7782d1d362495064d9e347b67ec10d21cffe8b5defa896286ab85b9bdb"),
        epoch: 0,
        height: 1,
        old: TaoBoundary {
            deposits_count: 2,
            deposits_digest: hex(
                "c2e312bac85759202426d13beabfdaac042bec83fc9619b53c59c2a64c65e8ec",
            ),
            deposits_cumulative: 1_000_100_000,
            supply: 1_000_100_000,
            ..Default::default()
        },
    };
    let result = execute(&parent, &tx, &pin)?;
    assert_eq!(
        result.post_root,
        hex("36d7c54df8464b38a0e78a4a22466b89c2f2d74525be161d6be76dd53c613b1b")
    );
    assert_eq!(result.post_version, 10);
    assert_eq!(result.new.supply, 1_000_060_000);
    assert_eq!(result.new.issued_withdrawals, 40_000);
    assert_eq!(result.leaves.len(), 1);
    assert_eq!(
        result.outbox_root,
        hex("f78dec0ddde6eb07791310afbbd45c4a78b84a5415e22484ff33c3b5960dcdbd")
    );
    let expected: aptos_types::transaction::TransactionOutput =
        bcs::from_bytes(&fs::read(dir.join("output.bcs"))?)?;
    assert_eq!(result.outputs_bcs, bcs::to_bytes(&vec![expected])?);
    assert!(execute(&result.post_parent, &tx, &pin).is_err());
    pin.root[0] ^= 1;
    assert!(execute(&parent, &tx, &pin).is_err());
    pin.root[0] ^= 1;
    pin.instance[0] ^= 1;
    assert!(execute(&parent, &tx, &pin).is_err());
    pin.instance[0] ^= 1;
    pin.old.deposits_count += 1;
    assert!(execute(&parent, &tx, &pin).is_err());
    pin.old = result.new;
    pin.root = result.post_root;
    pin.version = result.post_version;
    pin.height = 2;
    let replay = execute(
        &result.post_parent,
        &fs::read(dir.join("replay-transaction.bcs"))?,
        &pin,
    )?;
    assert_eq!(replay.post_version, 11);
    assert!(replay.leaves.is_empty());
    assert_eq!(replay.new.supply, result.new.supply);
    let expected: aptos_types::transaction::TransactionOutput =
        bcs::from_bytes(&fs::read(dir.join("replay-output.bcs"))?)?;
    assert_eq!(replay.outputs_bcs, bcs::to_bytes(&vec![expected])?);
    Ok(())
}
