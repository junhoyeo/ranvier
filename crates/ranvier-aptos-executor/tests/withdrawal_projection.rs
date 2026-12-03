use anyhow::Result;
use aptos_crypto::HashValue;
use aptos_types::transaction::SignedTransaction;
use ranvier_aptos_executor::wire::chain83_local::{chain83_local_spec, encode_chain83_local_batch};
use ranvier_aptos_executor::wire::withdrawal_projection::{execute, execute_envelope, ContextPin};
use ranvier_aptos_executor::StateSnapshot;

#[derive(serde::Deserialize)]
struct Parent {
    tag: [u8; 8],
    version: u64,
    values: StateSnapshot,
}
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
    let envelope = fs::read(dir.join("../chain83-local-envelope/withdrawal-envelope.bcs"))?;
    let qualified = execute_envelope(&parent, &envelope, &pin)?;
    assert_eq!(
        qualified.ordered_inputs,
        hex("1768e20fc64f1f71766d08cf4ca724f8defa24e7aed8ace342017c58e33fe886")
    );
    assert_eq!(
        qualified.execution_spec_id,
        "db55ac6c83770408454d6d5f23ad4f2523db1d834194ef2adda3c1c0818d8efb"
    );
    assert_eq!(
        qualified.fee_policy_id,
        "e263283b25dd6fd19082cd785e4afa1209c4aefa171fcb415aa95d5e0797cae2"
    );
    assert_eq!(qualified.execution.outputs_bcs, result.outputs_bcs);
    assert_eq!(qualified.execution.post_root, result.post_root);
    assert_eq!(qualified.execution.outbox_root, result.outbox_root);
    let mut wrong_domain = envelope.clone();
    wrong_domain[2] ^= 1;
    assert!(execute_envelope(&parent, &wrong_domain, &pin).is_err());
    let snapshot: Parent = bcs::from_bytes(&parent)?;
    assert_eq!(snapshot.tag, *b"RVAPAR01");
    let spec = chain83_local_spec(&snapshot.values)?;
    let withdrawal: SignedTransaction = bcs::from_bytes(&tx)?;
    let replay_tx: SignedTransaction =
        bcs::from_bytes(&fs::read(dir.join("replay-transaction.bcs"))?)?;
    let reversed = encode_chain83_local_batch(
        &spec,
        snapshot.version,
        HashValue::new(pin.root),
        &[replay_tx, withdrawal],
    )?;
    assert!(execute_envelope(&parent, &reversed, &pin).is_err());
    pin.root[0] ^= 1;
    assert!(execute_envelope(&parent, &envelope, &pin).is_err());
    pin.root[0] ^= 1;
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
    let replay_parent: Parent = bcs::from_bytes(&result.post_parent)?;
    let replay_spec = chain83_local_spec(&replay_parent.values)?;
    let replay_tx: SignedTransaction =
        bcs::from_bytes(&fs::read(dir.join("replay-transaction.bcs"))?)?;
    let replay_envelope = encode_chain83_local_batch(
        &replay_spec,
        replay_parent.version,
        HashValue::new(pin.root),
        &[replay_tx],
    )?;
    let qualified_replay = execute_envelope(&result.post_parent, &replay_envelope, &pin)?;
    assert!(qualified_replay.execution.leaves.is_empty());
    assert_eq!(qualified_replay.execution.outputs_bcs, replay.outputs_bcs);
    assert_eq!(replay.post_version, 11);
    assert!(replay.leaves.is_empty());
    assert_eq!(replay.new.supply, result.new.supply);
    let expected: aptos_types::transaction::TransactionOutput =
        bcs::from_bytes(&fs::read(dir.join("replay-output.bcs"))?)?;
    assert_eq!(replay.outputs_bcs, bcs::to_bytes(&vec![expected])?);
    Ok(())
}
