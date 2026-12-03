//! Opt-in replay of an independently recorded branded signed-payment corpus.
use aptos_types::transaction::{ExecutionStatus, TransactionOutput, TransactionStatus};
use ranvier_aptos_executor::wire::{decode_snapshot, execute_native, execute_serial_transition};
use ranvier_core::Mode;
use std::{fs, path::PathBuf};

#[test]
#[ignore = "requires the recorded corpus path in RANVIER_SIGNED_CORPUS"]
fn branded_success_and_kept_abort_match_recorded_outputs() {
    let root = PathBuf::from(std::env::var_os("RANVIER_SIGNED_CORPUS").unwrap());
    for (name, parent) in [
        ("success", root.join("parent.bcs")),
        ("abort", root.join("split/success.post.bcs")),
    ] {
        let read = |path: PathBuf| fs::read(path).unwrap();
        let parent = read(parent);
        let batch = read(root.join(format!("split/{name}.bcs")));
        let expected = read(root.join(format!("split/{name}.outputs.bcs")));
        let post = read(root.join(format!("split/{name}.post.bcs")));
        let serial = execute_serial_transition(&parent, &batch).unwrap();
        let native = execute_native(&parent, &batch, Mode::SequentialOnly, 1).unwrap();
        assert_eq!(serial.outputs_bcs, expected);
        assert_eq!(serial.outputs_bcs, native.outputs_bcs);
        assert_eq!(serial.final_root, decode_snapshot(&post).unwrap().root);
        assert_eq!(serial.final_root, native.final_root);
        let outputs: Vec<TransactionOutput> = bcs::from_bytes(&serial.outputs_bcs).unwrap();
        assert_eq!(outputs.len(), 1);
        match (name, outputs[0].status()) {
            ("success", TransactionStatus::Keep(ExecutionStatus::Success)) => (),
            ("abort", TransactionStatus::Keep(ExecutionStatus::MoveAbort { .. })) => (),
            _ => panic!("unexpected status for {name}"),
        }
        let mut bad = batch.clone();
        bad.push(0);
        let serial_error = format!(
            "{:#}",
            execute_serial_transition(&parent, &bad).err().unwrap()
        );
        let native_error = format!(
            "{:#}",
            execute_native(&parent, &bad, Mode::SequentialOnly, 1)
                .err()
                .unwrap()
        );
        assert_eq!(serial_error, native_error);
    }
}
