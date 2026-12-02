use aptos_transaction_simulation::{Account, InMemoryStateStore, SimulationStateStore};
use aptos_types::transaction::{ExecutionStatus, Script, TransactionStatus};
use move_binary_format::file_format::{empty_script, Bytecode};
use ranvier_aptos_executor::{AptosExecutor, ExecutionSettings};

#[test]
fn signed_bytecode_has_identical_sequential_and_parallel_outputs() {
    // Both runs receive the same genesis and funded sender. Consecutive
    // sequence numbers force Block-STM to observe the preceding transaction.
    let state = InMemoryStateStore::from_head_genesis();
    let sender = Account::new();
    state
        .store_and_fund_account(sender.clone(), 1_000_000_000, 0)
        .unwrap();
    let sign = |sequence, instructions| {
        let mut script = empty_script();
        script.code.code = instructions;
        let mut code = vec![];
        script.serialize(&mut code).unwrap();
        sender
            .transaction()
            .sequence_number(sequence)
            .gas_unit_price(100)
            .script(Script::new(code, vec![], vec![]))
            .sign()
    };
    let block = vec![
        sign(0, vec![Bytecode::Ret]),
        sign(1, vec![Bytecode::LdU64(73), Bytecode::Abort]),
        sign(2, vec![Bytecode::Ret]),
    ];
    let executor = AptosExecutor::new(ExecutionSettings {
        concurrency_level: 2,
        ..Default::default()
    })
    .unwrap();
    let run = |mode| executor.execute(&state, block.clone(), mode).unwrap();
    let serial = run(ranvier_core::Mode::SequentialOnly);
    assert_eq!(serial, run(ranvier_core::Mode::ParallelOnly));
    assert_eq!(serial, run(ranvier_core::Mode::BothComparison));
    assert_eq!(serial.len(), 3);
    let success = TransactionStatus::Keep(ExecutionStatus::Success);
    assert_eq!(serial[0].status(), &success);
    assert!(
        matches!(
            serial[1].status(),
            TransactionStatus::Keep(ExecutionStatus::MoveAbort { code: 73, .. })
        ),
        "{:?}",
        serial[1].status()
    );
    assert_eq!(serial[2].status(), &success);
    for output in serial {
        assert!(output.gas_used() > 0);
        assert!(!output.write_set().is_empty());
    }
}
