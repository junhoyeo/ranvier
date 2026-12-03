use aptos_types::transaction::{AuxiliaryInfo, SignedTransaction};
use aptos_vm::{move_vm_ext::SessionId, transaction_metadata::TransactionMetadata};
fn main() {
    let bytes = std::fs::read(std::env::args_os().nth(1).unwrap()).unwrap();
    let txn: SignedTransaction = bcs::from_bytes(&bytes).unwrap();
    txn.verify_signature().unwrap();
    let m = TransactionMetadata::new(&txn, &AuxiliaryInfo::default());
    println!(
        "sender={:x} sequence_number={} script_hash={:02x?}",
        txn.sender(),
        txn.sequence_number(),
        m.script_hash
    );
    for (stage, id) in [
        ("prologue", SessionId::prologue_meta(&m)),
        ("txn", SessionId::txn_meta(&m)),
        ("epilogue", SessionId::epilogue_meta(&m)),
    ] {
        let hex = |bs: &[u8]| bs.iter().map(|b| format!("{b:02x}")).collect::<String>();
        println!(
            "{stage} bcs={} hash={}",
            hex(&bcs::to_bytes(&id).unwrap()),
            hex(&id.txn_hash())
        );
    }
}
