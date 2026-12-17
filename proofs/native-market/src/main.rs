// SPDX-License-Identifier: AGPL-3.0-or-later
//! RVNM: bounded canonical replay of a native-market transaction sequence.
#![no_main]
#[cfg(all(target_os = "zkvm", target_arch = "riscv64"))]
core::arch::global_asm!(include_str!("../../chain184-settlement-draft/src/memcmp.s"));
sp1_zkvm::entrypoint!(main);

use aptos_crypto::HashValue;
use aptos_types::{
    account_address::AccountAddress,
    transaction::{
        ExecutionStatus, SignedTransaction, TransactionOutput, TransactionPayload,
        TransactionStatus,
    },
};
use move_core_types::language_storage::{ModuleId, TypeTag};

const MAX_PARENT: usize = 4 * 1024 * 1024;
const MAX_BATCH: usize = 4 * 1024 * 1024;
const MAX_COUNT: usize = 16;
const HEADER: usize = 112;
const ROW: usize = 117;

#[derive(serde::Deserialize, serde::Serialize)]
struct Effect {
    kind: u8,
    owner: Vec<u8>,
    index: u64,
    usdc: u64,
    btc: u64,
    timestamp: u64,
    instance: Vec<u8>,
}

#[derive(Clone)]
struct Call {
    kind: u8,
    owner: Vec<u8>,
    index: u64,
    usdc: u64,
    btc: u64,
    timestamp: u64,
    operation: Option<u8>,
    recipient: Option<aptos_types::account_address::AccountAddress>,
}

pub fn main() {
    let parent = sp1_zkvm::io::read_vec();
    let batch = sp1_zkvm::io::read_vec();
    let instance = sp1_zkvm::io::read_vec();
    assert!(
        parent.len() <= MAX_PARENT && batch.len() <= MAX_BATCH,
        "frame too large"
    );
    assert_eq!(instance.len(), 32, "instance must be 32 bytes");
    let rows = ranvier_aptos_executor::wire::decode_snapshot(&parent).expect("invalid parent");
    assert_eq!(rows.chain_id, 4, "RVNM requires native chain 4");
    let pre_root = root(&rows.root);
    let txs = batch_transactions(&batch, rows.version, pre_root, rows.chain_id);
    assert!(
        !txs.is_empty() && txs.len() <= MAX_COUNT,
        "invalid transaction count"
    );
    let calls: Vec<Call> = txs.iter().map(call).collect();
    for pair in calls.windows(2) {
        assert!(pair[0].timestamp <= pair[1].timestamp, "timestamps regress");
    }
    let native = ranvier_aptos_executor::wire::execute_serial_transition(&parent, &batch)
        .expect("VM replay failed");
    assert_eq!(
        native.parent_version, rows.version,
        "parent version mismatch"
    );
    assert_eq!(root(&native.parent_root), pre_root, "parent root mismatch");
    assert_eq!(native.chain_id, 4, "chain mismatch");
    let outputs: Vec<TransactionOutput> =
        bcs::from_bytes(&native.outputs_bcs).expect("outputs BCS");
    assert_eq!(outputs.len(), txs.len(), "wrong output count");
    let mut public = Vec::with_capacity(HEADER + ROW * txs.len());
    public.extend_from_slice(b"RVNM");
    public.push(1);
    public.push(4);
    public.extend_from_slice(&(txs.len() as u16).to_be_bytes());
    public.extend_from_slice(&instance);
    public.extend_from_slice(&rows.version.to_be_bytes());
    public.extend_from_slice(&pre_root);
    public.extend_from_slice(&root(&native.final_root));
    let mut successes = 0usize;
    for ((tx, call), output) in txs.iter().zip(calls.iter()).zip(outputs.iter()) {
        let signed = bcs::to_bytes(tx).expect("canonical signed transaction");
        let singleton = bcs::to_bytes(&vec![output.clone()]).expect("canonical singleton output");
        match output.status() {
            TransactionStatus::Keep(ExecutionStatus::Success) => {
                let effect = effect(output);
                if call.kind == 4 {
                    assert_eq!(call.operation, Some(1), "only swap operation 1 may succeed");
                    assert_eq!(
                        call.recipient,
                        Some(vault_for(&call.owner)),
                        "swap recipient is not vault"
                    );
                }
                assert_eq!(effect.kind, call.kind, "effect kind mismatch");
                assert_eq!(effect.owner, call.owner, "effect owner mismatch");
                assert_eq!(effect.index, call.index, "effect index mismatch");
                assert_eq!(
                    effect.timestamp, call.timestamp,
                    "effect timestamp mismatch"
                );
                assert_eq!(effect.instance, instance, "effect instance mismatch");
                assert_eq!(effect.usdc, call.usdc, "effect USDC mismatch");
                if call.kind != 4 {
                    assert_eq!(effect.btc, call.btc, "effect BTC mismatch");
                }
                append_row(&mut public, &effect, &signed, &singleton);
                successes += 1;
            }
            TransactionStatus::Keep(ExecutionStatus::MoveAbort { .. }) => {
                let abort = Effect {
                    kind: 0,
                    owner: call.owner.clone(),
                    index: 0,
                    usdc: 0,
                    btc: 0,
                    timestamp: call.timestamp,
                    instance: instance.clone(),
                };
                append_row(&mut public, &abort, &signed, &singleton);
            }
            _ => panic!("only kept success or MoveAbort allowed"),
        }
    }
    assert!(successes > 0, "all-abort batches cannot bind instance");
    assert_eq!(public.len(), HEADER + ROW * txs.len(), "public ABI length");
    sp1_zkvm::io::commit_slice(&public);
}

// Mirrors the source-controlled BCS envelope (`RVABAT01`) without making its
// private Rust type part of the protocol API.
#[derive(serde::Deserialize, serde::Serialize)]
struct Batch {
    tag: [u8; 8],
    build_identity: String,
    chain_id: u8,
    parent_version: u64,
    parent_root: HashValue,
    transactions: Vec<Vec<u8>>,
}
fn batch_transactions(
    batch: &[u8],
    version: u64,
    root_value: [u8; 32],
    chain: u8,
) -> Vec<SignedTransaction> {
    let envelope: Batch = bcs::from_bytes(batch).expect("invalid batch BCS");
    assert_eq!(
        bcs::to_bytes(&envelope).expect("encode batch"),
        batch,
        "noncanonical batch"
    );
    assert_eq!(envelope.tag, *b"RVABAT01", "wrong batch tag");
    assert_eq!(envelope.chain_id, chain);
    assert_eq!(envelope.parent_version, version);
    assert_eq!(envelope.parent_root, HashValue::new(root_value));
    envelope
        .transactions
        .into_iter()
        .map(|bytes| {
            let tx: SignedTransaction =
                bcs::from_bytes(&bytes).expect("invalid signed transaction");
            assert_eq!(
                bcs::to_bytes(&tx).expect("encode signed transaction"),
                bytes,
                "noncanonical signed transaction"
            );
            tx
        })
        .collect()
}
fn call(tx: &SignedTransaction) -> Call {
    let TransactionPayload::EntryFunction(entry) = tx.payload() else {
        panic!("not entry transaction")
    };
    let module: ModuleId = "0x5a17::native_market".parse().expect("static module");
    assert_eq!(entry.module(), &module, "wrong target module");
    assert!(entry.ty_args().is_empty(), "type args forbidden");
    let arg = |index| entry.args().get(index).expect("missing argument");
    let owner: Vec<u8> = canonical(arg(0));
    assert_eq!(owner.len(), 20, "owner must be EVM address");
    let (kind, index, usdc, btc, timestamp, expected) = match entry.function().as_str() {
        "deposit" => (
            1,
            canonical(arg(1)),
            canonical(arg(2)),
            canonical(arg(3)),
            canonical(arg(4)),
            5,
        ),
        "grant" => (2, canonical(arg(7)), 0, 0, canonical(arg(9)), 10),
        "revoke" => (3, canonical(arg(7)), 0, 0, canonical(arg(9)), 10),
        "execute_swap" => (
            4,
            canonical(arg(2)),
            canonical(arg(5)),
            0,
            canonical(arg(11)),
            12,
        ),
        "withdraw" => (
            5,
            canonical(arg(3)),
            canonical(arg(1)),
            canonical(arg(2)),
            canonical(arg(6)),
            7,
        ),
        _ => panic!("unsupported native-market operation"),
    };
    assert_eq!(entry.args().len(), expected, "wrong argument count");
    // A forbidden operation (for example external transfer operation 0) is
    // still admitted here so the VM can report and bind its kept MoveAbort.
    // Successful rows are constrained below by the emitted Effect.
    let operation = if kind == 4 {
        Some(canonical(arg(3)))
    } else {
        None
    };
    let recipient = if kind == 4 {
        Some(canonical(arg(4)))
    } else {
        None
    };
    Call {
        kind,
        owner,
        index,
        usdc,
        btc,
        timestamp,
        operation,
        recipient,
    }
}
fn canonical<T: serde::de::DeserializeOwned + serde::Serialize>(bytes: &[u8]) -> T {
    let value: T = bcs::from_bytes(bytes).expect("invalid argument");
    assert_eq!(
        bcs::to_bytes(&value).expect("encode argument"),
        bytes,
        "noncanonical argument"
    );
    value
}
fn vault_for(owner: &[u8]) -> AccountAddress {
    let factory = resource_address(
        AccountAddress::from_hex_literal("0x5a17").expect("static strategy"),
        b"ranvier-native-market-v1",
    );
    let mut seed = b"ranvier-native-vault-v1".to_vec();
    seed.extend_from_slice(owner);
    resource_address(factory, &seed)
}
fn resource_address(creator: AccountAddress, seed: &[u8]) -> AccountAddress {
    let mut preimage = creator.to_vec();
    preimage.extend_from_slice(seed);
    preimage.push(255);
    AccountAddress::new(*aptos_crypto::HashValue::sha3_256_of(&preimage).as_ref())
}
fn effect(output: &TransactionOutput) -> Effect {
    let tag: TypeTag = "0x5a17::native_market::Effect"
        .parse()
        .expect("static effect type");
    let events: Vec<_> = output
        .events()
        .iter()
        .filter(|e| e.is_v2() && e.type_tag() == &tag)
        .collect();
    assert_eq!(events.len(), 1, "expected exactly one Effect");
    let value: Effect = bcs::from_bytes(events[0].event_data()).expect("effect BCS");
    assert_eq!(
        bcs::to_bytes(&value).expect("encode effect"),
        events[0].event_data(),
        "noncanonical Effect"
    );
    assert!(
        (1..=5).contains(&value.kind) && value.owner.len() == 20 && value.instance.len() == 32,
        "invalid Effect"
    );
    value
}
fn append_row(out: &mut Vec<u8>, effect: &Effect, signed: &[u8], singleton: &[u8]) {
    out.push(effect.kind);
    out.extend_from_slice(&effect.owner);
    out.extend_from_slice(&effect.index.to_be_bytes());
    out.extend_from_slice(&effect.usdc.to_be_bytes());
    out.extend_from_slice(&effect.btc.to_be_bytes());
    out.extend_from_slice(&effect.timestamp.to_be_bytes());
    out.extend_from_slice(&ranvier_core::sha256::sha256(signed));
    out.extend_from_slice(&ranvier_core::sha256::sha256(singleton));
}
fn root(text: &str) -> [u8; 32] {
    assert_eq!(text.len(), 64, "root length");
    let mut bytes = [0; 32];
    for (i, pair) in text.as_bytes().chunks_exact(2).enumerate() {
        bytes[i] = (nibble(pair[0]) << 4) | nibble(pair[1]);
    }
    bytes
}
fn nibble(v: u8) -> u8 {
    match v {
        b'0'..=b'9' => v - b'0',
        b'a'..=b'f' => v - b'a' + 10,
        _ => panic!("noncanonical root"),
    }
}
