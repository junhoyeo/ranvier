#![no_main]
sp1_zkvm::entrypoint!(main);
use aptos_crypto::HashValue;
use aptos_types::{
    chain_id::ChainId,
    on_chain_config::{FeatureFlag, Features, OnChainConfig},
    state_store::{
        state_key::StateKey, state_slot::StateSlot, state_storage_usage::StateStorageUsage,
        StateViewResult, TStateView,
    },
    transaction::{ExecutionStatus, SignedTransaction, TransactionStatus},
};
use ranvier_aptos_executor::{
    apply_outputs, state_commitment, AptosExecutor, ExecutionSettings, StateSnapshot,
};
use serde::{Deserialize, Serialize};
#[derive(Serialize, Deserialize)]
struct Parent {
    tag: [u8; 8],
    version: u64,
    values: StateSnapshot,
}
impl TStateView for Parent {
    type Key = StateKey;
    fn next_version(&self) -> u64 {
        self.version.checked_add(1).unwrap()
    }
    fn get_usage(&self) -> StateViewResult<StateStorageUsage> {
        Ok(StateStorageUsage::Untracked)
    }
    fn get_state_slot(&self, k: &StateKey) -> StateViewResult<StateSlot> {
        Ok(StateSlot::from_db_get(
            self.values.get(k).cloned().map(|v| (self.version, v)),
        ))
    }
}
fn raw_feature(state: &Parent) -> bool {
    let key = StateKey::on_chain_config::<Features>().unwrap();
    let stored = state
        .values
        .get(&key)
        .expect("missing authenticated Features");
    let f: Features = bcs::from_bytes(stored.bytes()).expect("invalid Features");
    f.is_enabled(FeatureFlag::AGGREGATOR_V2_DELAYED_FIELDS)
}
fn main() {
    let bytes = sp1_zkvm::io::read_vec();
    let raw = sp1_zkvm::io::read_vec();
    let expected_out = sp1_zkvm::io::read_vec();
    let expected_state = sp1_zkvm::io::read_vec();
    let mut p: Parent = bcs::from_bytes(&bytes).expect("valid parent");
    assert_eq!(p.tag, *b"RVAPAR01");
    assert_eq!(bcs::to_bytes(&p).unwrap(), bytes);
    let chain = ChainId::fetch_config(&p).expect("chain id").id();
    assert!(!raw_feature(&p), "feature 36 is enabled");
    assert_eq!(chain, 184);
    // Independently pinned, separate local experiments: neither parent is L1-accepted.
    let (window, root, inputs, postroot) = match p.version {
        7 => (
            "payment",
            "9b6b22ed7cb0a9b4e423a27b9638139062747834ce159d64df923ffbbaf85917",
            "6991b647291b5f9ea6718eb83dc2c71ba6ab9a761d4cb544afead8cfa82fb872",
            "a36f4934f8ab5cd6b7b6a95949bfef05fe5d65e0fa5be331d1b63f1730d5dab1",
        ),
        2 => (
            "withdrawal",
            "cf3d3d1de0e3f212aa89161397aadc8aee33cb26cab93855a855a965fafc9052",
            "9e2ea9a8bf9ad8dcdf75e96ffa8762343fee14d8481ddc0bb09a50c7c8c02b87",
            "3a85a6c03317736ada3f74ccd3cdc51d63129d957d57cc7eb5663fa7720de7b9",
        ),
        _ => panic!("unqualified parent"),
    };
    assert_eq!(
        state_commitment(&p.values).unwrap(),
        HashValue::from_hex(root).unwrap(),
        "pinned parent"
    );
    assert_eq!(
        HashValue::sha3_256_of(&raw),
        HashValue::from_hex(inputs).unwrap(),
        "pinned signed input"
    );
    let ts: Vec<SignedTransaction> = if window == "payment" {
        let x: Vec<SignedTransaction> = bcs::from_bytes(&raw).expect("signed payment BCS");
        assert_eq!(bcs::to_bytes(&x).unwrap(), raw);
        assert_eq!(x.len(), 2);
        x
    } else {
        let x: SignedTransaction = bcs::from_bytes(&raw).expect("signed withdrawal BCS");
        assert_eq!(bcs::to_bytes(&x).unwrap(), raw);
        vec![x]
    };
    for t in &ts {
        assert_eq!(t.chain_id().id(), 184);
        t.verify_signature().expect("actual fee-payer signature");
    }
    let vm = AptosExecutor::new(ExecutionSettings {
        concurrency_level: 1,
        ..Default::default()
    })
    .unwrap();
    eprintln!("namespace-free diagnostic: before signed VM");
    let n = ts.len();
    let outs = vm
        .execute(&p, ts, ranvier_core::Mode::SequentialOnly)
        .expect("actual signed execution");
    assert_eq!(outs.len(), n);
    assert_eq!(
        outs[0].status(),
        &TransactionStatus::Keep(ExecutionStatus::Success)
    );
    if window == "payment" {
        assert!(matches!(
            outs[1].status(),
            TransactionStatus::Keep(ExecutionStatus::MoveAbort { code: 204, .. })
        ));
    }
    let actual = bcs::to_bytes(&outs).unwrap();
    assert!(actual == expected_out, "complete signed output mismatch");
    for o in &outs {
        apply_outputs(&mut p.values, std::slice::from_ref(o));
        p.version += 1;
        assert!(!raw_feature(&p));
    }
    let post = state_commitment(&p.values).unwrap();
    assert_eq!(post, HashValue::from_hex(postroot).unwrap());
    assert!(
        bcs::to_bytes(&p).unwrap() == expected_state,
        "complete signed poststate mismatch"
    );
    eprintln!(
        "namespace-free diagnostic matched chain184 full outputs and poststate: {:x} {:x}",
        HashValue::sha3_256_of(&actual),
        post
    );
    panic!("diagnostic complete; no payment proof public values");
}
