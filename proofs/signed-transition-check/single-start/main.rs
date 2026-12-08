//! Compilation diagnostic only. Do not register a program key for this guest.
#![no_main]

sp1_zkvm::entrypoint!(main);

pub fn main() {
    let parent = sp1_zkvm::io::read_vec();
    let batch = sp1_zkvm::io::read_vec();
    let expected_outputs = sp1_zkvm::io::read_vec();
    let expected_post = sp1_zkvm::io::read_vec();
    let result = ranvier_aptos_executor::wire::execute_serial_fixture_payment(&parent, &batch)
        .expect("native signed transaction execution");
    assert_eq!(result.outputs_bcs, expected_outputs, "recorded output mismatch");
    let parent_rows = ranvier_aptos_executor::wire::decode_snapshot(&parent).expect("recorded parent state");
    let post = ranvier_aptos_executor::wire::decode_snapshot(&expected_post).expect("recorded post state");
    assert_eq!(result.parent_root, parent_rows.root, "recorded parent root mismatch");
    assert_eq!(result.final_root, post.root, "recorded post root mismatch");
    assert_eq!(post.version, result.parent_version.checked_add(result.kept).expect("version overflow"), "recorded post version mismatch");
    let mut rows: std::collections::BTreeMap<Vec<u8>, Vec<u8>> = parent_rows.entries.into_iter().collect();
    for (key, value) in result.changes {
        match value { Some(value) => { rows.insert(key, value); }, None => { rows.remove(&key); } }
    }
    assert!(rows == post.entries.into_iter().collect(), "recorded post state mismatch");
    eprintln!("DIAG ONLY output_sha3={} final_root={} parent_version={} post_version={} kept={}", result.outputs_digest, result.final_root, result.parent_version, post.version, result.kept);
    panic!("NO-PUBLIC-OUTPUT single-start diagnostic must never succeed");
}
