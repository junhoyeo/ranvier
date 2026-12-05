// SPDX-License-Identifier: AGPL-3.0-or-later
#[path = "../../../shared/wrapper_cases.rs"]
mod wrapper_cases;
fn main() {
    let results = wrapper_cases::results();
    assert_eq!(results, [1, 0, 0, 1, 0, 0, 1, 0, 0]);
    println!("signature batch and mixed-validity MultiEd25519 parity: {:?}", results);
}
