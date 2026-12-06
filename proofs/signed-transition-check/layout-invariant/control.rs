//! Tests the stricter guest-only Move layout invariant. Not a proof.
#![no_main]
sp1_zkvm::entrypoint!(main);
pub fn main() {
    use aptos_vm_types::change_set::randomly_check_layout_matches as check;
    use move_core_types::value::MoveTypeLayout as L;
    let case = sp1_zkvm::io::read_vec();
    let a = L::Vector(Box::new(L::Vector(Box::new(L::U8))));
    let equal = L::Vector(Box::new(L::Vector(Box::new(L::U8))));
    let different = L::Vector(Box::new(L::Vector(Box::new(L::U64))));
    match case.as_slice() {
        [0] => check(None, None).unwrap(),
        [1] => check(Some(&a), Some(&equal)).unwrap(),
        [2] => check(Some(&a), None).unwrap(),
        [3] => check(None, Some(&a)).unwrap(),
        [4] => check(Some(&a), Some(&different)).unwrap(),
        _ => panic!("unknown control"),
    }
    sp1_zkvm::io::commit(&1u64);
}
