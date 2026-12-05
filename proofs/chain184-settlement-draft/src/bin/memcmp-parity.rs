// SPDX-License-Identifier: AGPL-3.0-or-later
#![cfg_attr(all(target_os = "zkvm", target_arch = "riscv64"), no_main)]

#[cfg(all(target_os = "zkvm", target_arch = "riscv64"))]
core::arch::global_asm!(include_str!("../memcmp.s"));
#[cfg(all(target_os = "zkvm", target_arch = "riscv64"))]
sp1_zkvm::entrypoint!(main);

#[cfg(not(all(target_os = "zkvm", target_arch = "riscv64")))]
fn main() {}

#[cfg(all(target_os = "zkvm", target_arch = "riscv64"))]
extern "C" {
    fn memcmp(a: *const u8, b: *const u8, n: usize) -> i32;
}

#[cfg(all(target_os = "zkvm", target_arch = "riscv64"))]
#[repr(align(8))]
struct Buffer([u8; 8224]);

#[cfg(all(target_os = "zkvm", target_arch = "riscv64"))]
fn reference(a: &[u8], b: &[u8]) -> i32 {
    for (&left, &right) in a.iter().zip(b) {
        if left != right {
            return i32::from(left) - i32::from(right);
        }
    }
    0
}

#[cfg(all(target_os = "zkvm", target_arch = "riscv64"))]
fn next(seed: &mut u64) -> u64 {
    *seed ^= *seed << 13;
    *seed ^= *seed >> 7;
    *seed ^= *seed << 17;
    *seed
}

#[cfg(all(target_os = "zkvm", target_arch = "riscv64"))]
pub fn main() {
    let cmp = core::hint::black_box(memcmp as unsafe extern "C" fn(*const u8, *const u8, usize) -> i32);
    let mut a = Buffer([0; 8224]);
    let mut b = Buffer([0; 8224]);
    let mut count = 0u64;
    for i in 0..a.0.len() {
        a.0[i] = ((i * 73 + 19) % 256) as u8;
    }
    for left in 0..8 {
        for right in 0..8 {
            for len in (0..=96).chain([97, 103, 104, 127, 128, 255, 256]) {
                b.0[right..right + len].copy_from_slice(&a.0[left..left + len]);
                let x = unsafe { cmp(a.0.as_ptr().add(left), b.0.as_ptr().add(right), len) };
                assert_eq!(x, 0);
                count += 1;
                for k in 0..len {
                    let original = b.0[right + k];
                    b.0[right + k] = original ^ 0xff;
                    let expected = i32::from(a.0[left + k]) - i32::from(b.0[right + k]);
                    let x = unsafe { cmp(a.0.as_ptr().add(left), b.0.as_ptr().add(right), len) };
                    let y = unsafe { cmp(b.0.as_ptr().add(right), a.0.as_ptr().add(left), len) };
                    assert_eq!(x, expected);
                    assert_eq!(y, -expected);
                    count += 2;
                    b.0[right + k] = original;
                }
            }
        }
    }
    assert_eq!(unsafe { cmp(core::ptr::null(), core::ptr::null(), 0) }, 0);
    count += 1;
    let mut seed = 0x5b3d_c3a5_87f2_901du64;
    for _ in 0..4096 {
        for x in &mut a.0[..320] {
            *x = next(&mut seed) as u8;
        }
        let left = (next(&mut seed) as usize) & 7;
        let right = (next(&mut seed) as usize) & 7;
        let len = (next(&mut seed) as usize) % 257;
        b.0[right..right + len].copy_from_slice(&a.0[left..left + len]);
        if len > 0 {
            let first = (next(&mut seed) as usize) % len;
            let second = (next(&mut seed) as usize) % len;
            b.0[right + first] ^= 0xff;
            if second != first {
                b.0[right + second] ^= 0x80;
            }
        }
        let expected = reference(&a.0[left..left + len], &b.0[right..right + len]);
        let x = unsafe { cmp(a.0.as_ptr().add(left), b.0.as_ptr().add(right), len) };
        let y = unsafe { cmp(b.0.as_ptr().add(right), a.0.as_ptr().add(left), len) };
        assert_eq!(x, expected);
        assert_eq!(y, -expected);
        assert_eq!(unsafe { cmp(a.0.as_ptr().add(left), a.0.as_ptr().add(left), len) }, 0);
        let overlap = reference(&a.0[left..left + len], &a.0[left + 1..left + 1 + len]);
        assert_eq!(unsafe { cmp(a.0.as_ptr().add(left), a.0.as_ptr().add(left + 1), len) }, overlap);
        count += 4;
    }
    b.0.copy_from_slice(&a.0);
    for len in [0, 1, 7, 8, 9, 15, 16, 17, 63, 64, 65, 255, 256, 319, 320, 4095, 4096, 4097, 8191, 8192] {
        let start = a.0.len() - len;
        assert_eq!(unsafe { cmp(a.0.as_ptr().add(start), b.0.as_ptr().add(start), len) }, 0);
        count += 1;
        if len > 0 {
            let last = a.0.len() - 1;
            b.0[last] ^= 0xff;
            let expected = i32::from(a.0[last]) - i32::from(b.0[last]);
            assert_eq!(unsafe { cmp(a.0.as_ptr().add(start), b.0.as_ptr().add(start), len) }, expected);
            assert_eq!(unsafe { cmp(b.0.as_ptr().add(start), a.0.as_ptr().add(start), len) }, -expected);
            b.0[last] ^= 0xff;
            count += 2;
        }
    }
    a.0[0] = 0;
    b.0[0] = 255;
    a.0[3] = 255;
    b.0[3] = 0;
    assert_eq!(unsafe { cmp(a.0.as_ptr(), b.0.as_ptr(), 8) }, -255);
    assert_eq!(unsafe { cmp(b.0.as_ptr(), a.0.as_ptr(), 8) }, 255);
    let dangling = core::ptr::NonNull::<u8>::dangling().as_ptr();
    assert_eq!(unsafe { cmp(dangling, dangling, 0) }, 0);
    count += 3;
    for len in [4095, 4096, 4097, 8191, 8192] {
        let left = a.0.len() - len;
        let right = b.0.len() - len - 1;
        b.0[right..right + len].copy_from_slice(&a.0[left..]);
        assert_eq!(unsafe { cmp(a.0.as_ptr().add(left), b.0.as_ptr().add(right), len) }, 0);
        let last = right + len - 1;
        b.0[last] ^= 0xff;
        let expected = i32::from(a.0[a.0.len() - 1]) - i32::from(b.0[last]);
        assert_eq!(unsafe { cmp(a.0.as_ptr().add(left), b.0.as_ptr().add(right), len) }, expected);
        assert_eq!(unsafe { cmp(b.0.as_ptr().add(right), a.0.as_ptr().add(left), len) }, -expected);
        count += 3;
    }
    assert_eq!(count, 756_045);
    sp1_zkvm::io::commit_slice(&count.to_le_bytes());
}
