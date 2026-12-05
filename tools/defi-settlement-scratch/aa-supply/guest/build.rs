// Scratch-only: link the existing exact blst 0.3.17 RV64 archive.
fn main() {
    let archive = "/Users/junhoyeo/ranvier-worktrees/shared-executor-target/riscv64im-succinct-zkvm-elf/release/build/blst-b8eee23b44a0c338/out/libblst.a";
    println!("cargo:rustc-link-arg={archive}");
    println!("cargo:rerun-if-changed={archive}");
    println!("cargo:rustc-link-arg=/Users/junhoyeo/ranvier-worktrees/aa-supply-guest/scratch/aa-supply/guest/ring-core-scratch.a");
    println!("cargo:rerun-if-changed=ring-core-scratch.a");
}
