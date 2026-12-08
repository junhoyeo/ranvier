// Scratch-only: link the existing exact blst 0.3.17 RV64 archive.
fn main() {
    let archive = "/Users/junhoyeo/ranvier-worktrees/aa-verify-once-40b48b3/.local-overlays/libblst.a";
    println!("cargo:rustc-link-arg={archive}");
    println!("cargo:rerun-if-changed={archive}");
    println!("cargo:rustc-link-arg=/Users/junhoyeo/ranvier-worktrees/aa-verify-once-40b48b3/.local-overlays/ring-core-scratch.a");
    println!("cargo:rerun-if-changed=/Users/junhoyeo/ranvier-worktrees/aa-verify-once-40b48b3/.local-overlays/ring-core-scratch.a");
}
