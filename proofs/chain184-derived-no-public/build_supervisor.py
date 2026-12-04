#!/usr/bin/env python3
"""Supervise the local diagnostic-only RV64 build. Not a proof builder."""
import json, os, shutil, signal, time
from pathlib import Path
root=Path(__file__).resolve().parent
log=root/"hardened-build.log"; receipt=root/"hardened-build-receipt.json"
if log.exists() or receipt.exists(): raise SystemExit("refusing overwrite")
if shutil.disk_usage(root).free < 15*2**30: raise SystemExit("less than 15 GiB before starting")
env=os.environ.copy(); env.update({
 "CARGO_NET_OFFLINE":"true", "CARGO_PROFILE_RELEASE_DEBUG":"0", "CARGO_INCREMENTAL":"0", "CARGO_BUILD_JOBS":"1",
 "CARGO_TARGET_DIR":"/Users/junhoyeo/ranvier-worktrees/alpha-qualification-5ze850zl/guest/rv64/target",
 "RUSTC":"/Users/junhoyeo/ranvier-worktrees/alpha-qualification-5ze850zl/guest/rv64/toolchain/bin/rustc",
 "RUSTFLAGS":'-C passes=lower-atomic -C link-arg=--image-base=2013265920 -C panic=abort --cfg getrandom_backend="custom" -C llvm-args=-misched-prera-direction=bottomup -C llvm-args=-misched-postra-direction=bottomup --cfg tokio_unstable',
 "CC_riscv64im_succinct_zkvm_elf":"riscv64-unknown-elf-gcc", "CFLAGS_riscv64im_succinct_zkvm_elf":"-march=rv64im -mabi=lp64",
 "AR":"riscv64-unknown-elf-ar", "RANLIB":"riscv64-unknown-elf-ranlib", "AR_riscv64im_succinct_zkvm_elf":"riscv64-unknown-elf-ar", "RANLIB_riscv64im_succinct_zkvm_elf":"riscv64-unknown-elf-ranlib"})
fd=os.open(log,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
actions=[(os.POSIX_SPAWN_DUP2,fd,1),(os.POSIX_SPAWN_DUP2,fd,2),(os.POSIX_SPAWN_CLOSE,fd)]
cargo="/Users/junhoyeo/.rustup/toolchains/stable-aarch64-apple-darwin/bin/cargo"
args=["/usr/bin/sandbox-exec","-p","(version 1)(allow default)(deny network*)",cargo,"build","--release","--offline","--locked","--target","riscv64im-succinct-zkvm-elf"]
pid=os.posix_spawn(args[0],args,env,file_actions=actions,setpgroup=0); os.close(fd)
start=time.monotonic(); min_free=shutil.disk_usage(root).free; reason=None; status=None
try:
 while True:
  free=shutil.disk_usage(root).free; min_free=min(min_free,free)
  if free < 13*2**30 or time.monotonic()-start > 1200:
   reason="disk below 13 GiB" if free < 13*2**30 else "wall timeout"; os.killpg(pid,signal.SIGKILL); status=os.waitpid(pid,0)[1]; break
  waited,status=os.waitpid(pid,os.WNOHANG)
  if waited: break
  time.sleep(.15)
except BaseException as e:
 reason=f"monitor failed: {e!r}"
 try: os.killpg(pid,signal.SIGKILL)
 except ProcessLookupError: pass
 try: status=os.waitpid(pid,0)[1]
 except ChildProcessError: status=None
code=os.waitstatus_to_exitcode(status) if status is not None else None
result={"exit":code,"reason":reason,"min_free_bytes":min_free,"elapsed_s":time.monotonic()-start}
with receipt.open("x") as f: json.dump(result,f,indent=2); f.write("\n")
print(json.dumps(result)); raise SystemExit(0 if reason is None and code==0 else 1)
