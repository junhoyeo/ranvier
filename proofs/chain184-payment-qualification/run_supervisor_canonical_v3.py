#!/usr/bin/env python3
"""Fail-closed supervised local qualification execution; never a prover."""
import ctypes, hashlib, json, os, re, shutil, signal, sys, time
from pathlib import Path
if len(sys.argv)!=2 or sys.argv[1] not in ("positive","bad-signed","bad-parent","canonical-parent-v3"):
    raise SystemExit("usage: run_supervisor.py positive|bad-signed|bad-parent|canonical-parent-v3")
case=sys.argv[1]
root=Path(__file__).resolve().parent
base=Path("/Users/junhoyeo/ranvier-worktrees/tao-proof-settlement-dec3")
runner=Path("/Users/junhoyeo/ranvier-worktrees/tao-proof-settlement-dec3/framework-split/proofs/execute-host/target/debug/ranvier-guest-execute").resolve()
elf=Path("/Users/junhoyeo/ranvier-worktrees/alpha-qualification-5ze850zl/guest/rv64/target/riscv64im-succinct-zkvm-elf/release/ranvier-chain184-payment-qualification")
reference=base/"chain184-positive-native-public.bin"
parent=base/"delayed-field-payment-artifacts/parent.bcs"
signed=base/"delayed-field-payment-artifacts/transactions.bcs"
if case=="bad-parent": parent=root/"bad-parent.bcs"
if case=="canonical-parent-v3": parent=root/"canonical-wrong-parent.bcs"
if case=="bad-signed": signed=root/"bad-signed.bcs"
expected={"parent.bcs":"bdad7e79af2941fb29ef696e525ccfb88101624c87655f3a0e7869800891fa89","transactions.bcs":"0a205f72cc49f074d794dab17adf5b893eac8aeca43da189f4ec1b0aa9f7fd33","canonical-wrong-parent.bcs":"a33f0517a8ef64b3726775e67cbad686a27c0eb6252b5c7e40b8ed9b9c2cbe29","bad-parent.bcs":"409be3a8c762e20e8fe5f531f90995c90994726f794a09cb625bf3d564d54fbb","bad-signed.bcs":"98275cc897b2351b69807fd53fbce88a9d6616d0534c7790e95718ab019f1835"}
output=root/(case+".public"); log=root/(case+".log"); receipt=root/(case+".json")
if any(x.exists() for x in (output,log,receipt)): raise SystemExit("refusing overwrite")
if shutil.disk_usage(root).free <= 13.5*2**30: raise SystemExit("insufficient launch free disk")
for file,digest in [(runner,"f9ebcb3492b9e243608afaaea8c1eae73c6daeb0e3e6d507a97578cc72e9e635"),(elf,"42655a930f2d358563dddda40f2b594c28af971c2a44628b53771539825ceb80"),(reference,"fd360064e32f4659b801ef18723093ed4232d8fdf41e2eac6b66ca0d47767ded"),(parent,expected[parent.name]),(signed,expected[signed.name])]:
    if hashlib.sha256(file.read_bytes()).hexdigest()!=digest: raise SystemExit(f"hash mismatch {file}")
if parent.stat().st_size!=590752 or signed.stat().st_size!=871: raise SystemExit("input bounds")
lib=ctypes.CDLL("/usr/lib/libproc.dylib",use_errno=True)
lib.proc_pidpath.argtypes=[ctypes.c_int,ctypes.c_void_p,ctypes.c_uint32]; lib.proc_pidpath.restype=ctypes.c_int
lib.proc_pid_rusage.argtypes=[ctypes.c_int,ctypes.c_int,ctypes.c_void_p]; lib.proc_pid_rusage.restype=ctypes.c_int
fd=os.open(log,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
actions=[(os.POSIX_SPAWN_DUP2,fd,1),(os.POSIX_SPAWN_DUP2,fd,2),(os.POSIX_SPAWN_CLOSE,fd)]
args=["/usr/bin/sandbox-exec","-p","(version 1)(allow default)(deny network*)",str(runner),str(elf),str(output),str(parent),str(signed)]
pid=os.posix_spawn(args[0],args,os.environ.copy(),file_actions=actions); os.close(fd)
start=time.monotonic(); peak_rss=peak_footprint=samples=0; attached=False; reason=None; status=None; min_free=shutil.disk_usage(root).free

def terminate():
    try: os.kill(pid,signal.SIGKILL)
    except ProcessLookupError: pass
    try: return os.waitpid(pid,0)[1]
    except ChildProcessError: return None
try:
 while True:
    now=time.monotonic(); free=shutil.disk_usage(root).free; min_free=min(min_free,free)
    if now-start>=180 or free<=13*2**30:
        reason="wall limit" if now-start>=180 else "disk floor"; status=terminate(); break
    waited,value=os.waitpid(pid,os.WNOHANG)
    if waited:
        status=value
        if not attached or samples<2: reason="child exited before monitor attached"
        break
    buf=ctypes.create_string_buffer(4096); n=lib.proc_pidpath(pid,buf,len(buf))
    if n<=0:
        errno=ctypes.get_errno()
        if errno==3 and attached and samples>=2:
            deadline=time.monotonic()+0.15
            while True:
                waited,value=os.waitpid(pid,os.WNOHANG)
                if waited==pid:
                    status=value
                    break
                if time.monotonic()>=deadline:
                    break
                time.sleep(0.015)
            if waited==pid:
                break
        reason=f"proc_pidpath failure errno={errno}"; status=terminate(); break
    path=Path(os.fsdecode(buf.value)).resolve()
    if path!=runner:
        if not attached and path==Path("/usr/bin/sandbox-exec").resolve() and now-start<5:
            time.sleep(.05); continue
        reason=f"unexpected executable {path}"; status=terminate(); break
    attached=True; data=(ctypes.c_uint64*20)()
    if lib.proc_pid_rusage(pid,2,ctypes.byref(data))!=0:
        errno=ctypes.get_errno()
        if errno==3 and attached and samples>=2:
            deadline=time.monotonic()+0.15
            while True:
                waited,value=os.waitpid(pid,os.WNOHANG)
                if waited==pid:
                    status=value
                    break
                if time.monotonic()>=deadline:
                    break
                time.sleep(0.015)
            if waited==pid:
                break
        reason=f"proc_pid_rusage failure errno={errno}"; status=terminate(); break
    rss,footprint=data[8],data[9]; samples+=1; peak_rss=max(peak_rss,rss); peak_footprint=max(peak_footprint,footprint)
    if max(rss,footprint)>=4*2**30:
        reason="memory threshold"; status=terminate(); break
    time.sleep(.15)
except BaseException as e:
 reason=f"monitor failure {e!r}"; status=terminate()
exitcode=os.waitstatus_to_exitcode(status) if status is not None else None
text=log.read_text(errors="replace"); m=re.search(r"SP1 execution: exit=(\d+), global_clk=(\d+), elapsed_ms=(\d+), public_bytes=(\d+)",text)
metrics=dict(zip(("guest_exit","clocks","elapsed_ms","public_bytes"),map(int,m.groups()))) if m else None
base_ok=reason is None and attached and samples>=2 and metrics is not None
if case=="positive":
 ok=base_ok and exitcode==0 and metrics["guest_exit"]==0 and metrics["public_bytes"]==91 and output.is_file() and output.read_bytes()==reference.read_bytes()
else:
 rejection={"bad-signed":"wrong pinned signed vector","bad-parent":"noncanonical parent","canonical-parent-v3":"parent root mismatch"}[case]
 ok=base_ok and exitcode==1 and metrics["guest_exit"]==1 and metrics["public_bytes"]==0 and not output.exists() and rejection in text
result={"case":case,"qualification_control_passed":ok,"proof_eligible":False,"pid":pid,"monitor_attached":attached,"sample_count":samples,"peak_sampled_rss_bytes":peak_rss,"peak_sampled_footprint_bytes":peak_footprint,"min_free_bytes":min_free,"elapsed_seconds":time.monotonic()-start,"interpreter_exit":exitcode,"guest_metrics":metrics,"public_file_exists":output.exists(),"public_matches_reference":output.exists() and output.read_bytes()==reference.read_bytes(),"failure_reason":reason}
with receipt.open("x") as f: json.dump(result,f,indent=2); f.write("\n")
print(json.dumps(result,indent=2)); raise SystemExit(0 if ok else 1)
