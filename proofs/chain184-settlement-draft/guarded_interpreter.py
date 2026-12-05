#!/usr/bin/env python3
"""SOURCE-ONLY supervisor; not yet tested. No proving or L1 authority."""
import ctypes, errno, hashlib, json, os, re, shutil, signal, sys, time
from pathlib import Path
# Parent supplies explicit independent pins; they are not authenticated by this script.
if len(sys.argv)!=13: raise SystemExit("usage: guarded_interpreter.py MODE RUNNER ELF ELF_SHA WITNESS WITNESS_SHA ENVELOPE ENVELOPE_SHA CONTEXT EXPECTED REJECT_MARKER NEW_DIR")
_,mode,runner,elf,elf_sha,witness,witness_sha,signed,signed_sha,context,expected,marker,out=sys.argv
if mode not in ("positive","reject"): raise SystemExit("bad mode")
runner,elf,witness,signed,context,expected=map(lambda x:Path(x).resolve(),[runner,elf,witness,signed,context,expected])
if hashlib.sha256(runner.read_bytes()).hexdigest()!="f9ebcb3492b9e243608afaaea8c1eae73c6daeb0e3e6d507a97578cc72e9e635": raise SystemExit("wrong interpreter")
if hashlib.sha256(elf.read_bytes()).hexdigest()!=elf_sha or hashlib.sha256(witness.read_bytes()).hexdigest()!=witness_sha: raise SystemExit("wrong explicit ELF/witness pin")
if hashlib.sha256(signed.read_bytes()).hexdigest()!=signed_sha: raise SystemExit("wrong envelope")
if len(expected.read_bytes())!=873: raise SystemExit("wrong expected byte length")
if mode=="reject" and not marker: raise SystemExit("negative requires exact marker")
if shutil.disk_usage(witness).free<=13.5*2**30: raise SystemExit("insufficient disk")
out=Path(out); out.mkdir(); public=out/"guest.public"; log=out/"guest.log"; receipt=out/"receipt.json"
lib=ctypes.CDLL("/usr/lib/libproc.dylib",use_errno=True)
lib.proc_pidpath.argtypes=[ctypes.c_int,ctypes.c_void_p,ctypes.c_uint32];lib.proc_pidpath.restype=ctypes.c_int
lib.proc_pid_rusage.argtypes=[ctypes.c_int,ctypes.c_int,ctypes.c_void_p];lib.proc_pid_rusage.restype=ctypes.c_int
fd=os.open(log,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
actions=[(os.POSIX_SPAWN_DUP2,fd,1),(os.POSIX_SPAWN_DUP2,fd,2),(os.POSIX_SPAWN_CLOSE,fd)]
args=["/usr/bin/sandbox-exec","-p","(version 1)(allow default)(deny network*)",str(runner),str(elf),str(public),str(witness),str(signed),str(context)]
pid=os.posix_spawn(args[0],args,os.environ.copy(),file_actions=actions);os.close(fd)
start=time.monotonic();samples=0;rss_peak=foot_peak=0;min_free=shutil.disk_usage(out).free;reason=None;status=None

def terminate():
 try:os.kill(pid,signal.SIGKILL)
 except ProcessLookupError:pass
 try:return os.waitpid(pid,0)[1]
 except ChildProcessError:return None

def exited_during_sample(error):
 if error!=errno.ESRCH or samples==0:return None
 deadline=time.monotonic()+.15
 while True:
  waited,value=os.waitpid(pid,os.WNOHANG)
  if waited==pid:return value
  if time.monotonic()>=deadline:return None
  time.sleep(.015)
try:
 while True:
  now=time.monotonic();free=shutil.disk_usage(out).free;min_free=min(min_free,free)
  if now-start>=180 or free<=13*2**30: reason="wall/disk guard";status=terminate();break
  waited,value=os.waitpid(pid,os.WNOHANG)
  if waited:
   status=value
   if samples==0:reason="interpreter exited before monitor attached"
   break
  name=ctypes.create_string_buffer(4096);ctypes.set_errno(0)
  if lib.proc_pidpath(pid,name,len(name))<=0:
   code=ctypes.get_errno(); exited=exited_during_sample(code)
   if exited is not None:status=exited;break
   reason=f"interpreter identity error {code}";status=terminate();break
  executable=Path(os.fsdecode(name.value)).resolve()
  if executable!=runner:
   if samples==0 and now-start<5 and executable==Path("/usr/bin/sandbox-exec").resolve():time.sleep(.05);continue
   reason=f"unexpected interpreter {executable}";status=terminate();break
  data=(ctypes.c_uint64*20)();ctypes.set_errno(0)
  if lib.proc_pid_rusage(pid,2,ctypes.byref(data))!=0:
   code=ctypes.get_errno();exited=exited_during_sample(code)
   if exited is not None:status=exited;break
   reason=f"resource monitoring error {code}";status=terminate();break
  samples+=1;rss_peak=max(rss_peak,data[8]);foot_peak=max(foot_peak,data[9])
  if max(rss_peak,foot_peak)>=4*2**30:reason="memory guard";status=terminate();break
  time.sleep(.15)
except BaseException as exc:
 reason=f"monitor exception {exc!r}";status=terminate()
exitcode=os.waitstatus_to_exitcode(status) if status is not None else None
text=log.read_text(errors="replace")
m=re.search(r"SP1 execution: exit=(\d+), global_clk=(\d+), elapsed_ms=(\d+), public_bytes=(\d+)",text)
metrics=dict(zip(("guest_exit","clocks","elapsed_ms","public_bytes"),map(int,m.groups()))) if m else None
ok=reason is None and samples>0 and metrics is not None
if mode=="positive": ok=ok and exitcode==0 and metrics["guest_exit"]==0 and metrics["public_bytes"]==873 and public.is_file() and public.read_bytes()==expected.read_bytes()
else: ok=ok and exitcode==1 and metrics["guest_exit"]==1 and metrics["public_bytes"]==0 and not public.exists() and marker in text
result={"mode":mode,"control_passed":ok,"proof_eligible":False,"pid":pid,"samples":samples,"peak_sampled_rss_bytes":rss_peak,"peak_sampled_footprint_bytes":foot_peak,"min_free_bytes":min_free,"elapsed_seconds":time.monotonic()-start,"exit":exitcode,"guest_metrics":metrics,"failure_reason":reason}
with receipt.open("x") as f:json.dump(result,f,indent=2);f.write("\n")
print(json.dumps(result,indent=2));raise SystemExit(0 if ok else 1)
