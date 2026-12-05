#!/usr/bin/env python3
"""SOURCE-ONLY, UNTESTED process-group sizing supervisor; no proof generation.

Review before use. Fails closed on process-table or resource-observation errors.
The stream-size probe executes the guest but does not verify a proof.
"""
import ctypes, errno, hashlib, json, os, re, shutil, signal, subprocess, sys, time
from pathlib import Path
if len(sys.argv)!=12: raise SystemExit("usage: guarded_sizing.py STREAM_SIZE ELF ELF_SHA WITNESS WITNESS_SHA ENVELOPE ENVELOPE_SHA CONTEXT EXPECTED_CLOCKS ELEMENT_THRESHOLD NEW_DIR")
_,probe,elf,elf_sha,witness,witness_sha,signed,signed_sha,context,clock,threshold,out=sys.argv
probe,elf,witness,signed,context=map(lambda p:Path(p).resolve(),[probe,elf,witness,signed,context]); out=Path(out)
if not clock.isdecimal() or not threshold.isdecimal(): raise SystemExit("invalid clocks/threshold")
for path,expected in [(probe,"2f3ed4aa76fa66555116ed0ac5fd61e2f2e3a2217b66217c11d4e116ead66978"),(elf,elf_sha),(witness,witness_sha),(signed,signed_sha)]:
    if hashlib.sha256(path.read_bytes()).hexdigest()!=expected:raise SystemExit(f"hash mismatch {path}")
if shutil.disk_usage(witness).free<=13.5*2**30:raise SystemExit("insufficient launch disk")
out.mkdir(); log=out/"size.log"; receipt=out/"size.json"
lib=ctypes.CDLL("/usr/lib/libproc.dylib",use_errno=True)
lib.proc_pidpath.argtypes=[ctypes.c_int,ctypes.c_void_p,ctypes.c_uint32];lib.proc_pidpath.restype=ctypes.c_int
lib.proc_pid_rusage.argtypes=[ctypes.c_int,ctypes.c_int,ctypes.c_void_p];lib.proc_pid_rusage.restype=ctypes.c_int
fd=os.open(log,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
actions=[(os.POSIX_SPAWN_DUP2,fd,1),(os.POSIX_SPAWN_DUP2,fd,2),(os.POSIX_SPAWN_CLOSE,fd)]
env={"PATH":"/usr/bin:/bin","HOME":os.environ["HOME"],"TMPDIR":"/tmp","RAYON_NUM_THREADS":"2","TOKIO_WORKER_THREADS":"2"}
args=["/usr/bin/sandbox-exec","-p","(version 1)(allow default)(deny network*)",str(probe),str(elf),threshold,"4194304",str(witness),str(signed),str(context)]
pid=os.posix_spawn(args[0],args,env,file_actions=actions,setpgroup=0);os.close(fd)
start=time.monotonic();samples=0;peak=0;min_free=shutil.disk_usage(out).free;reason=None;status=None

def terminate():
 try:os.killpg(pid,signal.SIGKILL)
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

def group_members():
    # A failed or malformed process-table read is fatal, not an empty tree.
    proc=subprocess.run(["/bin/ps","-axo","pid,ppid,pgid"],capture_output=True,text=True,check=True,timeout=3)
    rows=[]
    for line in proc.stdout.splitlines()[1:]:
        parts=line.split()
        if len(parts)!=3 or not all(p.isdecimal() for p in parts):raise RuntimeError("invalid ps output")
        rows.append(tuple(map(int,parts)))
    members={child for child,_,group in rows if group==pid}
    if pid not in members:raise RuntimeError("root absent from process group")
    # A visible direct or indirect child escaping the group is unsupported.
    family={pid}
    while True:
        new=family|{child for child,parent,_ in rows if parent in family}
        if new==family:break
        family=new
    escaped = family - members
    if escaped:
        # These are freshly observed descendants of our own root, not arbitrary PIDs.
        for child in escaped:
            try: os.kill(child, signal.SIGKILL)
            except ProcessLookupError: pass
        raise RuntimeError("descendant escaped process group")
    return members

try:
 while True:
  now=time.monotonic();free=shutil.disk_usage(out).free;min_free=min(min_free,free)
  if now-start>=600 or free<=13*2**30:reason="wall/disk guard";status=terminate();break
  waited,value=os.waitpid(pid,os.WNOHANG)
  if waited:
   status=value
   if samples==0:reason="probe exited before monitor attached"
   break
  buf=ctypes.create_string_buffer(4096);ctypes.set_errno(0)
  if lib.proc_pidpath(pid,buf,len(buf))<=0:
   err=ctypes.get_errno();done=exited_during_sample(err)
   if done is not None:status=done;break
   reason=f"probe identity error {err}";status=terminate();break
  exe=Path(os.fsdecode(buf.value)).resolve()
  if exe!=probe:
   if samples==0 and now-start<5 and exe==Path("/usr/bin/sandbox-exec").resolve():time.sleep(.05);continue
   reason=f"unexpected probe {exe}";status=terminate();break
  members=group_members();rss=foot=0
  for member in members:
   info=(ctypes.c_uint64*20)();ctypes.set_errno(0)
   if lib.proc_pid_rusage(member,2,ctypes.byref(info))!=0:
    err=ctypes.get_errno()
    # Only a confirmed vanished *non-root* process may be skipped.
    if member!=pid and err==errno.ESRCH:
     try:os.kill(member,0)
     except ProcessLookupError:continue
    raise RuntimeError(f"cannot inspect process {member}, errno {err}")
   rss+=info[8];foot+=info[9]
  samples+=1;peak=max(peak,rss,foot)
  if peak>=6*2**30:reason="sampled tree-memory guard";status=terminate();break
  time.sleep(.15)
except BaseException as exc:
 reason=f"monitor failure {exc!r}";status=terminate()
exitcode=os.waitstatus_to_exitcode(status) if status is not None else None
text=log.read_text(errors="replace")
m=re.search(r"cycles=(\d+) chunks=(\d+) spliced_execution_shards=(\d+).*chunk_limit=None",text)
ok=reason is None and samples>0 and exitcode==0 and m is not None and int(m.group(1))==int(clock)
result={"complete":ok,"proof_generated":False,"pid":pid,"samples":samples,"peak_sampled_tree_rss_or_footprint":peak,"min_free_bytes":min_free,"exit":exitcode,"summary":m.groups() if m else None,"reason":reason}
with receipt.open("x") as f:json.dump(result,f,indent=2);f.write("\n")
print(json.dumps(result,indent=2));raise SystemExit(0 if ok else 1)
