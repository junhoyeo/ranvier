# SPDX-License-Identifier: AGPL-3.0-or-later
"""Execute-only bb93 qualification guard. Independent review required.

No proof or chain access. The historical bb93 logs do not establish the exact
runner binary; the f9eb pin is from separate qualification evidence. Sampled
process-tree limits are not hard kernel limits and can miss reparented children.
"""
import ctypes
import hashlib
import json
import os
import re
import signal
import stat
import subprocess
import sys
import time
from pathlib import Path

RUNNER_SHA = "f9ebcb3492b9e243608afaaea8c1eae73c6daeb0e3e6d507a97578cc72e9e635"
ELF_SHA = "43989f4c072149ee9bc26b06c301f1a838f39a3ac7555161b63f05e6163eb43c"
MEMORY_LIMIT = 50 * 2**30
METRICS = re.compile(r"SP1 execution: exit=(\d+), global_clk=(\d+), elapsed_ms=(\d+), public_bytes=(\d+)")


def require(condition, message):
    if not condition: raise ValueError(message)


def new_file(path):
    return os.fdopen(os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600),"wb")


def snapshot(pin, target, executable=False):
    size = pin["size"]
    require(type(size) is int and size >= 0 and isinstance(pin["sha256"],str)
        and len(pin["sha256"]) == 64, "invalid input pin")
    source=Path(pin["path"])
    require(source.is_absolute(), "input must be absolute")
    fd=os.open(source,os.O_RDONLY|os.O_NOFOLLOW)
    digest=hashlib.sha256()
    with os.fdopen(fd,"rb") as inp, new_file(target) as out:
        info=os.fstat(inp.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_size == size, "input size or type mismatch")
        remaining=size
        while remaining:
            chunk=inp.read(min(1024*1024,remaining)); require(bool(chunk),"input shortened")
            out.write(chunk); digest.update(chunk); remaining-=len(chunk)
        require(not inp.read(1) and digest.hexdigest() == pin["sha256"],"input changed or hash mismatch")
        out.flush(); os.fsync(out.fileno())
    os.chmod(target,0o500 if executable else 0o400)


def rows():
    output=subprocess.check_output(["/bin/ps","-axo","pid=,ppid=,rss="],text=True)
    data=[]
    for line in output.splitlines():
        fields=line.split(); require(len(fields)==3,"invalid process table")
        data.append(tuple(map(int,fields)))
    return data


def tree(table,root):
    ids={root}
    while True:
        found=ids | {pid for pid,ppid,_ in table if ppid in ids}
        if found==ids: return ids
        ids=found


def kill_tree(root,ids):
    for pid in ids:
        try: os.kill(pid,signal.SIGKILL)
        except ProcessLookupError: pass
    try: os.killpg(root,signal.SIGKILL)
    except ProcessLookupError: pass


def evaluate(mode, exit_code, metrics, public, expected, log, marker):
    """Judge a positive or explicitly selected negative without inferring success."""
    if metrics is None: return False
    guest,_,_,length=metrics
    if mode == "reject":
        return exit_code == 1 and guest == 1 and length == 0 and public is None and marker in log
    if public is None or exit_code != 0 or guest != 0 or length != 873 or len(public) != 873:
        return False
    return public == expected if mode == "positive" else public != expected


def main():
    require(len(sys.argv)==3,"usage: guarded_unified_execute.py REVIEWED_CONFIG NEW_PRIVATE_ATTEMPT")
    cfg=json.loads(Path(sys.argv[1]).read_bytes())
    mode=cfg["mode"]; require(mode in ("positive","reject","mismatch"),"bad control mode")
    marker=cfg.get("reject_marker","")
    require(mode != "reject" or isinstance(marker,str) and len(marker)>0,"missing rejection marker")
    pins=cfg["pins"]
    require(set(pins)=={"runner","elf","witness","envelope","context","expected"},"wrong pin inventory")
    require(pins["runner"]["sha256"]==RUNNER_SHA and pins["elf"]["sha256"]==ELF_SHA,"wrong runner or ELF")
    require(type(pins["expected"]["size"]) is int and pins["expected"]["size"]==873,"wrong expected size")
    for name,limit in (("witness",8*2**20),("envelope",4*2**20),("context",4096)):
        require(type(pins[name]["size"]) is int and 0<pins[name]["size"]<=limit,"wrong input size")
    root=Path(sys.argv[2]); require(root.is_absolute(),"attempt must be absolute")
    parent=root.parent; require(parent.resolve()==parent,"symlinked attempt parent")
    info=parent.stat(); require(stat.S_ISDIR(info.st_mode) and info.st_uid==os.getuid()
        and info.st_mode & 0o077 == 0,"attempt parent must be owner-only")
    root.mkdir(mode=0o700); os.chmod(root,0o700); (root/"tmp").mkdir(mode=0o700)
    for name in ("runner","elf","witness","envelope","context","expected"):
        snapshot(pins[name],root/name,executable=name=="runner")
    cmd=["/usr/bin/sandbox-exec","-p","(version 1)(allow default)(deny network*)",
        str(root/"runner"),str(root/"elf"),str(root/"guest.public"),str(root/"witness"),
        str(root/"envelope"),str(root/"context")]
    env={"HOME":os.environ["HOME"],"PATH":"/usr/bin:/bin","TMPDIR":str(root/"tmp")}
    lib=ctypes.CDLL("/usr/lib/libproc.dylib",use_errno=True)
    lib.proc_pid_rusage.argtypes=[ctypes.c_int,ctypes.c_int,ctypes.c_void_p]; lib.proc_pid_rusage.restype=ctypes.c_int
    signals={signal.SIGINT,signal.SIGTERM,signal.SIGHUP}
    def interrupted(signum,_): raise RuntimeError(f"interrupted by signal {signum}")
    for sig in signals: signal.signal(sig,interrupted)
    proc=None; ids=set(); samples=0; reason=None; peaks={"rss":0,"footprint":0}; start=time.monotonic()
    with new_file(root/"guest.log") as log, new_file(root/"telemetry.jsonl") as telemetry:
        try:
            signal.pthread_sigmask(signal.SIG_BLOCK,signals)
            try:
                def child_setup():
                    os.umask(0o077)
                    signal.pthread_sigmask(signal.SIG_UNBLOCK,signals)
                proc=subprocess.Popen(cmd,stdout=log,stderr=subprocess.STDOUT,env=env,
                    start_new_session=True,preexec_fn=child_setup)
            finally: signal.pthread_sigmask(signal.SIG_UNBLOCK,signals)
            while proc.poll() is None:
                table=rows(); ids=tree(table,proc.pid)
                rss=sum(rss for pid,_,rss in table if pid in ids)*1024; footprint=0
                for pid in ids:
                    data=(ctypes.c_uint64*20)()
                    if lib.proc_pid_rusage(pid,2,ctypes.byref(data)) != 0:
                        try: os.kill(pid,0)
                        except ProcessLookupError: continue
                        raise RuntimeError("cannot read live process footprint")
                    footprint+=data[9]
                samples+=1; peaks["rss"]=max(peaks["rss"],rss); peaks["footprint"]=max(peaks["footprint"],footprint)
                telemetry.write((json.dumps({"elapsed_s":time.monotonic()-start,"rss":rss,
                    "footprint":footprint,"pids":sorted(ids)})+"\n").encode()); telemetry.flush()
                require(max(rss,footprint)<=MEMORY_LIMIT,"sampled memory limit")
                time.sleep(0.15)
        except BaseException as error:
            reason=repr(error)
        finally:
            for sig in signals: signal.signal(sig,signal.SIG_IGN)
            if proc is not None:
                kill_tree(proc.pid,ids); proc.wait()
    log=(root/"guest.log").read_text(errors="replace")
    matches=METRICS.findall(log)
    metrics=tuple(map(int,matches[0])) if len(matches)==1 else None
    output=root/"guest.public"
    public=output.read_bytes() if output.is_file() and not output.is_symlink() else None
    expected=(root/"expected").read_bytes()
    success=(proc is not None and reason is None and samples>0 and evaluate(mode,proc.returncode,
        metrics,public,expected,log,marker))
    report={"mode":mode,"success":success,"reason":reason,"process_exit":proc.returncode if proc else None,
        "guest_metrics":dict(zip(("exit","clocks","elapsed_ms","public_bytes"),metrics)) if metrics else None,
        "samples":samples,"peak_tree_bytes":peaks,"elapsed_s":time.monotonic()-start,
        "input_sha256":{name:pins[name]["sha256"] for name in pins},
        "public_sha256":hashlib.sha256(public).hexdigest() if public is not None else None,
        "scope":"execute-only; no proof or finality"}
    with new_file(root/"receipt.json") as result:
        result.write((json.dumps(report,indent=2)+"\n").encode()); result.flush(); os.fsync(result.fileno())
    print("execute-only control passed" if success else "execute-only control failed; see private receipt",flush=True)
    return 0 if success else 1

if __name__ == "__main__": sys.exit(main())
