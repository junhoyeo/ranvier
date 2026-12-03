import ctypes, os, shutil, signal, sys, time
from pathlib import Path
pid = int(sys.argv[1]); expected_binary = Path(sys.argv[2]).resolve(); output = Path(sys.argv[3]); start = time.monotonic(); rss_peak = phys_peak = 0
proc = ctypes.CDLL('/usr/lib/libproc.dylib')
while True:
    dest = ctypes.create_string_buffer(4096)
    if proc.proc_pidpath(pid, dest, 4096) <= 0:
        break
    name = Path(os.fsdecode(dest.value)).resolve()
    if name != expected_binary:
        if time.monotonic() - start > 3:
            print(f'unexpected process {name}', flush=True); break
        time.sleep(.05); continue
    data = (ctypes.c_uint64 * 20)()
    if proc.proc_pid_rusage(pid, 2, ctypes.byref(data)) != 0: break
    rss, phys = data[8:10]; rss_peak=max(rss_peak,rss); phys_peak=max(phys_peak,phys)
    free = shutil.disk_usage(output).free
    if max(rss, phys) >= 6 * 2**30 or free < 10.5 * 2**30 or time.monotonic()-start > 600:
        print(f'aborting: rss={rss} footprint={phys} free={free}', flush=True)
        os.kill(pid,signal.SIGTERM); break
    time.sleep(.15)
print(f'elapsed_s={time.monotonic()-start:.3f} peak_sampled_rss_bytes={rss_peak} peak_sampled_footprint_bytes={phys_peak}', flush=True)
