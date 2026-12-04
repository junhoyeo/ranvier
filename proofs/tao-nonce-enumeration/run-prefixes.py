#!/usr/bin/env python3
"""Host-only diagnostic coordinator. Never used by a verifier or guest."""
import asyncio, hashlib, json, os, shutil, sys, time
from pathlib import Path

BINARY = Path(sys.argv[1]).resolve()
FIXTURE = Path(__file__).resolve().parents[2] / "fixtures/tao-withdraw-linear"
async def run(n, sem):
    async with sem:
        if shutil.disk_usage(BINARY).free < 10 * 2**30:
            raise RuntimeError("disk floor")
        env = dict(os.environ, RANVIER_TEST_PREFIX=str(n))
        started = time.monotonic()
        proc = await asyncio.create_subprocess_exec('/usr/bin/time', '-l', str(BINARY), str(FIXTURE), env=env, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
        try:
            out, err = await asyncio.wait_for(proc.communicate(), timeout=120)
        except (asyncio.TimeoutError, asyncio.CancelledError):
            if proc.returncode is None:
                proc.kill()
                await proc.communicate()
            raise
        lines=err.decode().splitlines()
        markers=[line for line in lines if line.startswith('diagnostic sequential prefix:')]
        if proc.returncode or markers != [f'diagnostic sequential prefix: {n}'] * 2:
            raise RuntimeError(f"prefix {n}: exit={proc.returncode} markers={markers} stderr={err.decode()}")
        if hashlib.sha256(out).hexdigest() != '88ad09c2a4b6e89f27453ddbe1ddfc0125ba6016710d1f12d3cacff0639cf5c3':
            raise RuntimeError(f"prefix {n} canonical output/root/obligation mismatch: {out.decode()}")
        rss=[line.strip() for line in lines if 'maximum resident set size' in line]
        return {'prefix':n,'start':n*1_000_000,'seconds':round(time.monotonic()-started,3),'stdout_sha256':hashlib.sha256(out).hexdigest(),'stdout':out.decode(),'peak_rss':rss}
async def main():
    start, end, output = int(sys.argv[2]), int(sys.argv[3]), Path(sys.argv[4])
    if not (1 <= start <= end <= 999): raise ValueError('invalid range')
    sem=asyncio.Semaphore(4); started=time.monotonic()
    tasks=[asyncio.create_task(run(n,sem)) for n in range(start,end+1)]
    with output.open('x') as f:
        try:
            for task in asyncio.as_completed(tasks):
                result=await task
                f.write(json.dumps(result,sort_keys=True)+'\n'); f.flush(); os.fsync(f.fileno())
        except BaseException:
            for task in tasks: task.cancel()
            await asyncio.gather(*tasks,return_exceptions=True)
            raise
    print(json.dumps({'count':end-start+1,'wall_seconds':round(time.monotonic()-started,3)}))
asyncio.run(asyncio.wait_for(main(), timeout=1800))
