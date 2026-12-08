# /// script
# requires-python = ">=3.11"
# dependencies = ["xxhash==3.6.0"]
# ///
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Draft macOS loopback node runner. Captures are raw, not verified."""
import argparse
import copy
import ctypes
import hashlib
import ipaddress
import json
import os
import signal
import socket
import subprocess
import time
import urllib.request
from pathlib import Path

import capture_grandpa as c
import live_chain as live

# The sandbox denies outbound connections but does not restrict inbound binds
# to loopback. The operator-approved boundary also requires node bind arguments
# and per-operation TCP/UDP listener checks, under trusted-local exclusivity.
PROFILE = '(version 1)(allow default)(deny network*)(allow network-inbound (local ip "localhost:*"))'
NO_NETWORK = '(version 1)(allow default)(deny network*)'
SANDBOX = '/usr/bin/sandbox-exec'
ALLOWED = {'eth_chainId', 'eth_getBalance', 'eth_getTransactionCount', 'eth_getTransactionByHash', 'eth_getTransactionReceipt', 'eth_getBlockByNumber', 'eth_getBlockByHash', 'eth_getCode', 'eth_call', 'eth_estimateGas', 'eth_gasPrice', 'chain_getBlock', 'chain_getBlockHash', 'chain_getHeader', 'chain_getFinalizedHead', 'state_getStorage', 'state_getReadProof', 'state_getRuntimeVersion', 'state_call', 'system_health'}


def digest(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def identity(path):
    st = path.stat()
    return [st.st_dev, st.st_ino]


def process_identity(pid):
    started = subprocess.check_output(['/bin/ps', '-p', str(pid), '-o', 'lstart='], text=True).strip()
    c.check(started, 'process missing')
    lib = ctypes.CDLL('/usr/lib/libproc.dylib')
    lib.proc_pidpath.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.c_uint32]
    lib.proc_pidpath.restype = ctypes.c_int
    buf = ctypes.create_string_buffer(4096)
    c.check(lib.proc_pidpath(pid, buf, len(buf)) > 0, 'cannot identify process executable')
    return started, str(Path(os.fsdecode(buf.value)).resolve())


def process_exists(pid):
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False


def wait_for_exit(meta):
    for _ in range(100):
        if not process_exists(meta['pid']):
            return
        try:
            current = process_identity(meta['pid'])
        except (ValueError, subprocess.CalledProcessError):
            if not process_exists(meta['pid']):
                return
            raise RuntimeError('process lookup failed while PID still exists') from None
        c.check(current == (meta['process_start'], meta['binary']), 'PID reused while waiting')
        time.sleep(0.1)
    raise RuntimeError('node did not exit after SIGTERM; inspect manually')


def checked_process(directory, validated_meta=None):
    # A caller supplying metadata must have validated its origin and contents.
    # Keep its snapshot; do not reopen a mutable manifest after validation.
    meta = (json.loads((directory / 'native-chain.json').read_text())
            if validated_meta is None else copy.deepcopy(validated_meta))
    binary = Path(meta['binary'])
    c.check(digest(binary) == meta['binary_sha256'], 'binary changed')
    c.check(digest(directory / 'spec.json') == meta['spec_sha256'], 'spec changed')
    c.check(identity(directory / 'db') == meta['db_identity'], 'database directory changed')
    c.check(identity(directory / 'keystore') == meta['keystore_identity'], 'keystore directory changed')
    started, executable = process_identity(meta['pid'])
    c.check(started == meta['process_start'] and executable == str(binary), 'process identity mismatch')
    supervisor = process_identity(meta['supervisor_pid'])
    c.check(supervisor == (meta['supervisor_start'], meta['supervisor_executable']), 'supervisor identity mismatch')
    ppid = subprocess.check_output(['/bin/ps', '-p', str(meta['pid']), '-o', 'ppid='], text=True).strip()
    c.check(ppid == str(meta['supervisor_pid']), 'node no longer supervised')
    return meta


def is_loopback_socket(name):
    if '->' in name:
        return False
    host, separator, port = name.rpartition(':')
    if not separator or not port.isascii() or not port.isdecimal() or not 0 <= int(port) <= 65535:
        return False
    if host.startswith('[') and host.endswith(']'):
        host = host[1:-1]
    elif ':' in host:
        return False
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return False
    return (isinstance(address, ipaddress.IPv4Address) and address in ipaddress.IPv4Network('127.0.0.0/8')) or address == ipaddress.IPv6Address('::1')


class IsolationViolation(RuntimeError):
    pass


class RpcNotReady(RuntimeError):
    pass


def checked_node(directory, validated_meta=None):
    meta = checked_process(directory, validated_meta=validated_meta)
    marker = directory / 'isolation-violation.json'
    c.check(not marker.exists(), 'run discarded after isolation violation')

    def sockets(protocol, *options):
        args = ['/usr/sbin/lsof', '-nP', '-a', '-p', str(meta['pid']), '-i' + protocol, *options, '-Fn']
        try:
            text = subprocess.check_output(args, text=True, stderr=subprocess.PIPE)
        except subprocess.CalledProcessError as exc:
            if exc.returncode == 1 and not exc.output and not exc.stderr:
                return []
            raise IsolationViolation(f'{protocol} inspection failed') from exc
        except OSError as exc:
            raise IsolationViolation(f'{protocol} inspection failed') from exc
        names = [line[1:] for line in text.splitlines() if line.startswith('n')]
        if text.strip() and not names:
            raise IsolationViolation(f'{protocol} inspection missing socket names')
        return names

    try:
        tcp = sockets('TCP', '-sTCP:LISTEN')
        udp = sockets('UDP')
        if not all(is_loopback_socket(x) for x in tcp + udp):
            raise IsolationViolation(f'forbidden socket: TCP={tcp}, UDP={udp}')
    except IsolationViolation as exc:
        try:
            live.write_json(marker, {'error': str(exc), 'pid': meta['pid'], 'run_discarded': True})
        finally:
            # The foreground supervisor cleans up the child in its finally block.
            if os.getpid() != meta['supervisor_pid']:
                c.check(process_identity(meta['supervisor_pid']) == (meta['supervisor_start'], meta['supervisor_executable']), 'supervisor changed before stop')
                os.kill(meta['supervisor_pid'], signal.SIGTERM)
        raise
    if f"127.0.0.1:{meta['rpc_port']}" not in tcp:
        raise RpcNotReady('RPC listener not owned by node')
    return Node(meta['rpc_port'])


class RejectRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise ValueError('RPC redirect refused')


class Node:
    def __init__(self, port):
        self.url = f'http://127.0.0.1:{port}'
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), RejectRedirect())

    def batch(self, calls):
        body = [{'jsonrpc': '2.0', 'id': i, 'method': method, 'params': params} for i, (method, params) in enumerate(calls)]
        req = urllib.request.Request(self.url, json.dumps(body).encode(), {'Content-Type': 'application/json'})
        with self.opener.open(req, timeout=15) as response:
            rows = json.load(response)
        c.check(isinstance(rows, list) and len(rows) == len(body), 'bad RPC batch')
        c.check(sorted(row.get('id') for row in rows) == list(range(len(body))), 'bad RPC ids')
        return sorted(rows, key=lambda row: row['id'])

    def raw_rpc(self, method, *args):
        return self.batch([(method, list(args))])[0]

    def rpc(self, method, *args):
        row = self.raw_rpc(method, *args)
        c.check('result' in row, row)
        return row['result']


def init(directory, binary, binary_hash, wasm):
    c.check(PROFILE is not None, 'native runner disabled: loopback isolation not verified')
    c.check(os.uname().sysname == 'Darwin', 'macOS only')
    c.check(not directory.exists(), 'run directory already exists')
    c.check(digest(binary) == binary_hash.lower(), 'binary hash mismatch')
    c.check(digest(wasm) == c.SHA256, 'runtime Wasm hash mismatch')
    directory.mkdir(mode=0o700, parents=True)
    keys, db, specfile = directory / 'keystore', directory / 'db', directory / 'spec.json'
    keys.mkdir(mode=0o700); db.mkdir(mode=0o700)
    env = dict(os.environ, SUBTENSOR_LOCALNET_RUNTIME_WASM=str(wasm))
    base = [SANDBOX, '-p', NO_NETWORK, str(binary)]
    spec = json.loads(c.run(base + ['build-spec', '--chain', 'dev', '--raw', '--disable-default-bootnode'], env=env))
    top = spec['genesis']['raw']['top']
    c.check(hashlib.sha256(bytes.fromhex(top['0x3a636f6465'][2:])).hexdigest() == c.SHA256, 'spec runtime mismatch')
    c.check(not spec['bootNodes'] and not spec['codeSubstitutes'], 'unexpected spec overrides')
    key = '0x' + (c.twox128('Grandpa') + c.twox128('Authorities')).hex()
    c.check(c.decode_authority_list(bytes.fromhex(top[key][2:])) == [(c.AUTHORITY_GRANDPA_ED25519, 1)], 'wrong authorities')
    live.write_json(specfile, spec)
    for scheme, kind in [('sr25519', 'aura'), ('ed25519', 'gran')]:
        c.run(base + ['key', 'insert', '--chain', str(specfile), '--keystore-path', str(keys), '--scheme', scheme, '--suri', '//One', '--key-type', kind])
    c.check(len(list(keys.iterdir())) == 2, 'incomplete keystore')
    live.write_json(directory / 'init.json', {'binary': str(binary), 'binary_sha256': binary_hash.lower(), 'spec_sha256': digest(specfile), 'db_identity': identity(db), 'keystore_identity': identity(keys)})
    print(json.dumps({'initialized': str(directory), 'spec_sha256': digest(specfile)}))


def wait_for_ready(directory, proc):
    for _ in range(90):
        try:
            node = checked_node(directory)
        except RpcNotReady:
            c.check(proc.poll() is None, 'node exited during startup')
            time.sleep(0.5)
            continue
        try:
            return live.check_identity(node)
        except OSError:
            c.check(proc.poll() is None, 'node exited during startup')
            time.sleep(0.5)
    raise RuntimeError('node RPC or identity did not become ready')


def serve(directory):
    c.check(PROFILE is not None, 'native runner disabled: loopback isolation not verified')
    init_meta = json.loads((directory / 'init.json').read_text())
    binary = Path(init_meta['binary'])
    keys, db, specfile = directory / 'keystore', directory / 'db', directory / 'spec.json'
    c.check(digest(binary) == init_meta['binary_sha256'] and digest(specfile) == init_meta['spec_sha256'], 'binary or spec changed')
    c.check(identity(db) == init_meta['db_identity'] and identity(keys) == init_meta['keystore_identity'], 'directory changed')
    # One launch only, even if it fails. An existing chain must not be resumed.
    with (directory / 'serve-attempt').open('x') as marker:
        marker.write('Do not restart this run.\n')
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        port = sock.getsockname()[1]
    args = [SANDBOX, '-p', PROFILE, str(binary), '--chain', str(specfile), '--validator', '--base-path', str(db), '--keystore-path', str(keys), '--unsafe-force-node-key-generation', '--experimental-rpc-endpoint', f'listen-addr=127.0.0.1:{port},methods=unsafe', '--listen-addr', '/ip4/127.0.0.1/tcp/0', '--reserved-only', '--state-pruning', 'archive', '--no-mdns', '--no-telemetry', '--no-prometheus', '--offchain-worker', 'never']
    log = (directory / 'node.log').open('ab')
    proc = subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT)
    log.close()
    def terminate(_signum, _frame):
        raise SystemExit('supervisor received termination signal')
    old_term = signal.signal(signal.SIGTERM, terminate)
    try:
        for _ in range(90):
            try:
                started, executable = process_identity(proc.pid)
                if executable == str(binary):
                    break
            except (ValueError, subprocess.CalledProcessError):
                pass
            c.check(proc.poll() is None, 'node exited during startup')
            time.sleep(0.5)
        else:
            raise RuntimeError('node executable did not start')
        supervisor_start, supervisor_executable = process_identity(os.getpid())
        meta = {**init_meta, 'pid': proc.pid, 'process_start': started, 'rpc_port': port, 'sandbox_profile': PROFILE, 'args': args, 'runtime_sha256': c.SHA256, 'authority': '//One', 'supervisor_pid': os.getpid(), 'supervisor_start': supervisor_start, 'supervisor_executable': supervisor_executable}
        live.write_json(directory / 'native-chain.json', meta)
        genesis, version = wait_for_ready(directory, proc)
        print(json.dumps({'pid': proc.pid, 'rpc_port': port, 'genesis': genesis, 'version': version}), flush=True)
        code = proc.wait()
        c.check(code == 0, f'node exited with status {code}')
    finally:
        signal.signal(signal.SIGTERM, old_term)
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='cmd', required=True)
    a = sub.add_parser('init'); a.add_argument('directory', type=Path); a.add_argument('binary', type=Path); a.add_argument('binary_sha256'); a.add_argument('wasm', type=Path)
    a = sub.add_parser('serve'); a.add_argument('directory', type=Path)
    a = sub.add_parser('status'); a.add_argument('directory', type=Path)
    a = sub.add_parser('rpc'); a.add_argument('directory', type=Path); a.add_argument('method'); a.add_argument('params')
    a = sub.add_parser('capture'); a.add_argument('directory', type=Path); a.add_argument('destination', type=Path); a.add_argument('--minimum', type=int, required=True); a.add_argument('--key', action='append', default=[])
    a = sub.add_parser('proof'); a.add_argument('directory', type=Path); a.add_argument('block_hash'); a.add_argument('key'); a.add_argument('output', type=Path)
    a = sub.add_parser('stop'); a.add_argument('directory', type=Path)
    args = parser.parse_args(); directory = args.directory.resolve()
    if args.cmd == 'init':
        init(directory, args.binary.resolve(), args.binary_sha256, args.wasm.resolve()); return
    if args.cmd == 'serve':
        serve(directory); return
    if args.cmd == 'stop':
        meta = checked_process(directory)
        c.check(process_identity(meta['pid']) == (meta['process_start'], meta['binary']), 'process changed before signal')
        os.kill(meta['pid'], signal.SIGTERM)
        wait_for_exit(meta)
        print(json.dumps({'stopped_pid': meta['pid']})); return
    node = checked_node(directory); live.check_identity(node)
    if args.cmd == 'status':
        print(json.dumps({'rpc_identity_checked': True, 'finality_verified': False}))
    elif args.cmd == 'rpc':
        params = json.loads(args.params)
        c.check(isinstance(params, list) and args.method in ALLOWED, 'RPC method not allowed or params not array')
        row = node.raw_rpc(args.method, *params); print(json.dumps(row)); c.check('result' in row, 'RPC returned error')
    elif args.cmd == 'capture':
        live.capture(directory, args.destination.resolve(), args.minimum, args.key, node=node)
    elif args.cmd == 'proof':
        proof = node.raw_rpc('state_getReadProof', [args.key], args.block_hash)
        c.check(proof.get('result', {}).get('at') == args.block_hash, 'proof at mismatch')
        c.check(not args.output.exists(), 'proof output already exists')
        live.write_json(args.output, {'key': args.key, **proof})
        print(json.dumps({'output': str(args.output), 'sha256': digest(args.output), 'verified': False}))


if __name__ == '__main__': main()
