# /// script
# requires-python = ">=3.11"
# dependencies = ["xxhash==3.6.0"]
# ///
# SPDX-License-Identifier: AGPL-3.0-or-later
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import native_chain as native


class Response(io.BytesIO):
    def __enter__(self): return self
    def __exit__(self, *args): self.close()


class NativeRunnerTests(unittest.TestCase):
    def test_batch_orders_and_checks_ids(self):
        node = native.Node(12345)
        with patch.object(node.opener, 'open', return_value=Response(b'[{"id":1,"result":2},{"id":0,"result":1}]')):
            self.assertEqual(node.batch([('a', []), ('b', [])]), [{'id': 0, 'result': 1}, {'id': 1, 'result': 2}])
        with patch.object(node.opener, 'open', return_value=Response(b'[{"id":0},{"id":0}]')):
            with self.assertRaises(ValueError): node.batch([('a', []), ('b', [])])

    def test_process_and_listener_identity(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td); binary = root / 'node'; binary.write_bytes(b'node')
            (root / 'spec.json').write_text('{}'); (root / 'db').mkdir(); (root / 'keystore').mkdir()
            meta = {'binary': str(binary), 'binary_sha256': native.digest(binary), 'spec_sha256': native.digest(root / 'spec.json'), 'db_identity': native.identity(root / 'db'), 'keystore_identity': native.identity(root / 'keystore'), 'pid': 42, 'process_start': 'start', 'rpc_port': 12345, 'supervisor_pid': 10, 'supervisor_start': 'sup-start', 'supervisor_executable': '/python'}
            (root / 'native-chain.json').write_text(json.dumps(meta))
            def proc(pid): return ('start', str(binary)) if pid == 42 else ('sup-start', '/python')
            tcp = 'p42\nn127.0.0.1:12345\n'
            with patch.object(native, 'process_identity', side_effect=proc), patch.object(native.subprocess, 'check_output', side_effect=['10', tcp, 'p42\nn127.0.0.1:9000\n']):
                self.assertEqual(native.checked_node(root).url, 'http://127.0.0.1:12345')
            with patch.object(native, 'process_identity', side_effect=proc), patch.object(native.subprocess, 'check_output', side_effect=['10', tcp + 'n[::1]:12345\n', 'p42\nn127.1.2.3:9000\nn[::1]:9001\n']):
                self.assertEqual(native.checked_node(root).url, 'http://127.0.0.1:12345')
            for tcp_result, udp_result in [(tcp + 'n*:9999\n', ''), ('n*:9999\n', ''), (tcp, 'p42\nn192.168.0.22:9000\n'), (tcp, 'p42\nn*:9000\n'), (tcp, 'p42\nn[::]:9000\n'), (tcp, 'p42\nn128.0.0.1:9000\n')]:
                with patch.object(native, 'process_identity', side_effect=proc), patch.object(native.os, 'kill') as kill, patch.object(native.subprocess, 'check_output', side_effect=['10', tcp_result, udp_result, '10']):
                    with self.assertRaises(native.IsolationViolation): native.checked_node(root)
                    kill.assert_called_once_with(10, native.signal.SIGTERM)
                    # Even if the next socket inspection would be clean, the run is rejected.
                    with self.assertRaisesRegex(ValueError, 'run discarded'): native.checked_node(root)
                (root / 'isolation-violation.json').unlink()
            empty = native.subprocess.CalledProcessError(1, 'lsof', output='', stderr='')
            with patch.object(native, 'process_identity', side_effect=proc), patch.object(native.subprocess, 'check_output', side_effect=['10', tcp, empty]):
                self.assertEqual(native.checked_node(root).url, 'http://127.0.0.1:12345')
            with patch.object(native, 'process_identity', side_effect=proc), patch.object(native.subprocess, 'check_output', side_effect=['10', '', '']):
                with self.assertRaises(native.RpcNotReady): native.checked_node(root)
            failed = native.subprocess.CalledProcessError(1, 'lsof', output='', stderr='permission denied')
            with patch.object(native, 'process_identity', side_effect=proc), patch.object(native.os, 'kill') as kill, patch.object(native.subprocess, 'check_output', side_effect=['10', tcp, failed]):
                with self.assertRaises(native.IsolationViolation): native.checked_node(root)
                kill.assert_called_once_with(10, native.signal.SIGTERM)
            (root / 'isolation-violation.json').unlink()
            with patch.object(native, 'process_identity', return_value=('wrong', str(binary))):
                with self.assertRaises(ValueError): native.checked_node(root)
            binary.write_bytes(b'changed')
            with self.assertRaises(ValueError): native.checked_node(root)

    def test_supplied_metadata_ignores_manifest_mutation_but_keeps_identity_gates(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td); binary = root / 'node'; binary.write_bytes(b'node')
            (root / 'spec.json').write_text('{}'); (root / 'db').mkdir(); (root / 'keystore').mkdir()
            meta = {'binary': str(binary), 'binary_sha256': native.digest(binary), 'spec_sha256': native.digest(root / 'spec.json'), 'db_identity': native.identity(root / 'db'), 'keystore_identity': native.identity(root / 'keystore'), 'pid': 42, 'process_start': 'start', 'rpc_port': 12345, 'supervisor_pid': 10, 'supervisor_start': 'sup-start', 'supervisor_executable': '/python'}
            manifest = root / 'native-chain.json'
            manifest.write_text(json.dumps(meta))
            validated = json.loads(manifest.read_text())
            manifest.write_text('{changed after validation')
            def proc(pid): return ('start', str(binary)) if pid == 42 else ('sup-start', '/python')
            tcp = 'p42\nn127.0.0.1:12345\n'
            with patch.object(native, 'process_identity', side_effect=proc), patch.object(native.subprocess, 'check_output', side_effect=['10', tcp, '']):
                self.assertEqual(native.checked_node(root, validated_meta=validated).url, 'http://127.0.0.1:12345')
            with self.assertRaises(json.JSONDecodeError): native.checked_node(root)
            for field, wrong in [('binary_sha256', 'bad'), ('spec_sha256', 'bad'), ('db_identity', [0, 0]), ('keystore_identity', [0, 0]), ('pid', 43), ('process_start', 'bad'), ('supervisor_pid', 11), ('supervisor_start', 'bad'), ('supervisor_executable', '/wrong')]:
                changed = {**validated, field: wrong}
                with self.subTest(field=field), patch.object(native, 'process_identity', side_effect=proc), patch.object(native.subprocess, 'check_output', return_value='10'):
                    with self.assertRaises(ValueError): native.checked_node(root, validated_meta=changed)
            with patch.object(native, 'process_identity', side_effect=proc), patch.object(native.subprocess, 'check_output', side_effect=['10', 'p42\nn127.0.0.1:9999\n', '']):
                with self.assertRaises(native.RpcNotReady): native.checked_node(root, validated_meta=validated)
            with patch.object(native, 'process_identity', side_effect=proc), patch.object(native.os, 'kill') as kill, patch.object(native.subprocess, 'check_output', side_effect=['10', tcp, 'p42\nn*:42\n']):
                with self.assertRaises(native.IsolationViolation): native.checked_node(root, validated_meta=validated)
                kill.assert_called_once_with(10, native.signal.SIGTERM)

    def test_marker_write_failure_aborts_and_cleans_up_supervisor_child(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td); binary = root / 'node'; binary.write_bytes(b'node')
            (root / 'spec.json').write_text('{}'); (root / 'db').mkdir(); (root / 'keystore').mkdir()
            meta = {'binary': str(binary), 'binary_sha256': native.digest(binary), 'spec_sha256': native.digest(root / 'spec.json'), 'db_identity': native.identity(root / 'db'), 'keystore_identity': native.identity(root / 'keystore')}
            (root / 'init.json').write_text(json.dumps(meta))
            proc = unittest.mock.Mock(pid=42)
            proc.poll.return_value = None
            writer = native.live.write_json
            def write(path, value):
                if path.name == 'isolation-violation.json': raise OSError('marker write failed')
                writer(path, value)
            def proc_identity(pid):
                return ('node-start', str(binary)) if pid == 42 else ('supervisor-start', '/python')
            with patch.object(native.subprocess, 'Popen', return_value=proc), patch.object(native, 'process_identity', side_effect=proc_identity), patch.object(native.live, 'write_json', side_effect=write), patch.object(native.subprocess, 'check_output', side_effect=[str(native.os.getpid()), 'p42\nn*:9999\n', '']) as inspect, patch.object(native.live, 'check_identity') as rpc:
                with self.assertRaisesRegex(OSError, 'marker write failed'):
                    native.serve(root)
                args = native.subprocess.Popen.call_args.args[0]
                self.assertEqual(args.count('--experimental-rpc-endpoint'), 1)
                endpoint = args[args.index('--experimental-rpc-endpoint') + 1]
                self.assertRegex(endpoint, r'^listen-addr=127\.0\.0\.1:[0-9]+,methods=unsafe$')
                self.assertNotIn('--rpc-port', args)
                self.assertNotIn('--rpc-methods', args)
                self.assertEqual(args[args.index('--offchain-worker') + 1], 'never')
                proc.terminate.assert_called_once()
                proc.wait.assert_called_once()
                self.assertEqual(inspect.call_count, 3)
                rpc.assert_not_called()

    def test_exit_requires_process_absence(self):
        meta = {'pid': 42, 'process_start': 'start', 'binary': '/node'}
        with patch.object(native, 'process_exists', return_value=False):
            native.wait_for_exit(meta)
        with patch.object(native, 'process_exists', side_effect=[True, True]), patch.object(native, 'process_identity', side_effect=ValueError('lookup failed')):
            with self.assertRaisesRegex(RuntimeError, 'PID still exists'):
                native.wait_for_exit(meta)
        with patch.object(native, 'process_exists', side_effect=[True, False]), patch.object(native, 'process_identity', side_effect=ValueError('lookup failed')):
            native.wait_for_exit(meta)
        with patch.object(native.os, 'kill', side_effect=PermissionError('denied')):
            with self.assertRaises(PermissionError): native.process_exists(42)

    def test_disabled_profile_blocks_lifecycle(self):
        with patch.object(native, 'PROFILE', None):
            with self.assertRaisesRegex(ValueError, 'isolation not verified'):
                native.init(Path('/unused'), Path('/unused'), '', Path('/unused'))
            with self.assertRaisesRegex(ValueError, 'isolation not verified'):
                native.serve(Path('/unused'))

    def test_loopback_socket_addresses(self):
        for name in ('127.0.0.1:9944', '127.255.255.255:42', '[::1]:42'):
            self.assertTrue(native.is_loopback_socket(name), name)
        for name in ('128.0.0.1:42', '0.0.0.0:42', '*:42', '[::]:42', '[::ffff:127.0.0.1]:42', '127.0.0.1:42->8.8.8.8:53', '127.0.0.1:*'):
            self.assertFalse(native.is_loopback_socket(name), name)

    def test_redirect_rejected(self):
        with self.assertRaises(ValueError):
            native.RejectRedirect().redirect_request(None, None, 302, '', {}, 'https://example.com')


if __name__ == '__main__': unittest.main()
