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
            for tcp_result, udp_result in [(tcp + 'n*:9999\n', ''), ('n*:9999\n', ''), (tcp, 'p42\nn192.168.0.22:9000\n'), (tcp, 'p42\nn*:9000\n'), (tcp, 'p42\nn[::1]:9000\n')]:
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

    def test_redirect_rejected(self):
        with self.assertRaises(ValueError):
            native.RejectRedirect().redirect_request(None, None, 302, '', {}, 'https://example.com')


if __name__ == '__main__': unittest.main()
