# SPDX-License-Identifier: AGPL-3.0-or-later
"""Cross-language relay-header tests using only Node's standard crypto module."""

import json
import subprocess
import unittest

from relay import Relay

SECRET = "a" * 64
NOW = 1_700_000_000
REQUEST = {
    "method": "POST",
    "path": "/api/v1/actions",
    "origin": "https://app.example",
    "authorization": "Bearer session",
    "idempotency": "request-1",
    "body": '{"type":"swap"}',
}
SIGN = """
import crypto from 'node:crypto';
const input = JSON.parse(await new Response(process.stdin).text());
const digest = crypto.createHash('sha256').update(Buffer.from(input.body)).digest('hex');
const payload = ['v1', input.timestamp, input.nonce, input.method, input.path, input.origin,
  input.authorization, input.idempotency, digest].join('\\n');
const signature = crypto.createHmac('sha256', Buffer.from(input.secret, 'hex')).update(payload).digest('hex');
process.stdout.write(`v1:${input.timestamp}:${input.nonce}:${signature}`);
"""


def header(**changes):
    values = dict(REQUEST, secret=SECRET, timestamp=str(NOW), nonce="b" * 32)
    values.update(changes)
    return subprocess.check_output(
        ["node", "--input-type=module", "-e", SIGN], input=json.dumps(values), text=True
    )


def args(**changes):
    value = dict(REQUEST)
    value.update(changes)
    value["body"] = value["body"].encode() if isinstance(value["body"], str) else value["body"]
    return value


class RelayTest(unittest.TestCase):
    def setUp(self):
        self.relay = Relay(SECRET, now=lambda: NOW)

    def test_node_header_is_accepted_once(self):
        request = args()
        self.assertTrue(self.relay.accept(**request, header=header()))
        self.assertFalse(self.relay.accept(**request, header=header()))

    def test_integrity_binds_every_signed_component(self):
        for change in (
            {"method": "GET"},
            {"path": "/api/v1/state"},
            {"origin": "https://evil.example"},
            {"authorization": "Bearer changed"},
            {"idempotency": "request-2"},
            {"body": b"{}"},
        ):
            with self.subTest(change=change):
                request = args(**change)
                self.assertFalse(self.relay.accept(**request, header=header()))

    def test_timestamp_header_format_and_nonce_rules_fail_closed(self):
        request = args()
        self.assertFalse(self.relay.accept(**request, header=header(timestamp=str(NOW - 31), nonce="c" * 32)))
        self.assertFalse(self.relay.accept(**request, header="v1:01700000000:" + "d" * 32 + ":" + "e" * 64))
        self.assertFalse(self.relay.accept(**request, header="v1:1700000000:" + "D" * 32 + ":" + "e" * 64))
        self.assertFalse(self.relay.accept(**request, header="v2:1700000000:" + "d" * 32 + ":" + "e" * 64))

    def test_future_timestamp_nonce_remains_reserved_through_its_window(self):
        clock = [NOW]
        relay = Relay(SECRET, now=lambda: clock[0])
        request = args()
        signed = header(timestamp=str(NOW + 30), nonce="c" * 32)
        self.assertTrue(relay.accept(**request, header=signed))
        clock[0] = NOW + 30
        self.assertFalse(relay.accept(**request, header=signed))
        clock[0] = NOW + 61
        self.assertFalse(relay.accept(**request, header=signed))


if __name__ == "__main__":
    unittest.main()
