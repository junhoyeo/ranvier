"""The Python raw JSON decoder agrees with the Rust worker on a few wire cases.

Only a harmless JSON-RPC ``ping`` is sent to the real worker. The request ``id`` is
echoed by the worker, so it shows what the Rust parser decoded. Rejections show up as
a JSON-RPC parse error reply. Byte-encoding cases are Python only: the Rust reader
works on text lines, and a process exit on invalid bytes is not a protocol reply.
"""

from __future__ import annotations

import json
import subprocess
import sys

import pytest

from ranvier.models import CanonicalizationError, IntegrityError, MAX_SAFE_INTEGER as SAFE, parse_reference_json
from ranvier.state import state_from_json
from ranvier.worker import SubprocessWorker, WorkerError, WorkerProtocolError


def rust_reply(binary, line: str) -> dict:
    """One request line in, the single reply line out; the worker exits at end of input."""
    run = subprocess.run([binary], input=(line + "\n").encode("utf-8"), capture_output=True, check=True)
    replies = run.stdout.splitlines()
    assert len(replies) == 1, run.stdout
    return json.loads(replies[0])


def same(left, right) -> bool:
    return type(left) is type(right) and left == right


ACCEPTED = [
    # valid whitespace and member order
    ' \t{ "params" : { } ,\t"method":"ping" , "id" : 7 , "jsonrpc":"2.0" }\r',
    # escaped slash and an escaped surrogate pair
    r'{"jsonrpc":"2.0","id":"a\/b\ud83d\ude00","method":"ping"}',
    # exact signed-safe endpoints
    '{"jsonrpc":"2.0","id":%d,"method":"ping"}' % SAFE,
    '{"jsonrpc":"2.0","id":%d,"method":"ping"}' % -SAFE,
    # negative zero and booleans
    '{"jsonrpc":"2.0","id":-0,"method":"ping","params":{"a":true,"b":false}}',
]

REJECTED = [
    r'{"jsonrpc":"2.0","id":1,"method":"ping","params":{"tag":0,"t\u0061g":0}}',  # same decoded name
    '{"jsonrpc":"2.0","id":1.0,"method":"ping"}',  # float token
    '{"jsonrpc":"2.0","id":1e2,"method":"ping"}',  # exponent token
    '{"jsonrpc":"2.0","id":1,"method":"ping","params":{"n":NaN}}',
    r'{"jsonrpc":"2.0","id":1,"method":"ping","params":{"\ud800":0}}',
    '{"jsonrpc":"2.0","id":%d,"method":"ping"}' % (SAFE + 1),  # out of range
    '{"jsonrpc":"2.0","id":%d,"method":"ping"}' % (-SAFE - 1),
    r'{"jsonrpc":"2.0","id":"\ud800","method":"ping"}',  # lone high surrogate
    r'{"jsonrpc":"2.0","id":"\udc00","method":"ping"}',  # lone low surrogate
    '{"jsonrpc":"2.0","id":1,"method":"ping"} {}',  # trailing value
    '\u00a0{"jsonrpc":"2.0","id":1,"method":"ping"}',  # not JSON whitespace
]


@pytest.mark.parametrize("line", ACCEPTED)
def test_accepted_request_decodes_the_same_in_python_and_rust(worker_binary, line) -> None:
    decoded = parse_reference_json(line)
    assert decoded["method"] == "ping"
    reply = rust_reply(worker_binary, line)
    assert reply["result"]["status"] == "ok", reply
    assert same(reply["id"], decoded["id"]), (reply["id"], decoded["id"])
    assert parse_reference_json(line.encode("utf-8")) == decoded


@pytest.mark.parametrize("line", REJECTED)
def test_rejected_request_is_rejected_by_python_and_rust(worker_binary, line) -> None:
    with pytest.raises(CanonicalizationError):
        parse_reference_json(line)
    with pytest.raises(CanonicalizationError):
        parse_reference_json(line.encode("utf-8"))
    reply = rust_reply(worker_binary, line)
    assert "result" not in reply and reply["error"]["code"] == -32700, reply


def test_python_accepts_plain_utf8_bytes_and_rejects_other_encodings() -> None:
    text = '{"jsonrpc":"2.0","id":"\u00e9\U0001f600","method":"ping"}'
    assert parse_reference_json(text.encode("utf-8"))["id"] == "\u00e9\U0001f600"
    for raw in (
        b"\xef\xbb\xbf" + text.encode("utf-8"),  # UTF-8 byte order mark
        text.encode("utf-16"),  # BOM then UTF-16
        text.encode("utf-16-le"),
        text.encode("utf-16-be"),
        b'{"jsonrpc":"2.0","id":"\xff","method":"ping"}',  # invalid UTF-8
    ):
        with pytest.raises(CanonicalizationError):
            parse_reference_json(raw)


def test_ambiguous_snapshot_text_is_not_an_archive_hash_error(archive) -> None:
    text = b'{"objects":{"note":"one","note":"one"}}'
    with pytest.raises(CanonicalizationError, match="duplicate"):
        state_from_json(text)
    digest = archive.put_bytes(text)
    assert archive.get_bytes(digest) == text
    with pytest.raises(IntegrityError, match="duplicate"):
        archive.get_state(digest)
    with pytest.raises(IntegrityError, match="duplicate"):
        archive.get_object("seed", digest)


def test_generic_archive_input_need_not_be_sorted_or_compact(archive) -> None:
    value = b' {"z": 1, "a": -0} '
    digest = archive.put_bytes(value)
    assert archive.get_object("seed", digest) == {"a": 0, "z": 1}
    assert archive.get_bytes(digest) == value


# One reply per ping, then wait for shutdown. These are client error categories,
# not purported outputs of the Rust executor.
def reply_from_child(line: bytes):
    script = (
        "import sys; sys.stdin.buffer.readline(); "
        "sys.stdout.buffer.write(bytes.fromhex(sys.argv[1]) + b'\\n'); "
        "sys.stdout.buffer.flush(); sys.stdin.buffer.readline()"
    )
    with SubprocessWorker(sys.executable, extra_args=["-B", "-c", script, line.hex()]) as worker:
        return worker.ping()


@pytest.mark.parametrize("reply", [
    b'[]',
    b'{"jsonrpc":"2.0","id":true,"result":{}}',
    b'{"jsonrpc":"2.0","id":1,"result":{"a":0,"a":0}}',
    b'{"jsonrpc":"2.0","id":1,"result":{"note":"\xff"}}',
    b'{"jsonrpc":"2.0","id":1,"error":{"code":false,"message":"failed"}}',
    b'{"jsonrpc":"2.0","id":1,"result":{},"error":{"code":0,"message":"failed"}}',
    b'{"jsonrpc":"2.0","id":1,"result":{},"error":null}',
])
def test_subprocess_client_reports_a_protocol_error(reply) -> None:
    with pytest.raises(WorkerProtocolError):
        reply_from_child(reply)


def test_valid_remote_error_remains_a_worker_error() -> None:
    with pytest.raises(WorkerError, match="not available") as error:
        reply_from_child(b'{"jsonrpc":"2.0","id":1,"error":{"code":-32000,"message":"not available"}}')
    assert type(error.value) is WorkerError
