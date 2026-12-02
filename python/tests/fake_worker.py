"""Test double that speaks the worker wire protocol.

It is used to exercise :class:`ranvier.worker.SubprocessWorker` without a compiled
binary. Behaviour is selected with ``RANVIER_FAKE_MODE``:

``normal``          full execution
``corrupt_gas``     receipt gas values are inflated by one
``wrong_manifest``  receipt claims a different manifest digest
``crash``           exit immediately
``hang``            never answer
"""

from __future__ import annotations

import json
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from ranvier.models import InputManifest, ResultReceipt, TransactionResult  # noqa: E402
from ranvier.state import ReferenceExecutor  # noqa: E402


def main() -> int:
    mode = os.environ.get("RANVIER_FAKE_MODE", "normal")
    if mode == "crash":
        return 3
    executor = ReferenceExecutor()
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        request = json.loads(line)
        identifier = request.get("id")
        method = request.get("method")
        if method == "shutdown":
            return 0
        if mode == "hang":
            time.sleep(3600)
            continue
        if method == "ping":
            response = {"jsonrpc": "2.0", "id": identifier, "result": {"status": "ok", "worker": "fake"}}
        elif method == "execute":
            params = request["params"]
            manifest = InputManifest.from_dict(params["manifest"])
            outcome = executor.execute(manifest, params["state"], params.get("mode", "sequential_only"))
            receipt = outcome.receipt
            if mode == "corrupt_gas":
                inflated = tuple(
                    TransactionResult(
                        index=item.index,
                        status=item.status,
                        abort_code=item.abort_code,
                        gas_used=item.gas_used + 1,
                        sequence_number=item.sequence_number,
                        writes=item.writes,
                        events=item.events,
                    )
                    for item in receipt.transactions
                )
                receipt = ResultReceipt(
                    manifest_digest=receipt.manifest_digest,
                    parent_state_root=receipt.parent_state_root,
                    final_state_root=receipt.final_state_root,
                    mode=receipt.mode,
                    worker_name="fake-corrupt",
                    worker_version="0.0.1",
                    transactions=inflated,
                    total_gas_used=sum(item.gas_used for item in inflated),
                )
            if mode == "wrong_manifest":
                receipt = ResultReceipt(
                    manifest_digest="0" * 64,
                    parent_state_root=receipt.parent_state_root,
                    final_state_root=receipt.final_state_root,
                    mode=receipt.mode,
                    worker_name=receipt.worker_name,
                    worker_version=receipt.worker_version,
                    transactions=receipt.transactions,
                    total_gas_used=receipt.total_gas_used,
                )
            response = {
                "jsonrpc": "2.0",
                "id": identifier,
                "result": {
                    "receipt": receipt.to_dict(),
                    "input_digest": manifest.digest,
                    "output_digest": receipt.digest,
                },
            }
        else:
            response = {
                "jsonrpc": "2.0",
                "id": identifier,
                "error": {"code": -32601, "message": f"unknown method {method}"},
            }
        sys.stdout.write(json.dumps(response, sort_keys=True) + "\n")
        sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
