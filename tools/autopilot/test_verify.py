# SPDX-License-Identifier: AGPL-3.0-or-later
"""Read-only checks for historical local execution-settlement evidence."""

import hashlib
import json
from pathlib import Path
from types import SimpleNamespace
import tempfile
import unittest
from unittest.mock import patch

import policy
import recover_execution
import verify

MARKET = "0x" + "33" * 20
OWNER = "0x" + "44" * 20
OPERATOR = "0x" + "55" * 20
VERIFIER = "0x" + "66" * 20
AGENT = "0x" + "77" * 32
VAULT = "0x" + "88" * 32
KEY = "0x" + "99" * 32
TX_HASH = "0x" + "aa" * 32
POST_ROOT = "0x" + "bb" * 32
SETTLEMENT_TX = "0x" + "cc" * 32
BLOCK_HASH = "0x" + "dd" * 32
EVENT_TOPIC = "0x538f8c2ede0678d35af8901ecfae708d66ce6bbafdf29afb40ed16f6fc155ab3"


def execution_event():
    return {
        "ok": True,
        "type": "swap",
        "txHash": TX_HASH,
        "postRoot": POST_ROOT,
        "amount": 100_000_000,
        "output": 124_937,
        "before": {"owner": OWNER, "agent": AGENT},
        "after": {"usdc": 19_900_000_000, "btc": 6_124_937, "actionNonce": 1, "epoch": 1, "used": 100},
    }


class ExecutionSettlementEvidenceTest(unittest.TestCase):
    def setUp(self):
        self.event = execution_event()
        self.digest = "0x" + hashlib.sha256(b"values").hexdigest()
        self.data = (
            "0x"
            + self.event["amount"].to_bytes(32, "big").hex()
            + self.event["output"].to_bytes(32, "big").hex()
        )
        self.log = {
            "address": MARKET,
            "topics": [EVENT_TOPIC, self.digest, TX_HASH, POST_ROOT],
            "data": self.data,
            "logIndex": "0x2",
            "blockHash": BLOCK_HASH,
            "blockNumber": "0x7",
            "transactionHash": SETTLEMENT_TX,
        }
        self.mined = {
            "transactionHash": SETTLEMENT_TX,
            "status": "0x1",
            "from": OPERATOR,
            "to": MARKET,
            "blockNumber": "0x7",
            "blockHash": BLOCK_HASH,
            "logs": [self.log],
        }

    def test_new_record_captures_exact_event_and_block(self):
        result = policy.execution_settlement_receipt(self.mined, MARKET, self.digest, self.event)
        self.assertEqual(
            result,
            {
                "block": 7,
                "blockHash": BLOCK_HASH,
                "executionEvent": {"logIndex": 2, "receiptDigest": self.digest},
            },
        )

    def test_new_record_rejects_unrelated_or_ambiguous_event(self):
        bad = dict(self.mined, logs=[dict(self.log, data="0x")])
        with self.assertRaisesRegex(ValueError, "ExecutionSettled"):
            policy.execution_settlement_receipt(bad, MARKET, self.digest, self.event)
        duplicate = dict(self.mined, logs=[self.log, self.log])
        with self.assertRaisesRegex(ValueError, "ambiguous"):
            policy.execution_settlement_receipt(duplicate, MARKET, self.digest, self.event)

    def test_interrupted_delivery_never_rebroadcasts_when_chain_is_ambiguous(self):
        with tempfile.TemporaryDirectory() as folder:
            data = Path(folder)
            rpc = "http://127.0.0.1:39800"
            args = SimpleNamespace(data=data, rpc=rpc, execution=True, prepare_only=False)
            tag = "b" * 64
            path = data / "execution-jobs" / f"{tag}.json"
            policy.atomic_json(
                data / "anvil-execution.json", {"market": MARKET, "instance": AGENT, "rpc": rpc}
            )
            self.event["before"]["instance"] = AGENT
            job = dict(
                status="recording",
                kind="execution",
                event=self.event,
                txHash=TX_HASH,
                id=tag,
                postRoot=POST_ROOT,
                evidenceDigest=self.digest,
                publicValues="0x" + b"values".hex(),
            )
            policy.atomic_json(path, job)
            original = path.read_bytes()
            for logs in ([], [self.log, self.log], [dict(self.log, removed=True)]):
                with (
                    self.subTest(logs=len(logs)),
                    patch.object(recover_execution, "run", return_value=json.dumps(logs)) as read,
                    patch.object(
                        recover_execution, "anvil_client", return_value=(OPERATOR, None, None, None)
                    ),
                    patch.object(policy, "process_job") as submit,
                    self.assertRaisesRegex(ValueError, "unique canonical"),
                ):
                    policy.process(path, args)
                submit.assert_not_called()
                self.assertEqual(read.call_count, 1)
                self.assertEqual(read.call_args.args[4], "eth_getLogs")
                self.assertEqual(path.read_bytes(), original)

    def test_event_cannot_refer_to_another_mined_block(self):
        for bad in (
            dict(self.log, blockHash=POST_ROOT),
            dict(self.log, blockNumber="0x8"),
            dict(self.log, removed=True),
        ):
            with self.assertRaisesRegex(ValueError, "ExecutionSettled"):
                policy.execution_settlement_receipt(
                    dict(self.mined, logs=[bad]), MARKET, self.digest, self.event
                )

    def test_historical_record_without_new_metadata_still_verifies(self):
        values = bytes(142) + bytes.fromhex(VAULT[2:])
        self.digest = "0x" + hashlib.sha256(values).hexdigest()
        self.log["topics"][1] = self.digest
        seal = b"proof"
        record = {
            "status": "settled-local",
            "chainId": 31337,
            "market": MARKET,
            "txHash": SETTLEMENT_TX,
            "balances": self.event["after"],
        }
        receipt = {"event": self.event, "settlement": record}
        calls = {
            "settledTransactions(bytes32)(bool)": "true",
            "lastPostRoot()(bytes32)": POST_ROOT,
            "verifier()(address)": VERIFIER,
            "operator()(address)": OPERATOR,
            "vaultId()(bytes32)": VAULT,
            "owner()(address)": OWNER,
            "agent()(bytes32)": AGENT,
            "programKey()(bytes32)": KEY,
            "settled(bytes32)(bool)": "true",
            "usdc()(uint64)": str(self.event["after"]["usdc"]),
            "btc()(uint64)": str(self.event["after"]["btc"]),
            "spent()(uint64)": "100000000",
            "actionNonce()(uint64)": "1",
            "epoch()(uint64)": "1",
        }

        def fake_run(*args):
            if args[0:2] == ("cast", "calldata"):
                return "0xsettle"
            if args[0:3] == ("cast", "rpc", "--rpc-url"):
                method = args[4]
                if method == "eth_getTransactionReceipt":
                    return json.dumps(self.mined)
                if method == "eth_getTransactionByHash":
                    return json.dumps(
                        {
                            "hash": SETTLEMENT_TX,
                            "input": "0xsettle",
                            "blockNumber": "0x7",
                            "chainId": "0x7a69",
                            "value": "0x0",
                            "blockHash": BLOCK_HASH,
                            "to": MARKET,
                            "from": OPERATOR,
                        }
                    )
            if args[0:2] == ("cast", "call"):
                return calls[args[7]] + "\n"
            raise AssertionError(args)

        with (
            patch.object(verify, "statement", return_value=(values, seal, TX_HASH)),
            patch.object(verify, "anvil_client"),
            patch.object(verify, "run", side_effect=fake_run),
        ):
            self.assertEqual(
                verify.verify_settlement(receipt, "execution", KEY, "http://127.0.0.1:1", MARKET), BLOCK_HASH
            )

    def test_new_record_rejects_a_different_saved_block(self):
        with (
            patch.object(verify, "statement", return_value=(b"values", b"proof", TX_HASH)),
            patch.object(verify, "anvil_client"),
            patch.object(
                verify,
                "run",
                side_effect=lambda *args: json.dumps(self.mined) if args[0:2] == ("cast", "rpc") else "",
            ),
            self.assertRaisesRegex(ValueError, "another block"),
        ):
            verify.verify_settlement(
                {
                    "event": self.event,
                    "settlement": {
                        "status": "settled-local",
                        "chainId": 31337,
                        "market": MARKET,
                        "txHash": SETTLEMENT_TX,
                        "block": 8,
                    },
                },
                "execution",
                KEY,
                "http://127.0.0.1:1",
                MARKET,
            )


if __name__ == "__main__":
    unittest.main()
