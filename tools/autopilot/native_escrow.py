# /// script
# requires-python = ">=3.11"
# dependencies = ["eth-account==0.13.7", "xxhash==3.6.0"]
# ///
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Checked deployment and settlement adapter for the Native Market test escrow.

This module deliberately accepts only loopback Anvil (31337) or the existing
identity-checked private spec-498 chain wrapper.  It never discovers wallets,
uses mainnet, or writes a signing key to its deployment record.
"""

import hashlib
import json
from pathlib import Path
import sys
import time
from urllib.parse import urlparse
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

from eth_abi import decode, encode
from eth_account import Account
from eth_utils import keccak, to_checksum_address

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools/recursive-integration"))
from native_settlement import ALITH, Chain, abi_type, call_data, function, load_artifact, raw, write_new  # noqa: E402

BASE = ROOT / "contracts/tao-proof"
OUT = BASE / "out"
ANVIL_DEFAULT_KEY = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"
DEPOSITED_TOPIC = "0x" + keccak(text="Deposited(uint64,address,uint64,uint64)").hex()
TRANSFER_TOPIC = "0x" + keccak(text="Transfer(address,address,uint256)").hex()


def _require(ok, message):
    if not ok:
        raise ValueError(message)


def _artifact(name):
    return load_artifact(OUT / f"{name}.sol" / f"{name}.json")


def _rpc(url, method, *params):
    parsed = urlparse(url)
    _require(
        parsed.scheme in ("http", "https") and parsed.hostname in ("127.0.0.1", "localhost", "::1"),
        "RPC must be local",
    )
    request = Request(
        url,
        data=json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": list(params)}).encode(),
        headers={"content-type": "application/json"},
    )
    with _OPENER.open(request, timeout=20) as response:
        result = json.loads(response.read())
    if result.get("error"):
        raise ValueError(f"RPC {method}: {result['error']}")
    return result["result"]


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise ValueError("RPC redirect refused")


_OPENER = build_opener(ProxyHandler({}), _NoRedirect())


class _Anvil:
    def __init__(self, rpc):
        parsed = urlparse(rpc)
        _require(
            parsed.scheme in ("http", "https") and parsed.hostname in ("127.0.0.1", "localhost", "::1"),
            "Anvil RPC must be loopback",
        )
        self.rpc_url = rpc
        _require(int(_rpc(rpc, "eth_chainId"), 16) == 31337, "wrong Anvil chain")
        self.account = Account.from_key(ANVIL_DEFAULT_KEY)

    def call(self, address, artifact, name, args=()):
        result = _rpc(
            self.rpc_url,
            "eth_call",
            {"to": address, "data": "0x" + call_data(artifact, name, args).hex()},
            "latest",
        )
        return decode([abi_type(i) for i in function(artifact, name)["outputs"]], raw(result))

    def send(self, payload, journal, to=None):
        submitted = journal.with_suffix(".submitted.json")
        if submitted.exists():
            return _recover(self, payload, journal, to)
        _require(not journal.exists(), "receipt already exists")
        nonce = int(_rpc(self.rpc_url, "eth_getTransactionCount", self.account.address, "pending"), 16)
        gas_price = int(_rpc(self.rpc_url, "eth_gasPrice"), 16)
        request = {"from": self.account.address, "data": "0x" + payload.hex()}
        if to:
            request["to"] = to_checksum_address(to)
        gas = int(_rpc(self.rpc_url, "eth_estimateGas", request), 16)
        tx = {"chainId": 31337, "nonce": nonce, "gas": gas + 50_000, "gasPrice": gas_price, "data": payload}
        if to:
            tx["to"] = to_checksum_address(to)
        signed = self.account.sign_transaction(tx)
        tx_hash = "0x" + keccak(signed.raw_transaction).hex()
        write_new(
            journal.with_suffix(".submitted.json"),
            _intent(tx_hash, 31337, self.account.address, to, 0, payload),
        )
        _require(
            _rpc(self.rpc_url, "eth_sendRawTransaction", "0x" + signed.raw_transaction.hex()) == tx_hash,
            "wrong transaction hash",
        )
        for _ in range(40):
            receipt = _rpc(self.rpc_url, "eth_getTransactionReceipt", tx_hash)
            if receipt:
                write_new(journal, receipt)
                _require(int(receipt["status"], 16) == 1, "transaction reverted")
                return receipt
            time.sleep(0.25)
        raise TimeoutError(f"transaction pending; do not resend: {tx_hash}")


def _chain(rpc, chain):
    if chain is not None:
        return Chain(chain)
    _require(rpc is not None, "pass Anvil rpc or checked private chain directory")
    return _Anvil(rpc)


def _receipt_view(receipt):
    return {
        "txHash": receipt["transactionHash"],
        "block": int(receipt["blockNumber"], 16),
        "blockHash": receipt["blockHash"],
    }


def _send(chain, payload, journal, to=None):
    if journal.with_suffix(".submitted.json").exists():
        return _recover(chain, payload, journal, to)
    if isinstance(chain, _Anvil):
        return chain.send(payload, journal, to=to)
    return _private_send(chain, payload, journal, to)


def _intent(tx_hash, chain_id, sender, target, value, payload):
    return {
        "transaction": tx_hash,
        "chain_id": chain_id,
        "sender": sender.lower(),
        "target": target.lower() if target else None,
        "value": value,
        "input_sha256": hashlib.sha256(payload).hexdigest(),
    }


def _chain_rpc(chain, method, *args):
    return _rpc(chain.rpc_url, method, *args) if isinstance(chain, _Anvil) else chain.node.rpc(method, *args)


def _recover(chain, payload, journal, target):
    record = json.loads(journal.with_suffix(".submitted.json").read_text())
    expected_sender = chain.account.address if isinstance(chain, _Anvil) else ALITH.address
    expected_chain = 31337 if isinstance(chain, _Anvil) else 42
    _require(
        record == _intent(record["transaction"], expected_chain, expected_sender, target, 0, payload),
        "submitted journal intent mismatch",
    )
    tx = _chain_rpc(chain, "eth_getTransactionByHash", record["transaction"])
    receipt = _chain_rpc(chain, "eth_getTransactionReceipt", record["transaction"])
    if not receipt:
        raise TimeoutError(f"transaction still pending; do not resend: {record['transaction']}")
    _require(
        tx and tx["hash"] == record["transaction"] == receipt["transactionHash"],
        "transaction identity mismatch",
    )
    observed_target = tx.get("to")
    _require(
        tx
        and int(receipt["status"], 16) == 1
        and tx["from"].lower() == expected_sender.lower()
        and (observed_target.lower() if observed_target else None) == (target.lower() if target else None)
        and int(tx["value"], 16) == 0
        and hashlib.sha256(raw(tx["input"])).hexdigest() == record["input_sha256"],
        "recovered transaction mismatch",
    )
    block = _chain_rpc(chain, "eth_getBlockByNumber", receipt["blockNumber"], False)
    _require(
        block and block["hash"].lower() == receipt["blockHash"].lower(), "recovered transaction noncanonical"
    )
    if not journal.exists():
        write_new(journal, receipt)
    else:
        _require(
            json.loads(journal.read_text()) == receipt, "Recovered transaction differs from saved receipt"
        )
    return receipt


def _private_send(chain, payload, journal, to):
    """Chain-42 variant of native_settlement's write-before-send journal.

    It keeps the same checked-node, fixed Alith signer, gas cap and estimate,
    but stores the full intent tuple needed to prove a restart is safe.
    """
    _require(
        not journal.exists() and not journal.with_suffix(".submitted.json").exists(), "journal already exists"
    )
    node = chain.node
    nonce = int(node.rpc("eth_getTransactionCount", ALITH.address, "pending"), 16)
    gas_price = max(20_000_000_000, int(node.rpc("eth_gasPrice"), 16))
    request = {
        "from": ALITH.address,
        "data": "0x" + payload.hex(),
        "value": "0x0",
        "gasPrice": hex(gas_price),
        "gas": hex(15_000_000),
    }
    tx = {
        "chainId": 42,
        "nonce": nonce,
        "gasPrice": gas_price,
        "gas": 15_000_000,
        "data": payload,
        "value": 0,
    }
    if to:
        request["to"] = to_checksum_address(to)
        tx["to"] = to_checksum_address(to)
    _require(
        int(node.rpc("eth_estimateGas", request), 16) <= tx["gas"], "gas exceeds private transaction cap"
    )
    signed = ALITH.sign_transaction(tx)
    tx_hash = "0x" + keccak(signed.raw_transaction).hex()
    write_new(journal.with_suffix(".submitted.json"), _intent(tx_hash, 42, ALITH.address, to, 0, payload))
    _require(
        node.rpc("eth_sendRawTransaction", "0x" + signed.raw_transaction.hex()) == tx_hash,
        "wrong transaction hash",
    )
    for _ in range(180):
        receipt = node.rpc("eth_getTransactionReceipt", tx_hash)
        if receipt:
            _require(int(receipt["status"], 16) == 1, "transaction reverted")
            write_new(journal, receipt)
            return receipt
        time.sleep(1)
    raise TimeoutError(f"transaction still pending; do not resend: {tx_hash}")


def _journal(data, stem):
    return data / (stem + ".json")


def deploy(
    data: Path,
    *,
    rpc: str | None,
    chain: Path | None,
    instance: str,
    genesis_root: str,
    genesis_version: int,
    program_key: str,
    maker: str,
    owners: list[str],
    seed_usdc: int,
    seed_btc: int,
):
    """Deploy test-only two-token custody and consume the maker's first deposit."""
    data.mkdir(mode=0o700, parents=True, exist_ok=True)
    out = data / "native-escrow.json"
    _require(not out.exists(), "native escrow already deployed")
    _require(
        len(owners) > 0 and len(owners) <= 15 and len(set(a.lower() for a in owners)) == len(owners),
        "invalid owner roster",
    )
    _require(seed_usdc > 0 and seed_btc > 0, "maker seed must have both assets")
    c = _chain(rpc, chain)
    sender = c.account.address if isinstance(c, _Anvil) else ALITH.address
    _require(
        sender.lower() == maker.lower()
        and all(owner.lower() != maker.lower() and int(owner, 16) for owner in owners),
        "wrong deployer or invalid roster",
    )
    token = _artifact("NativeStrategyTestToken")
    escrow = _artifact("NativeStrategy")
    verifier = (
        load_artifact(OUT / "SP1VerifierGroth16.sol" / "SP1Verifier.json")
        if isinstance(c, _Anvil)
        else load_artifact(BASE / "out-native-326/v6.1.0-498/SP1VerifierGroth16.sol/SP1Verifier.json")
    )
    recipients = [to_checksum_address(maker)] + [to_checksum_address(owner) for owner in owners]
    usdc_amounts = [seed_usdc] + [seed_usdc for _ in owners]
    btc_amounts = [seed_btc] + [seed_btc for _ in owners]
    v_receipt = _send(c, raw(verifier["bytecode"]["object"]), data / "native-verifier.json")
    v_address = v_receipt["contractAddress"]
    for name, symbol, decimals, amounts, journal in (
        ("Ranvier Test USD Coin", "tUSDC", 6, usdc_amounts, "native-usdc.json"),
        ("Ranvier Test Bitcoin", "tBTC", 8, btc_amounts, "native-btc.json"),
    ):
        constructor = next(i for i in token["abi"] if i["type"] == "constructor")
        args = encode(
            [abi_type(i) for i in constructor["inputs"]], [name, symbol, decimals, recipients, amounts]
        )
        receipt = _send(c, raw(token["bytecode"]["object"]) + args, data / journal)
        if decimals == 6:
            usdc_address = receipt["contractAddress"]
        else:
            btc_address = receipt["contractAddress"]
    constructor = next(i for i in escrow["abi"] if i["type"] == "constructor")
    args = encode(
        [abi_type(i) for i in constructor["inputs"]],
        [
            v_address,
            raw(program_key),
            raw(instance),
            raw(genesis_root),
            genesis_version,
            to_checksum_address(maker),
            usdc_address,
            btc_address,
            3 * 24 * 60 * 60,
            recipients[1:],
        ],
    )
    receipt = _send(c, raw(escrow["bytecode"]["object"]) + args, data / "native-escrow-deploy.json")
    address = receipt["contractAddress"]
    for asset, amount, token_address, journal in (
        ("usdc", seed_usdc, usdc_address, "native-maker-usdc-approve.json"),
        ("btc", seed_btc, btc_address, "native-maker-btc-approve.json"),
    ):
        receipt = _send(c, call_data(token, "approve", [address, amount]), data / journal, to=token_address)
        _require(int(receipt["status"], 16) == 1, f"{asset} approval failed")
    _send(
        c, call_data(escrow, "deposit", [seed_usdc, seed_btc]), data / "native-maker-deposit.json", to=address
    )
    info = {
        "chainId": 31337 if isinstance(c, _Anvil) else 42,
        "escrow": address,
        "verifier": v_address,
        "usdcToken": usdc_address,
        "btcToken": btc_address,
        "instance": instance,
        "genesisRoot": genesis_root,
        "genesisVersion": genesis_version,
        "programKey": program_key,
        "maker": maker,
        "owners": owners,
        "seedUsdc": seed_usdc,
        "seedBtc": seed_btc,
        "inactivityDelay": 3 * 24 * 60 * 60,
    }
    write_new(out, info)
    return info


class Escrow:
    def __init__(self, data: Path, *, rpc: str | None = None, chain: Path | None = None):
        self.info = json.loads((data / "native-escrow.json").read_text())
        self.data = data
        self.chain = _chain(rpc, chain)
        self.contract = _artifact("NativeStrategy")
        self.token = _artifact("NativeStrategyTestToken")
        _require(
            self.info["chainId"] == (31337 if isinstance(self.chain, _Anvil) else 42), "wrong escrow chain"
        )
        self._check_deployment()

    def _check_deployment(self):
        address = self.info["escrow"]
        deployed_by = self.chain.account.address if isinstance(self.chain, _Anvil) else ALITH.address
        _require(
            self.chain.call(address, self.contract, "operator")[0].lower()
            == deployed_by.lower()
            == self.info["maker"].lower(),
            "wrong deployment signer",
        )
        verify = self.chain.call(address, self.contract, "verifier")[0]
        _require(verify.lower() == self.info["verifier"].lower(), "verifier identity mismatch")
        _require(
            self.chain.call(address, self.contract, "programKey")[0] == raw(self.info["programKey"]),
            "program key mismatch",
        )
        _require(
            self.chain.call(address, self.contract, "instance")[0] == raw(self.info["instance"]),
            "instance mismatch",
        )
        _require(
            self.chain.call(address, self.contract, "genesisRoot")[0] == raw(self.info["genesisRoot"])
            and self.chain.call(address, self.contract, "genesisVersion")[0] == self.info["genesisVersion"],
            "genesis mismatch",
        )
        _require(
            self.chain.call(address, self.contract, "maker")[0].lower() == self.info["maker"].lower(),
            "maker mismatch",
        )
        _require(
            self.chain.call(address, self.contract, "usdcToken")[0].lower() == self.info["usdcToken"].lower()
            and self.chain.call(address, self.contract, "btcToken")[0].lower()
            == self.info["btcToken"].lower(),
            "token identity mismatch",
        )
        expected_verifier = (
            load_artifact(OUT / "SP1VerifierGroth16.sol" / "SP1Verifier.json")
            if isinstance(self.chain, _Anvil)
            else load_artifact(BASE / "out-native-326/v6.1.0-498/SP1VerifierGroth16.sol/SP1Verifier.json")
        )
        code = raw(_chain_rpc(self.chain, "eth_getCode", verify, "latest"))
        _require(
            code == raw(expected_verifier["deployedBytecode"]["object"])
            and keccak(code) == self.chain.call(address, self.contract, "verifierCodehash")[0],
            "verifier runtime mismatch",
        )
        recipients = [to_checksum_address(self.info["maker"])] + [
            to_checksum_address(owner) for owner in self.info["owners"]
        ]
        for token_name, name, symbol, decimals, amounts in (
            ("usdcToken", "Ranvier Test USD Coin", "tUSDC", 6, [self.info["seedUsdc"]] * len(recipients)),
            ("btcToken", "Ranvier Test Bitcoin", "tBTC", 8, [self.info["seedBtc"]] * len(recipients)),
        ):
            token_address = self.info[token_name]
            _require(
                raw(_chain_rpc(self.chain, "eth_getCode", token_address, "latest")), "token has no runtime"
            )
            _require(
                self.chain.call(token_address, self.token, "name")[0] == name
                and self.chain.call(token_address, self.token, "symbol")[0] == symbol
                and self.chain.call(token_address, self.token, "decimals")[0] == decimals
                and self.chain.call(token_address, self.token, "totalSupply")[0] == sum(amounts),
                "token identity mismatch",
            )
            constructor = next(item for item in self.token["abi"] if item["type"] == "constructor")
            self._check_creation(
                self.data / ("native-usdc.json" if decimals == 6 else "native-btc.json"),
                raw(self.token["bytecode"]["object"])
                + encode(
                    [abi_type(item) for item in constructor["inputs"]],
                    [name, symbol, decimals, recipients, amounts],
                ),
                token_address,
            )
        self._check_creation(
            self.data / "native-verifier.json", raw(expected_verifier["bytecode"]["object"]), verify
        )
        constructor = next(item for item in self.contract["abi"] if item["type"] == "constructor")
        escrow_payload = raw(self.contract["bytecode"]["object"]) + encode(
            [abi_type(item) for item in constructor["inputs"]],
            [
                verify,
                raw(self.info["programKey"]),
                raw(self.info["instance"]),
                raw(self.info["genesisRoot"]),
                self.info["genesisVersion"],
                to_checksum_address(self.info["maker"]),
                self.info["usdcToken"],
                self.info["btcToken"],
                self.info["inactivityDelay"],
                recipients[1:],
            ],
        )
        self._check_creation(self.data / "native-escrow-deploy.json", escrow_payload, address)

    def _check_creation(self, path, payload, expected_address):
        receipt = json.loads(path.read_text())
        tx = _chain_rpc(self.chain, "eth_getTransactionByHash", receipt["transactionHash"])
        live = _chain_rpc(self.chain, "eth_getTransactionReceipt", receipt["transactionHash"])
        _require(
            tx
            and live == receipt
            and tx["from"].lower() == self.info["maker"].lower()
            and int(live["status"], 16) == 1
            and live["contractAddress"].lower() == expected_address.lower()
            and tx.get("to") is None
            and raw(tx["input"]) == payload,
            "deployment provenance mismatch",
        )
        block = _chain_rpc(self.chain, "eth_getBlockByNumber", live["blockNumber"], False)
        _require(block and block["hash"].lower() == live["blockHash"].lower(), "deployment noncanonical")

    def now(self):
        return (
            int(_rpc(self.chain.rpc_url, "eth_getBlockByNumber", "latest", False)["timestamp"], 16)
            if isinstance(self.chain, _Anvil)
            else int(self.chain.node.rpc("eth_getBlockByNumber", "latest", False)["timestamp"], 16)
        )

    def touch(self):
        # Anvil only: mine one empty block without changing timestamp manually.
        if isinstance(self.chain, _Anvil):
            _rpc(self.chain.rpc_url, "evm_mine")
        return self.now()

    def state(self, owner: str):
        balance = self.chain.call(self.info["escrow"], self.contract, "balances", [owner])
        claimable = self.chain.call(self.info["escrow"], self.contract, "claimable", [owner])
        claims = []
        count = self.chain.call(self.info["escrow"], self.contract, "withdrawalNonceCount", [owner])[0]
        for index in range(count):
            nonce = self.chain.call(self.info["escrow"], self.contract, "withdrawalNonceAt", [owner, index])[
                0
            ]
            claim_id = self.chain.call(
                self.info["escrow"], self.contract, "withdrawalClaimId", [owner, nonce]
            )[0]
            usdc, btc, paid = self.chain.call(
                self.info["escrow"], self.contract, "withdrawalClaims", [claim_id]
            )
            if not paid:
                claims.append({"nonce": nonce, "usdc": usdc, "btc": btc})
        return {
            "chainId": self.info["chainId"],
            "escrow": self.info["escrow"],
            "usdcToken": self.info["usdcToken"],
            "btcToken": self.info["btcToken"],
            "operator": self.info["maker"],
            "usdcSupply": self.info["seedUsdc"] * (1 + len(self.info["owners"])),
            "btcSupply": self.info["seedBtc"] * (1 + len(self.info["owners"])),
            **{
                k: self.info[k]
                for k in (
                    "genesisRoot",
                    "genesisVersion",
                    "verifier",
                    "maker",
                    "programKey",
                    "inactivityDelay",
                )
            },
            "frozen": self.chain.call(self.info["escrow"], self.contract, "frozen")[0],
            "settled": {"usdc": balance[0], "btc": balance[1]},
            "claimable": {"usdc": claimable[0], "btc": claimable[1], "claims": claims},
            "headRoot": "0x" + self.chain.call(self.info["escrow"], self.contract, "headRoot")[0].hex(),
            "headVersion": self.chain.call(self.info["escrow"], self.contract, "headVersion")[0],
            "depositCount": self.chain.call(self.info["escrow"], self.contract, "depositCount")[0],
            "consumedDepositCount": self.chain.call(
                self.info["escrow"], self.contract, "consumedDepositCount"
            )[0],
        }

    def deposits(self, after: int):
        _require(after >= 0, "negative deposit cursor")
        total = self.chain.call(self.info["escrow"], self.contract, "depositCount")[0]
        logs = self._deposit_logs(after + 1, total)
        result = []
        for index in range(after + 1, total + 1):
            owner, usdc, btc, refunded = self.chain.call(
                self.info["escrow"], self.contract, "deposits", [index]
            )
            if not refunded:
                log = logs.get(index)
                # A private-chain head can contain deposits that have not yet
                # finalised. Return only the contiguous finalised prefix.
                if log is None:
                    _require(not any(later > index for later in logs), "noncontiguous finalised deposit log")
                    break
                result.append(
                    {
                        "owner": owner,
                        "index": index,
                        "usdc": usdc,
                        "btc": btc,
                        "txHash": log["transactionHash"],
                        "block": int(log["blockNumber"], 16),
                        "blockHash": log["blockHash"],
                    }
                )
        return result

    def _deposit_logs(self, start, end):
        if start > end:
            return {}
        rpc = self.chain.rpc_url if isinstance(self.chain, _Anvil) else self.chain.node
        invoke = (
            (lambda method, *args: _rpc(rpc, method, *args))
            if isinstance(self.chain, _Anvil)
            else (lambda method, *args: rpc.rpc(method, *args))
        )
        head = int(invoke("eth_blockNumber"), 16)
        if not isinstance(self.chain, _Anvil):
            final = invoke("chain_getFinalizedHead")
            final_header = invoke("chain_getHeader", final)
            _require(final_header is not None, "no finalized header")
            head = int(final_header["number"], 16)
        first = int(json.loads((self.data / "native-escrow-deploy.json").read_text())["blockNumber"], 16)
        logs = []
        for low in range(first, head + 1, 1024):
            logs.extend(
                invoke(
                    "eth_getLogs",
                    {
                        "address": self.info["escrow"],
                        "fromBlock": hex(low),
                        "toBlock": hex(min(low + 1023, head)),
                        "topics": [DEPOSITED_TOPIC],
                    },
                )
            )
        found = {}
        selector = "0xd00b7833"
        for log in logs:
            _require(not log.get("removed", False), "removed deposit log")
            block = invoke("eth_getBlockByHash", log["blockHash"], False)
            _require(
                block is not None
                and block["hash"].lower() == log["blockHash"].lower()
                and int(block["number"], 16) <= head,
                "noncanonical deposit log",
            )
            tx = invoke("eth_getTransactionByHash", log["transactionHash"])
            receipt = invoke("eth_getTransactionReceipt", log["transactionHash"])
            _require(
                tx
                and receipt
                and int(receipt["status"], 16) == 1
                and tx["to"].lower() == self.info["escrow"].lower()
                and tx["input"][:10] == selector,
                "invalid deposit transaction",
            )
            if isinstance(self.chain, _Anvil):
                trace = invoke("debug_traceTransaction", log["transactionHash"], {"tracer": "callTracer"})
                _require(
                    trace
                    and trace.get("to", "").lower() == self.info["escrow"].lower()
                    and trace.get("input") == tx["input"],
                    "deposit trace mismatch",
                )
            deposit_id = int(log["topics"][1], 16)
            owner = "0x" + log["topics"][2][-40:]
            usdc, btc = decode(["uint64", "uint64"], raw(log["data"]))
            calldata = raw(tx["input"])[4:]
            sent_usdc, sent_btc = decode(["uint64", "uint64"], calldata)
            onchain = self.chain.call(self.info["escrow"], self.contract, "deposits", [deposit_id])
            _require(
                (owner.lower(), usdc, btc) == (onchain[0].lower(), onchain[1], onchain[2])
                and (usdc, btc) == (sent_usdc, sent_btc)
                and tx["from"].lower() == owner.lower(),
                "deposit log/value mismatch",
            )
            self._check_transfers(receipt["logs"], owner, usdc, btc)
            _require(deposit_id not in found, "duplicate deposit event")
            found[deposit_id] = log
        return {index: found[index] for index in range(start, end + 1) if index in found}

    def _check_transfers(self, logs, owner, usdc, btc):
        def matches(token, amount):
            if amount == 0:
                return True
            expected = "0x" + "00" * 12 + owner.removeprefix("0x").lower()
            recipient = "0x" + "00" * 12 + self.info["escrow"].removeprefix("0x").lower()
            return any(
                log["address"].lower() == token.lower()
                and log["topics"][0].lower() == TRANSFER_TOPIC
                and log["topics"][1].lower() == expected
                and log["topics"][2].lower() == recipient
                and int(log["data"], 16) == amount
                for log in logs
            )

        _require(
            matches(self.info["usdcToken"], usdc) and matches(self.info["btcToken"], btc),
            "exact deposit transfer missing",
        )

    def anchor(self, order_digest: str):
        name = "native-anchor-" + order_digest.removeprefix("0x")
        return _receipt_view(
            _send(
                self.chain,
                call_data(self.contract, "anchor", [order_digest]),
                _journal(self.data, name),
                to=self.info["escrow"],
            )
        )

    def check_proof(self, values: bytes, proof: bytes):
        """Ask the deployed verifier, as `submit` will. Raises if it refuses."""
        args = [raw(self.info["programKey"]), values, proof]
        self.chain.call(self.info["verifier"], _artifact("ISP1Verifier"), "verifyProof", args)

    def submit(self, values: bytes, proof: bytes):
        name = "native-submit-" + hashlib.sha256(values).hexdigest()
        return _receipt_view(
            _send(
                self.chain,
                call_data(self.contract, "submit", [values, proof]),
                _journal(self.data, name),
                to=self.info["escrow"],
            )
        )


def escrow(data: Path, *, rpc: str | None = None, chain: Path | None = None):
    return Escrow(data, rpc=rpc, chain=chain)
