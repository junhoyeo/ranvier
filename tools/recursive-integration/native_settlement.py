# /// script
# requires-python = ">=3.11"
# dependencies = ["eth-account==0.13.7", "xxhash==3.6.0"]
# ///
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Submit actual aggregate proofs to an identity-checked private native chain.

Only the public Frontier Alith development key is used. RPC is obtained from
native_chain's checked local supervisor; no wallet or remote endpoint input.
"""
import argparse
import hashlib
import json
from pathlib import Path
import sys
import time

from eth_abi import encode, decode
from eth_account import Account
from eth_utils import keccak, to_checksum_address
from public_values import decode_transition, decode_aggregate

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "qualification/subtensor-grandpa-finality"))
import native_chain

ALITH = Account.from_key("0x5fb92d6e98884f76de468fa3f6278f8807c48bebc13595d45af5bdc4da702133")
ZERO = "0x" + "00" * 32


def require(ok, message):
    if not ok:
        raise ValueError(message)


def raw(value):
    return bytes.fromhex(value.removeprefix("0x"))


def write_new(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("x") as stream:
        json.dump(value, stream, indent=2)
        stream.write("\n")


def abi_type(item):
    value = item["type"]
    if value.startswith("tuple"):
        return "(" + ",".join(abi_type(c) for c in item["components"]) + ")" + value[5:]
    return value


def abi_value(item, value):
    kind = item["type"]
    if kind.endswith("[]"):
        child = {**item, "type": kind[:-2]}
        return [abi_value(child, entry) for entry in value]
    if kind.startswith("tuple"):
        require(kind == "tuple", "unsupported fixed tuple array")
        return tuple(abi_value(c, value[c["name"]]) for c in item["components"])
    if kind.startswith("bytes") and isinstance(value, str):
        return raw(value)
    if kind == "address":
        return to_checksum_address(value)
    return value


def load_artifact(path):
    result = json.loads(path.read_text())
    require(bool(result["bytecode"]["object"]), f"empty deployment artifact: {path}")
    return result


def function(artifact, name):
    candidates = [f for f in artifact["abi"] if f.get("type") == "function" and f["name"] == name]
    require(len(candidates) == 1, f"ambiguous function: {name}")
    return candidates[0]


def call_data(artifact, name, args):
    fn = function(artifact, name)
    require(len(fn["inputs"]) == len(args), "argument count")
    types = [abi_type(i) for i in fn["inputs"]]
    signature = name + "(" + ",".join(types) + ")"
    values = [abi_value(i, v) for i, v in zip(fn["inputs"], args)]
    return keccak(text=signature)[:4] + encode(types, values)


class Chain:
    def __init__(self, directory):
        self.directory = directory
        self.node = native_chain.checked_node(directory)
        require(self.node.rpc("eth_chainId") == "0x2a", "wrong chain")
        require(self.node.rpc("state_getRuntimeVersion")["specVersion"] == 498, "wrong runtime")
        require(self.node.rpc("system_health")["peers"] == 0, "unexpected peer")
        require(self.node.rpc("chain_getBlockHash", 0) ==
                "0x3b583a9dd0bc8348551c8595b88b0b9da166f2c6a78383cd2a268abd61133650", "wrong genesis")
        result = self.node.rpc("eth_call", {
            "to": "0x0000000000000000000000000000000000000812",
            "data": "0x" + keccak(text="getEvmChainId()")[:4].hex()}, "latest")
        require(int(result, 16) == 42, "missing real native chain precompile")

    def call(self, address, artifact, name, args=()):
        value = self.node.rpc("eth_call", {"to": address, "data": "0x" + call_data(artifact, name, args).hex()}, "latest")
        return decode([abi_type(i) for i in function(artifact, name)["outputs"]], raw(value))

    def send(self, payload, receipt_path, to=None, value=0):
        require(not receipt_path.exists(), "receipt already exists")
        require(not receipt_path.with_suffix(".submitted.json").exists(), "transaction already submitted; inspect its receipt instead of resending")
        native_chain.checked_node(self.directory)
        transaction = {"chainId": 42,
            "nonce": int(self.node.rpc("eth_getTransactionCount", ALITH.address, "pending"), 16),
            "gasPrice": max(20_000_000_000, int(self.node.rpc("eth_gasPrice"), 16)),
            "gas": 15_000_000, "data": payload, "value": value}
        if to:
            transaction["to"] = to_checksum_address(to)
        # Estimate first so an invalid proof/calldata fails without paying for
        # a transaction. A receipt is still independently required afterwards.
        request = {"from": ALITH.address, "data": "0x" + payload.hex(), "value": hex(value),
                   "gasPrice": hex(transaction["gasPrice"]), "gas": hex(transaction["gas"])}
        if to:
            request["to"] = to_checksum_address(to)
        estimated = int(self.node.rpc("eth_estimateGas", request), 16)
        require(estimated <= transaction["gas"], "gas exceeds local transaction cap")
        signed = ALITH.sign_transaction(transaction)
        tx_hash = "0x" + keccak(signed.raw_transaction).hex()
        # Persist intent before sending, including when the RPC response is
        # lost after acceptance. A restart inspects this hash, never resends.
        write_new(receipt_path.with_suffix(".submitted.json"), {"transaction": tx_hash,
            "chain": str(self.directory), "input_sha256": hashlib.sha256(payload).hexdigest(),
            "value_wei": value, "estimated_gas": estimated,
            "signed_raw": "0x" + signed.raw_transaction.hex()})
        returned = self.node.rpc("eth_sendRawTransaction", "0x" + signed.raw_transaction.hex())
        require(returned == tx_hash, "RPC returned a different transaction hash")
        end = time.monotonic() + 180
        while time.monotonic() < end:
            receipt = self.node.rpc("eth_getTransactionReceipt", tx_hash)
            if receipt:
                write_new(receipt_path, receipt)
                require(int(receipt["status"], 16) == 1, f"transaction reverted: {receipt}")
                return receipt
            time.sleep(1)
        raise TimeoutError(f"transaction still pending, do not resubmit: {tx_hash}")

    def balance(self, account):
        data = keccak(text="getFreeBalance(bytes32)")[:4] + encode(["bytes32"], [raw(account)])
        return int(self.node.rpc("eth_call", {"to": "0x000000000000000000000000000000000000080e",
            "data": "0x" + data.hex()}, "latest"), 16)

    def mapping(self, address):
        data = keccak(text="addressMapping(address)")[:4] + encode(["address"], [address])
        return self.node.rpc("eth_call", {"to": "0x000000000000000000000000000000000000080c",
            "data": "0x" + data.hex()}, "latest")


def metadata(path):
    return dict(line.split("=", 1) for line in path.read_text().splitlines() if "=" in line)


def artifact(name):
    return ROOT / "contracts/v3-settlement/out" / (name + ".sol") / (name + ".json")


def deploy(args):
    chain = Chain(args.chain)
    require(not args.out.exists(), "deployment directory exists")
    args.out.mkdir(parents=True)
    profile = json.loads((args.profile / "manifest.json").read_text())
    keys = metadata(args.setup / "metadata.txt")
    verifier_path = ROOT / "contracts/tao-proof/out-native-326/v6.1.0-498/SP1VerifierGroth16.sol/SP1Verifier.json"
    verifier = load_artifact(verifier_path)
    if args.verifier_receipt:
        receipt = json.loads(args.verifier_receipt.read_text())
        observed = chain.node.rpc("eth_getTransactionReceipt", receipt["transactionHash"])
        require(observed == receipt and int(receipt["status"], 16) == 1, "verifier receipt not from this chain")
        verifier_address = receipt["contractAddress"]
        code = raw(chain.node.rpc("eth_getCode", verifier_address, "latest"))
        require(code == raw(verifier["deployedBytecode"]["object"]), "verifier runtime differs from native artifact")
        write_new(args.out / "verifier-receipt.json", receipt)
    else:
        receipt = chain.send(raw(verifier["bytecode"]["object"]), args.out / "verifier-receipt.json")
        verifier_address = receipt["contractAddress"]
    verifier_code = raw(chain.node.rpc("eth_getCode", verifier_address, "latest"))
    require(verifier_code, "verifier has no runtime")
    vault_path = artifact("AggregateNativeJmtVaultV3")
    vault = load_artifact(vault_path)
    composer_path = artifact("AggregateComposerV3")
    composer = load_artifact(composer_path)
    composer_receipt = chain.send(raw(composer["bytecode"]["object"]), args.out / "composer-receipt.json")
    composer_address = composer_receipt["contractAddress"]
    composer_code = raw(chain.node.rpc("eth_getCode", composer_address, "latest"))
    require(composer_code == raw(composer["deployedBytecode"]["object"]), "composer runtime mismatch")
    policy = (args.profile / "exit-policy.bcs").read_bytes()
    spec = profile["profile"]["spec"]
    da, cost = spec["data_availability"], spec["proving_work"]
    def pinned(fields, name):
        entry = fields[name]
        require(set(entry) == {"Value"}, f"unresolved profile parameter: {name}")
        return entry["Value"]
    require(pinned(da, "forced_window_blocks") == 7200, "unsupported queue deadline")
    require(pinned(da, "max_forced_tx_bytes") == pinned(cost, "max_forced_tx_bytes") == 4096,
            "forced byte cap mismatch")
    queue = {"maxTxWork": pinned(da, "forced_work_per_tx"),
             "workOverhead": pinned(da, "forced_fixed_work_overhead"),
             "byteOverhead": pinned(da, "forced_fixed_bytes_overhead"),
             "workPerByte": pinned(da, "forced_work_per_byte"),
             "batchWork": 2 * pinned(da, "max_forced_outstanding_work"),
             "batchBytes": 2 * pinned(da, "max_forced_outstanding_bytes"),
             "blockEntryCap": pinned(da, "max_forced_entries_per_block"),
             "blockWorkCap": pinned(da, "max_forced_work_per_block"),
             "blockByteCap": pinned(da, "max_forced_bytes_per_block"),
             "workPrice": pinned(da, "forced_fee_per_work"),
             "maxTxBytes": pinned(da, "max_forced_tx_bytes")}
    words = [int(x, 0) for x in keys["child_machine_vk_hash_u32"].replace("[", "").replace("]", "").split(",")]
    require(len(words) == 8 and any(words) and all(0 <= x < 0x7f000001 for x in words), "child VK")
    values = [queue, pinned(cost, "forced_count"), 10000, 1000,
              pinned(da, "max_batch_data_bytes"), profile["genesis_root"],
              profile["genesis_version"], profile["full_spec_sha3"], policy,
              verifier_address, keccak(verifier_code), keys["aggregator_machine_vk_bytes32"], words,
              composer_address, keccak(composer_code), 1, 500]
    constructor = next(i for i in vault["abi"] if i["type"] == "constructor")
    arguments = encode([abi_type(i) for i in constructor["inputs"]],
                       [abi_value(i, v) for i, v in zip(constructor["inputs"], values)])
    require(len(raw(vault["deployedBytecode"]["object"])) <= 24576, "vault exceeds EIP-170 runtime limit")
    require(len(raw(vault["bytecode"]["object"])) + len(arguments) <= 49152, "vault exceeds EIP-3860 initcode limit")
    receipt = chain.send(raw(vault["bytecode"]["object"]) + arguments,
                         args.out / "vault-receipt.json", value=500 * 10**9)
    address = receipt["contractAddress"]
    info = {"vault": address, "verifier": verifier_address, "composer": composer_address,
        "composer_codehash": "0x" + keccak(composer_code).hex(),
        "verifier_codehash": "0x" + keccak(verifier_code).hex(),
        "instance": "0x" + chain.call(address, vault, "instance")[0].hex(),
        "queue": chain.call(address, vault, "QUEUE")[0],
        "inbox": chain.call(address, vault, "INBOX")[0],
        "native_vault_account": chain.mapping(address), "native_signer_account": chain.mapping(ALITH.address),
        "genesis_root": profile["genesis_root"], "genesis_version": profile["genesis_version"],
        "profile_dir": str(args.profile.resolve()), "setup_dir": str(args.setup.resolve()),
        "vault_artifact_sha256": hashlib.sha256(vault_path.read_bytes()).hexdigest(),
        "verifier_artifact_sha256": hashlib.sha256(verifier_path.read_bytes()).hexdigest()}
    require(chain.call(address, vault, "executionSpecHash")[0] == raw(profile["spec_commitment"]), "spec commitment mismatch")
    require(not chain.call(address, vault, "initialized")[0], "unexpected initialized vault")
    require(chain.balance(info["native_vault_account"]) == 500, "initial ED reserve mismatch")
    write_new(args.out / "deployment.json", info)
    print(json.dumps(info, indent=2))


def context(args):
    chain = Chain(args.chain)
    info = json.loads(args.deployment.read_text())
    vault = load_artifact(artifact("AggregateNativeJmtVaultV3"))
    address = info["vault"]
    boundary = chain.call(address, vault, "acceptedBoundary")
    names = ["deposits_count", "deposits_digest", "deposits_cumulative", "supply", "issued_withdrawals",
             "issued_deposit_refunds", "fee_account_transferred", "escrow_deposited", "escrow_refunded"]
    boundary = {k: list(v) if isinstance(v, bytes) else v for k, v in zip(names, boundary)}
    queue = load_artifact(artifact("ForcedQueueV3"))
    cursor = chain.call(info["queue"], queue, "cursor")[0]
    accumulator = chain.call(info["queue"], queue, "checkpoints", [cursor])[0]
    anchor = int(chain.node.rpc("eth_blockNumber"), 16) - 1
    result = {"chain_id": list((42).to_bytes(32, "big")), "vault": list(raw(address)),
        "queue": list(raw(info["queue"])), "instance": list(raw(info["instance"])),
        "predecessor": list(chain.call(address, vault, "acceptedHead")[0]),
        "height": chain.call(address, vault, "acceptedHeight")[0] + 1,
        "epoch": chain.call(address, vault, "acceptedEpoch")[0], "anchor_block": list(anchor.to_bytes(32, "big")),
        "forced_from": list(cursor.to_bytes(32, "big")), "forced_start_accumulator": list(accumulator),
        "pre_root": list(chain.call(address, vault, "acceptedRoot")[0]),
        "pre_version": chain.call(address, vault, "acceptedVersion")[0], "old_boundary": boundary}
    write_new(args.out, result)


def submit(args):
    chain = Chain(args.chain)
    info = json.loads(args.deployment.read_text())
    vault = load_artifact(artifact("AggregateNativeJmtVaultV3"))
    children = [decode_transition((p / "public-values.bin").read_bytes()) for p in args.children]
    envelopes = [(p / "envelope.bcs").read_bytes() for p in args.children]
    aggregate = decode_aggregate((args.aggregate / "public-values.bin").read_bytes())
    require(aggregate["childCount"] == len(children), "child count mismatch")
    require(aggregate["successor"] == "0x" + hashlib.sha256((args.children[-1] / "public-values.bin").read_bytes()).hexdigest(), "successor mismatch")
    proof = (args.aggregate / "solidity-proof.bin").read_bytes()
    receipt = chain.send(call_data(vault, "submitAggregateV3", [children, envelopes, proof]), args.out, to=info["vault"])
    require(chain.call(info["vault"], vault, "acceptedHeight")[0] == children[-1]["height"], "accepted height mismatch")
    require(chain.call(info["vault"], vault, "acceptedHead")[0] == raw(aggregate["successor"]), "accepted head mismatch")
    require(chain.call(info["vault"], vault, "acceptedRoot")[0] == raw(children[-1]["postRoot"]), "accepted root mismatch")
    for child in children:
        require(chain.call(info["vault"], vault, "outboxRoot", [child["height"]])[0] == raw(child["outboxRoot"]), "outbox root mismatch")
    write_new(args.out.with_suffix(".accepted.json"), {"head": aggregate["successor"], "height": children[-1]["height"], "receipt": receipt["transactionHash"]})


def deposit(args):
    chain = Chain(args.chain)
    info = json.loads(args.deployment.read_text())
    inbox = load_artifact(artifact("NativePublicationInboxV3"))
    before = chain.balance(info["native_vault_account"])
    index = chain.call(info["inbox"], inbox, "count")[0]
    chain.send(call_data(inbox, "append", [args.receiver]), args.out, to=info["inbox"], value=args.amount * 10**9)
    require(chain.balance(info["native_vault_account"]) == before + args.amount, "deposit native delta")
    require(chain.call(info["inbox"], inbox, "count")[0] == index + 1, "deposit count")
    write_new(args.out.with_suffix(".record.json"), {"receiver": list(raw(args.receiver)), "refund": list(raw(info["native_signer_account"])), "index": index, "amount": args.amount})


def claim(args):
    chain = Chain(args.chain)
    info = json.loads(args.deployment.read_text())
    vault = load_artifact(artifact("AggregateNativeJmtVaultV3"))
    leaves = json.loads(args.outbox.read_text())
    require(len(leaves) == 1 and leaves[0]["index"] == 0, "qualification claim expects one-leaf outbox")
    leaf = leaves[0]
    beneficiary = "0x" + leaf["beneficiary"].removeprefix("0x")
    before = chain.balance(beneficiary)
    source = chain.balance(info["native_vault_account"])
    chain.send(call_data(vault, "claimOutbox", [leaf, []]), args.out, to=info["vault"])
    require(chain.balance(beneficiary) == before + leaf["amount"], "native beneficiary delta")
    require(chain.balance(info["native_vault_account"]) == source - leaf["amount"], "native reserve delta")
    write_new(args.out.with_suffix(".payout.json"), {"beneficiary": beneficiary, "amount": leaf["amount"], "before": before, "after": chain.balance(beneficiary), "vault_after": chain.balance(info["native_vault_account"])})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    for name, action in [("deploy", deploy), ("context", context), ("submit", submit), ("deposit", deposit), ("claim", claim)]:
        p = sub.add_parser(name)
        p.set_defaults(action=action)
        p.add_argument("chain", type=Path)
        if name == "deploy":
            p.add_argument("profile", type=Path)
            p.add_argument("setup", type=Path)
            p.add_argument("--verifier-receipt", type=Path)
        else:
            p.add_argument("deployment", type=Path)
        if name == "submit":
            p.add_argument("aggregate", type=Path)
            p.add_argument("children", type=Path, nargs="+")
        if name == "deposit":
            p.add_argument("receiver")
            p.add_argument("amount", type=int)
        if name == "claim":
            p.add_argument("outbox", type=Path)
        p.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    args.action(args)


if __name__ == "__main__":
    main()
