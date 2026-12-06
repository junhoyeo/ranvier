# /// script
# requires-python = ">=3.11"
# dependencies = ["eth-account==0.13.7", "xxhash==3.6.0"]
# ///
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Phased private 498 settlement driver. No public endpoint or real wallet.

The chain must already be running in the isolated #186-style container. RPC
reads and maturity are not finality. This tool records raw evidence; the
caller must independently verify GRANDPA, trie proofs and any SP1 proof.
"""
import argparse
import hashlib
import json
import subprocess
import sys
import time
from pathlib import Path

import rlp
import xxhash
from eth_abi import decode, encode
from eth_utils import keccak, to_checksum_address
from eth_utils.abi import collapse_if_tuple
import run

sys.path.insert(0, str(run.ROOT.parents[1] / "proofs/chain184-settlement-draft"))
import unified_context

INSTANCE = bytes.fromhex("888aae7782d1d362495064d9e347b67ec10d21cffe8b5defa896286ab85b9bdb")
GENESIS = bytes.fromhex(unified_context.GENESIS)
FEE_POLICY = bytes.fromhex("ce8f2b6be45ebbbaebe4a78881c5f0650e4280df806102db640fe2843a797495")
PROOF_SYSTEM = hashlib.sha256(b"ranvier/proof-system/sp1-groth16/v6.1.0\0").digest()
VERIFIER_HASH = bytes.fromhex("aaf10f2e6718e4ed6bfb84b14a5f6f4fab73179c111d9c5fa06d48b271ab15cc")
L1_GENESIS = "0x3b583a9dd0bc8348551c8595b88b0b9da166f2c6a78383cd2a268abd61133650"
IMAGE_ID = "sha256:fbe5ff50a1e9ced01aaa39f53d9e4661612c333469caad6fe12717df15d29422"
# Fixed private TEST-profile deployment constants. The exact key is derived
# from the separately preserved bb93b22 ELF; no caller-selected vkey is used.
ELF_SHA256 = "43989f4c072149ee9bc26b06c301f1a838f39a3ac7555161b63f05e6163eb43c"
VKEY = bytes.fromhex("0049217850c384bce9fde89786b6f1aec356118f5c641f3a05b7191cb89f4f17")
EPOCH, MATURITY, WINDOW, LIMIT, ED_RAO = 7, 2, 10_000, 2, 500
WEI_PER_RAO = 10**9
OWNER = bytes.fromhex("76aaf2a5d183ad4395350f5e5c36908947caacea260d384e9348b9656419e554")
SPONSOR = bytes.fromhex("9c385f8b49554d39896d49f162459554c20cc1bf64a609d7333d77bbaf54d3c6")


def twox128(text):
    return b"".join(xxhash.xxh64(text.encode(), seed=i).intdigest().to_bytes(8, "little") for i in range(2))


def alias_key(address):
    raw = bytes.fromhex(address.removeprefix("0x"))
    run.check(len(raw) == 20, "wrong H160 length")
    return "0x" + (twox128("HashedAccounts") + twox128("EvmAliases")
        + hashlib.blake2b(raw, digest_size=16).digest() + raw).hex()


def legacy_account(address):
    return hashlib.blake2b(b"evm:" + bytes.fromhex(address.removeprefix("0x")), digest_size=32).digest()


def predicted_create(sender, nonce):
    return to_checksum_address(keccak(rlp.encode([bytes.fromhex(sender.removeprefix("0x")), nonce]))[-20:])


def write_new(path, value):
    with path.open("x", encoding="utf-8") as f:
        json.dump(value, f, indent=2, sort_keys=True,
            default=lambda v: "0x" + v.hex() if isinstance(v, bytes) else str(v))
        f.write("\n")


def check_chain(directory):
    meta = json.loads((directory / "chain.json").read_text())
    ident = meta["container_id"]
    info = json.loads(run.run([*run.DOCKER, "inspect", ident]))[0]
    run.check(info["State"]["Running"] and info["HostConfig"]["NetworkMode"] == "none"
        and not info["HostConfig"].get("PortBindings") and info["Image"] == IMAGE_ID, "not isolated pinned container")
    run.check(run.ALITH.address.lower() == "0xf24ff3a9cf04c71dbc94d0b566f7a27b94566cac", "wrong dev signer")
    node = run.Node(ident)
    genesis = node.rpc("chain_getBlockHash", 0)
    run.check(genesis == L1_GENESIS and node.rpc("eth_chainId") == "0x2a"
        and node.rpc("state_getRuntimeVersion", genesis)["specVersion"] == 498
        and node.rpc("system_health")["peers"] == 0, "chain identity mismatch")
    node.ready = True
    return node


def artifact(name, source_rel):
    p = run.ROOT / "out" / name
    result = json.loads(p.read_text())
    source = (run.ROOT / source_rel).read_bytes()
    run.check(result["metadata"]["sources"][source_rel]["keccak256"] == "0x" + keccak(source).hex(), "stale artifact")
    run.check(result["metadata"]["compiler"]["version"].startswith("0.8.30+"), "wrong compiler")
    return result


def call(node, address, sig, args, types, block="latest"):
    result = node.rpc("eth_call", {"to":address, "data":run.data(sig, *args)}, block)
    return decode(types, bytes.fromhex(result.removeprefix("0x")))


def tx(node, to, payload, value=0):
    nonce = int(node.rpc("eth_getTransactionCount", run.ALITH.address, "latest"), 16)
    request = dict(chainId=42, nonce=nonce, gas=10_000_000, gasPrice=20_000_000_000, data=payload, value=value)
    if to: request["to"] = to_checksum_address(to)
    signed = run.ALITH.sign_transaction(request).raw_transaction
    txhash = node.rpc("eth_sendRawTransaction", "0x" + signed.hex())
    deadline = time.monotonic() + 180
    while time.monotonic() < deadline:
        receipt = node.rpc("eth_getTransactionReceipt", txhash)
        if receipt:
            transaction = node.rpc("eth_getTransactionByHash", txhash)
            run.check(transaction["input"].lower() == payload.lower(), "transaction calldata mismatch")
            return {"hash":txhash, "receipt":receipt, "transaction":transaction}
        time.sleep(1)
    raise RuntimeError(f"receipt not available: {txhash}")


def expect_success(result, label):
    run.check(int(result["receipt"]["status"], 16) == 1, (label, result))


def mapped(node, address, block="latest"):
    return call(node, run.MAPPING, "addressMapping(address)", (address,), ["bytes32"], block)[0]


def native_balance(node, account, block="latest"):
    return call(node, "0x000000000000000000000000000000000000080E", "getFreeBalance(bytes32)", (account,), ["uint256"], block)[0]


def alias_observation(node, address, block_hash):
    key = alias_key(address)
    value = node.rpc("state_getStorage", key, block_hash)
    proof = node.raw_rpc("state_getReadProof", [key], block_hash) if hasattr(node, "raw_rpc") else node.batch([("state_getReadProof", [[key], block_hash])])[0]
    run.check(proof.get("result", {}).get("at") == block_hash, "alias proof block mismatch")
    return {"key":key, "at":block_hash, "value":value, "proof":proof}


def deployment(node, vkey, destination):
    run.check(len(vkey) == 32 and vkey != bytes(32), "invalid guest key")
    verifier_artifact = artifact("v6.1.0-498/SP1VerifierGroth16.sol/SP1Verifier.json", "upstream/src/v6.1.0-498/SP1VerifierGroth16.sol")
    vault_artifact = artifact("NativePublicationRedemption.sol/NativePublicationRedemption.json", "src/NativePublicationRedemption.sol")
    expected_runtime = bytes.fromhex(verifier_artifact["deployedBytecode"]["object"].removeprefix("0x"))
    run.check(keccak(expected_runtime) == VERIFIER_HASH, "wrong verifier artifact")
    signer_account = mapped(node, run.ALITH.address)
    initial_balance = native_balance(node, signer_account)
    verifier_tx = tx(node, None, verifier_artifact["bytecode"]["object"])
    write_new(destination / "verifier-tx.json", verifier_tx)
    expect_success(verifier_tx, "verifier deploy")
    verifier = to_checksum_address(verifier_tx["receipt"]["contractAddress"])
    code = bytes.fromhex(node.rpc("eth_getCode", verifier, "latest").removeprefix("0x"))
    run.check(code == expected_runtime and keccak(code) == VERIFIER_HASH, "deployed verifier mismatch")
    nonce = int(node.rpc("eth_getTransactionCount", run.ALITH.address, "latest"), 16)
    predicted = predicted_create(run.ALITH.address, nonce)
    pre_hash = node.rpc("chain_getBlockHash")
    pre_number = int(node.rpc("chain_getHeader", pre_hash)["number"], 16)
    pre = alias_observation(node, predicted, pre_hash)
    expected_account = legacy_account(predicted)
    pre_mapping = mapped(node, predicted, hex(pre_number))
    write_new(destination / "predeploy.json", {"predicted":predicted, "block":pre_hash,
        "alias":pre, "mapping":pre_mapping, "default_account":expected_account})
    run.check(pre["value"] is None and pre_mapping == expected_account, "predeploy alias or mapping mismatch")
    spec = unified_context.execution_spec(expected_account.hex())
    abi = vault_artifact["abi"]
    ctor = next(e for e in abi if e.get("type") == "constructor")
    types = [collapse_if_tuple(x) for x in ctor["inputs"]]
    values = [INSTANCE,vkey,PROOF_SYSTEM,spec,FEE_POLICY,verifier,VERIFIER_HASH,
        GENESIS,0,EPOCH,MATURITY,WINDOW,LIMIT,ED_RAO]
    encoded_args = encode(types, values)
    # Check the exact constructor bytes independently before signing.
    run.check(encode(types, decode(types, encoded_args)) == encoded_args, "constructor roundtrip failed")
    payload = vault_artifact["bytecode"]["object"] + encoded_args.hex()
    vault_tx = tx(node, None, payload, value=ED_RAO*WEI_PER_RAO)
    write_new(destination / "vault-tx.json", vault_tx)
    expect_success(vault_tx, "vault deploy")
    receipt = vault_tx["receipt"]
    observed = bytes.fromhex(vault_tx["transaction"]["input"].removeprefix("0x"))
    initcode = bytes.fromhex(vault_artifact["bytecode"]["object"].removeprefix("0x"))
    run.check(observed.startswith(initcode) and observed[len(initcode):] == encoded_args,
        "deployment calldata mismatch")
    run.check(encode(types, decode(types, observed[len(initcode):])) == encoded_args,
        "observed constructor decode mismatch")
    vault = to_checksum_address(receipt["contractAddress"])
    run.check(vault == predicted, "vault CREATE address mismatch")
    block = receipt["blockNumber"]
    # EVM and Substrate headers may be named separately; derive this block's
    # substrate hash by number rather than assuming an EVM hash is one.
    deployment_number = int(block, 16)
    deployment_hash = node.rpc("chain_getBlockHash", deployment_number)
    post = alias_observation(node, vault, deployment_hash)
    run.check(post["value"] is None and mapped(node, vault, block) == expected_account, "postdeploy alias or mapping mismatch")
    checks = {
        "vkey":call(node,vault,"vkey()",(),["bytes32"],block)[0],
        "execution_spec":call(node,vault,"executionSpec()",(),["bytes32"],block)[0],
        "verifier":to_checksum_address(call(node,vault,"verifier()",(),["address"],block)[0]),
        "accepted_root":call(node,vault,"acceptedRoot()",(),["bytes32"],block)[0],
        "accepted_version":call(node,vault,"acceptedVersion()",(),["uint64"],block)[0],
        "accepted_head":call(node,vault,"acceptedHead()",(),["bytes32"],block)[0],
    }
    run.check(checks == {"vkey":vkey,"execution_spec":spec,"verifier":verifier,
        "accepted_root":GENESIS,"accepted_version":0,"accepted_head":bytes(32)}, "deployment readback mismatch")
    inbox = to_checksum_address(call(node,vault,"publications()",(),["address"],block)[0])
    run.check(to_checksum_address(call(node,inbox,"VAULT()",(),["address"],block)[0]) == vault, "unpaired inbox")
    run.check(native_balance(node, expected_account, block) == ED_RAO, "reserve mismatch")
    result = {"scope":"private dev chain; alias proofs not yet independently verified", "signer":run.ALITH.address,
        "signer_native":signer_account, "signer_native_before":initial_balance, "vkey":vkey,
        "verifier":verifier, "verifier_codehash":VERIFIER_HASH, "vault":vault, "inbox":inbox,
        "vault_native":expected_account, "execution_spec":spec, "genesis_root":GENESIS, "genesis_version":0,
        "epoch":EPOCH,"maturity":MATURITY,"window":WINDOW,"limit":LIMIT,"ed_reserve_rao":ED_RAO,
        "predeploy_alias":pre,"deploy_alias":post,"deployment_substrate_hash":deployment_hash,
        "constructor_args":values, "constructor_arg_types":types,
        "constructor_arg_bytes":"0x" + encoded_args.hex(),
        "verifier_tx":verifier_tx,"vault_tx":vault_tx,"readbacks":checks}
    write_new(destination / "deployment.json",result)


def byte32(value):
    raw = bytes.fromhex(value.removeprefix("0x"))
    run.check(len(raw) == 32, "wrong bytes32")
    return raw


def deposit_input(records):
    """Encode the exact DepositWitness consumed by A; no L1 auth occurs here."""
    run.check(len(records) == 2, "closed profile requires two deposits")
    digest = bytes(32)
    total = 0
    for index, row in enumerate(records):
        receiver, refund, amount = row
        run.check(len(receiver) == len(refund) == 32 and receiver != bytes(32)
            and refund != bytes(32) and 0 < amount < 2**64, "invalid record")
        digest = hashlib.sha256(b"ranvier/tao-deposit/v1\0" + INSTANCE + digest
            + index.to_bytes(8,"big") + receiver + refund + amount.to_bytes(8,"big")).digest()
        total += amount
    run.check(total < 2**128, "deposit total overflow")
    out = INSTANCE + (0).to_bytes(8,"little") + GENESIS
    out += (0).to_bytes(8,"little") + bytes(32) + (0).to_bytes(16,"little")
    out += len(records).to_bytes(8,"little") + digest + total.to_bytes(16,"little")
    out += bytes([len(records)])  # canonical ULEB128 for this two-record fixture
    for receiver, refund, amount in records:
        out += receiver + refund + amount.to_bytes(8,"little")
    return out, digest, total


def load_deployment(node, directory):
    dep = json.loads((directory / "deployment.json").read_text())
    vault, inbox = dep["vault"], dep["inbox"]
    account = byte32(dep["vault_native"])
    run.check(byte32(dep["vkey"]) == VKEY and byte32(dep["genesis_root"]) == GENESIS
        and byte32(dep["execution_spec"]) == unified_context.execution_spec(account.hex())
        and mapped(node,vault) == account and account == legacy_account(vault), "deployment pins changed")
    run.check(call(node,vault,"vkey()",(),["bytes32"])[0] == VKEY
        and call(node,vault,"executionSpec()",(),["bytes32"])[0] == byte32(dep["execution_spec"])
        and to_checksum_address(call(node,vault,"verifier()",(),["address"])[0]) == dep["verifier"]
        and to_checksum_address(call(node,vault,"publications()",(),["address"])[0]) == inbox,
        "live vault pins changed")
    return dep


def deposit_phase(node, directory):
    dep = load_deployment(node, directory)
    vault, inbox = dep["vault"], dep["inbox"]
    run.check(call(node,vault,"acceptedHeight()",(),["uint64"])[0] == 0
        and call(node,inbox,"count()",(),["uint64"])[0] == 0, "deposit phase requires fresh pair")
    vault_account = byte32(dep["vault_native"])
    expected_refund = mapped(node,run.ALITH.address)
    prefix = bytes(32)
    rows = []
    for index,(receiver, amount) in enumerate([(OWNER,100_000),(SPONSOR,1_000_000_000)]):
        before = native_balance(node,vault_account)
        result = tx(node,inbox,run.data("append(bytes32)", receiver),value=amount*WEI_PER_RAO)
        write_new(directory / f"deposit-{index}-tx.json", result)
        expect_success(result,f"deposit {index}")
        after = native_balance(node,vault_account)
        run.check(after-before == amount, "vault native deposit delta mismatch")
        rows.append((receiver,expected_refund,amount))
        prefix = hashlib.sha256(b"ranvier/tao-deposit/v1\0" + INSTANCE + prefix + index.to_bytes(8,"big")
            + receiver + expected_refund + amount.to_bytes(8,"big")).digest()
        observed = call(node,inbox,"prefix(uint64)",(index+1,),["bytes32","uint128"])
        run.check(observed == (prefix,sum(row[2] for row in rows)), "recorded prefix mismatch")
    payload, digest, total = deposit_input(rows)
    run.check(digest == prefix and total == 1_000_100_000, "deposit witness mismatch")
    with (directory / "issuance-input.bcs").open("xb") as f: f.write(payload)
    write_new(directory / "deposits.json", {"scope":"RPC observation; not finalized", "records":[
        {"receiver":r, "refund":a, "amount":n} for r,a,n in rows],
        "prefix_digest":digest, "cumulative_rao":total, "input_sha256":hashlib.sha256(payload).hexdigest(),
        "input_sha3":hashlib.sha3_256(payload).hexdigest()})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("chain_dir",type=Path)
    sub = parser.add_subparsers(dest="phase",required=True)
    d = sub.add_parser("deploy")
    d.add_argument("elf",type=Path,help="exact locally qualified guest ELF")
    d.add_argument("output",type=Path,help="new evidence directory")
    d = sub.add_parser("deposit")
    d.add_argument("output",type=Path,help="existing deployment evidence directory")
    args = parser.parse_args()
    node = check_chain(args.chain_dir.resolve())
    if args.phase == "deploy":
        run.check(not args.output.exists(), "output already exists")
        run.check(hashlib.sha256(args.elf.read_bytes()).hexdigest() == ELF_SHA256, "wrong guest ELF")
        args.output.mkdir(parents=True)
        deployment(node,VKEY,args.output)
    else:
        deposit_phase(node,args.output.resolve())

if __name__ == "__main__":
    main()
