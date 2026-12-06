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
import copy
import fcntl
import hashlib
import os
import secrets
import json
import subprocess
import sys
import tempfile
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
import decode_public

INSTANCE = bytes.fromhex("888aae7782d1d362495064d9e347b67ec10d21cffe8b5defa896286ab85b9bdb")
GENESIS = bytes.fromhex(unified_context.GENESIS)
FEE_POLICY = bytes.fromhex("ce8f2b6be45ebbbaebe4a78881c5f0650e4280df806102db640fe2843a797495")
PROOF_SYSTEM = hashlib.sha256(b"ranvier/proof-system/sp1-groth16/v6.1.0\0").digest()
VERIFIER_HASH = bytes.fromhex("aaf10f2e6718e4ed6bfb84b14a5f6f4fab73179c111d9c5fa06d48b271ab15cc")
VERIFIER_INIT_SHA256 = "e2252a0b58c52a86a1d46661341975e5a5a1a7fa4431edd65fe91d894142a3ed"
VAULT_INIT_SHA256 = "edb7918a34d7c91ffbfae8ea42ba1cc6241c1303773fa75b66befc597f92e0dd"
CONTAINER_ID = "2963de3ba10b35b07b33ef01b7464f8f4fba1b6a564d6408bf4297bbe4a09f7d"
LIVE_CODE_HASH = "0x40d46b2ecf0242659b043822302ba9a9932ef7839bf65ef349706747c911121d"
VAULT_TEMPLATE_SHA256 = "1405ccc495af9dbd30334201edda7fb367459230a5f878a3beaa607ceb88b6e9"
VAULT_REFS_SHA256 = "ede3927ecbd4a5187a714bc0de3191a0e5b373629e1d022914c137d45a46846d"
INBOX_TEMPLATE_SHA256 = "ca6123ea1a28c030c92247e4965dc7f56ad13884b13ebcfa5cf9a66e6b669489"
INBOX_REFS_SHA256 = "aeb35d1803b5a2cf166cb03b1cf1cc3bc42da6e3ebe4b341aad5b268584ce351"
WASM_SHA256 = "7521dae347c93a9d380c9216afc260ff7a272afd10331f734305c9eb95f04f1e"
GRANDPA_VERIFY_SHA256 = "fffaff499dabfa163988401fb917ca37dc9d088604a60d40dcf27ae20f35fcd7"
ALIAS_VERIFY_SHA256 = "c3d70c46dc72b50073016d2f7cb4ecb722d0033b27b7c1cb97219459a66c62ab"
TRIE_VERIFY_SHA256 = "aa372680460bf86b25f58c6e9219127e8df5f4a7854e369624faf004d00d0efc"
OPTIONAL_TRIE_VERIFY_SHA256 = "bd5532dfb0eb32e4217533e2bd3e23a7130855a2325a150fd272f65ed7b6e1d3"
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


def system_account_key(account):
    run.check(isinstance(account,bytes) and len(account) == 32, "wrong AccountId32")
    return "0x" + (twox128("System") + twox128("Account")
        + hashlib.blake2b(account,digest_size=16).digest() + account).hex()


def decode_account_info_v498(data):
    """Pinned V14 System.Account AccountInfo<u32, AccountData<TaoBalance(u64)>>."""
    run.check(isinstance(data,bytes) and len(data) == 56, "wrong v498 AccountInfo length")
    return {"nonce":int.from_bytes(data[0:4],"little"),
        "consumers":int.from_bytes(data[4:8],"little"),
        "providers":int.from_bytes(data[8:12],"little"),
        "sufficients":int.from_bytes(data[12:16],"little"),
        "free":int.from_bytes(data[16:24],"little"),
        "reserved":int.from_bytes(data[24:32],"little"),
        "frozen":int.from_bytes(data[32:40],"little"),
        "flags":int.from_bytes(data[40:56],"little")}


def evm_code_key(address):
    raw = bytes.fromhex(address.removeprefix("0x"))
    run.check(len(raw) == 20, "wrong H160 length")
    return "0x" + (twox128("EVM") + twox128("AccountCodes")
        + hashlib.blake2b(raw,digest_size=16).digest() + raw).hex()


def evm_storage_key(address, slot):
    raw = bytes.fromhex(address.removeprefix("0x"))
    run.check(len(raw) == 20 and 0 <= slot < 2**256, "invalid EVM storage key")
    word = slot.to_bytes(32,"big")
    return "0x" + (twox128("EVM") + twox128("AccountStorages")
        + hashlib.blake2b(raw,digest_size=16).digest() + raw
        + hashlib.blake2b(word,digest_size=16).digest() + word).hex()


def inbox_deposit_keys(inbox):
    # records is at slot 0; Prefix occupies three slots: digest,total,height.
    base = int.from_bytes(keccak(bytes(32)),"big")
    return {"length":evm_storage_key(inbox,0), **{
        f"prefix_{index}_{field}":evm_storage_key(inbox,(base+3*index+offset) % 2**256)
        for index in (1,2) for offset,field in enumerate(("digest","total","height"))}}


def inbox_publication_keys(inbox, publication_id):
    # publications mapping at slot 1; Publication occupies seven slots.
    identifier = byte32(publication_id)
    base = int.from_bytes(keccak(identifier+(1).to_bytes(32,"big")),"big")
    return [evm_storage_key(inbox,(base+i) % 2**256) for i in range(7)]


def evm_word(value):
    if isinstance(value, int) and not isinstance(value,bool):
        run.check(0 <= value < 2**256, "storage word out of range")
        return value.to_bytes(32,"big")
    if isinstance(value, str): return byte32(value)
    run.check(isinstance(value,bytes) and len(value) == 32, "invalid storage word")
    return value


def publication_words(publication):
    """Expected storage words from verified record fields, not a proof."""
    p = publication
    for key in ("epoch","input_count","visible_count","eligible_count"):
        run.check(isinstance(p[key],int) and not isinstance(p[key],bool) and 0 <= p[key] < 2**64,
            f"invalid {key}")
    run.check(isinstance(p["mode"],int) and not isinstance(p["mode"],bool) and 0 <= p["mode"] < 256,
        "invalid publication mode")
    packed = p["epoch"] | (p["input_count"] << 64) | (p["mode"] << 128) | (p["visible_count"] << 136)
    return [evm_word(p["ordered_inputs"]),evm_word(p["predecessor"]),evm_word(packed),
        evm_word(p["eligible_count"]),evm_word(p["height"]),evm_word(p["timestamp"]),evm_word(p["cutoff"])]


def deposit_words(records):
    """Expected `records` array storage words; actual receipts still need proof."""
    run.check(len(records) == 2, "closed profile requires two deposits")
    prefix = bytes(32); total = 0
    result = {"length":evm_word(3)}
    for index,row in enumerate(records,1):
        receiver,refund,amount,height = row
        run.check(len(receiver) == len(refund) == 32 and receiver != bytes(32) and refund != bytes(32)
            and 0 < amount < 2**64 and height >= 0, "invalid deposit record")
        prefix = hashlib.sha256(b"ranvier/tao-deposit/v1\0" + INSTANCE + prefix
            + (index-1).to_bytes(8,"big") + receiver + refund + amount.to_bytes(8,"big")).digest()
        total += amount
        result.update({f"prefix_{index}_digest":prefix,f"prefix_{index}_total":evm_word(total),
            f"prefix_{index}_height":evm_word(height)})
    return result


def scale_vec(data):
    """Decode a canonical SCALE Vec<u8> as stored in EVM.AccountCodes."""
    run.check(data, "empty SCALE vector")
    mode = data[0] & 3
    if mode == 0:
        length, size = data[0] >> 2, 1
    elif mode == 1:
        run.check(len(data) >= 2, "short SCALE compact")
        length, size = int.from_bytes(data[:2],"little") >> 2, 2
        run.check(length >= 64, "noncanonical SCALE compact")
    elif mode == 2:
        run.check(len(data) >= 4, "short SCALE compact")
        length, size = int.from_bytes(data[:4],"little") >> 2, 4
        run.check(length >= 2**14, "noncanonical SCALE compact")
    else:
        size = (data[0] >> 2) + 5
        run.check(len(data) >= size and data[size-1] != 0, "short/noncanonical SCALE compact")
        length = int.from_bytes(data[1:size],"little")
        run.check(length >= 2**30, "noncanonical SCALE compact")
    run.check(len(data) == size + length, "SCALE vector length mismatch")
    return data[size:]


def legacy_account(address):
    return hashlib.blake2b(b"evm:" + bytes.fromhex(address.removeprefix("0x")), digest_size=32).digest()


def predicted_create(sender, nonce):
    return to_checksum_address(keccak(rlp.encode([bytes.fromhex(sender.removeprefix("0x")), nonce]))[-20:])


def write_new(path, value):
    # Publish a fully synced same-directory temp by atomic no-replace link.
    # Unlike an overwriting rename this cannot erase pre-existing evidence.
    temp = path.with_name(f".{path.name}.{secrets.token_hex(12)}.tmp")
    try:
        with temp.open("x", encoding="utf-8") as f:
            json.dump(value, f, indent=2, sort_keys=True,
                default=lambda v: "0x" + v.hex() if isinstance(v, bytes) else str(v))
            f.write("\n")
            f.flush()
            os.fsync(f.fileno())
        os.link(temp,path)
    finally:
        if temp.exists(): temp.unlink()
    parent = os.open(path.parent,os.O_RDONLY)
    try: os.fsync(parent)
    finally: os.close(parent)


def write_same_or_new(path, value):
    """Keep prior evidence intact; permit a retry only when it is identical."""
    canonical = json.loads(json.dumps(value, default=lambda v: "0x"+v.hex() if isinstance(v,bytes) else str(v)))
    if path.exists():
        run.check(json.loads(path.read_text()) == canonical, f"existing evidence differs: {path.name}")
    else:
        write_new(path, value)


def check_chain(directory):
    meta = json.loads((directory / "chain.json").read_text())
    ident = meta["container_id"]
    run.check(ident == CONTAINER_ID, "wrong authorized container ID")
    info = json.loads(run.run([*run.DOCKER, "inspect", ident]))[0]
    run.check(info["Id"] == CONTAINER_ID, "inspect ID mismatch")
    run.check(info["State"]["Running"] and info["HostConfig"]["NetworkMode"] == "none"
        and not info["HostConfig"].get("PortBindings") and info["Image"] == IMAGE_ID, "not isolated pinned container")
    run.check(run.ALITH.address.lower() == "0xf24ff3a9cf04c71dbc94d0b566f7a27b94566cac", "wrong dev signer")
    node = run.Node(ident)
    genesis = node.rpc("chain_getBlockHash", 0)
    run.check(genesis == L1_GENESIS and node.rpc("eth_chainId") == "0x2a"
        and node.rpc("state_getRuntimeVersion", genesis)["specVersion"] == 498
        and node.rpc("state_getRuntimeVersion")["specVersion"] == 498
        and node.rpc("state_getRuntimeVersion")["stateVersion"] == 1
        and node.rpc("state_getRuntimeVersion")["transactionVersion"] == 2
        and node.rpc("state_getStorageHash", "0x3a636f6465") == LIVE_CODE_HASH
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


def tx(node, to, payload, value, nonce, journal):
    """Journal a deterministic signed intent before broadcast; recover safely.

    Re-entry uses only the same raw signed bytes/hash. If unseen and the nonce
    is still free, rebroadcasting that exact transaction is idempotent. The
    shared lock serializes cooperating clients; outside writers are excluded by
    the documented private-run assumption.
    """
    request = dict(chainId=42, nonce=nonce, gas=10_000_000, gasPrice=20_000_000_000, data=payload, value=value)
    if to: request["to"] = to_checksum_address(to)
    expected_raw = bytes(run.ALITH.sign_transaction(request).raw_transaction)
    local_hash = "0x" + keccak(expected_raw).hex()
    if journal.exists():
        intent = json.loads(journal.read_text())
        run.check(intent["signed_raw"] == "0x"+expected_raw.hex() and intent["signed_tx_hash"] == local_hash,
            "existing journal does not match requested transaction")
    else:
        latest = int(node.rpc("eth_getTransactionCount", run.ALITH.address, "latest"), 16)
        pending = int(node.rpc("eth_getTransactionCount", run.ALITH.address, "pending"), 16)
        run.check(latest == pending == nonce, "dev signer nonce changed or has pending tx")
        write_new(journal, {"chain_id":42, "sender":run.ALITH.address, "nonce":nonce, "to":to,
            "value":value, "input_sha256":hashlib.sha256(bytes.fromhex(payload.removeprefix("0x"))).hexdigest(),
            "signed_raw":"0x"+expected_raw.hex(), "signed_tx_hash":local_hash})
    receipt = node.rpc("eth_getTransactionReceipt",local_hash)
    transaction = node.rpc("eth_getTransactionByHash",local_hash)
    if receipt is None and transaction is None:
        run.check(int(node.rpc("eth_getTransactionCount",run.ALITH.address,"pending"),16) == nonce,
            "dev signer nonce changed before broadcast")
        txhash = node.rpc("eth_sendRawTransaction", "0x"+expected_raw.hex())
        run.check(txhash.lower() == local_hash, "RPC transaction hash mismatch")
    deadline = time.monotonic() + 180
    while receipt is None and time.monotonic() < deadline:
        receipt = node.rpc("eth_getTransactionReceipt",local_hash)
        if receipt is None: time.sleep(1)
    if receipt is None:
        raise RuntimeError(f"receipt unavailable; recover by journal hash {local_hash}")
    transaction = node.rpc("eth_getTransactionByHash",local_hash)
    run.check(transaction is not None and transaction["input"].lower() == payload.lower()
        and transaction["hash"].lower() == local_hash
        and transaction["from"].lower() == run.ALITH.address.lower()
        and int(transaction["nonce"],16) == nonce and int(transaction["value"],16) == value
        and (transaction.get("to") or "").lower() == (to or "").lower()
        and receipt["transactionHash"].lower() == local_hash, "transaction/receipt mismatch")
    return {"hash":local_hash, "receipt":receipt, "transaction":transaction}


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


def read_pinned_binary(directory, name, digest):
    data = (directory / "verifier-binaries" / name).read_bytes()
    run.check(hashlib.sha256(data).hexdigest() == digest, f"wrong verifier binary: {name}")
    return data


def snapshot_executable(scratch, name, data):
    destination = scratch/name
    destination.write_bytes(data)
    destination.chmod(0o700)
    return str(destination)


def snapshot_capture(capture):
    """One capture snapshot may be shared across all ancestor checks."""
    return ((capture / "capture.json").read_bytes(), (capture / "export.bin").read_bytes())


def verify_ancestor(directory, capture, block_hash, vault, alias_proof, code_proof, capture_snapshot=None):
    """Authenticate an ancestor using one immutable snapshot of each input.

    Capture/export and proofs are copied once to a private temporary directory;
    block/key checks, subprocesses and reported hashes all use those same bytes.
    Caller still establishes runtime/host provenance and local writer isolation.
    """
    meta_bytes,export_bytes = capture_snapshot if capture_snapshot is not None else snapshot_capture(capture)
    alias_bytes = alias_proof.read_bytes()
    code_bytes = code_proof.read_bytes()
    meta = json.loads(meta_bytes)
    target = meta["finalized_head"]
    alias = json.loads(alias_bytes)
    run.check(alias.get("result",{}).get("at") == block_hash
        and alias.get("key") == alias_key(vault), "alias proof binding mismatch")
    code = json.loads(code_bytes)
    run.check(code.get("result",{}).get("at") == block_hash
        and code.get("key") == "0x3a636f6465", "runtime proof binding mismatch")
    grandpa_bytes = read_pinned_binary(directory, "subtensor-grandpa-finality-qualification", GRANDPA_VERIFY_SHA256)
    alias_binary_bytes = read_pinned_binary(directory, "alias_absence-6a0dbff", ALIAS_VERIFY_SHA256)
    trie_bytes = read_pinned_binary(directory, "read_proof", TRIE_VERIFY_SHA256)
    with tempfile.TemporaryDirectory(prefix="ranvier-deployment-proof-") as temporary:
        scratch = Path(temporary)
        grandpa = snapshot_executable(scratch,"grandpa",grandpa_bytes)
        alias_bin = snapshot_executable(scratch,"alias-verifier",alias_binary_bytes)
        trie_bin = snapshot_executable(scratch,"trie-verifier",trie_bytes)
        export_snapshot,alias_snapshot,code_snapshot = (scratch/"export.bin",scratch/"alias.json",scratch/"code.json")
        export_snapshot.write_bytes(export_bytes)
        alias_snapshot.write_bytes(alias_bytes)
        code_snapshot.write_bytes(code_bytes)
        output = subprocess.check_output([grandpa, "--export", str(export_snapshot),
            "--finalized-hash", target, "--ancestor-hash", block_hash], text=True)
        verified = json.loads(output)
        ancestor = verified["ancestor"]
        run.check(ancestor["block_hash"] == block_hash, "wrong authenticated ancestor")
        root = ancestor["state_root"]
        alias_output = subprocess.check_output([alias_bin, root, vault, str(alias_snapshot)], text=True)
        keys = [line.removeprefix("storage_key=") for line in alias_output.splitlines() if line.startswith("storage_key=")]
        run.check(keys == [alias_key(vault)], "alias verifier key mismatch")
        code_output = json.loads(subprocess.check_output([trie_bin,root,block_hash,"0x3a636f6465",str(code_snapshot)], text=True))
        run.check(hashlib.sha256(bytes.fromhex(code_output["value"].removeprefix("0x"))).hexdigest() == WASM_SHA256,
            "authenticated runtime Wasm mismatch")
    return {"finalized_hash":target, "ancestor":ancestor, "alias_verifier":alias_output.strip(),
        "grandpa_export_sha256":hashlib.sha256(export_bytes).hexdigest(),
        "capture_metadata_sha256":hashlib.sha256(meta_bytes).hexdigest(),
        "alias_proof_sha256":hashlib.sha256(alias_bytes).hexdigest(),
        "code_proof_sha256":hashlib.sha256(code_bytes).hexdigest(), "runtime_sha256":WASM_SHA256}


def plan_deployment(node, directory, run_identity):
    """Read-only prediction; no chain state changes or signing."""
    nonce = int(node.rpc("eth_getTransactionCount",run.ALITH.address,"latest"),16)
    run.check(int(node.rpc("eth_getTransactionCount",run.ALITH.address,"pending"),16) == nonce,
        "pending dev-key transaction")
    verifier = predicted_create(run.ALITH.address,nonce)
    vault = predicted_create(run.ALITH.address,nonce+1)
    inbox = predicted_create(vault,1)
    verifier_art = artifact("v6.1.0-498/SP1VerifierGroth16.sol/SP1Verifier.json", "upstream/src/v6.1.0-498/SP1VerifierGroth16.sol")
    vault_art = artifact("NativePublicationRedemption.sol/NativePublicationRedemption.json", "src/NativePublicationRedemption.sol")
    run.check(hashlib.sha256(bytes.fromhex(verifier_art["bytecode"]["object"].removeprefix("0x"))).hexdigest() == VERIFIER_INIT_SHA256,
        "verifier initcode pin mismatch")
    run.check(hashlib.sha256(bytes.fromhex(vault_art["bytecode"]["object"].removeprefix("0x"))).hexdigest() == VAULT_INIT_SHA256,
        "vault initcode pin mismatch")
    out = {"scope":"private dev chain plan; no transaction signed", "run_identity":run_identity,
        "sender":run.ALITH.address, "verifier_nonce":nonce, "vault_nonce":nonce+1,
        "verifier":verifier,"vault":vault,"inbox":inbox,"alias_key":alias_key(vault),
        "default_vault_native":legacy_account(vault), "elf_sha256":ELF_SHA256,"vkey":VKEY,
        "verifier_init_sha256":VERIFIER_INIT_SHA256,"vault_init_sha256":VAULT_INIT_SHA256}
    write_new(directory / "plan.json",out)
    print(json.dumps({"plan":str(directory / "plan.json"), "sha256":hashlib.sha256((directory / "plan.json").read_bytes()).hexdigest(),
        "vault":vault,"alias_key":out["alias_key"]}))


def latest_justified(node):
    head = node.rpc("chain_getFinalizedHead")
    number = int(node.rpc("chain_getHeader",head)["number"],16)
    for n in range(number,0,-1):
        h = node.rpc("chain_getBlockHash",n)
        block = node.rpc("chain_getBlock",h)
        if block.get("justifications"):
            return h
    raise ValueError("no persisted GRANDPA justification")


def address_word(address):
    return bytes(12) + bytes.fromhex(address.removeprefix("0x"))


def vault_immutable_words(verifier, inbox, spec, inbox_hash):
    # IDs from the pinned 0.8.30 full-source AST; see immutable-ast-map.json.
    return {"1599":inbox_hash,"1602":ED_RAO.to_bytes(32,"big"),"2417":address_word(inbox),
        "2730":INSTANCE,"2732":VKEY,"2734":PROOF_SYSTEM,"2736":spec,"2738":FEE_POLICY,
        "2741":address_word(verifier),"2744":address_word(inbox)}


def inbox_immutable_words(verifier, vault):
    return {"840":INSTANCE,"842":VKEY,"845":address_word(verifier),"847":EPOCH.to_bytes(32,"big"),
        "849":MATURITY.to_bytes(32,"big"),"851":WINDOW.to_bytes(32,"big"),
        "853":LIMIT.to_bytes(32,"big"),"855":address_word(vault)}


def verify_runtime(actual, artifact_data, template_hash, refs_hash, expected_by_id):
    """Bind each fixed AST immutable ID and every non-immutable byte."""
    template = bytes.fromhex(artifact_data["deployedBytecode"]["object"].removeprefix("0x"))
    refs = artifact_data["deployedBytecode"]["immutableReferences"]
    canonical = json.dumps(refs, sort_keys=True, separators=(",",":")).encode()
    run.check(hashlib.sha256(template).hexdigest() == template_hash
        and hashlib.sha256(canonical).hexdigest() == refs_hash and len(actual) == len(template),
        "runtime template or reference layout mismatch")
    masked_actual, masked_template = bytearray(actual), bytearray(template)
    run.check(set(refs) == set(expected_by_id), "immutable ID set mismatch")
    for identifier, ranges in refs.items():
        values = []
        for row in ranges:
            start, length = row["start"], row["length"]
            run.check(length == 32 and 0 <= start <= len(actual)-32, "invalid immutable range")
            values.append(bytes(actual[start:start+32]))
            masked_actual[start:start+32] = bytes(32)
            masked_template[start:start+32] = bytes(32)
        run.check(values and all(value == expected_by_id[identifier] for value in values),
            f"immutable value mismatch for AST ID {identifier}")
    run.check(masked_actual == masked_template, "deployed non-immutable runtime mismatch")


def code_proof(node, block_hash):
    key = "0x3a636f6465"
    row = node.batch([("state_getReadProof", [[key], block_hash])])[0]
    run.check(row.get("result",{}).get("at") == block_hash, "runtime proof block mismatch")
    return {"key":key, **row}


def storage_proof(node, key, block_hash):
    row = node.batch([("state_getReadProof", [[key], block_hash])])[0]
    run.check(row.get("result",{}).get("at") == block_hash, "storage proof block mismatch")
    return {"key":key, **row}


def optional_proved(directory, root, block_hash, key, proof):
    proof_bytes = proof.read_bytes()
    data = json.loads(proof_bytes)
    run.check(data.get("key") == key and data.get("result",{}).get("at") == block_hash,
        "storage proof binding mismatch")
    binary_bytes = read_pinned_binary(directory,"read_proof_optional",OPTIONAL_TRIE_VERIFY_SHA256)
    with tempfile.TemporaryDirectory(prefix="ranvier-slot-proof-") as temporary:
        scratch = Path(temporary)
        binary = snapshot_executable(scratch,"optional-trie-verifier",binary_bytes)
        snapshot = scratch/"proof.json"
        snapshot.write_bytes(proof_bytes)
        result = json.loads(subprocess.check_output([binary,root,block_hash,key,str(snapshot)],text=True))
    value = result["value"]
    return (None if value is None else bytes.fromhex(value.removeprefix("0x")),
        hashlib.sha256(proof_bytes).hexdigest())


def deployment(node, directory, destination, plan_sha256, capture, alias_proof, runtime_proof, run_identity):
    """Deploy only after a verified finalized preflight. Deposits stay blocked.

    The 500-rao CREATE is explicitly provisional until the exact immediately
    preceding and deployment blocks are justified and their proofs verified.
    A network-isolated chain and exclusive cooperating signer are assumptions.
    """
    plan_path = destination / "plan.json"
    run.check(hashlib.sha256(plan_path.read_bytes()).hexdigest() == plan_sha256, "plan pin mismatch")
    plan = json.loads(plan_path.read_text())
    nonce = plan["verifier_nonce"]
    current = int(node.rpc("eth_getTransactionCount",run.ALITH.address,"latest"),16)
    run.check(current in (nonce,nonce+1,nonce+2)
        and (current == nonce or (destination / "verifier-intent.json").exists())
        and (current != nonce+2 or (destination / "vault-intent.json").exists())
        and plan["vault_nonce"] == nonce + 1
        and plan["sender"] == run.ALITH.address and plan["run_identity"] == run_identity
        and plan["verifier"] == predicted_create(run.ALITH.address, nonce)
        and plan["vault"] == predicted_create(run.ALITH.address, nonce+1)
        and plan["inbox"] == predicted_create(plan["vault"], 1)
        and byte32(plan["vkey"]) == VKEY and plan["elf_sha256"] == ELF_SHA256,
        "plan identity mismatch")
    verified_tip = latest_justified(node)
    capture_meta = json.loads((capture / "capture.json").read_text())
    run.check(capture_meta["finalized_head"] == verified_tip, "preflight is not latest justified capture")
    verified = verify_ancestor(directory,capture,verified_tip,plan["vault"],alias_proof,runtime_proof)
    write_same_or_new(destination / f"verified-preflight-{verified_tip.removeprefix('0x')}.json", verified)
    verifier_art = artifact("v6.1.0-498/SP1VerifierGroth16.sol/SP1Verifier.json", "upstream/src/v6.1.0-498/SP1VerifierGroth16.sol")
    vault_art = artifact("NativePublicationRedemption.sol/NativePublicationRedemption.json", "src/NativePublicationRedemption.sol")
    inbox_art = artifact("NativePublicationInbox.sol/NativePublicationInbox.json", "src/NativePublicationInbox.sol")
    verifier_init = bytes.fromhex(verifier_art["bytecode"]["object"].removeprefix("0x"))
    vault_init = bytes.fromhex(vault_art["bytecode"]["object"].removeprefix("0x"))
    run.check(hashlib.sha256(verifier_init).hexdigest() == VERIFIER_INIT_SHA256
        and hashlib.sha256(vault_init).hexdigest() == VAULT_INIT_SHA256, "initcode pin mismatch")
    expected_runtime = bytes.fromhex(verifier_art["deployedBytecode"]["object"].removeprefix("0x"))
    run.check(keccak(expected_runtime) == VERIFIER_HASH, "wrong verifier runtime")
    signer_account = mapped(node, run.ALITH.address)
    initial_balance = native_balance(node, signer_account)
    expected_account = legacy_account(plan["vault"])
    run.check(node.rpc("state_getStorage",alias_key(plan["vault"])) is None
        and mapped(node,plan["vault"]) == expected_account, "live preflight alias or mapping mismatch")
    verifier_tx = tx(node,None,verifier_art["bytecode"]["object"],0,nonce,destination / "verifier-intent.json")
    write_same_or_new(destination / "verifier-tx.json",verifier_tx)
    expect_success(verifier_tx,"verifier deploy")
    verifier = to_checksum_address(verifier_tx["receipt"]["contractAddress"])
    run.check(verifier == plan["verifier"], "verifier CREATE address mismatch")
    code = bytes.fromhex(node.rpc("eth_getCode",verifier,"latest").removeprefix("0x"))
    run.check(code == expected_runtime and keccak(code) == VERIFIER_HASH, "deployed verifier mismatch")
    # This read is a live cross-check, not a finality proof. The exact parent
    # of the inclusion block is independently verified before deposits.
    pre_hash = node.rpc("chain_getBlockHash")
    pre_number = int(node.rpc("chain_getHeader",pre_hash)["number"],16)
    pre = alias_observation(node,plan["vault"],pre_hash)
    pre_code = code_proof(node,pre_hash)
    run.check(pre["value"] is None and mapped(node,plan["vault"],hex(pre_number)) == expected_account,
        "live predeploy alias or mapping mismatch")
    write_same_or_new(destination / f"prebroadcast-{pre_hash.removeprefix('0x')}.json",
        {"block":pre_hash,"alias":pre,"runtime_proof":pre_code})
    spec = unified_context.execution_spec(expected_account.hex())
    ctor = next(e for e in vault_art["abi"] if e.get("type") == "constructor")
    types = [collapse_if_tuple(x) for x in ctor["inputs"]]
    run.check(types == ["bytes32","bytes32","bytes32","bytes32","bytes32","address","bytes32",
        "bytes32","uint64","uint64","uint256","uint256","uint64","uint64"], "constructor schema mismatch")
    values = [INSTANCE,VKEY,PROOF_SYSTEM,spec,FEE_POLICY,verifier,VERIFIER_HASH,
        GENESIS,0,EPOCH,MATURITY,WINDOW,LIMIT,ED_RAO]
    encoded_args = encode(types,values)
    run.check(encode(types,decode(types,encoded_args)) == encoded_args, "constructor roundtrip failed")
    payload = "0x" + (vault_init + encoded_args).hex()
    vault_tx = tx(node,None,payload,ED_RAO*WEI_PER_RAO,nonce+1,destination / "vault-intent.json")
    write_same_or_new(destination / "vault-tx.json",vault_tx)
    expect_success(vault_tx,"vault deploy")
    receipt = vault_tx["receipt"]
    observed = bytes.fromhex(vault_tx["transaction"]["input"].removeprefix("0x"))
    run.check(observed == vault_init + encoded_args and encode(types,decode(types,observed[len(vault_init):])) == encoded_args,
        "deployment constructor calldata mismatch")
    vault = to_checksum_address(receipt["contractAddress"])
    run.check(vault == plan["vault"], "vault CREATE address mismatch")
    block = receipt["blockNumber"]
    number = int(block,16)
    run.check(number > 0,"invalid deployment block")
    deployment_hash = node.rpc("chain_getBlockHash",number)
    parent_hash = node.rpc("chain_getBlockHash",number-1)
    immediate_pre = alias_observation(node,vault,parent_hash)
    post = alias_observation(node,vault,deployment_hash)
    write_same_or_new(destination / "immediate-predeploy-alias-proof.json", {"key":alias_key(vault), **immediate_pre["proof"]})
    write_same_or_new(destination / "immediate-predeploy-code-proof.json", code_proof(node,parent_hash))
    write_same_or_new(destination / "deploy-alias-proof.json", {"key":alias_key(vault), **post["proof"]})
    write_same_or_new(destination / "deploy-code-proof.json", code_proof(node,deployment_hash))
    run.check(immediate_pre["value"] is None and post["value"] is None
        and mapped(node,vault,block) == expected_account, "postdeploy alias or mapping mismatch")
    checks = {
        "instance":call(node,vault,"instance()",(),["bytes32"],block)[0],
        "vkey":call(node,vault,"vkey()",(),["bytes32"],block)[0],
        "proof_system":call(node,vault,"proofSystem()",(),["bytes32"],block)[0],
        "fee_policy":call(node,vault,"feePolicy()",(),["bytes32"],block)[0],
        "execution_spec":call(node,vault,"executionSpec()",(),["bytes32"],block)[0],
        "verifier":to_checksum_address(call(node,vault,"verifier()",(),["address"],block)[0]),
        "accepted_root":call(node,vault,"acceptedRoot()",(),["bytes32"],block)[0],
        "accepted_version":call(node,vault,"acceptedVersion()",(),["uint64"],block)[0],
        "accepted_head":call(node,vault,"acceptedHead()",(),["bytes32"],block)[0],
    }
    run.check(checks == {"instance":INSTANCE,"vkey":VKEY,"proof_system":PROOF_SYSTEM,"fee_policy":FEE_POLICY,
        "execution_spec":spec,"verifier":verifier,"accepted_root":GENESIS,"accepted_version":0,
        "accepted_head":bytes(32)}, "deployment readback mismatch")
    inbox = to_checksum_address(call(node,vault,"publications()",(),["address"],block)[0])
    records = to_checksum_address(call(node,vault,"depositRecords()",(),["address"],block)[0])
    run.check(inbox == records == plan["inbox"]
        and to_checksum_address(call(node,inbox,"VAULT()",(),["address"],block)[0]) == vault, "unpaired or unexpected inbox")
    inbox_code = bytes.fromhex(node.rpc("eth_getCode",inbox,block).removeprefix("0x"))
    vault_code = bytes.fromhex(node.rpc("eth_getCode",vault,block).removeprefix("0x"))
    inbox_hash = keccak(inbox_code)
    run.check(call(node,vault,"INBOX_CODEHASH()",(),["bytes32"],block)[0] == inbox_hash, "wrong inbox codehash")
    verify_runtime(vault_code,vault_art,VAULT_TEMPLATE_SHA256,VAULT_REFS_SHA256,
        vault_immutable_words(verifier,inbox,spec,inbox_hash))
    verify_runtime(inbox_code,inbox_art,INBOX_TEMPLATE_SHA256,INBOX_REFS_SHA256,
        inbox_immutable_words(verifier,vault))
    run.check(native_balance(node,expected_account,block) == ED_RAO, "reserve mismatch")
    # Persist raw storage proofs at the exact deployment state root. They do
    # not authorize deposits until GRANDPA and trie verification succeeds.
    for name, key in [("verifier-code",evm_code_key(verifier)), ("vault-code",evm_code_key(vault)),
        ("inbox-code",evm_code_key(inbox)), ("accepted-root",evm_storage_key(vault,9)),
        ("accepted-version",evm_storage_key(vault,10))]:
        write_new(destination / f"{name}-proof.json", storage_proof(node,key,deployment_hash))
    result = {"scope":"provisional private dev deployment; deposits forbidden until finalized gate",
        "assumption":"isolated chain and exclusive cooperating dev signer since finalized preflight",
        "plan_sha256":plan_sha256,"signer":run.ALITH.address,"signer_native":signer_account,
        "signer_native_before":initial_balance,"vkey":VKEY,"verifier":verifier,
        "verifier_codehash":VERIFIER_HASH,"vault":vault,"inbox":inbox,"vault_native":expected_account,
        "execution_spec":spec,"genesis_root":GENESIS,"genesis_version":0,
        "epoch":EPOCH,"maturity":MATURITY,"window":WINDOW,"limit":LIMIT,"ed_reserve_rao":ED_RAO,
        "preflight":verified,"prebroadcast_hash":pre_hash,"immediate_predeploy_hash":parent_hash,
        "deployment_substrate_hash":deployment_hash,"constructor_args":values,"constructor_arg_types":types,
        "constructor_arg_bytes":"0x"+encoded_args.hex(),"verifier_tx":verifier_tx,"vault_tx":vault_tx,
        "readbacks":checks,"vault_runtime_sha256":hashlib.sha256(vault_code).hexdigest(),
        "inbox_runtime_sha256":hashlib.sha256(inbox_code).hexdigest()}
    write_same_or_new(destination / "deployment.json",result)
    print(json.dumps({"deployment":str(destination / "deployment.json"),
        "sha256":hashlib.sha256((destination / "deployment.json").read_bytes()).hexdigest(),
        "vault":vault,"inbox":inbox,"predeploy_block":parent_hash,"deploy_block":deployment_hash}))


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


def boundary_tuple(b):
    return (b["deposits_count"],byte32(b["deposits_digest"]),b["deposits_cumulative"],b["supply"],
        b["issued_withdrawals"],b["issued_deposit_refunds"],b["fee_account_transferred"],
        b["escrow_deposited"],b["escrow_refunded"])


def statement_tuple(s):
    return (byte32(s["instance"]),byte32(s["vkey"]),byte32(s["proof_system"]),
        byte32(s["execution_spec"]),byte32(s["fee_policy"]),byte32(s["predecessor"]),
        s["height"],s["epoch"],s["mode"],s["input_count"],s["kept_count"],
        byte32(s["ordered_inputs"]),byte32(s["outputs"]),byte32(s["tao_effects"]),
        byte32(s["alpha_effects"]),byte32(s["pre_state_root"]),s["pre_version"],
        byte32(s["post_state_root"]),s["post_version"],boundary_tuple(s["old"]),
        boundary_tuple(s["new"]),s["outbox_count"],byte32(s["outbox_root"]))


def calldata(abi, name, values):
    entry = next(e for e in abi if e.get("type") == "function" and e.get("name") == name)
    types = [collapse_if_tuple(x) for x in entry["inputs"]]
    signature = name + "(" + ",".join(types) + ")"
    return "0x" + (keccak(text=signature)[:4] + encode(types,values)).hex()


def prepare_submission(dep, public, proof, leaf=None):
    """Construct canonical vault calldata only; does not verify SP1 or L1."""
    parsed = decode_public.decode_public(public)
    s = parsed["statement"]
    account = byte32(dep["vault_native"])
    spec = unified_context.execution_spec(account.hex())
    run.check(byte32(s["instance"]) == INSTANCE and byte32(s["vkey"]) == VKEY
        and byte32(s["execution_spec"]) == spec == byte32(dep["execution_spec"])
        and byte32(s["proof_system"]) == PROOF_SYSTEM and byte32(s["fee_policy"]) == FEE_POLICY
        and s["mode"] == 0 and s["height"] in (1,2), "statement profile mismatch")
    run.check(len(proof) == 356 and proof[:4] == bytes.fromhex("4388a21c"), "wrong SP1 proof format")
    abi = artifact("NativePublicationRedemption.sol/NativePublicationRedemption.json", "src/NativePublicationRedemption.sol")["abi"]
    pid = bytes.fromhex(parsed["publication_id"])
    submit = calldata(abi,"submitPublication",(pid,statement_tuple(s),proof))
    values = calldata(abi,"publicationValues",(pid,statement_tuple(s)))
    result = {"scope":"calldata preparation only; SP1 and L1 not verified",
        "publication_id":"0x"+pid.hex(),"statement":s,
        "public_sha256":hashlib.sha256(public).hexdigest(),"proof_sha256":hashlib.sha256(proof).hexdigest(),
        "publication_values_calldata":values,"submit_calldata":submit}
    if s["height"] == 1:
        run.check(s["outbox_count"] == 0 and byte32(s["outbox_root"]) == bytes(32)
            and leaf is None, "unexpected issuance outbox")
    else:
        run.check(leaf is not None and s["outbox_count"] == 1, "missing single withdrawal")
        raw = (b"ranvier/tao-obligation/leaf/v1\0" + byte32(leaf["instance"])
            + int(leaf["epoch"]).to_bytes(8,"big") + int(leaf["height"]).to_bytes(8,"big")
            + int(leaf["index"]).to_bytes(8,"big") + byte32(leaf["intent"])
            + int(leaf["kind"]).to_bytes(1,"big") + int(leaf["amount"]).to_bytes(8,"big")
            + byte32(leaf["beneficiary"]))
        run.check(byte32(leaf["instance"]) == INSTANCE and leaf["height"] == 2
            and leaf["epoch"] == s["epoch"] and leaf["index"] == 0 and leaf["kind"] == 0
            and leaf["amount"] == 40_000 and byte32(leaf["beneficiary"]) != account
            and leaf.get("siblings") == [] and hashlib.sha256(raw).digest() == byte32(s["outbox_root"]),
            "withdrawal leaf mismatch")
        leaf_tuple = (byte32(leaf["instance"]),leaf["epoch"],leaf["height"],leaf["index"],
            byte32(leaf["intent"]),leaf["kind"],leaf["amount"],byte32(leaf["beneficiary"]))
        result["claim_calldata"] = calldata(abi,"claim",(leaf_tuple,[]))
        result["leaf"] = leaf
    return result


def negative_submission_cases(abi, public, proof):
    """Construct independent failed-admission controls; never sends them."""
    parsed = decode_public.decode_public(public)
    original = parsed["statement"]
    pid = bytes.fromhex(parsed["publication_id"])
    run.check(len(proof) == 356, "wrong proof length")
    def flip(digest):
        value = bytearray(byte32(digest)); value[0] ^= 1
        return value.hex()
    cases = []
    def add(name, statement, publication=pid, proof_bytes=proof):
        cases.append({"name":name,"calldata":calldata(abi,"submitPublication",
            (publication,statement_tuple(statement),proof_bytes))})
    for name,key in [("wrong_vkey","vkey"),("wrong_predecessor","predecessor"),
                     ("wrong_parent_root","pre_state_root"),("wrong_public_values","alpha_effects")]:
        changed = copy.deepcopy(original); changed[key] = flip(changed[key]); add(name,changed)
    changed = copy.deepcopy(original); changed["pre_version"] += 1; add("wrong_parent_version",changed)
    changed = copy.deepcopy(original); changed["old"]["supply"] += 1; add("wrong_old_boundary",changed)
    bad_id = bytearray(pid); bad_id[0] ^= 1; add("wrong_publication",original,bytes(bad_id))
    bad_proof = bytearray(proof); bad_proof[-1] ^= 1; add("wrong_proof",original,pid,bytes(bad_proof))
    return cases


def load_deployment(node, directory, manifest_bytes=None):
    if manifest_bytes is None:
        manifest_bytes = (directory / "deployment.json").read_bytes()
    dep = json.loads(manifest_bytes)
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


def verify_signed_journal(directory, name, nonce, expected_value, expected_init, expected_record):
    intent_bytes = (directory / f"{name}-intent.json").read_bytes()
    transaction_bytes = (directory / f"{name}-tx.json").read_bytes()
    intent = json.loads(intent_bytes)
    transaction = json.loads(transaction_bytes)
    raw = bytes.fromhex(intent["signed_raw"].removeprefix("0x"))
    digest = "0x" + keccak(raw).hex()
    fields = rlp.decode(raw)
    signer = run.Account.recover_transaction(raw)
    run.check(len(fields) == 9 and int.from_bytes(fields[0],"big") == nonce
        and fields[3] == b"" and int.from_bytes(fields[4],"big") == expected_value
        and fields[5] == expected_init and (int.from_bytes(fields[6],"big") - 35)//2 == 42
        and signer.lower() == run.ALITH.address.lower()
        and intent["signed_tx_hash"] == digest and intent["chain_id"] == 42
        and intent["sender"].lower() == signer.lower() and intent["nonce"] == nonce
        and intent["to"] is None and intent["value"] == expected_value
        and intent["input_sha256"] == hashlib.sha256(expected_init).hexdigest()
        and transaction["hash"] == digest and transaction == expected_record,
        "signed deployment journal/manifest mismatch")
    tx = transaction["transaction"]
    receipt = transaction["receipt"]
    address = predicted_create(signer,nonce)
    run.check(tx["hash"].lower() == digest and tx["from"].lower() == signer.lower()
        and tx.get("to") is None and int(tx["nonce"],16) == nonce and int(tx["value"],16) == expected_value
        and int(tx["chainId"],16) == 42 and tx["input"].lower() == "0x"+expected_init.hex()
        and receipt["transactionHash"].lower() == digest and receipt["from"].lower() == signer.lower()
        and receipt.get("to") is None and int(receipt["status"],16) == 1 and receipt["logs"] == []
        and to_checksum_address(receipt["contractAddress"]) == address
        and receipt["blockHash"] == tx["blockHash"] and receipt["blockNumber"] == tx["blockNumber"]
        and receipt["transactionIndex"] == tx["transactionIndex"] and int(receipt["transactionIndex"],16) == 0,
        "CREATE sender, address, block, index or receipt mismatch")
    return transaction


def inspect_deployment_state(node, directory, chain_dir, capture, manifest_sha256):
    """Verify post-CREATE state for review; does not authorize deposits."""
    manifest = directory / "deployment.json"
    manifest_bytes = manifest.read_bytes()
    run.check(hashlib.sha256(manifest_bytes).hexdigest() == manifest_sha256, "deployment manifest pin mismatch")
    dep = load_deployment(node,directory,manifest_bytes)
    plan_path = directory / "plan.json"
    plan_bytes = plan_path.read_bytes()
    run.check(hashlib.sha256(plan_bytes).hexdigest() == dep["plan_sha256"], "plan mismatch")
    plan = json.loads(plan_bytes)
    nonce = plan["verifier_nonce"]
    run.check(dep["verifier"] == plan["verifier"] == predicted_create(run.ALITH.address,nonce)
        and dep["vault"] == plan["vault"] == predicted_create(run.ALITH.address,nonce+1)
        and dep["inbox"] == plan["inbox"] == predicted_create(dep["vault"],1), "CREATE identity mismatch")
    verifier_art = artifact("v6.1.0-498/SP1VerifierGroth16.sol/SP1Verifier.json", "upstream/src/v6.1.0-498/SP1VerifierGroth16.sol")
    vault_art = artifact("NativePublicationRedemption.sol/NativePublicationRedemption.json", "src/NativePublicationRedemption.sol")
    inbox_art = artifact("NativePublicationInbox.sol/NativePublicationInbox.json", "src/NativePublicationInbox.sol")
    verifier_init = bytes.fromhex(verifier_art["bytecode"]["object"].removeprefix("0x"))
    vault_init = bytes.fromhex(vault_art["bytecode"]["object"].removeprefix("0x"))
    run.check(hashlib.sha256(verifier_init).hexdigest() == VERIFIER_INIT_SHA256
        and hashlib.sha256(vault_init).hexdigest() == VAULT_INIT_SHA256, "initcode changed")
    args = bytes.fromhex(dep["constructor_arg_bytes"].removeprefix("0x"))
    verifier_journal = verify_signed_journal(directory,"verifier",nonce,0,verifier_init,dep["verifier_tx"])
    vault_journal = verify_signed_journal(directory,"vault",nonce+1,ED_RAO*WEI_PER_RAO,vault_init+args,dep["vault_tx"])
    run.check(verifier_journal["hash"] == dep["verifier_tx"]["hash"]
        and vault_journal["hash"] == dep["vault_tx"]["hash"], "manifest transaction hash mismatch")
    capture_snapshot = snapshot_capture(capture)
    pre = verify_ancestor(chain_dir,capture,dep["immediate_predeploy_hash"],dep["vault"],
        directory/"immediate-predeploy-alias-proof.json",directory/"immediate-predeploy-code-proof.json",capture_snapshot)
    post = verify_ancestor(chain_dir,capture,dep["deployment_substrate_hash"],dep["vault"],
        directory/"deploy-alias-proof.json",directory/"deploy-code-proof.json",capture_snapshot)
    run.check(pre["finalized_hash"] == post["finalized_hash"]
        and pre["grandpa_export_sha256"] == post["grandpa_export_sha256"]
        and pre["capture_metadata_sha256"] == post["capture_metadata_sha256"]
        and pre["ancestor"]["block_number"] + 1 == post["ancestor"]["block_number"],
        "predeployment block is not the deployment parent")
    root = post["ancestor"]["state_root"]
    block = dep["deployment_substrate_hash"]
    proved = {}
    proof_hashes = {}
    for name,key in [("verifier-code",evm_code_key(dep["verifier"])), ("vault-code",evm_code_key(dep["vault"])),
        ("inbox-code",evm_code_key(dep["inbox"])), ("accepted-root",evm_storage_key(dep["vault"],9)),
        ("accepted-version",evm_storage_key(dep["vault"],10))]:
        proved[name],proof_hashes[name] = optional_proved(chain_dir,root,block,key,directory/f"{name}-proof.json")
    run.check(proved["verifier-code"] is not None and proved["vault-code"] is not None
        and proved["inbox-code"] is not None and proved["accepted-root"] == GENESIS
        and proved["accepted-version"] in (None,bytes(32)), "authenticated deployment state mismatch")
    verifier_code, vault_code, inbox_code = (scale_vec(proved[name]) for name in ("verifier-code","vault-code","inbox-code"))
    run.check(keccak(verifier_code) == VERIFIER_HASH, "authenticated verifier code mismatch")
    account = byte32(dep["vault_native"]); spec = unified_context.execution_spec(account.hex())
    verify_runtime(vault_code,vault_art,VAULT_TEMPLATE_SHA256,VAULT_REFS_SHA256,
        vault_immutable_words(dep["verifier"],dep["inbox"],spec,keccak(inbox_code)))
    verify_runtime(inbox_code,inbox_art,INBOX_TEMPLATE_SHA256,INBOX_REFS_SHA256,
        inbox_immutable_words(dep["verifier"],dep["vault"]))
    # Authenticate the deployment-block reserve and empty-state facts, rather
    # than promoting deployment-time RPC readbacks to chain evidence.
    strict = chain_dir/"deployment-strict-proofs"
    account_value,account_hash = optional_proved(chain_dir,root,block,system_account_key(account),strict/"account.json")
    head_value,head_hash = optional_proved(chain_dir,root,block,evm_storage_key(dep["vault"],1),strict/"vault_slot1.json")
    count_value,count_hash = optional_proved(chain_dir,root,block,evm_storage_key(dep["inbox"],0),strict/"inbox_slot0.json")
    run.check(account_value is not None, "vault native account absent")
    reserve = decode_account_info_v498(account_value)
    run.check(reserve["free"] == ED_RAO and reserve["reserved"] == 0 and reserve["frozen"] == 0
        and reserve["providers"] > 0, "authenticated reserve mismatch")
    run.check(head_value in (None,bytes(32)) and count_value == (1).to_bytes(32,"big"),
        "authenticated genesis head or inbox length mismatch")
    proof_hashes.update({"vault-native-account":account_hash,"accepted-head":head_hash,"inbox-records-length":count_hash})
    for address, code in [(dep["verifier"],verifier_code),(dep["vault"],vault_code),(dep["inbox"],inbox_code)]:
        run.check(bytes.fromhex(node.rpc("eth_getCode",address,"latest").removeprefix("0x")) == code,
            "live code differs from authenticated deployment")
    run.check(node.rpc("state_getStorage",alias_key(dep["vault"])) is None
        and mapped(node,dep["vault"]) == account == legacy_account(dep["vault"]), "live alias mismatch")
    run.check(call(node,dep["vault"],"acceptedRoot()",(),["bytes32"])[0] == GENESIS
        and call(node,dep["vault"],"acceptedVersion()",(),["uint64"])[0] == 0
        and call(node,dep["vault"],"acceptedHead()",(),["bytes32"])[0] == bytes(32)
        and call(node,dep["inbox"],"count()",(),["uint64"])[0] == 0,
        "live pair no longer at empty genesis")
    return dep, {"scope":"read-only deployment state inspection; not deposit authorization",
        "predeploy":pre, "deploy":post,
        "deployment_manifest_sha256":manifest_sha256,
        "deployment_storage_proof_sha256":proof_hashes,
        "authenticated_vault_account_info":reserve,
        "authenticated_inbox_records_length":1,
        "verifier_runtime_sha256":hashlib.sha256(verifier_code).hexdigest(),
        "vault_runtime_sha256":hashlib.sha256(vault_code).hexdigest(),
        "inbox_runtime_sha256":hashlib.sha256(inbox_code).hexdigest()}


def verify_deployment_gate(node, directory, chain_dir, capture, manifest_sha256):
    inspect_deployment_state(node, directory, chain_dir, capture, manifest_sha256)
    # Authenticated CREATE receipt checks and deferred-hook audit must be
    # integrated and independently reviewed before permitting deposits.
    raise ValueError("deployment transaction inclusion verification not integrated")


def deposit_phase(node, directory, chain_dir, capture, manifest_sha256):
    # Never re-sign or rebroadcast a deposit on re-entry. An existing intent
    # may represent a broadcast whose receipt is not yet visible; use recover.
    run.check(not any((directory / f"deposit-{index}-intent.json").exists() for index in range(2)),
        "deposit intent already exists; use read-only recovery")
    dep = verify_deployment_gate(node, directory, chain_dir, capture, manifest_sha256)
    vault, inbox = dep["vault"], dep["inbox"]
    count = call(node,inbox,"count()",(),["uint64"])[0]
    run.check(call(node,vault,"acceptedHeight()",(),["uint64"])[0] == 0 and count <= 2,
        "deposit phase requires the unadvanced closed fixture")
    vault_account = byte32(dep["vault_native"])
    prefix = bytes(32)
    rows = []
    for index,(receiver, amount) in enumerate([(OWNER,100_000),(SPONSOR,1_000_000_000)]):
        journal = directory / f"deposit-{index}-intent.json"
        if index < count:
            run.check(journal.exists(), "existing deposit has no authorized journal")
        nonce = (json.loads(journal.read_text())["nonce"] if journal.exists()
            else int(node.rpc("eth_getTransactionCount",run.ALITH.address,"latest"),16))
        result = tx(node,inbox,run.data("append(bytes32)",receiver),amount*WEI_PER_RAO,nonce,journal)
        write_same_or_new(directory / f"deposit-{index}-tx.json",result)
        expect_success(result,f"deposit {index}")
        block = int(result["receipt"]["blockNumber"],16)
        run.check(block > 0, "invalid deposit block")
        before = native_balance(node,vault_account,hex(block-1))
        after = native_balance(node,vault_account,hex(block))
        refund = mapped(node,run.ALITH.address,hex(block))
        run.check(after-before == amount, "vault native deposit delta mismatch")
        rows.append((receiver,refund,amount))
        prefix = hashlib.sha256(b"ranvier/tao-deposit/v1\0" + INSTANCE + prefix + index.to_bytes(8,"big")
            + receiver + refund + amount.to_bytes(8,"big")).digest()
        observed = call(node,inbox,"prefix(uint64)",(index+1,),["bytes32","uint128"],hex(block))
        run.check(observed == (prefix,sum(row[2] for row in rows)), "recorded prefix mismatch")
    run.check(call(node,inbox,"count()",(),["uint64"])[0] == 2, "unexpected final deposit count")
    payload, digest, total = deposit_input(rows)
    run.check(digest == prefix and total == 1_000_100_000, "deposit witness mismatch")
    input_path = directory / "issuance-input.bcs"
    if input_path.exists():
        run.check(input_path.read_bytes() == payload, "existing deposit input differs")
    else:
        with input_path.open("xb") as f:
            f.write(payload); f.flush(); os.fsync(f.fileno())
    write_same_or_new(directory / "deposits.json", {"scope":"RPC observation; not finalized", "records":[
        {"receiver":r, "refund":a, "amount":n} for r,a,n in rows],
        "prefix_digest":digest, "cumulative_rao":total, "input_sha256":hashlib.sha256(payload).hexdigest(),
        "input_sha3":hashlib.sha3_256(payload).hexdigest()})


def recover(node, journal_path):
    """Read-only recovery; never re-sign or re-broadcast a transaction."""
    intent = json.loads(journal_path.read_text())
    raw = bytes.fromhex(intent["signed_raw"].removeprefix("0x"))
    txhash = "0x" + keccak(raw).hex()
    run.check(txhash == intent["signed_tx_hash"] and run.Account.recover_transaction(raw).lower()
        == run.ALITH.address.lower(), "invalid journal signature or hash")
    receipt = node.rpc("eth_getTransactionReceipt",txhash)
    transaction = node.rpc("eth_getTransactionByHash",txhash)
    if transaction is not None:
        run.check(transaction["hash"].lower() == txhash
            and transaction["from"].lower() == run.ALITH.address.lower()
            and int(transaction["nonce"],16) == intent["nonce"]
            and int(transaction["value"],16) == intent["value"]
            and (transaction.get("to") or "").lower() == (intent["to"] or "").lower()
            and hashlib.sha256(bytes.fromhex(transaction["input"].removeprefix("0x"))).hexdigest() == intent["input_sha256"],
            "recovered transaction does not match intent")
    if receipt is not None:
        run.check(receipt["transactionHash"].lower() == txhash, "recovered receipt hash mismatch")
    print(json.dumps({"hash":txhash,"receipt":receipt,"transaction":transaction},indent=2))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("chain_dir",type=Path)
    sub = parser.add_subparsers(dest="phase",required=True)
    d = sub.add_parser("plan")
    d.add_argument("elf",type=Path,help="exact locally qualified guest ELF")
    d.add_argument("output",type=Path,help="new evidence directory")
    d = sub.add_parser("deploy")
    d.add_argument("output",type=Path,help="existing pinned plan directory")
    d.add_argument("plan_sha256")
    d.add_argument("capture",type=Path,help="latest justified GRANDPA export")
    d.add_argument("alias_proof",type=Path)
    d.add_argument("runtime_proof",type=Path)
    d = sub.add_parser("deposit")
    d.add_argument("output",type=Path,help="existing pinned deployment directory")
    d.add_argument("manifest_sha256")
    d.add_argument("capture",type=Path,help="postdeploy GRANDPA export")
    d = sub.add_parser("recover")
    d.add_argument("journal",type=Path)
    args = parser.parse_args()
    chain_dir = args.chain_dir.resolve()
    run.check(chain_dir == Path("/Users/junhoyeo/ranvier-worktrees/205-private-settlement-chain-2678cb"),
        "not the canonical authorized chain directory")
    # All value-bearing phases require the same cooperating-writer lock.
    with (chain_dir / "alith-signer.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        node = check_chain(chain_dir)
        if args.phase == "plan":
            run.check(not args.output.exists(), "output already exists")
            run.check(hashlib.sha256(args.elf.read_bytes()).hexdigest() == ELF_SHA256, "wrong guest ELF")
            args.output.mkdir(parents=True)
            plan_deployment(node,args.output,CONTAINER_ID)
        elif args.phase == "deploy":
            deployment(node,chain_dir,args.output.resolve(),args.plan_sha256,
                args.capture.resolve(),args.alias_proof.resolve(),args.runtime_proof.resolve(),CONTAINER_ID)
        elif args.phase == "deposit":
            deposit_phase(node,args.output.resolve(),chain_dir,args.capture.resolve(),args.manifest_sha256)
        else:
            recover(node,args.journal.resolve())

if __name__ == "__main__":
    main()
