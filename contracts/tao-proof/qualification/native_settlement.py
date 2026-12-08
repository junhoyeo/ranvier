# /// script
# requires-python = ">=3.11"
# dependencies = ["eth-account==0.13.7", "xxhash==3.6.0"]
# ///
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Private #205 native-node adapter. No deposits until separate gate review.

This is restricted to the owner-designated local run, its exact supervisor,
node binary, pinned runner code and loopback socket. It does not accept a URL.
The OS sandbox denies outbound network; inbound isolation relies on configured
loopback binds, repeated socket checks and exclusive trusted-local operation.
The previous Docker CREATE authorization does not apply to this adapter.
"""
import argparse
import fcntl
import hashlib
import json
import sys
import types
from dataclasses import dataclass
from pathlib import Path

import rlp
import private_settlement as core

RUN_DIR = Path("/Users/junhoyeo/ranvier-worktrees/205-native-pilot-4bfd547f")
# Read-only checker from independently reviewed #267; the running supervisor
# continues to use its original, untouched e8d5eaa source.
RUNNER_DIR = Path("/Users/junhoyeo/ranvier-worktrees/205-native-validated-metadata/qualification/subtensor-grandpa-finality")
RUN_META_SHA256 = "aaf41fabe0464fbf5aac8e274643ac006683dfd26b4ddf5c2b758084a15fafad"
NODE_SHA256 = "7f6fa5ff77bd71d4479b87e2d0be6983c5227858515cd785d90fd02f91123b05"
SPEC_SHA256 = "408c211359eb8db66de568dd092fb3b64cf77cdefa96f4506f4774f415ce7d16"
RUNNER_SHA256 = {
    "capture_grandpa":"923f6ce51cea6f3809fe562a0499b08a9a0c5a83eba464cec604f49c5e78f1a9",
    "live_chain":"6a76c33b185694256184735b58e5415bd6afd8746026841fefcf030f6efb5a71",
    "native_chain":"806a5b5ebfebc208e9466430661ffb17d2e61cb7c58053fd58d99442ab70dba2",
}
RUN_ID = "native-manifest-sha256:" + RUN_META_SHA256
# These calls are confined to the inbox of the designated native deployment.
DEPOSIT_INBOX = "0x5eBA1C5821de8FC5DB70336b286C226120dFf497"
DEPOSIT_EVIDENCE = RUN_DIR / "settlement-evidence-aeae435"


def load_pinned_runner():
    # Load the verified source bytes directly rather than relying on a possibly
    # stale or substituted .pyc. No user-selected runner path or module.
    loaded = {}
    for name,digest in RUNNER_SHA256.items():
        path = RUNNER_DIR / (name + ".py")
        source = path.read_bytes()
        core.run.check(hashlib.sha256(source).hexdigest() == digest, "runner source mismatch")
        core.run.check(name not in sys.modules, "runner module already loaded")
        module = types.ModuleType(name)
        module.__file__ = str(path)
        sys.modules[name] = module
        exec(compile(source,str(path),"exec"),module.__dict__)
        loaded[name] = module
    return loaded["native_chain"],loaded["live_chain"]


@dataclass(frozen=True)
class DepositAuthorizationContext:
    """Input from a future verified gate; this object is not proof by itself."""
    start_nonce: int
    index: int
    expected_hash: str


def verify_signed_deposit_intent(intent_bytes, *, signer, chain_id, nonce, inbox, value, calldata,
                                 gas_price, gas):
    """Validate a signed legacy journal snapshot against caller-supplied pins.

    This checks the signature and journal consistency, not finality, receipt,
    state, provenance of the pins, or authorization to send a transaction.
    """
    intent = json.loads(intent_bytes)
    raw_hex = intent["signed_raw"]
    core.run.check(isinstance(raw_hex, str) and raw_hex.startswith("0x"), "invalid signed raw bytes")
    raw = bytes.fromhex(raw_hex[2:])
    fields = rlp.decode(raw)
    core.run.check(isinstance(fields, list) and len(fields) == 9
        and all(isinstance(field, bytes) for field in fields), "invalid legacy signed transaction")
    numeric = (0, 1, 2, 4, 6, 7, 8)
    canonical = all(fields[i] == b"" or fields[i][0] != 0 for i in numeric)
    tx_nonce, tx_gas_price, tx_gas, tx_value, v, r, signature_s = [
        int.from_bytes(fields[i], "big") for i in numeric]
    order = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
    digest = "0x" + core.keccak(raw).hex()
    core.run.check(type(chain_id) is int and chain_id >= 0 and type(nonce) is int and nonce >= 0
        and type(value) is int and value >= 0 and type(gas_price) is int and gas_price >= 0
        and type(gas) is int and gas >= 0 and isinstance(calldata, bytes)
        and rlp.encode(fields) == raw and canonical and raw_hex == "0x" + raw.hex()
        and tx_nonce == nonce and tx_gas_price == gas_price and tx_gas == gas
        and len(fields[3]) == 20 and fields[3] == bytes.fromhex(inbox.removeprefix("0x"))
        and tx_value == value and fields[5] == calldata
        and v in (chain_id * 2 + 35, chain_id * 2 + 36)
        and 0 < r < order and 0 < signature_s <= order // 2
        and core.run.Account.recover_transaction(raw).lower() == signer.lower()
        and type(intent.get("chain_id")) is int and intent["chain_id"] == chain_id
        and type(intent.get("nonce")) is int and type(intent.get("value")) is int
        and intent.get("sender") == signer and intent.get("nonce") == nonce
        and intent.get("to") == inbox and intent.get("value") == value
        and intent.get("input_sha256") == hashlib.sha256(calldata).hexdigest()
        and intent.get("signed_tx_hash") == digest,
        "deposit intent does not match the expected signed payload")
    return digest


def verify_dev_raw(raw_hex, directory, deposit_context=None):
    raw = bytes.fromhex(raw_hex.removeprefix("0x"))
    fields = rlp.decode(raw)
    core.run.check(len(fields) == 9 and (int.from_bytes(fields[6],"big")-35)//2 == 42
        and core.run.Account.recover_transaction(raw).lower() == core.run.ALITH.address.lower(),
        "raw transaction is not the fixed chain-42 dev signer")
    digest = "0x" + core.keccak(raw).hex()
    journals = [directory / name for name in (
        "verifier-intent.json", "vault-intent.json", "deposit-0-intent.json", "deposit-1-intent.json")]
    matches = []
    for path in journals:
        if path.exists():
            intent_bytes = path.read_bytes()
            intent = json.loads(intent_bytes)
            if intent.get("signed_tx_hash") == digest and intent.get("signed_raw") == "0x"+raw.hex():
                matches.append((path.name, intent_bytes))
    core.run.check(len(matches) == 1, "raw transaction lacks exactly one fsynced intent")
    name, intent_bytes = matches[0]
    if name in ("verifier-intent.json", "vault-intent.json"):
        core.run.check(deposit_context is None and fields[3] == b"",
            "CREATE intent cannot authorize a call or a deposit context")
        return

    index = 0 if name == "deposit-0-intent.json" else 1
    receiver, amount = ((core.OWNER, 100_000), (core.SPONSOR, 1_000_000_000))[index]
    payload = core.run.data("append(bytes32)", receiver)
    core.run.check(isinstance(deposit_context, DepositAuthorizationContext)
        and type(deposit_context.start_nonce) is int and deposit_context.start_nonce == 2
        and type(deposit_context.index) is int and deposit_context.index == index
        and deposit_context.expected_hash == digest
        and directory.resolve() == DEPOSIT_EVIDENCE.resolve(),
        "deposit authorization context unavailable or mismatched")
    verified_hash = verify_signed_deposit_intent(intent_bytes, signer=core.run.ALITH.address,
        chain_id=42, nonce=deposit_context.start_nonce + index, inbox=DEPOSIT_INBOX,
        value=amount * core.WEI_PER_RAO, calldata=bytes.fromhex(payload.removeprefix("0x")),
        gas_price=20_000_000_000, gas=10_000_000)
    core.run.check(verified_hash == digest, "signed payload differs from authorized transaction")


class CheckedNode:
    def __init__(self, native, live, directory, evidence):
        self.native,self.live,self.directory,self.evidence = native,live,directory,evidence

    def checked(self):
        manifest = self.directory / "native-chain.json"
        manifest_bytes = manifest.read_bytes()
        core.run.check(hashlib.sha256(manifest_bytes).hexdigest() == RUN_META_SHA256,
            "native run manifest changed")
        meta = json.loads(manifest_bytes)
        core.run.check(meta["pid"] == 47161 and meta["supervisor_pid"] == 47160
            and meta["binary_sha256"] == NODE_SHA256 and meta["spec_sha256"] == SPEC_SHA256
            and meta["runtime_sha256"] == core.WASM_SHA256 and meta["authority"] == "//One"
            and meta["rpc_port"] == 55998 and meta["sandbox_profile"] == self.native.PROFILE,
            "native process/profile pin mismatch")
        # The reviewed #267 API consumes precisely the parsed, hash-checked
        # snapshot instead of reopening the mutable run manifest.
        node = self.native.checked_node(self.directory, validated_meta=meta)
        self.live.check_identity(node)
        current = node.rpc("state_getRuntimeVersion")
        core.run.check(current["specVersion"] == 498 and current["stateVersion"] == 1
            and current["transactionVersion"] == 2
            and node.rpc("state_getStorageHash","0x3a636f6465") == core.LIVE_CODE_HASH,
            "live native runtime changed")
        return node

    def batch(self, calls):
        for method,params in calls:
            core.run.check(method in self.native.ALLOWED or method == "eth_sendRawTransaction", "RPC method not allowed")
            if method == "eth_sendRawTransaction":
                core.run.check(len(params) == 1, "invalid raw transaction request")
                verify_dev_raw(params[0],self.evidence)
        node = self.checked()
        rows = node.batch(calls)
        self.checked()
        return rows

    def rpc(self, method, *args):
        row, = self.batch([(method,list(args))])
        core.run.check("result" in row,row)
        return row["result"]


def in_run(path):
    value = path.resolve()
    core.run.check(value.is_relative_to(RUN_DIR.resolve()), "path outside authorized run directory")
    return value


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="phase",required=True)
    a = sub.add_parser("plan"); a.add_argument("elf",type=Path); a.add_argument("output",type=Path)
    a = sub.add_parser("deploy"); a.add_argument("output",type=Path); a.add_argument("plan_sha256")
    a.add_argument("capture",type=Path); a.add_argument("alias_proof",type=Path); a.add_argument("runtime_proof",type=Path)
    a = sub.add_parser("recover"); a.add_argument("output",type=Path); a.add_argument("journal",type=Path)
    args = parser.parse_args()
    native,live = load_pinned_runner()
    evidence = in_run(args.output)
    with (RUN_DIR / "alith-signer.lock").open("a") as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        node = CheckedNode(native,live,RUN_DIR,evidence)
        if args.phase == "plan":
            core.run.check(not evidence.exists(), "output already exists")
            core.run.check(hashlib.sha256(args.elf.read_bytes()).hexdigest() == core.ELF_SHA256, "wrong guest ELF")
            evidence.mkdir(parents=True)
            core.plan_deployment(node,evidence,RUN_ID)
        elif args.phase == "deploy":
            core.deployment(node,RUN_DIR,evidence,args.plan_sha256,in_run(args.capture),
                in_run(args.alias_proof),in_run(args.runtime_proof),RUN_ID)
        else:
            core.recover(node,in_run(args.journal))

if __name__ == "__main__":
    main()
