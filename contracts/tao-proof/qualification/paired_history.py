# /// script
# requires-python = ">=3.11"
# dependencies = ["eth-account==0.13.7", "xxhash==3.6.0"]
# ///
"""Paired-inbox/settlement same-history runner on a disposable private 498 chain.

One network-isolated spec-498 container; three bounded jobs in one session:
precompile known-answer probes, a v6.1 0x09 port control, and the born-pinned
redemption pair driven through real deposits, a real publication, and a
fail-closed proof submission bound to the exact same deposit history.

Actual versus synthetic, stated exactly:
- publication ID: actual. Derived on chain by the deployed inbox from the
  container's real chain ID, block height, timestamp and deposit prefix.
- vkey: the actual pinned upstream SP1 fixture program key
  0x004a55ed... . It is an SP1 program key, not a Ranvier v2 guest key; no
  v2 guest exists.
- precompile probes: actual known answers against the real runtime.
- proof: none. The submission uses a well-formed but wrong-vk-root proof and
  must fail at the real pinned verifier with InvalidVkRoot, never at an
  admission check. This is a fail-closed control, not a mock acceptance.
- instance, executionSpec, feePolicy, roots: synthetic development constants.
No payout, no accepted head, no mint, no public chain, no network egress.

Usage: uv run --offline paired_history.py <subtensor.wasm> <report.json>
Run from this directory. Requires the pinned local Docker image and a
from-scratch `forge build` of this package (the runner performs it).
"""

import hashlib
import json
import secrets
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from eth_abi import decode, encode
from eth_utils import keccak, to_checksum_address
from eth_utils.abi import collapse_if_tuple

import run

sys.path.insert(0, str(run.ROOT))
import generate_vectors as gv

WASM_SHA = run.SHA256
GENESIS = "0x3b583a9dd0bc8348551c8595b88b0b9da166f2c6a78383cd2a268abd61133650"
IMAGE = run.IMAGE
BINARY = run.BINARY
BALANCE_PRECOMPILE = "0x000000000000000000000000000000000000080E"

INSTANCE = (3).to_bytes(32, "big")
VKEY = bytes.fromhex("004a55ed3c7a07d0233a027278a8b7ff8681ffbd5d1ec4795c18966f6e693090")
EXECUTION_SPEC = (4).to_bytes(32, "big")
FEE_POLICY = (5).to_bytes(32, "big")
GENESIS_ROOT = (24).to_bytes(32, "big")
GENESIS_VERSION = 100
INBOX_EPOCH, MATURITY, WINDOW, LIMIT = 7, 2, 50, 4
# The pinned runtime's actual native existential deposit, measured on the
# isolated chain: value transfers of whole rao settle natively with
# keep-alive semantics, so an account must hold at least 500 rao (499 fails,
# 500 succeeds) for any >= 1 rao transfer to it to land. A 1-rao reserve --
# the unit-test value -- reverts the funding at native settlement. This is
# the deployment-review constant NATIVE-PUBLICATION-REDEMPTION.md requires.
ED_RESERVE = 500
ORDERED = (2).to_bytes(32, "big")
RECEIVER = (4).to_bytes(32, "big")
PROOF_SYSTEM = hashlib.sha256(b"ranvier/proof-system/sp1-groth16/v6.1.0\x00").digest()
PUBLICATION_V2_DOMAIN = b"ranvier/tao-proof/publication/v2\x00"
V61_TAG = bytes.fromhex("4388a21c")
EXPECTED_VK_ROOT = bytes.fromhex("002f850ee998974d6cc00e50cd0814b098c05bfade466d28573240d057f25352")

SELECTORS = {
    name: keccak(text=sig)[:4]
    for name, sig in {
        "UnfundedEdReserve": "UnfundedEdReserve()",
        "ProofInvalid": "ProofInvalid()",
        "InvalidProof": "InvalidProof()",
        "InvalidVkRoot": "InvalidVkRoot()",
        "WrongVerifierSelector": "WrongVerifierSelector(bytes4,bytes4)",
        "DepositRecordMismatch": "DepositRecordMismatch()",
        "NoAcceptedHead": "NoAcceptedHead()",
        "Invalid": "Invalid()",
        "NativeBalanceMismatch": "NativeBalanceMismatch()",
    }.items()
}

ALT_BN128_P = 21888242871839275222246405745257275088696311157297823662689037894645226208583
ALT_BN128_G = (1, 2)


def artifact(name, source_rel):
    path = run.ROOT / "out" / name
    a = json.loads(path.read_text())
    source = (run.ROOT / source_rel).read_bytes()
    expected = a["metadata"]["sources"][source_rel]["keccak256"]
    run.check("0x" + keccak(source).hex() == expected, f"stale artifact: {name}")
    run.check(a["metadata"]["compiler"]["version"].startswith("0.8.30+"), f"wrong compiler: {name}")
    return a


def entry(abi, name):
    if name == "":
        return next(x for x in abi if x.get("type") == "constructor")
    return next(x for x in abi if x.get("name") == name)


def calldata(abi, name, values):
    e = entry(abi, name)
    types = [collapse_if_tuple(x) for x in e["inputs"]]
    sig = name + "(" + ",".join(types) + ")"
    return "0x" + (keccak(text=sig)[:4] + encode(types, values)).hex()


def send(node, to, payload, label, expect, value=0):
    request = {"from": run.ALITH.address, "data": payload, "value": hex(value), "gas": hex(10_000_000)}
    if to:
        request["to"] = to
    receipt = node.tx(to, payload, expect, label, value)
    revert = None
    if int(receipt["status"], 16) == 0:
        block = int(receipt["blockNumber"], 16)
        row = node.batch([("eth_call", [request, hex(block - 1)])])[0]
        if "error" in row:
            revert = row["error"].get("data") or row["error"].get("message")
        else:
            revert = row.get("result")
    return receipt, revert


def call(node, to, payload, block="latest"):
    row = node.batch([("eth_call", [{"to": to, "data": payload, "from": run.ALITH.address}, block])])[0]
    run.check("result" in row, row)
    return row["result"]


def raw_call(node, to, payload, block="latest"):
    return bytes.fromhex(call(node, to, payload, block)[2:])


def native_free(node, address):
    account = node.get(run.MAPPING, "addressMapping(address)", (address,), ["bytes32"])[0]
    return node.get(BALANCE_PRECOMPILE, "getFreeBalance(bytes32)", (account,), ["uint256"])[0]


def point(x, y):
    return x.to_bytes(32, "big") + y.to_bytes(32, "big")


def double(p):
    x, y = p
    lam = (3 * x * x) * pow(2 * y, ALT_BN128_P - 2, ALT_BN128_P) % ALT_BN128_P
    x3 = (lam * lam - 2 * x) % ALT_BN128_P
    y3 = (lam * (x - x3) - y) % ALT_BN128_P
    return x3, y3


def mapping_probes(node, report):
    """Known-answer probes of the spec-498 precompile layout the Groth16
    verifier depends on: MODEXP 0x05, MUL 0x07, VERIFY 0x08, ADD 0x09, and
    the 0x06 dispatch reservation."""
    g2 = double(ALT_BN128_G)
    g1 = point(*ALT_BN128_G)
    ecadd_input = "0x" + (g1 + g1).hex()
    expected_add = "0x" + point(*g2).hex()
    ecmul_input = "0x" + (g1 + (2).to_bytes(32, "big")).hex()
    pairing_identity = "0x" + (g1 + bytes(128)).hex()
    modexp_input = "0x" + (
        (1).to_bytes(32, "big") + (3).to_bytes(32, "big") + (1).to_bytes(32, "big")
        + bytes([3]) + (0x010001).to_bytes(3, "big") + bytes([97])
    ).hex()
    # EIP-198 returns a result the width of the modulus: one byte here.
    expected_modexp = "0x" + bytes([pow(3, 0x010001, 97)]).hex()

    def at(address, data):
        return call(node, address, data)

    def raw(address, data):
        return node.batch([("eth_call", [{"to": address, "data": data, "from": run.ALITH.address}, "latest"])])[0]

    probes = {}
    result = at("0x" + "09".zfill(40), ecadd_input)
    run.check(result == expected_add, ("0x09 ECADD mismatch", result, expected_add))
    probes["ecadd_0x09"] = {"input": ecadd_input, "output": result, "expected": expected_add}
    row06 = raw("0x" + "06".zfill(40), ecadd_input)
    result06 = row06.get("result") if "result" in row06 else row06.get("error", {}).get("data")
    run.check(result06 != expected_add, "0x06 returned the ECADD answer; mapping collapse")
    probes["dispatch_0x06_not_ecadd"] = {"input": ecadd_input, "response": str(result06)[:80]}
    result = at("0x" + "07".zfill(40), ecmul_input)
    run.check(result == expected_add, ("0x07 ECMUL mismatch", result))
    probes["ecmul_0x07"] = {"input": ecmul_input, "output": result}
    row08 = raw("0x" + "08".zfill(40), pairing_identity)
    if "result" in row08:
        result08 = row08["result"]
        probes["pairing_0x08_identity_pair"] = {"input": pairing_identity, "output": result08}
    else:
        empty = raw("0x" + "08".zfill(40), "0x")
        run.check("result" in empty and int(empty["result"], 16) == 1, ("0x08 empty pairing fallback", empty))
        result08 = empty["result"]
        probes["pairing_0x08_empty_input"] = {"output": result08}
    run.check(int(result08, 16) == 1, ("0x08 pairing mismatch", result08))
    row = node.batch([("eth_call", [{"to": "0x" + "08".zfill(40), "data": "0x" + (g1 + bytes(96)).hex(), "from": run.ALITH.address}, "latest"])])[0]
    run.check("error" in row, ("0x08 accepted a truncated pair", row))
    probes["pairing_0x08_truncated_rejects"] = True
    result = at("0x" + "05".zfill(40), modexp_input)
    run.check(result == expected_modexp, ("0x05 MODEXP mismatch", result))
    probes["modexp_0x05"] = {"input": modexp_input, "output": result, "expected": expected_modexp}
    report["precompile_probes"] = probes
    report["precompile_probe_note"] = (
        "Actual known answers against the isolated runtime: alt_bn128 addition serves 0x09"
        " (G+G=2G), multiplication serves 0x07 (2*G), the pairing check serves 0x08"
        " (identity pair returns 1, truncated input rejects), modexp serves 0x05, and the"
        " 0x06 dispatch reservation does not answer ECADD. The v498 map the SP1 verifier"
        " port targets is confirmed at the precompile level."
    )


def build_v61_port(tmp):
    """Build the v6.1 verifier with PRECOMPILE_ADD 0x06 -> 0x09 from the
    digest-checked vendored sources; no network, no vendored-file edits."""
    digests = {
        "Groth16Verifier.sol": "01ab92508b9d56556ee247c7cb6b2ebd9c17835a4618896462b2a3a8708a50bf",
        "SP1VerifierGroth16.sol": "48e1db5baca3b102242ebd88280b3689a088076688146cd0d98876f5dacb76d0",
        "ISP1Verifier.sol": "9e918032a5aa799c1319b14b013154d6a40ca6e5f2267c9f540560abd7fd7689",
    }
    project = Path(tmp)
    (project / "inputs/src/v6.1.0").mkdir(parents=True)
    for name, digest in digests.items():
        rel = f"upstream/src/v6.1.0/{name}" if name != "ISP1Verifier.sol" else "upstream/src/ISP1Verifier.sol"
        data = (run.ROOT / rel).read_bytes()
        run.check(hashlib.sha256(data).hexdigest() == digest, f"vendored v6.1 source digest mismatch: {name}")
        dest = project / "inputs/src/v6.1.0" / name if name != "ISP1Verifier.sol" else project / "inputs/src/ISP1Verifier.sol"
        if name == "Groth16Verifier.sol":
            old = b"uint256 constant PRECOMPILE_ADD = 0x06;"
            run.check(data.count(old) == 1, "ECADD constant count changed in v6.1")
            data = data.replace(old, b"uint256 constant PRECOMPILE_ADD = 0x09;")
        dest.write_bytes(data)
    (project / "foundry.toml").write_text(
        "[profile.default]\nsrc = \"inputs/src\"\nlibs = []\nsolc_version = \"0.8.30\"\n"
        "evm_version = \"paris\"\noptimizer = true\noptimizer_runs = 200\n"
    )
    run.run(["forge", "build", "--offline", "--quiet"], cwd=project, timeout=300)
    artifact_path = project / "out/SP1VerifierGroth16.sol/SP1Verifier.json"
    return json.loads(artifact_path.read_text())


def v61_port_control(node, report, tmp):
    """Deploy the v6.1 0x09 port on the 498 chain, pin its code identity, and
    show the genuine v6.0 fixture fails closed under it. No v6.1 fixture
    exists locally, so no positive v6.1 verification is claimed."""
    a = build_v61_port(tmp)
    runtime = a["deployedBytecode"]["object"][2:]
    receipt, _ = send(node, None, a["bytecode"]["object"], "deploy v6.1 0x09 port verifier", True)
    port = to_checksum_address(receipt["contractAddress"])
    code = node.rpc("eth_getCode", port, "latest")
    run.check(code[2:] == runtime, "deployed v6.1 port code mismatch")
    port_hash = keccak(bytes.fromhex(code[2:]))
    version = call(node, port, run.data("VERSION()", ))
    run.check(decode(["string"], bytes.fromhex(version[2:]))[0] == "v6.1.0", "port version mismatch")
    fixture = json.loads((run.ROOT / "test/vectors/upstream-groth16-fixture.json").read_text())
    run.check(
        hashlib.sha256((run.ROOT / "test/vectors/upstream-groth16-fixture.json").read_bytes()).hexdigest()
        == "ee35af16543ee044e6a9600251cc0767ebc268d2bd7530b82fbdb2dbca4de799",
        "fixture digest mismatch",
    )
    payload = run.data(
        "verifyProof(bytes32,bytes,bytes)",
        bytes.fromhex(fixture["vkey"][2:]),
        bytes.fromhex(fixture["publicValues"][2:]),
        bytes.fromhex(fixture["proof"][2:]),
    )
    negative = {}
    row = node.batch([("eth_call", [{"to": port, "data": payload, "from": run.ALITH.address}, "latest"])])[0]
    data = row.get("error", {}).get("data") if "error" in row else row.get("result")
    negative["v60_fixture"] = data
    run.check(
        data and data.startswith("0x" + SELECTORS["WrongVerifierSelector"].hex()),
        ("v6.0 fixture under v6.1 port must fail at the selector", data),
    )
    report["v61_port"] = {
        "address": port,
        "runtime_codehash": "0x" + port_hash.hex(),
        "runtime_bytes": len(runtime) // 2,
        "version": "v6.1.0",
        "pipeline": "port project: solc 0.8.30, Paris, optimizer 200 runs, no via_ir (matches the qualified v6.0 port)",
        "cross_version_negative": negative,
        "limitations": (
            "No pinned v6.1 release fixture exists locally and no proving is attempted, so"
            " no positive v6.1 proof verification on the 498 target is claimed. The mapping"
            " is qualified at the precompile level (see precompile_probes) plus deployment"
            " code identity and fail-closed cross-version behavior."
        ),
    }
    return port


def paired_cases(node, report):
    """Deploy the born-pinned redemption pair, deposit through the real
    precompiles, publish actually, and submit a statement bound to the exact
    same deposit history: admission must pass and the real pinned verifier
    must reject the wrong-vk-root proof."""
    verifier_artifact = artifact("v6.1.0-498/SP1VerifierGroth16.sol/SP1Verifier.json", "upstream/src/v6.1.0-498/SP1VerifierGroth16.sol")
    redemption_artifact = artifact("NativePublicationRedemption.sol/NativePublicationRedemption.json", "src/NativePublicationRedemption.sol")
    receipt, _ = send(node, None, verifier_artifact["bytecode"]["object"], "deploy pinned via-ir v6.1 verifier", True)
    verifier = to_checksum_address(receipt["contractAddress"])
    vcode = node.rpc("eth_getCode", verifier, "latest")
    vhash = keccak(bytes.fromhex(vcode[2:]))
    run.check(vcode[2:] == verifier_artifact["deployedBytecode"]["object"][2:], "deployed verifier code mismatch")
    run.check(vhash.hex() == "aaf10f2e6718e4ed6bfb84b14a5f6f4fab73179c111d9c5fa06d48b271ab15cc", "verifier runtime pin changed")

    abi = redemption_artifact["abi"]
    ctor = entry(abi, "")
    ctor_types = [collapse_if_tuple(x) for x in ctor["inputs"]]
    args = encode(ctor_types, [
        INSTANCE, VKEY, PROOF_SYSTEM, EXECUTION_SPEC, FEE_POLICY, verifier, vhash,
        GENESIS_ROOT, GENESIS_VERSION, INBOX_EPOCH, MATURITY, WINDOW, LIMIT, ED_RESERVE,
    ])
    receipt, revert = send(node, None, redemption_artifact["bytecode"]["object"] + args.hex(),
                           "deploy born-pinned redemption pair (exact ed funding)", True, value=ED_RESERVE * 10**9)
    vault = to_checksum_address(receipt["contractAddress"])

    inbox = to_checksum_address(decode(["address"], raw_call(node, vault, run.data("publications()")))[0])
    pinned = {
        "vault": vault,
        "inbox": inbox,
        "verifier": verifier,
        "verifier_codehash": "0x" + vhash.hex(),
    }
    inbox_codehash = decode(["bytes32"], raw_call(node, vault, run.data("INBOX_CODEHASH()")))[0]
    inbox_code = node.rpc("eth_getCode", inbox, "latest")
    run.check(keccak(bytes.fromhex(inbox_code[2:])) == inbox_codehash, "inbox codehash pin mismatch")
    vault_of_inbox = to_checksum_address(decode(["address"], raw_call(node, inbox, run.data("VAULT()")))[0])
    run.check(vault_of_inbox == vault, "inbox VAULT pin mismatch")
    run.check(native_free(node, vault) == ED_RESERVE, "ed reserve not funded exactly")
    run.check(decode(["uint64"], raw_call(node, vault, run.data("ED_RESERVE()")))[0] == ED_RESERVE, "ED_RESERVE mismatch")
    run.check(decode(["bytes32"], raw_call(node, vault, run.data("acceptedHead()")))[0] == bytes(32), "genesis head not empty")
    pinned["inbox_runtime_codehash"] = "0x" + inbox_codehash.hex()

    over_args = encode(ctor_types, [
        INSTANCE, VKEY, PROOF_SYSTEM, EXECUTION_SPEC, FEE_POLICY, verifier, vhash,
        GENESIS_ROOT, GENESIS_VERSION, INBOX_EPOCH, MATURITY, WINDOW, LIMIT, ED_RESERVE,
    ])
    receipt, revert = send(node, None, redemption_artifact["bytecode"]["object"] + over_args.hex(),
                           "overfunded ed deployment rejected", False, value=2 * ED_RESERVE * 10**9)
    run.check(int(receipt["status"], 16) == 0, "overfunded deployment must fail")
    # The node cannot simulate contract creations via eth_call, so the exact
    # UnfundedEdReserve selector is not recoverable here; the unit tests pin
    # it, and this control pins the on-chain outcome.
    pinned["overfunded_ed_revert"] = revert or "creation revert not simulatable"

    # Each deposit must carry at least the runtime's native existential
    # deposit: the inbox forwards through a zero balance, and the runtime's
    # pre-execution check requires the recipient's balance plus value to
    # reach 500 rao (a 5-rao deposit into the fresh inbox reverts with
    # OutOfFund before any code runs; 500 and 600 succeed and the exact
    # native delta still holds).
    deposits = []
    for amount in (500, 600):
        before = native_free(node, vault)
        receipt, revert = send(node, inbox, run.data("append(bytes32)", RECEIVER),
                               f"driver deposit {amount} rao", True, value=amount * 10**9)
        run.check(receipt["status"] == "0x1", ("deposit failed", revert))
        after = native_free(node, vault)
        run.check(after - before == amount, ("exact native delta mismatch", amount, before, after))
        deposits.append({"rao": amount, "before": before, "after": after, "tx": receipt["transactionHash"]})
    count = decode(["uint64"], raw_call(node, inbox, run.data("count()")))[0]
    run.check(count == 2, "deposit count mismatch")

    wrong_pred = send(node, inbox, run.data("publish(bytes32,uint64,bytes32,uint64,uint8)", ORDERED, 1, (9).to_bytes(32, "big"), INBOX_EPOCH, 0),
                      "publish with wrong predecessor rejected", False)
    run.check(wrong_pred[1] == "0x" + SELECTORS["Invalid"].hex(), ("wrong predecessor revert", wrong_pred[1]))

    for _ in range(2):
        node.rpc("engine_createBlock", True, True, None)
    receipt, _ = send(node, inbox, run.data("publish(bytes32,uint64,bytes32,uint64,uint8)", ORDERED, 1, bytes(32), INBOX_EPOCH, 0),
                      "publish against live genesis head", True)
    height = int(receipt["blockNumber"], 16)
    evm_block = node.rpc("eth_getBlockByNumber", receipt["blockNumber"], False)
    timestamp = int(evm_block["timestamp"], 16)
    cutoff = height - MATURITY
    lo = 0
    for i in range(1, count + 1):
        h = decode(["uint256"], raw_call(node, inbox, run.data("prefixHeight(uint64)", i)))[0]
        if h <= cutoff:
            lo = i
    preimage = (
        b"ranvier/local-native-inbox-publication/v1\x00" + (42).to_bytes(32, "big")
        + bytes.fromhex(inbox[2:]) + INSTANCE + ORDERED + (1).to_bytes(8, "big")
        + bytes(32) + INBOX_EPOCH.to_bytes(8, "big") + bytes([0])
        + count.to_bytes(8, "big") + lo.to_bytes(8, "big")
        + height.to_bytes(32, "big") + timestamp.to_bytes(32, "big") + cutoff.to_bytes(32, "big")
    )
    pid = hashlib.sha256(preimage).digest()
    pub = decode(
        ["bytes32", "bytes32", "uint64", "uint64", "uint8", "uint64", "uint64", "uint256", "uint256", "uint256"],
        raw_call(node, inbox, run.data("publication(bytes32)", pid)),
    )
    run.check(pub == (ORDERED, bytes(32), INBOX_EPOCH, 1, 0, count, lo, height, timestamp, cutoff), ("publication record mismatch", pub))
    report["publication"] = {
        "id": "0x" + pid.hex(),
        "preimage": "0x" + preimage.hex(),
        "record": pub,
        "derived": "actual: on-chain inbox derivation from the container chain",
        "tx": receipt["transactionHash"],
    }

    digest, total = decode(["bytes32", "uint128"], raw_call(node, inbox, run.data("prefix(uint64)", lo)))
    boundary_old = gv.boundary_bytes(0, bytes(32), 0, 0, 0, 0, 0, 0, 0)
    boundary_new = gv.boundary_bytes(lo, digest, total, total, 0, 0, 0, 0, 0)
    statement = {
        "instance": INSTANCE, "vkey": VKEY, "proof_system": PROOF_SYSTEM,
        "execution_spec": EXECUTION_SPEC, "fee_policy": FEE_POLICY, "predecessor": bytes(32),
        "height": 1, "epoch": INBOX_EPOCH, "mode": 0,
        "input_count": 1, "kept_count": 0, "ordered_inputs": ORDERED,
        "outputs": bytes(32), "tao_effects": None, "alpha_effects": bytes(32),
        "pre_state_root": GENESIS_ROOT, "pre_version": GENESIS_VERSION,
        "post_state_root": bytes(32), "post_version": GENESIS_VERSION,
        "old": boundary_old, "new": boundary_new,
        "outbox_count": 0, "outbox_root": bytes(32),
    }
    statement["tao_effects"] = gv.tao_effects(statement)
    canonical = gv.statement_bytes(statement)
    public_values = PUBLICATION_V2_DOMAIN + pid + canonical

    def decode_boundary(b):
        return (int.from_bytes(b[0:8], "big"), b[8:40], int.from_bytes(b[40:56], "big"),
                int.from_bytes(b[56:72], "big"), int.from_bytes(b[72:88], "big"),
                int.from_bytes(b[88:104], "big"), int.from_bytes(b[104:120], "big"),
                int.from_bytes(b[120:136], "big"), int.from_bytes(b[136:152], "big"))

    def boundary_tuple(b):
        return decode_boundary(b)

    def statement_tuple(s):
        return (
            s["instance"], s["vkey"], s["proof_system"], s["execution_spec"], s["fee_policy"],
            s["predecessor"], s["height"], s["epoch"], s["mode"], s["input_count"], s["kept_count"],
            s["ordered_inputs"], s["outputs"], s["tao_effects"], s["alpha_effects"],
            s["pre_state_root"], s["pre_version"], s["post_state_root"], s["post_version"],
            boundary_tuple(s["old"]), boundary_tuple(s["new"]), s["outbox_count"], s["outbox_root"],
        )

    onchain_values = decode(["bytes"], raw_call(node, vault, calldata(abi, "publicationValues", [pid, statement_tuple(statement)])))[0]
    run.check(onchain_values == public_values, "on-chain v2 public values mismatch")

    dummy_proof = "0x" + (V61_TAG + bytes(352)).hex()

    receipt, revert = send(node, vault, calldata(abi, "submitPublication", [pid, statement_tuple(statement), bytes.fromhex(dummy_proof[2:])]),
                           "same-history submission fails at the real verifier", False)
    run.check(revert == "0x" + SELECTORS["InvalidVkRoot"].hex(), ("same-history submission revert", revert))
    run.check(decode(["bytes32"], raw_call(node, vault, run.data("acceptedHead()")))[0] == bytes(32), "head moved on rejected proof")

    mismatched = dict(statement)
    mismatched["new"] = gv.boundary_bytes(lo, digest, total + 1, total + 1, 0, 0, 0, 0, 0)
    mismatched["tao_effects"] = gv.tao_effects(mismatched)
    receipt, revert = send(node, vault, calldata(abi, "submitPublication", [pid, statement_tuple(mismatched), bytes.fromhex(dummy_proof[2:])]),
                           "mismatched-history submission rejected before the verifier", False)
    run.check(revert == "0x" + SELECTORS["DepositRecordMismatch"].hex(), ("mismatched history revert", revert))

    leaf = (INSTANCE, INBOX_EPOCH, 1, 0, (7).to_bytes(32, "big"), 0, 1, RECEIVER)
    claim_row = node.batch([("eth_call", [{"to": vault, "data": calldata(abi, "claim", [leaf, []]), "from": run.ALITH.address}, "latest"])])[0]
    run.check(claim_row.get("error", {}).get("data") == "0x" + SELECTORS["NoAcceptedHead"].hex(), ("claim without head", claim_row))

    accounting = decode(["uint256", "uint256", "uint256", "uint256", "uint256", "uint256", "uint256"],
                        raw_call(node, vault, run.data("reserveAccounting()")))
    deposits_total = sum(d["rao"] for d in deposits)
    run.check(
        accounting == (ED_RESERVE + deposits_total, ED_RESERVE, deposits_total, 0, 0, 0, ED_RESERVE + deposits_total),
        ("reserve identity on the real precompiles", accounting),
    )
    report["paired"] = dict(pinned, deposits=deposits, reserve_accounting=accounting,
                            same_history_revert="0x" + SELECTORS["InvalidVkRoot"].hex(),
                            mismatched_history_revert="0x" + SELECTORS["DepositRecordMismatch"].hex(),
                            v2_public_values="0x" + public_values.hex(),
                            v2_public_values_bytes=len(public_values),
                            canonical_statement="0x" + canonical.hex(),
                            statement_bytes=len(canonical))
    report["paired"]["actual_vs_synthetic"] = (
        "publication ID and deposit history: actual, from this container. vkey: the pinned"
        " upstream SP1 fixture program key (an SP1 program key, not a Ranvier v2 guest)."
        " proof: a well-formed wrong-vk-root proof; the submission must fail at the real"
        " pinned verifier after every admission check. instance/execution spec/fee"
        " policy/genesis roots: synthetic development constants."
    )


def main():
    wasm = Path(sys.argv[1]).resolve()
    report_path = Path(sys.argv[2]).resolve()
    run.check(not report_path.exists(), "use a new report path")
    run.check(run.SOCKET.is_socket(), "local Docker Unix socket unavailable")
    run.check(hashlib.sha256(wasm.read_bytes()).hexdigest() == WASM_SHA, "wrong Wasm")
    report = {"image": IMAGE, "release_sha256": WASM_SHA, "started": time.strftime("%Y-%m-%dT%H:%M:%S%z")}
    run.run(["forge", "build", "--offline", "--quiet"], cwd=run.ROOT, timeout=600)

    node = run.Node("ranvier-paired-" + secrets.token_hex(6))
    report["container"] = node.name
    docker = [
        *run.DOCKER, "run", "--rm", "--pull=never", "--network", "none", "--no-healthcheck",
        "--read-only", "--tmpfs", "/tmp:size=512m", "--memory=3g", "--cpus=2", "--pids-limit=256",
        "--entrypoint", BINARY,
    ]
    try:
        with tempfile.TemporaryDirectory() as tmp:
            spec = json.loads(run.run(docker + [
                "-v", f"{wasm}:/qual/runtime.wasm:ro",
                "-e", "SUBTENSOR_LOCALNET_RUNTIME_WASM=/qual/runtime.wasm",
                IMAGE, "build-spec", "--chain", "dev", "--raw", "--disable-default-bootnode",
            ]))
            run.check(hashlib.sha256(bytes.fromhex(spec["genesis"]["raw"]["top"]["0x3a636f6465"][2:])).hexdigest() == WASM_SHA, "spec code mismatch")
            run.check(not spec["bootNodes"] and not spec["codeSubstitutes"], "unexpected overrides")
            path = Path(tmp) / "qual.json"
            path.write_text(json.dumps(spec))
            container_id = run.run(docker + [
                "-d", "--name", node.name, "-v", f"{path}:/qual.json:ro", IMAGE,
                "--chain", "/qual.json", "--alice", "--base-path", "/tmp/chain",
                "--unsafe-force-node-key-generation", "--rpc-methods", "unsafe",
                "--sealing", "manual", "--no-mdns", "--no-telemetry", "--no-prometheus",
            ])
            report["container_id"] = container_id
            info = json.loads(run.run([*run.DOCKER, "inspect", container_id]))[0]
            run.check(info["HostConfig"]["NetworkMode"] == "none" and not info["HostConfig"].get("PortBindings"), "isolation missing")
            for _ in range(90):
                try:
                    if node.rpc("eth_chainId") == "0x2a":
                        break
                except subprocess.CalledProcessError:
                    run.check(subprocess.run([*run.DOCKER, "inspect", node.name], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10).returncode == 0, "node exited before RPC")
                time.sleep(0.5)
            genesis = node.rpc("chain_getBlockHash", 0)
            run.check(
                genesis == GENESIS and node.rpc("state_getRuntimeVersion", genesis)["specVersion"] == 498
                and node.rpc("eth_chainId") == "0x2a" and node.rpc("system_health")["peers"] == 0,
                "node identity mismatch",
            )
            report.update(substrate_genesis=genesis, spec_version=498, chain_id=42, peers=0)
            node.ready = True

            mapping_probes(node, report)
            with tempfile.TemporaryDirectory() as tmp:
                v61_port_control(node, report, tmp)
            paired_cases(node, report)
            report["live_head"] = node.rpc("chain_getBlockHash")
            report["transactions"] = node.rows
            report["outcome"] = "pass"
    except Exception as exc:
        report.update(outcome="failed", error=str(exc))
        report["transactions"] = node.rows
        raise
    finally:
        report_path.write_text(json.dumps(report, indent=2, default=lambda b: "0x" + b.hex()) + "\n")
        if report.get("outcome") == "pass":
            run.run([*run.DOCKER, "stop", node.name], timeout=60)
        else:
            print(f"container preserved for evidence: {node.name}", file=sys.stderr)


if __name__ == "__main__":
    main()
