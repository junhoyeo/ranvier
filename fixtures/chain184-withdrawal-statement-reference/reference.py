#!/usr/bin/env python3
"""Local encoding reference ONLY; supplied context is never authenticated.

Without arguments, print hashes of the retained singleton inputs/outputs and the
request/intent preimages. With a JSON context, emit candidate v1 and v2 bytes.
No accepted head, trusted VK, qualification, VM execution, or proof is implied.
"""
import hashlib
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
CORPUS = HERE.parent / "chain184-provisional-linear"
INSTANCE = bytes.fromhex("888aae7782d1d362495064d9e347b67ec10d21cffe8b5defa896286ab85b9bdb")
SENDER = bytes.fromhex("76aaf2a5d183ad4395350f5e5c36908947caacea260d384e9348b9656419e554")
BENEFICIARY = bytes([1]) * 32
PREFIX = bytes.fromhex("72e29d38cc95870de36e7a8963855ff90fe7ac851e8f5608724871d3c78bbd71")
APTOS = bytes.fromhex("e33e3c1b9e8c4780b488df66fed58ee990de8b16")
GENESIS = bytes.fromhex("6b850daede54a69fbaeb15739c1c332183fb6769b53e003fd10be876a963ee26")
FRAMEWORK = bytes.fromhex("1f6d96bafcb1d187fd16239cfe130f5cd7f3743cef08a96c89d65f6f6f91bebf")
# Proposed new local scope; this is not #182's signed-payment identity.
SCOPE = b"local-only/signed-withdrawal-replay/serial/no-fallback/feature36-off/v1\0"
STMT = b"ranvier/tao-proof/statement/v1\0"
V2 = b"ranvier/tao-proof/publication/v2\0"
TAO = b"ranvier/tao-proof/tao-effects/v1\0"
LEAF = b"ranvier/tao-obligation/leaf/v1\0"
ROOTS = [bytes.fromhex(x) for x in (
    "a36f4934f8ab5cd6b7b6a95949bfef05fe5d65e0fa5be331d1b63f1730d5dab1",
    "6314e27a1a5c5e08450311ffe15c041c952021a9e60f311c29105f944bc9bba4",
    "c14f754416a0e64927603cfe191227dff9d9444b3a646dd18811ace426ab6838",
)]
TXS = ("withdraw-transaction.bcs", "replay-transaction.bcs")
OUTPUTS = ("withdraw-outputs.bcs", "replay-outputs.bcs")
TX_HASHES = ("c177f128dff3a80269c9eecd87d3e5db4cc3d3ab2340efd8cf47bf9023197562", "026b507ef75fb62b1566025b6701a90899e8de292a39f33f8a05b26414ce6681")
OUTPUT_HASHES = ("09b2bc8949bcee0dabdf7e3b647ce5a4306f45226247815fb665fa1bf1fc8f2e", "81b7120a672f726996d9f4b26b0bd09b27fea413cdbd948881dead188fcd071d")
FIELDS = ("supply", "issued_withdrawals", "issued_deposit_refunds", "fee_account_transferred", "escrow_deposited", "escrow_refunded")

def h(data): return hashlib.sha256(data).digest()
def h3(data): return hashlib.sha3_256(data).digest()
def be(n, width): return int(n).to_bytes(width, "big")
def d32(value):
    x = bytes.fromhex(value.removeprefix("0x"))
    if len(x) != 32: raise ValueError("expected 32-byte hex")
    return x

def uleb(n):
    if n < 0: raise ValueError("negative length")
    out = bytearray()
    while n >= 128:
        out.append((n & 127) | 128)
        n >>= 7
    out.append(n)
    return bytes(out)

def proposal_spec(fee_policy, module_digest):
    # #182 execution-preimage structure, but a NEW provisional scope label.
    return h3(b"ranvier/qualification/chain184/execution/v1\0" + SCOPE + bytes([184]) + APTOS + GENESIS + FRAMEWORK + module_digest + fee_policy)

def envelope(spec, version, root, tx):
    identity = spec.hex().encode("ascii")
    return (b"RVLBAT01" + uleb(len(identity)) + identity + bytes([184]) + version.to_bytes(8, "little") + root + uleb(1) + uleb(len(tx)) + tx)

def request_and_intent():
    request = h(b"ranvier/tao-withdrawal/request/v1\0" + SENDER + be(0, 8) + be(40000, 8) + BENEFICIARY)
    intent = h(b"ranvier/tao-intent/withdrawal/v1\0" + INSTANCE + request)
    return request, intent

def boundary(data, supply):
    # Local prefix is known only as local state, not an authenticated L1 prefix.
    if int(data["supply"]) != supply: raise ValueError("supply conflicts with local observation")
    out = be(2, 8) + PREFIX + be(1000100000, 16)
    return out + b"".join(be(data[k], 16) for k in FIELDS)

def candidate(window, context, tx, outputs):
    # ALL non-native context must be supplied explicitly. This function checks
    # consistency only, not provenance or truth of the supplied values.
    epoch, height, mode = (int(context[k]) for k in ("epoch", "height", "mode"))
    if mode not in (0, 1): raise ValueError("unsupported #123 mode")
    vkey, proof_system, predecessor, alpha = (d32(context[k]) for k in ("vkey", "proof_system", "predecessor", "alpha_effects"))
    fee_policy, modules = (d32(context[k]) for k in ("fee_policy", "module_digest"))
    publication = d32(context["publication_id"])
    if any(value == bytes(32) for value in (vkey, proof_system, alpha, fee_policy, modules, publication)):
        raise ValueError("zero placeholders are not permitted")
    spec = proposal_spec(fee_policy, modules)
    previous, current = context["old"], context["new"]
    index = 0 if window == "burn" else 1
    old_supply, new_supply = ((1000100000, 1000060000) if index == 0 else (1000060000, 1000060000))
    old = boundary(previous, old_supply); new = boundary(current, new_supply)
    withdrawal_delta = 40000 if index == 0 else 0
    if int(current["issued_withdrawals"]) - int(previous["issued_withdrawals"]) != withdrawal_delta:
        raise ValueError("issued withdrawal delta conflicts with local request")
    if int(current["issued_deposit_refunds"]) != int(previous["issued_deposit_refunds"]):
        raise ValueError("deposit-refund delta is outside the scoped path")
    # Net physical holder changes are observed, but gross cumulative fee and
    # escrow transitions are NOT reconstructed here; caller must supply them.
    for field in ("fee_account_transferred", "escrow_deposited", "escrow_refunded"):
        if int(current[field]) < int(previous[field]): raise ValueError("counter regressed")
    for side in (previous, current):
        if int(side["escrow_refunded"]) > int(side["escrow_deposited"]): raise ValueError("invalid escrow counters")
    frame = envelope(spec, 9 + index, ROOTS[index], tx)
    ordered, output_digest = h3(frame), h3(outputs)
    _, intent = request_and_intent()
    leaf = LEAF + INSTANCE + be(epoch, 8) + be(height, 8) + be(0, 8) + intent + bytes([0]) + be(40000, 8) + BENEFICIARY
    count = 1 if index == 0 else 0
    outbox = h(leaf) if count else bytes(32)
    effects = h(TAO + INSTANCE + be(epoch, 8) + be(height, 8) + old + new + be(count, 8) + outbox)
    statement = (STMT + INSTANCE + vkey + proof_system + spec + fee_policy + predecessor
        + be(height, 8) + be(epoch, 8) + be(mode, 1) + be(1, 8) + be(1, 8)
        + ordered + output_digest + effects + alpha + ROOTS[index] + be(9 + index, 8)
        + ROOTS[index + 1] + be(10 + index, 8) + old + new + be(count, 8) + outbox)
    if len(statement) != 808: raise AssertionError("wrong #123 statement size")
    return {"proposed_scope": SCOPE[:-1].decode(), "proposed_execution_spec": spec.hex(),
        "candidate_envelope": frame.hex(), "ordered_inputs": ordered.hex(), "outputs": output_digest.hex(),
        "outbox_count": count, "outbox_root": outbox.hex(), "leaf_preimage": leaf.hex() if count else None,
        "tao_effects": effects.hex(), "v1_bytes": statement.hex(),
        "v2_bytes": (V2 + publication + statement).hex(),
        "WARNING": "encoding only; context is supplied and NOT authenticated or verified"}

def main():
    txs = [(CORPUS / p).read_bytes() for p in TXS]
    outputs = [(CORPUS / p).read_bytes() for p in OUTPUTS]
    for value, expected in zip(txs, TX_HASHES):
        if h3(value).hex() != expected: raise ValueError("signed input hash mismatch")
    for value, expected in zip(outputs, OUTPUT_HASHES):
        if not value.startswith(b"\x01") or h3(value).hex() != expected: raise ValueError("output-vector hash mismatch")
    request, intent = request_and_intent()
    facts = {"request_digest": request.hex(), "intent": intent.hex(),
        "windows": [{"pre_version": 9+i, "post_version": 10+i, "signed_tx_sha3": h3(txs[i]).hex(), "outputs_sha3": h3(outputs[i]).hex()} for i in range(2)],
        "WARNING": "local singletons only; no accepted history, VK, epoch, height, Alpha effect or proof"}
    if len(sys.argv) == 1: print(json.dumps(facts, indent=2)); return
    if len(sys.argv) != 2: raise SystemExit("usage: reference.py [EXPLICIT_CONTEXT_JSON]")
    ctx = json.loads(Path(sys.argv[1]).read_text())
    burn = candidate("burn", ctx["burn"], txs[0], outputs[0])
    replay = candidate("replay", ctx["replay"], txs[1], outputs[1])
    # A continuity equality here is only a consistency check, not authentication.
    if ctx["burn"]["new"] != ctx["replay"]["old"]: raise ValueError("boundary continuity mismatch")
    for field in ("fee_policy", "module_digest", "vkey", "proof_system"):
        if d32(ctx["burn"][field]) != d32(ctx["replay"][field]):
            raise ValueError("proposed deployment context differs")
    if int(ctx["replay"]["height"]) != int(ctx["burn"]["height"]) + 1:
        raise ValueError("statement heights are not consecutive")
    if int(ctx["replay"]["epoch"]) < int(ctx["burn"]["epoch"]):
        raise ValueError("epoch regressed")
    if d32(ctx["replay"]["predecessor"]) != h(bytes.fromhex(burn["v1_bytes"])):
        raise ValueError("second statement predecessor differs from first statement digest")
    print(json.dumps({"facts": facts, "burn": burn, "replay": replay}, indent=2))
if __name__ == "__main__": main()
