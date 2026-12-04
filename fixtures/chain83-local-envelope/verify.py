"""Verify the chain-83 local RVQBAT01 envelope vectors; not an admission or proof.

This is the independent cross-language decoder for the offline-only chain-83
local batch envelope: canonical BCS layout, frozen qualification identity,
measured window anchors, and the SHA3-256 `ordered_inputs` digest of the full
canonical envelope. It does not execute transactions, verify signatures, or
authenticate any parent beyond the committed snapshot hash.
"""
import json
from hashlib import sha3_256
from io import BytesIO
from pathlib import Path

HERE = Path(__file__).resolve().parent
VECTORS = json.loads((HERE / 'vectors.json').read_text())
FEE_POLICY_DOMAIN = b'ranvier/chain83-local/fee-policy/v1'
SPEC_DOMAIN = b'ranvier/chain83-local/execution-spec/v1'


def require(ok, message):
    if not ok:
        raise ValueError(message)


def uleb(stream):
    value = 0
    shift = 0
    while True:
        byte = stream.read(1)
        require(len(byte) == 1, 'truncated ULEB128')
        value |= (byte[0] & 0x7F) << shift
        if not byte[0] & 0x80:
            return value
        shift += 7


def put_uleb(value):
    out = bytearray()
    while value >= 128:
        out.append((value & 127) | 128)
        value >>= 7
    return bytes(out + bytes([value]))


def string(stream):
    length = uleb(stream)
    data = stream.read(length)
    require(len(data) == length, 'truncated string')
    return data.decode()


def put_string(text):
    data = text.encode()
    return put_uleb(len(data)) + data


def u64(raw):
    require(len(raw) == 8, 'truncated u64')
    return int.from_bytes(raw, 'little')


def put_u64(value):
    return value.to_bytes(8, 'little')


def put_u32(value):
    return value.to_bytes(4, 'little')


def domain_digest(domain, payload):
    return sha3_256(domain + b'\0' + payload).hexdigest()


def fee_policy_id(vectors):
    payload = put_string(vectors['fee_policy'])
    payload += put_string(vectors['gas_preimage_sha3'])
    payload += put_string(vectors['features_preimage_sha3'])
    return domain_digest(FEE_POLICY_DOMAIN, payload)


def execution_spec_id(vectors):
    payload = put_u32(vectors['schema_version'])
    payload += put_string(vectors['aptos_pin'])
    payload += bytes([vectors['chain_id']])
    payload += put_string(vectors['scope'])
    payload += put_string(vectors['genesis_root'])
    payload += put_string(vectors['framework_digest'])
    payload += put_string(vectors['module_bytecode_digest'])
    payload += put_string(fee_policy_id(vectors))
    return domain_digest(SPEC_DOMAIN, payload)


def decode(envelope):
    """Decode (tag, identity, chain, version, root, transactions) from bytes."""
    stream = BytesIO(envelope)
    tag = stream.read(8)
    require(len(tag) == 8, 'truncated tag')
    identity = string(stream)
    chain = stream.read(1)
    require(len(chain) == 1, 'truncated chain')
    version = u64(stream.read(8))
    root = stream.read(32)
    require(len(root) == 32, 'truncated root')
    count = uleb(stream)
    transactions = []
    for _ in range(count):
        length = uleb(stream)
        blob = stream.read(length)
        require(len(blob) == length, 'truncated transaction')
        transactions.append(blob)
    require(stream.read(1) == b'', 'trailing bytes')
    return tag, identity, chain[0], version, root, transactions


def encode(tag, identity, chain, version, root, transactions):
    out = bytearray(tag)
    out += put_string(identity)
    out += bytes([chain])
    out += put_u64(version)
    out += root
    out += put_uleb(len(transactions))
    for blob in transactions:
        out += put_uleb(len(blob)) + blob
    return bytes(out)


def check_envelope(vectors, window, envelope):
    """Check one envelope byte string against its vectors and window anchor."""
    tag, identity, chain, version, root, transactions = decode(envelope)
    require(tag == vectors['tag'].encode(), 'wrong tag')
    require(identity == vectors['execution_spec_id'] == execution_spec_id(vectors),
            'execution spec identity mismatch')
    require(fee_policy_id(vectors) == vectors['fee_policy_id'], 'fee policy identity mismatch')
    require(chain == vectors['chain_id'] == 83, 'wrong chain')
    require(version == window['parent_version'], 'wrong parent version')
    require(root == bytes.fromhex(window['parent_root']), 'wrong parent root')
    require(len(transactions) == window['input_count'], 'wrong input count')
    require(sha3_256(envelope).hexdigest() == window['ordered_inputs'],
            'ordered input digest mismatch')
    require(encode(tag, identity, chain, version, root, transactions) == envelope,
            'noncanonical envelope encoding')
    # The envelope embeds exactly the committed corpus signed batch bytes.
    corpus = (HERE / window['transactions']).read_bytes()
    require(put_uleb(len(transactions)) + b''.join(transactions) == corpus,
            'envelope transactions differ from the corpus batch')
    if 'parent' in window:
        parent = (HERE / window['parent']).read_bytes()
        require(sha3_256(parent).hexdigest() == window['parent_sha3'],
                'parent snapshot hash mismatch')
    print(f"{window['name']}: ordered_inputs={window['ordered_inputs']} inputs={len(transactions)}")
    return transactions


def check_window(vectors, window):
    envelope = (HERE / window['envelope']).read_bytes()
    return check_envelope(vectors, window, envelope)


def verify(**overrides):
    """Check every window with optional vectors overrides for negative tests."""
    vectors = json.loads(json.dumps(VECTORS))
    vectors.update(overrides)
    for window in vectors['windows']:
        check_window(vectors, window)


if __name__ == '__main__':
    verify()
    print('chain83-local envelope vectors verified')
