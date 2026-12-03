"""Verify the chain-83 system-deposit witness vectors; not an admission or proof.

Independent stdlib-only decoder for the canonical deposit witness BCS vector
and the diagnostic public-value bytes, plus a recomputation of the #116
SHA-256 deposit prefix fold from the record list. It re-derives every digest
from the committed corpus (retained #133 report/readback and the #136 native
outputs) and never trusts the fixture JSON for anything it can recompute.

The witness is qualification-only: the instance is externally fixed, the
records are measured history, and no field here authorizes minting,
settlement, or payout. Accepting a transition still requires the old prefix
to match an accepted predecessor and the end prefix to match independent
historical records outside any guest.
"""
import json
from hashlib import sha256, sha3_256
from io import BytesIO
from pathlib import Path

HERE = Path(__file__).resolve().parent
VECTORS = json.loads((HERE / 'witness-v1.json').read_text())
EVIDENCE = HERE / '../../docs/evidence'
FOLD_DOMAIN = b'ranvier/tao-deposit/v1\0'
MAX_RECORDS = 1 << 20


def require(ok, message):
    if not ok:
        raise ValueError(message)


def uleb(stream):
    value = 0
    shift = 0
    while True:
        byte = stream.read(1)
        require(len(byte) == 1, 'truncated ULEB128')
        payload = byte[0] & 0x7F
        require(shift < 64, 'ULEB128 overflow')
        value |= payload << shift
        if not byte[0] & 0x80:
            require(payload != 0 or shift == 0, 'non-minimal ULEB128')
            return value
        shift += 7


def put_uleb(value):
    out = bytearray()
    while value >= 128:
        out.append((value & 127) | 128)
        value >>= 7
    return bytes(out + bytes([value]))


def read_exact(stream, size):
    data = stream.read(size)
    require(len(data) == size, 'truncated fixed field')
    return data


def int_le(raw):
    return int.from_bytes(raw, 'little')


def int_be(value, size):
    return value.to_bytes(size, 'big')


def decode_witness(blob):
    """Strictly decode (instance, pre_version, pre_root, old, end, records)."""
    stream = BytesIO(blob)
    instance = read_exact(stream, 32)
    pre_version = int_le(read_exact(stream, 8))
    pre_root = read_exact(stream, 32)
    old = (int_le(read_exact(stream, 8)), read_exact(stream, 32), int_le(read_exact(stream, 16)))
    end = (int_le(read_exact(stream, 8)), read_exact(stream, 32), int_le(read_exact(stream, 16)))
    count = uleb(stream)
    require(count <= MAX_RECORDS, 'record count too large')
    records = []
    for _ in range(count):
        receiver = read_exact(stream, 32)
        refund = read_exact(stream, 32)
        amount = int_le(read_exact(stream, 8))
        # The #116 fold can never consume a zero-amount record, so a canonical
        # witness never carries one; decoding fails closed on it.
        require(amount != 0, 'zero-amount record')
        records.append((receiver, refund, amount))
    require(stream.read(1) == b'', 'trailing bytes')
    return instance, pre_version, pre_root, old, end, records


def encode_witness(instance, pre_version, pre_root, old, end, records):
    out = bytearray(instance)
    out += pre_version.to_bytes(8, 'little')
    out += pre_root
    out += old[0].to_bytes(8, 'little') + old[1] + old[2].to_bytes(16, 'little')
    out += end[0].to_bytes(8, 'little') + end[1] + end[2].to_bytes(16, 'little')
    out += put_uleb(len(records))
    for receiver, refund, amount in records:
        out += receiver + refund + amount.to_bytes(8, 'little')
    return bytes(out)


def fold_prefix(instance, old, records):
    """Recompute the #116 deposit prefix fold: returns list of endpoints."""
    count, digest, cumulative = old
    endpoints = []
    for receiver, refund, amount in records:
        require(amount != 0, 'zero-amount record')
        hasher = sha256()
        hasher.update(FOLD_DOMAIN)
        hasher.update(instance)
        hasher.update(digest)
        hasher.update(count.to_bytes(8, 'big'))
        hasher.update(receiver)
        hasher.update(refund)
        hasher.update(amount.to_bytes(8, 'big'))
        count += 1
        digest = hasher.digest()
        cumulative += amount
        endpoints.append((count, digest, cumulative))
    return endpoints


def decode_public(blob):
    """Strictly decode the 328-byte diagnostic public-value concatenation."""
    require(len(blob) == 328, 'wrong public length')
    stream = BytesIO(blob)
    domain = read_exact(stream, len(VECTORS['public_domain'].encode()) + 1)
    require(domain == VECTORS['public_domain'].encode() + b'\0', 'wrong domain')
    instance = read_exact(stream, 32)
    pre_version = int.from_bytes(read_exact(stream, 8), 'big')
    pre_root = read_exact(stream, 32)
    old = (int.from_bytes(read_exact(stream, 8), 'big'), read_exact(stream, 32),
           int.from_bytes(read_exact(stream, 16), 'big'))
    end = (int.from_bytes(read_exact(stream, 8), 'big'), read_exact(stream, 32),
           int.from_bytes(read_exact(stream, 16), 'big'))
    post_version = int.from_bytes(read_exact(stream, 8), 'big')
    post_root = read_exact(stream, 32)
    outputs_sha3 = read_exact(stream, 32)
    pre_supply = int.from_bytes(read_exact(stream, 16), 'big')
    post_supply = int.from_bytes(read_exact(stream, 16), 'big')
    require(stream.read(1) == b'', 'trailing bytes')
    return (instance, pre_version, pre_root, old, end, post_version, post_root,
            outputs_sha3, pre_supply, post_supply)


def encode_public(values):
    (instance, pre_version, pre_root, old, end, post_version, post_root,
     outputs_sha3, pre_supply, post_supply) = values
    out = bytearray(VECTORS['public_domain'].encode() + b'\0')
    out += instance
    out += int_be(pre_version, 8) + pre_root
    out += int_be(old[0], 8) + old[1] + int_be(old[2], 16)
    out += int_be(end[0], 8) + end[1] + int_be(end[2], 16)
    out += int_be(post_version, 8) + post_root + outputs_sha3
    out += int_be(pre_supply, 16) + int_be(post_supply, 16)
    return bytes(out)


def check_witness():
    blob = (HERE / VECTORS['witness']['file']).read_bytes()
    require(len(blob) == VECTORS['witness']['length'], 'wrong witness length')
    require(sha256(blob).hexdigest() == VECTORS['witness']['sha256'], 'witness sha256 mismatch')
    values = decode_witness(blob)
    instance, pre_version, pre_root, old, end, records = values
    require(encode_witness(*values) == blob, 'noncanonical witness encoding')
    require(instance.hex() == VECTORS['instance'], 'wrong instance')
    require(pre_version == VECTORS['witness']['pre_version'], 'wrong pre version')
    require(pre_root.hex() == VECTORS['witness']['pre_state_root'] ==
            VECTORS['genesis']['state_root'], 'wrong pre root')

    # Cross-check the vector against the committed #133 evidence, then fold.
    report = json.loads((EVIDENCE / 'tao-loop-live-498.json').read_text())
    readback = json.loads((EVIDENCE / 'tao-loop-live-readback-498.json').read_text())
    require(instance == bytes.fromhex(report['instance'][2:]), 'instance differs from report')
    rows = report['deposits']
    events = readback['events']
    require(len(rows) == len(records) == 2, 'record count differs from retained history')
    for (receiver, refund, amount), row, event in zip(records, rows, events):
        require(receiver == bytes.fromhex(row['receiver'][2:]), 'receiver differs from report')
        require(refund == bytes.fromhex(row['refund'][2:]), 'refund differs from report')
        require(amount == row['amount_rao'], 'amount differs from report')
        for field in ('receiver', 'refund', 'amount_rao'):
            require(row[field] == event[field], f'readback event mismatch: {field}')

    history = readback['prefixes']
    require((old[0], old[1], old[2]) ==
            (history[0]['count'], bytes.fromhex(history[0]['digest'][2:]), history[0]['cumulative_rao']),
            'old prefix differs from readback history')
    endpoints = fold_prefix(instance, old, records)
    for endpoint, row, checkpoint in zip(endpoints, rows, VECTORS['fold']['checkpoints']):
        require(endpoint == (row['after']['count'], bytes.fromhex(row['after']['digest'][2:]),
                             row['after']['cumulative_rao']), 'fold differs from observed after')
        require(endpoint == (checkpoint['count'], bytes.fromhex(checkpoint['digest']),
                             int(checkpoint['cumulative_rao'])), 'fold differs from checkpoint')
        require(endpoint == (history[endpoint[0]]['count'],
                             bytes.fromhex(history[endpoint[0]]['digest'][2:]),
                             history[endpoint[0]]['cumulative_rao']), 'fold differs from readback history')
    require(endpoints[-1] == end, 'fold does not land on end')
    require(readback['vault_free_rao'] == end[2], 'vault balance differs from cumulative')
    print(f"witness: {len(blob)} bytes sha256={VECTORS['witness']['sha256']} "
          f"records={len(records)} end=({end[0]}, {end[1].hex()}, {end[2]})")
    return values, endpoints


def check_public(old, end):
    blob = (HERE / VECTORS['public']['file']).read_bytes()
    require(len(blob) == VECTORS['public']['length'], 'wrong public length')
    require(sha256(blob).hexdigest() == VECTORS['public']['sha256'], 'public sha256 mismatch')
    values = decode_public(blob)
    require(encode_public(values) == blob, 'noncanonical public encoding')
    (instance, pre_version, pre_root, pold, pend, post_version, post_root,
     outputs_sha3, pre_supply, post_supply) = values
    require(instance == bytes.fromhex(VECTORS['instance']), 'wrong public instance')
    require(pre_version == 0 and pold == old and pend == end, 'public prefix differs from witness')
    require(pre_root.hex() == VECTORS['genesis']['state_root'], 'wrong public pre root')
    require(post_version == VECTORS['public']['post_version'], 'wrong post version')
    require(post_root.hex() == VECTORS['public']['post_state_root'], 'wrong post root')
    outputs = (HERE / VECTORS['public']['outputs_reference']).read_bytes()
    require(sha3_256(outputs).digest() == outputs_sha3, 'outputs sha3 differs from corpus')
    require(sha3_256(outputs).hexdigest() == VECTORS['public']['outputs_sha3'], 'outputs sha3 value')
    require(pre_supply == int(VECTORS['public']['pre_total_supply']), 'wrong pre supply')
    require(post_supply == int(VECTORS['public']['post_total_supply']), 'wrong post supply')
    require(post_supply == end[2], 'post supply differs from cumulative rao')
    print(f"public: {len(blob)} bytes sha256={VECTORS['public']['sha256']} "
          f"post=({post_version}, {post_root.hex()}) outputs_sha3={outputs_sha3.hex()}")
    return values


def verify():
    (instance, pre_version, pre_root, old, end, records), endpoints = check_witness()
    check_public(old, end)


if __name__ == '__main__':
    verify()
    print('chain83 deposit witness vectors verified')
