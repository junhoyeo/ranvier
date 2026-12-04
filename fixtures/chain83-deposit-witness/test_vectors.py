"""Negative and differential tests for the chain-83 deposit witness vectors."""
import json
from hashlib import sha256, sha3_256
from pathlib import Path

import pytest

import verify

HERE = Path(__file__).resolve().parent
VECTORS = json.loads((HERE / 'witness-v1.json').read_text())


def witness_blob():
    return (HERE / VECTORS['witness']['file']).read_bytes()


def public_blob():
    return (HERE / VECTORS['public']['file']).read_bytes()


def decoded():
    return verify.decode_witness(witness_blob())


def test_canonical_roundtrip_and_digests():
    blob = witness_blob()
    values = decoded()
    assert verify.encode_witness(*values) == blob
    assert len(blob) == 329
    assert sha256(blob).hexdigest() == VECTORS['witness']['sha256']
    public = public_blob()
    assert len(public) == 328
    assert sha256(public).hexdigest() == VECTORS['public']['sha256']


@pytest.mark.parametrize('mutation', [
    'trailing_byte', 'shortened', 'nonminimal_uleb', 'extra_record_junk',
    'truncated_record', 'count_overrun',
])
def test_decode_fails_closed(mutation):
    blob = bytearray(witness_blob())
    if mutation == 'trailing_byte':
        blob.append(0)
    elif mutation == 'shortened':
        blob = blob[:-1]
    elif mutation == 'nonminimal_uleb':
        # record count 2 encoded non-minimally as 0x82 0x00
        blob[184] = 0x82
        blob.insert(185, 0x00)
    elif mutation == 'extra_record_junk':
        blob[184] = 3
        blob.extend(b'\x00' * 72)
    elif mutation == 'truncated_record':
        blob[184] = 2
        blob = blob[:185 + 72 + 10]
    elif mutation == 'count_overrun':
        blob[184] = 0xFF
        blob.extend(b'\x7F' * 3)
    with pytest.raises(ValueError):
        verify.decode_witness(bytes(blob))


@pytest.mark.parametrize('field', ['receiver', 'refund', 'amount', 'order', 'instance', 'old_count'])
def test_fold_is_order_and_content_sensitive(field):
    instance, pre_version, pre_root, old, end, records = decoded()
    records = [list(r) for r in records]
    if field == 'receiver':
        records[0][0] = bytes(32)
    elif field == 'refund':
        records[0][1] = bytes(32)
    elif field == 'amount':
        records[0][2] = 999
    elif field == 'order':
        records.reverse()
    elif field == 'instance':
        instance = bytes(32)
    elif field == 'old_count':
        old = (1, old[1], old[2])
    records = [tuple(r) for r in records]
    endpoints = verify.fold_prefix(instance, old, records)
    assert endpoints[-1] != end


def test_fold_recomputes_116_endpoints_from_records():
    instance, _, _, old, end, records = decoded()
    endpoints = verify.fold_prefix(instance, old, records)
    for endpoint, checkpoint in zip(endpoints, VECTORS['fold']['checkpoints']):
        assert endpoint == (checkpoint['count'], bytes.fromhex(checkpoint['digest']),
                            int(checkpoint['cumulative_rao']))
    assert endpoints[-1] == end


@pytest.mark.parametrize('field', ['domain', 'pre_root', 'old_digest', 'end_digest',
                                   'post_version', 'post_root', 'outputs_sha3', 'pre_supply',
                                   'post_supply'])
def test_public_bytes_are_commitment_sensitive(field):
    # Offsets in the 328-byte layout: domain 0, instance 40, pre_version 72,
    # pre_root 80, old 112..168, end 168..224, post_version 224, post_root 232,
    # outputs_sha3 264, pre_supply 296, post_supply 312.
    blob = bytearray(public_blob())
    if field == 'domain':
        blob[10] ^= 1
    elif field == 'pre_root':
        blob[80] ^= 1
    elif field == 'old_digest':
        blob[120] ^= 1
    elif field == 'end_digest':
        blob[176] ^= 1
    elif field == 'post_version':
        blob[224] ^= 1
    elif field == 'post_root':
        blob[232] ^= 1
    elif field == 'outputs_sha3':
        blob[264] ^= 1
    elif field == 'pre_supply':
        blob[296] ^= 1
    elif field == 'post_supply':
        blob[312] ^= 1
    mutated = bytes(blob)
    assert mutated != public_blob()
    try:
        values = verify.decode_public(mutated)
    except ValueError:
        return  # framing or domain mutation: decode fails closed
    assert verify.encode_public(values) != public_blob()


def test_public_outputs_sha3_matches_committed_corpus():
    outputs = (HERE / VECTORS['public']['outputs_reference']).read_bytes()
    assert sha3_256(outputs).hexdigest() == VECTORS['public']['outputs_sha3']
    values = verify.decode_public(public_blob())
    assert values[7] == sha3_256(outputs).digest()


def test_post_supply_equals_cumulative_rao():
    values = verify.decode_public(public_blob())
    end = values[4]
    assert values[9] == end[2] == 1000100000
    assert values[8] == 0


def test_records_carry_no_index_or_authority_field():
    # The record encoding is exactly receiver32|refund32|amount u64: no index,
    # no signer, no authority bytes. Fixed prefix is 184 bytes, ULEB count at
    # 184, then 2 * 72 payload bytes.
    blob = witness_blob()
    assert len(blob) == 184 + 1 + 2 * 72
    assert blob[184] == 2
