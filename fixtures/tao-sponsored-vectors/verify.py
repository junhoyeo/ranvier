"""Verify this fixed native regression vector; not a general transaction verifier."""
import argparse
import json
from hashlib import sha3_256
from io import BytesIO
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

HERE = Path(__file__).resolve().parent
KIND = 'ranvier/test-taocoin/sponsored-alpha-native-vector/v1'
RECEIPT = 'a2b4e21316a07d427faf7b6a9cb066d63989f008c684c40d35f77fb9910505af'
TAO = '0x1::tao_coin::TaoCoin'
ALPHA = '0xa11ce::fixture_alpha::Alpha'


def require(ok, message):
    if not ok:
        raise ValueError(message)


def u64(n):
    return n.to_bytes(8, 'little')


def addr(s):
    return int(s, 16).to_bytes(32, 'big')


def length(n):
    prefix = bytearray()
    while n >= 128:
        prefix.append((n & 127) | 128)
        n >>= 7
    return bytes(prefix) + bytes([n])


def blob(b):
    return length(len(b)) + b


def expect(stream, expected, label):
    require(stream.read(len(expected)) == expected, f'unexpected {label}')


def check_signer(stream, msg, address):
    expect(stream, b'\x00\x20', 'Ed25519 key tag/length')
    key = stream.read(32)
    require(sha3_256(key + b'\0').digest() == addr(address), 'fixture authentication key mismatch')
    expect(stream, b'\x40', 'Ed25519 signature length')
    Ed25519PublicKey.from_public_bytes(key).verify(stream.read(64), msg)


def check_batch(batch, r):
    rb = r['readback']
    stream = BytesIO(batch)
    expect(stream, b'RVRBAT01' + blob(rb['execution_spec_id'].encode()) + bytes([79])
           + u64(r['parent_version']) + bytes.fromhex(r['parent_root']) + b'\x02', 'TaoCoin frame')
    for seq, amount in enumerate((17, 84)):
        row = rb['transactions'][seq]
        # Re-encode exactly the fixture's EntryFunction (no type arguments; four BCS arguments).
        payload = (b'\x02' + addr(rb['owner']) + blob(b'fixture_alpha') + blob(b'pay') + b'\x00\x04'
                   + blob(addr(rb['owner'])) + blob(u64(seq)) + blob(addr(rb['provider'])) + blob(u64(amount)))
        raw = (addr(rb['agent']) + u64(seq) + payload + u64(500_000) + u64(row['gas_unit_price_rao'])
               + u64(4_000_000) + bytes([79]))
        # FeePayer: tag, sender(99 bytes), two empty secondary vectors, address, payer(99).
        auth_len = 1 + 99 + 2 + 32 + 99
        expect(stream, length(len(raw) + auth_len), 'signed length')
        expect(stream, raw + b'\x03', 'signed entry function / FeePayer tag')
        payer = addr(rb['sponsor'])
        message = sha3_256(b'APTOS::RawTransactionWithData').digest() + b'\x01' + raw + b'\x00' + payer
        check_signer(stream, message, rb['agent'])
        expect(stream, b'\0\0' + payer, 'secondary signers / sponsor')
        check_signer(stream, message, rb['sponsor'])
        fee = row['gas_used'] * row['gas_unit_price_rao'] - row['storage_refund_rao']
        require(fee == row['net_fee_rao'] == row['sponsor_before_rao'] - row['sponsor_after_rao'], 'fee mismatch')
        require(row['agent_sequence'] == seq + 1 and row['sponsor_sequence'] == 0, 'sequence mismatch')
    require(not stream.read(1), 'trailing batch bytes')


def verify(r, batch, outputs, *, domain, gas_asset):
    rb = r['readback']
    require(r['kind'] == KIND and domain == r['anchor']['domain'] ==
            'ranvier/test-taocoin/v1/' + rb['execution_spec_id'], 'wrong receipt domain')
    require(gas_asset == rb['gas_type'] == TAO and rb['alpha_type'] == ALPHA, 'wrong asset')
    check_batch(batch, r)
    for name, data in [('batch.bcs', batch), ('outputs.bcs', outputs)]:
        require(sha3_256(data).hexdigest() == r['artifact_sha3_256'][name], f'{name}: digest mismatch')
    canonical = json.dumps(r, sort_keys=True, separators=(',', ':')).encode()
    require(sha3_256(KIND.encode() + b'\0' + canonical).hexdigest() == RECEIPT, 'unexpected fixture receipt')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--export', type=Path, help='also compare all seven files from a fresh native run')
    args = parser.parse_args()
    r = json.loads((HERE / 'receipt.json').read_text())
    verify(r, (HERE / 'batch.bcs').read_bytes(), (HERE / 'outputs.bcs').read_bytes(),
           domain=r['anchor']['domain'], gas_asset=TAO)
    if args.export:
        for name, digest in r['artifact_sha3_256'].items():
            require(sha3_256((args.export / name).read_bytes()).hexdigest() == digest, f'{name}: export differs')
        for name, field in [('anchor.json', 'anchor'), ('readback.json', 'readback')]:
            require(json.loads((args.export / name).read_text()) == r[field], f'{name}: export differs')
    print('host fixture verified (no proof):', RECEIPT)


if __name__ == '__main__':
    main()
