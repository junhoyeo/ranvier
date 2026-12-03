import copy
import json
import unittest

from cryptography.exceptions import InvalidSignature
from verify import HERE, TAO, verify


class VectorTest(unittest.TestCase):
    def setUp(self):
        self.r = json.loads((HERE / 'receipt.json').read_text())
        self.b = (HERE / 'batch.bcs').read_bytes()
        self.o = (HERE / 'outputs.bcs').read_bytes()

    def check(self, **overrides):
        args = dict(r=self.r, batch=self.b, outputs=self.o, domain=self.r['anchor']['domain'], gas_asset=TAO)
        verify(**(args | overrides))

    def test_verified(self):
        self.check()

    def test_profile_replay(self):
        for fields in [dict(domain='ranvier-testnet'), dict(gas_asset='0x1::aptos_coin::AptosCoin'),
                       dict(gas_asset=self.r['readback']['alpha_type']), dict(batch=b'RVABAT01' + self.b[8:])]:
            with self.subTest(fields=list(fields)), self.assertRaises(ValueError):
                self.check(**fields)

    def test_modified_signatures(self):
        # Last byte of each signer signature in the second (kept-abort) transaction.
        for offset in (-134, -1):
            b = bytearray(self.b)
            b[offset] ^= 1
            with self.subTest(offset=offset), self.assertRaises(InvalidSignature):
                self.check(batch=b)

    def test_outputs(self):
        with self.assertRaisesRegex(ValueError, 'digest mismatch'):
            self.check(outputs=self.o[:-1])

    def test_receipt_bindings(self):
        for path in [('anchor', 'genesis_root'), ('framework_digest',), ('readback', 'fee_policy_id'),
                     ('readback', 'execution_spec_id'), ('final_root',), ('parent_root',), ('readback', 'sponsor'),
                     ('readback', 'transactions', 0, 'storage_refund_rao')]:
            r = copy.deepcopy(self.r)
            obj = r
            for k in path[:-1]:
                obj = obj[k]
            obj[path[-1]] = 1 if isinstance(obj[path[-1]], int) else '11' * 32
            with self.subTest(path=path), self.assertRaises((ValueError, InvalidSignature)):
                self.check(r=r)
