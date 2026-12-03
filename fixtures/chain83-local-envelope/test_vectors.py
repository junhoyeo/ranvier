import unittest
from hashlib import sha3_256

from verify import HERE, VECTORS, check_envelope, check_window, decode, encode, verify


class EnvelopeTest(unittest.TestCase):
    def setUp(self):
        self.vectors = VECTORS
        self.payment = (HERE / 'payment-envelope.bcs').read_bytes()
        self.withdrawal = (HERE / 'withdrawal-envelope.bcs').read_bytes()

    def test_verified(self):
        verify()

    def test_tag_swap(self):
        window = self.vectors['windows'][0]
        for tag in (b'RVRBAT01', b'RVABAT01', b'RVQBAT02'):
            with self.subTest(tag=tag), self.assertRaisesRegex(ValueError, 'wrong tag'):
                check_envelope(self.vectors, window, tag + self.payment[8:])

    def test_identity_swap(self):
        # Chain-79 test-Tao identity, arbitrary identity, and one flipped hex digit.
        window = self.vectors['windows'][0]
        identities = [
            '0379c8c3142fb974a4eceb7310059b6150fc6b7035353e318868d198e2e057ec',
            '0' * 64,
            self.vectors['execution_spec_id'][:63]
            + ('0' if self.vectors['execution_spec_id'][63] != '0' else '1'),
        ]
        for identity in identities:
            envelope = encode(b'RVQBAT01', identity, 83, window['parent_version'],
                              bytes.fromhex(window['parent_root']),
                              decode(self.payment)[5])
            with self.subTest(identity=identity[:8]), self.assertRaisesRegex(ValueError, 'identity'):
                check_envelope(self.vectors, window, envelope)

    def test_wrong_chain_version_root_bytes(self):
        window = self.vectors['windows'][0]
        _, identity, _, version, root, transactions = decode(self.payment)
        cases = [
            ('chain 79', encode(b'RVQBAT01', identity, 79, version, root, transactions)),
            ('chain 4', encode(b'RVQBAT01', identity, 4, version, root, transactions)),
            ('version', encode(b'RVQBAT01', identity, 83, version + 1, root, transactions)),
            ('root', encode(b'RVQBAT01', identity, 83, version, bytes(32), transactions)),
        ]
        for label, envelope in cases:
            with self.subTest(label=label), self.assertRaises(ValueError):
                check_envelope(self.vectors, window, envelope)

    def test_anchor_mismatches(self):
        window = self.vectors['windows'][0]
        for field, value in [('parent_version', 8), ('parent_root', '11' * 32),
                             ('input_count', 1), ('ordered_inputs', '22' * 32)]:
            with self.subTest(field=field), self.assertRaises(ValueError):
                check_envelope(self.vectors, {**window, field: value}, self.payment)
        with self.assertRaises(ValueError):
            verify(chain_id=79)

    def test_transaction_order(self):
        window = self.vectors['windows'][0]
        tag, identity, chain, version, root, transactions = decode(self.payment)
        swapped = encode(tag, identity, chain, version, root, list(reversed(transactions)))
        # A reordered batch is still canonical BCS but binds a different digest.
        with self.subTest('digest'), self.assertRaisesRegex(ValueError, 'ordered input digest'):
            check_envelope(self.vectors, window, swapped)
        with self.subTest('corpus'), self.assertRaisesRegex(ValueError, 'corpus batch'):
            check_envelope(self.vectors, {**window, 'ordered_inputs': sha3_256(swapped).hexdigest()},
                           swapped)

    def test_noncanonical_and_truncated(self):
        for envelope in (self.payment + b'\0', self.payment[:-1], self.payment[:8],
                         b'RVQBAT01' + self.payment[8:-1]):
            with self.assertRaises(ValueError):
                decode(envelope)

    def test_digest_definition(self):
        # Mutating any pinned qualification input must change the spec identity.
        for field in ('aptos_pin', 'scope', 'genesis_root', 'framework_digest',
                      'module_bytecode_digest', 'gas_preimage_sha3',
                      'features_preimage_sha3', 'fee_policy'):
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, 'identity'):
                verify(**{field: '1' * 64})
        with self.subTest(field='schema_version'), self.assertRaisesRegex(ValueError, 'identity'):
            verify(schema_version=2)
        with self.subTest(field='chain_id'), self.assertRaisesRegex(ValueError, 'identity|chain'):
            verify(chain_id=84)

    def test_withdrawal_window(self):
        window = self.vectors['windows'][1]
        self.assertEqual(window['input_count'], 1)
        self.assertEqual(sha3_256(self.withdrawal).hexdigest(), window['ordered_inputs'])
        parent = (HERE / window['parent']).read_bytes()
        self.assertEqual(sha3_256(parent).hexdigest(), window['parent_sha3'])
        transactions = check_window(self.vectors, window)
        self.assertEqual(len(transactions), 1)
