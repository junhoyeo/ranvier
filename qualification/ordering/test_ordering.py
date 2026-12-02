"""Ordering conformance examples, with tiny test-only block and input limits."""
import itertools
import unittest

from ordering import Ordering, Rejected, Rules


class QueueRules(unittest.TestCase):
    def setUp(self):
        self.o = Ordering(Rules(maturity=2, window=4, terminal_delay=6, slots=2, entry_bytes=4))

    def test_slow_proof_keeps_publication_prefix_despite_continuous_arrivals(self):
        o = self.o
        o.register("deposit", b"d0")
        o.at(1)
        o.register("forced", b"f1")
        o.at(3)
        p = o.publish(2)
        for h in range(3, 8):  # includes a later registration in the publication block
            o.at(h)
            o.register("forced", bytes([h]))
        self.assertEqual(o.apply_order(p)[0], (("deposit", b"d0"), ("forced", b"f1")))
        self.assertEqual((o.publications[p].visible_tail, o.cursor), (2, 2))
        self.assertEqual(o.head_age, 4)
        with self.assertRaises(Rejected):
            o.publish(0, (b"pay",))
        o.apply_order(o.publish(2))
        self.assertEqual(o.cursor, 4)

    def test_ordinary_candidate_window_is_not_a_new_deadline(self):
        o = self.o
        o.register("forced", b"f0")
        o.at(1)
        p, sibling = o.publish(0, (b"pay",)), o.publish(0, (b"pay2",))
        o.at(5)  # still within window, head not yet hard-due
        o.apply_order(p)
        self.assertEqual(o.head_age, 5)
        with self.assertRaises(Rejected):
            o.apply_order(sibling)
        for count, ordinary in [(0, ()), (0, (b"pay",)), (1, (b"pay",))]:
            with self.assertRaises(Rejected):
                o.publish(count, ordinary)
        o.at(6)
        o.force()
        self.assertEqual(o.head_age, 6)

    def test_new_tail_cannot_jump_a_forced_epoch_or_receive_old_clock(self):
        o = self.o
        o.register("deposit", b"d0")
        o.at(5)
        normal = o.publish(1)
        o.at(6)
        o.force()
        with self.assertRaises(Rejected):
            o.apply_order(normal)
        p = o.publish(1)
        o.register("forced", b"f2")
        self.assertEqual(o.apply_order(p)[0], (("deposit", b"d0"),))
        self.assertEqual(o.apply_order(o.publish(1))[0], (("forced", b"f2"),))
        with self.assertRaises(Rejected):
            o.publish(0, (b"pay",))

    def test_proofs_that_take_too_long_cannot_restart_terminal_clock(self):
        o = self.o
        o.register("deposit", b"d0")
        o.at(2)
        p = o.publish(1)
        o.at(7)
        with self.assertRaisesRegex(Rejected, "expired"):
            o.apply_order(p)
        o.force()
        o.at(8)
        last = o.publish(1)
        for h in range(8, 13):
            o.at(h)
            if h < 12:
                o.register("deposit", b"more")
        # No forced request was ever submitted. A deposit alone starts the timer.
        with self.assertRaisesRegex(Rejected, "terminal"):
            o.apply_order(last)
        o.freeze()
        self.assertEqual((o.cursor, o.revision, o.mode), (0, 0, "terminal"))
        with self.assertRaises(Rejected):
            o.register("forced", b"late")
        with self.assertRaises(Rejected):
            o.force()

    def test_over_capacity_reaches_freeze_even_while_prefixes_advance(self):
        o = self.o
        for h in range(32):
            o.at(h)
            if o.terminal_eligible:
                break
            for _ in range(3):
                o.register("forced", b"work")
            if h >= 2 and h % 3 == 2:
                o.apply_order(o.publish(2))
        self.assertGreater(o.cursor, 0)
        self.assertEqual(o.head_age, 12)
        frozen_cut = o.cursor
        o.freeze()
        self.assertEqual(o.cursor, frozen_cut)

    def test_cutoff_implication_at_every_window_boundary(self):
        # Unexpired proof: any head hard-due at acceptance was either already
        # visible and mature at publication, or the publication is too old.
        for maturity, window, publication, lag in itertools.product(range(1, 5), range(1, 5), range(8), range(5)):
            if lag > window:
                continue
            accepted = publication + lag
            for registered in range(accepted + 1):
                if accepted - registered >= maturity + window:
                    self.assertLessEqual(registered + maturity, publication)

    def test_admission_bounds_apply_before_registration_or_publication(self):
        o = self.o
        with self.assertRaises(Rejected):
            o.register("forced", b"12345")
        with self.assertRaises(Rejected):
            o.publish(1)
        with self.assertRaises(Rejected):
            o.publish(0, (b"1", b"2", b"3"))
        with self.assertRaises(Rejected):
            o.publish(0, (b"",))
        self.assertEqual((len(o.entries), len(o.publications)), (0, 0))


if __name__ == "__main__":
    unittest.main()
