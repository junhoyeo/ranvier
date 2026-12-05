# SPDX-License-Identifier: AGPL-3.0-or-later
import unittest
from copy import deepcopy
from model import (Pool, Q, MOD, MIN_PRICE, MAX_PRICE, tick_price, price_tick,
                   delta_x, delta_y, swap_step)

class ReferenceTests(unittest.TestCase):
    def test_tick_and_inverse(self):
        self.assertEqual(tick_price(-443636), MIN_PRICE)
        self.assertEqual(tick_price(443636), MAX_PRICE)
        for t in (-1000, -60, -1, 0, 1, 60, 1000):
            p = tick_price(t)
            self.assertEqual(price_tick(p), t)
            self.assertEqual(price_tick(tick_price(t+1)-1), t)

    def test_amount_rounding(self):
        a, b, l = tick_price(-10), tick_price(10), 12345
        for fn in (delta_x, delta_y):
            lo, hi = fn(a,b,l,False), fn(a,b,l,True)
            self.assertLessEqual(hi-lo, 1)
            self.assertGreaterEqual(hi, lo)

    def test_step(self):
        p, target = Q, tick_price(-60)
        next_p, amount_in, amount_out, fee = swap_step(p,target,10**9,1000,3000,True)
        self.assertLess(next_p,p)
        self.assertEqual(amount_in+fee,1000)
        self.assertGreater(amount_out,0)
        next_p, amount_in, amount_out, fee = swap_step(p,target,10**9,1000,3000,False)
        self.assertEqual(amount_out,1000)
        self.assertGreater(fee,0)

    def test_crossing_accrual_caps_and_rollback(self):
        p = Pool(3000, 0)
        self.assertEqual(p.apply('mint',position_id='a', owner='a',lower=-120,upper=120,amount=10**9)['status'], 'success')
        self.assertEqual(p.apply('mint',position_id='b', owner='b',lower=-240,upper=-60,amount=10**9)['status'], 'success')
        result = p.apply('swap',down=True,exact_in=True,amount=5_000_000,limit=tick_price(-180))
        self.assertEqual(result['status'], 'success')
        self.assertLess(p.tick,-60)
        self.assertEqual(p.liquidity,2*10**9)
        self.assertGreater(p.growth[0],0)
        p.apply('burn',position_id='a', owner='a',lower=-120,upper=120,amount=1000)
        owed = p.positions['a']['owed'][0]
        result = p.apply('collect',position_id='a', owner='a',lower=-120,upper=120,cap_x=1,cap_y=0)
        self.assertEqual(result['amount_x'],min(1,owed))
        before=deepcopy(p.state())
        result=p.apply('swap',down=True,exact_in=True,amount=10**15,limit=tick_price(-180))
        self.assertEqual(result['status'],'abort')
        self.assertEqual(p.state(),before)

    def test_bitmap_edge_rounding(self):
        p = Pool(100, 0)
        p.apply('mint', position_id='a', owner='a', lower=-2000, upper=2000, amount=10**9)
        edge = tick_price(-512)
        amount = 30_000_000
        first = swap_step(Q, edge, 10**9, amount, 100, True)
        self.assertEqual(first[0], edge)
        second = swap_step(edge, tick_price(-1000), 10**9, amount-first[1]-first[3], 100, True)
        result = p.apply('swap', down=True, exact_in=True, amount=amount, limit=tick_price(-1000))
        self.assertEqual(result['status'], 'success')
        self.assertEqual(sum(step['fee'] for step in result['steps']), result['fee'])
        self.assertEqual(sum(step['amount_out'] for step in result['steps']), result['amount_out'])
        self.assertEqual(result['amount_out'], first[2]+second[2])
        self.assertEqual(result['fee'], first[3]+second[3])
        self.assertEqual(p.growth[0], first[3]*Q//10**9 + second[3]*Q//10**9)

    def test_strict_min_and_dust_at_boundary(self):
        p = Pool(3000, 0)
        p.apply('mint', position_id='a', owner='a', lower=-60, upper=0, amount=10**9)
        p.apply('mint', position_id='b', owner='b', lower=0, upper=60, amount=10**9)
        self.assertEqual(p.apply('swap', down=True, exact_in=True, amount=1, limit=MIN_PRICE)['reason'], 'invalid_price_limit')
        result = p.apply('swap', down=True, exact_in=True, amount=1, limit=tick_price(-30))
        self.assertEqual(result['status'], 'success')
        self.assertEqual(p.price, Q)
        self.assertEqual(p.tick, -1)
        self.assertEqual(p.liquidity, 10**9)

    def test_collect_after_final_burn_keeps_checkpoint(self):
        p = Pool(3000, 0)
        p.apply('mint', position_id='a', owner='a', lower=-60, upper=60, amount=10**9)
        p.apply('burn', position_id='a', owner='a', lower=-60, upper=60, amount=10**9)
        pos = p.positions['a']
        last = pos['last'][:]
        p.growth[0] += 100
        self.assertEqual(p.apply('collect', position_id='a', owner='a', lower=-60, upper=60, cap_x=0, cap_y=0)['status'], 'success')
        self.assertEqual(pos['last'], last)

    def test_word_edge_exact_out_golden(self):
        # Reviewer-supplied regression values; model arithmetic remains independent.
        price = 18435478553082627893
        liquidity = 3295367009
        first = swap_step(price, tick_price(-10), liquidity, 5382065, 500, False)
        self.assertEqual(first[1:], (365309, 365714, 183))
        second = swap_step(first[0], tick_price(40), liquidity, 5382065-first[2], 500, False)
        self.assertEqual(second[1], 5018974)
        self.assertEqual(second[3], 2511)
        self.assertEqual(first[1]+first[3]+second[1]+second[3], 5386977)
        self.assertEqual(second[0], 18465618585481919902)

    def test_same_owner_separate_positions_and_reinit(self):
        p = Pool(3000, 0)
        for ident in ('first', 'second'):
            self.assertEqual(p.apply('mint', position_id=ident, owner='a', lower=-60, upper=60, amount=10**9)['status'], 'success')
        self.assertEqual(len(p.positions), 2)
        p.apply('burn', position_id='first', owner='a', lower=-60, upper=60, amount=10**9)
        self.assertEqual(p.ticks[-60]['gross'], 10**9)
        p.apply('burn', position_id='second', owner='a', lower=-60, upper=60, amount=10**9)
        self.assertEqual(p.ticks[-60]['gross'], 0)
        p.apply('mint', position_id='first', owner='a', lower=-60, upper=60, amount=10**9)
        self.assertEqual(p.ticks[-60]['gross'], 10**9)
        p.check()

    def test_gap_crossing_and_limit_abort(self):
        p = Pool(3000, 0)
        p.apply('mint', position_id='a', owner='a', lower=-60, upper=60, amount=10**9)
        p.apply('mint', position_id='b', owner='b', lower=120, upper=240, amount=10**9)
        # Traversal through the empty gap succeeds when there is enough input.
        amount = delta_y(Q, tick_price(60), 10**9, True) + 100_000
        amount = (amount * 1000000 + 996999) // 997000
        result = p.apply('swap', down=False, exact_in=True, amount=amount, limit=tick_price(180))
        self.assertEqual(result['status'], 'success')
        self.assertGreaterEqual(p.tick, 120)
        before = deepcopy(p.state())
        result = p.apply('swap', down=False, exact_in=True, amount=2**63, limit=tick_price(300))
        self.assertEqual(result['reason'], 'price_limit_reached')
        self.assertEqual(p.state(), before)

    def test_exact_boundary_and_reverse(self):
        p = Pool(3000, 0)
        p.apply('mint', position_id='a', owner='a', lower=-60, upper=60, amount=10**9)
        p.apply('mint', position_id='b', owner='b', lower=60, upper=120, amount=10**9)
        net = delta_y(Q, tick_price(60), 10**9, True)
        fee = (net * 3000 + 996999) // 997000
        result = p.apply('swap', down=False, exact_in=True, amount=net+fee, limit=tick_price(100))
        self.assertEqual(result['status'], 'success')
        self.assertEqual((p.price, p.tick), (tick_price(60), 60))
        self.assertEqual(p.apply('swap', down=True, exact_in=True, amount=1, limit=tick_price(30))['status'], 'success')
        self.assertEqual((p.price, p.tick), (tick_price(60), 59))

    def test_fee_wrap_crossing(self):
        p = Pool(3000, 0)
        p.growth[0] = MOD-1
        p.apply('mint', position_id='a', owner='a', lower=-60, upper=60, amount=10**9)
        p.apply('mint', position_id='b', owner='b', lower=-120, upper=-60, amount=10**9)
        result = p.apply('swap', down=True, exact_in=True, amount=4_000_000, limit=tick_price(-100))
        self.assertEqual(result['status'], 'success')
        self.assertLess(p.growth[0], MOD-1)
        self.assertLess(p.tick, -60)
        self.assertGreater(p.ticks[-60]['outside'][0], 0)
        p.check()

    def test_bound_price_limits(self):
        for t in (-443630, 443630):
            p = Pool(100, t)
            self.assertEqual(p.apply('swap', down=True, exact_in=True, amount=1, limit=MIN_PRICE)['reason'], 'invalid_price_limit')
            self.assertEqual(p.apply('swap', down=False, exact_in=True, amount=1, limit=MAX_PRICE)['reason'], 'invalid_price_limit')

    def test_wrap_inside(self):
        p = Pool(3000,0)
        p.apply('mint',position_id='a', owner='a',lower=-60,upper=60,amount=Q)
        pos=p.positions['a']
        pos['last']=[MOD-3,0]
        p.growth[0]=2
        p.accrue(pos)
        self.assertEqual(pos['owed'][0],5)

if __name__ == '__main__': unittest.main()
