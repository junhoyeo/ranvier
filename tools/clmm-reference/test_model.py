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
        self.assertEqual(p.apply('mint',owner='a',lower=-120,upper=120,amount=10**9)['status'], 'success')
        self.assertEqual(p.apply('mint',owner='b',lower=-240,upper=-60,amount=10**9)['status'], 'success')
        result = p.apply('swap',down=True,exact_in=True,amount=5_000_000,limit=tick_price(-180))
        self.assertEqual(result['status'], 'success')
        self.assertLess(p.tick,-60)
        self.assertEqual(p.liquidity,2*10**9)
        self.assertGreater(p.growth[0],0)
        p.apply('burn',owner='a',lower=-120,upper=120,amount=1000)
        owed = p.positions[('a',-120,120)]['owed'][0]
        result = p.apply('collect',owner='a',lower=-120,upper=120,cap_x=1,cap_y=0)
        self.assertEqual(result['amount_x'],min(1,owed))
        before=deepcopy(p.state())
        result=p.apply('swap',down=True,exact_in=True,amount=10**15,limit=tick_price(-180))
        self.assertEqual(result['status'],'abort')
        self.assertEqual(p.state(),before)

    def test_wrap_inside(self):
        p = Pool(3000,0)
        p.apply('mint',owner='a',lower=-60,upper=60,amount=Q)
        pos=p.positions[('a',-60,60)]
        pos['last']=[MOD-3,0]
        p.growth[0]=2
        p.accrue(pos)
        self.assertEqual(pos['owed'][0],5)

if __name__ == '__main__': unittest.main()
