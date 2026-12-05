# SPDX-License-Identifier: AGPL-3.0-or-later
"""Independent CLMM accounting model. Prices and growth use Q64.64."""
from copy import deepcopy
from functools import lru_cache
from math import isqrt

Q = 1 << 64
MOD = 1 << 128
BOUND = 443636
MIN_PRICE = 4295048016
MAX_PRICE = 79226673515401279992447579061
TIERS = {100: 2, 500: 10, 3000: 60, 10000: 200}
DENOM = 1_000_000

class Abort(Exception):
    pass

def require(condition, reason):
    if not condition:
        raise Abort(reason)

def ceildiv(a, b):
    return (a + b - 1) // b

@lru_cache(maxsize=None)
def tick_price(tick):
    require(-BOUND <= tick <= BOUND, 'tick_out_of_bounds')
    n, d = (10001, 10000) if tick >= 0 else (10000, 10001)
    return isqrt((pow(n, abs(tick)) * Q * Q) // pow(d, abs(tick)))

def price_tick(price):
    require(MIN_PRICE <= price < MAX_PRICE, 'price_out_of_bounds')
    lo, hi = -BOUND, BOUND
    while lo + 1 < hi:
        mid = (lo + hi) // 2
        if tick_price(mid) <= price:
            lo = mid
        else:
            hi = mid
    return lo

def delta_x(a, b, liquidity, up):
    a, b = sorted((a, b))
    n, d = liquidity * Q * (b - a), a * b
    return ceildiv(n, d) if up else n // d

def delta_y(a, b, liquidity, up):
    n = liquidity * abs(b - a)
    return ceildiv(n, Q) if up else n // Q

def swap_step(price, target, liquidity, remaining, fee_rate, exact_in):
    require(liquidity > 0 and remaining > 0, 'no_liquidity')
    down = target < price
    amount_in = delta_x(price, target, liquidity, True) if down else delta_y(price, target, liquidity, True)
    amount_out = delta_y(price, target, liquidity, False) if down else delta_x(price, target, liquidity, False)
    available = remaining * (DENOM - fee_rate) // DENOM if exact_in else remaining
    reached = available >= (amount_in if exact_in else amount_out)
    if reached:
        nxt = target
    elif exact_in and down:
        nxt = ceildiv(liquidity * Q * price, liquidity * Q + available * price)
    elif exact_in:
        nxt = price + available * Q // liquidity
    elif down:
        nxt = price - ceildiv(remaining * Q, liquidity)
    else:
        denominator = liquidity * Q - remaining * price
        require(denominator > 0, 'insufficient_liquidity')
        nxt = ceildiv(liquidity * Q * price, denominator)
    inp = delta_x(price, nxt, liquidity, True) if down else delta_y(price, nxt, liquidity, True)
    out = delta_y(price, nxt, liquidity, False) if down else delta_x(price, nxt, liquidity, False)
    if not exact_in:
        out = min(out, remaining)
    fee = remaining - inp if exact_in and not reached else ceildiv(inp * fee_rate, DENOM - fee_rate)
    assert inp >= 0 and out >= 0 and fee >= 0
    return nxt, inp, out, fee

class Pool:
    def __init__(self, fee_rate, initial_tick):
        require(fee_rate in TIERS, 'invalid_fee_tier')
        self.fee_rate, self.spacing = fee_rate, TIERS[fee_rate]
        self.tick = initial_tick
        self.price = tick_price(initial_tick)
        require(self.price < MAX_PRICE, 'price_out_of_bounds')
        self.liquidity = 0
        self.growth = [0, 0]
        self.reserves = [0, 0]
        self.ticks = {}
        self.positions = {}

    def inside(self, lower, upper):
        l, u = self.ticks[lower], self.ticks[upper]
        return [ (self.growth[i] - (l['outside'][i] if self.tick >= lower else self.growth[i] - l['outside'][i]) - (u['outside'][i] if self.tick < upper else self.growth[i] - u['outside'][i])) % MOD for i in range(2)]

    def accrue(self, pos):
        inside = self.inside(pos['lower'], pos['upper'])
        for i in range(2):
            pos['owed'][i] += ((inside[i] - pos['last'][i]) % MOD) * pos['liquidity'] // Q
        pos['last'] = inside

    def change(self, position_id, owner, lower, upper, amount, mint):
        require(-BOUND <= lower < upper <= BOUND and lower % self.spacing == upper % self.spacing == 0, 'invalid_ticks')
        require(amount > 0, 'invalid_liquidity')
        key = position_id
        pos = self.positions.get(key)
        require(pos is None or (pos['owner'], pos['lower'], pos['upper']) == (owner, lower, upper), 'position_mismatch')
        if not mint:
            require(pos is not None and pos['liquidity'] >= amount, 'insufficient_position_liquidity')
        for tick in (lower, upper):
            if tick not in self.ticks or (mint and self.ticks[tick]['gross'] == 0):
                self.ticks[tick] = {'gross': 0, 'net': 0, 'outside': self.growth.copy() if tick <= self.tick else [0, 0]}
        if pos is None:
            pos = {'position_id': position_id, 'owner': owner, 'lower': lower, 'upper': upper, 'liquidity': 0, 'owed': [0, 0], 'last': self.inside(lower, upper)}
            self.positions[key] = pos
        self.accrue(pos)
        sign = 1 if mint else -1
        for tick, net_sign in ((lower, 1), (upper, -1)):
            self.ticks[tick]['gross'] += sign * amount
            self.ticks[tick]['net'] += sign * net_sign * amount
        if lower <= self.tick < upper:
            self.liquidity += sign * amount
        pos['liquidity'] += sign * amount
        a, b = tick_price(lower), tick_price(upper)
        x = delta_x(max(self.price, a), b, amount, mint) if self.price < b else 0
        y = delta_y(a, min(self.price, b), amount, mint) if self.price > a else 0
        if mint:
            self.reserves[0] += x
            self.reserves[1] += y
        else:
            pos['owed'][0] += x
            pos['owed'][1] += y
        # Empty tick boundaries are retained while positions exist, for fee checkpoints.
        self.check()
        return {'amount_x': x, 'amount_y': y}

    def collect(self, position_id, owner, lower, upper, cap_x, cap_y):
        require(cap_x >= 0 and cap_y >= 0, 'invalid_collect_cap')
        pos = self.positions.get(position_id)
        require(pos is not None, 'position_not_found')
        require((pos['owner'], pos['lower'], pos['upper']) == (owner, lower, upper), 'position_mismatch')
        if pos['liquidity']:
            self.accrue(pos)
        amounts = [min(cap_x, pos['owed'][0]), min(cap_y, pos['owed'][1])]
        for i in range(2):
            require(amounts[i] <= self.reserves[i], 'insufficient_reserves')
            pos['owed'][i] -= amounts[i]
            self.reserves[i] -= amounts[i]
        self.check()
        return {'amount_x': amounts[0], 'amount_y': amounts[1]}

    def swap(self, down, exact_in, amount, limit):
        self._swap_trace = []
        require(amount > 0, 'invalid_amount')
        require((MIN_PRICE < limit < self.price) if down else (self.price < limit < MAX_PRICE), 'invalid_price_limit')
        remaining, total_in, total_out, total_fee = amount, 0, 0, 0
        steps = self._swap_trace
        while remaining:
            require(self.price != limit, 'price_limit_reached')
            # A swap step ends at a bitmap word edge even if no tick is initialized.
            compressed = self.tick // self.spacing + (0 if down else 1)
            word = compressed // 256
            low = word * 256 * self.spacing
            high = (word * 256 + 255) * self.spacing
            candidates = [t for t, v in self.ticks.items() if v['gross'] and low <= t <= high
                          and (t <= self.tick if down else t > self.tick)]
            boundary = (max(candidates) if down else min(candidates)) if candidates else (low if down else high)
            boundary = max(-BOUND, min(BOUND, boundary))
            boundary_price = tick_price(boundary)
            target = max(limit, boundary_price) if down else min(limit, boundary_price)
            old_price = self.price
            remaining_before = remaining
            step_liquidity = self.liquidity
            inp = out = fee = 0
            if self.liquidity == 0:
                self.price = target
            elif target != self.price:
                nxt, inp, out, fee = swap_step(self.price, target, self.liquidity, remaining, self.fee_rate, exact_in)
                require(nxt != self.price or inp + fee > 0, 'insufficient_liquidity')
                self.growth[0 if down else 1] = (self.growth[0 if down else 1] + fee * Q // self.liquidity) % MOD
                remaining -= inp + fee if exact_in else out
                total_in += inp + fee
                total_out += out
                total_fee += fee
                self.price = nxt
            steps.append({'price_start': old_price, 'price_end': self.price, 'target': target,
                          'boundary_tick': boundary, 'liquidity': step_liquidity, 'remaining_before': remaining_before,
                          'amount_in': inp, 'amount_out': out, 'fee': fee})
            if self.price == boundary_price:
                entry = self.ticks.get(boundary)
                if entry is not None and entry['gross']:
                    entry['outside'] = [(self.growth[i] - entry['outside'][i]) % MOD for i in range(2)]
                    self.liquidity += -entry['net'] if down else entry['net']
                self.tick = boundary - 1 if down else boundary
            elif self.price != old_price:
                self.tick = price_tick(self.price)
        input_index = 0 if down else 1
        self.reserves[input_index] += total_in
        self.reserves[1 - input_index] -= total_out
        self.check()
        del self._swap_trace
        return {'amount_in': total_in, 'amount_out': total_out, 'fee': total_fee, 'steps': steps}

    def check(self):
        assert self.liquidity == sum(p['liquidity'] for p in self.positions.values() if p['lower'] <= self.tick < p['upper'])
        assert all(x >= 0 for x in self.reserves)
        assert sum(t['net'] for t in self.ticks.values()) == 0
        assert all(v['gross'] >= abs(v['net']) for v in self.ticks.values())
        assert all(0 <= g < MOD for g in self.growth)
        claims = [0, 0]
        for pos in self.positions.values():
            for i in range(2):
                claims[i] += pos['owed'][i]
            if pos['liquidity']:
                inside = self.inside(pos['lower'], pos['upper'])
                for i in range(2):
                    claims[i] += ((inside[i] - pos['last'][i]) % MOD) * pos['liquidity'] // Q
                a, b = tick_price(pos['lower']), tick_price(pos['upper'])
                if self.price < b:
                    claims[0] += delta_x(max(self.price, a), b, pos['liquidity'], False)
                if self.price > a:
                    claims[1] += delta_y(a, min(self.price, b), pos['liquidity'], False)
        assert all(claims[i] <= self.reserves[i] for i in range(2)), (claims, self.reserves)

    def apply(self, kind, **args):
        before = deepcopy(self.__dict__)
        try:
            if kind == 'mint': result = self.change(mint=True, **args)
            elif kind == 'burn': result = self.change(mint=False, **args)
            elif kind == 'collect': result = self.collect(**args)
            elif kind == 'swap': result = self.swap(**args)
            else: raise Abort('unknown_operation')
            return {'status': 'success', **result}
        except Abort as exc:
            steps = deepcopy(getattr(self, '_swap_trace', [])) if kind == 'swap' else None
            self.__dict__ = before
            result = {'status': 'abort', 'reason': str(exc)}
            if steps is not None:
                result['steps'] = steps
            return result
        except BaseException:
            self.__dict__ = before
            raise

    def state(self):
        return {'price': self.price, 'tick': self.tick, 'active_liquidity': self.liquidity,
                'fee_growth_x': self.growth[0], 'fee_growth_y': self.growth[1], 'reserves': self.reserves[:],
                'positions': [deepcopy(p) for _, p in sorted(self.positions.items())],
                'initialized_ticks': [{'tick': t, **deepcopy(v)} for t, v in sorted(self.ticks.items()) if v['gross']]}
