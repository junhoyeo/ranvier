#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Emit deterministic self-contained cases. Run with Python 3."""
import argparse
import json
import random
from model import Pool, TIERS, Q, MOD, MIN_PRICE, MAX_PRICE, tick_price, delta_x, delta_y

# JSON numbers larger than JavaScript's safe integer range are decimal strings.
def encode(value):
    if isinstance(value, bool): return value
    if isinstance(value, int): return str(value) if abs(value) > (1 << 53) - 1 else value
    if isinstance(value, list): return [encode(v) for v in value]
    if isinstance(value, dict): return {k: encode(v) for k, v in value.items()}
    return value

def make_case(seed, fee, count):
    rng = random.Random(seed * 100000 + fee)
    spacing = TIERS[fee]
    initial_tick = 0
    pool = Pool(fee, initial_tick)
    accounts = ['alice', 'bob', 'carol']
    case = {'id': f'{seed}-{fee}', 'fee_rate': fee, 'spacing': spacing,
            'initial_tick': initial_tick, 'accounts': accounts, 'operations': []}
    def add(kind, **args):
        if kind in ('mint', 'burn', 'collect'):
            args.setdefault('position_id', args['owner'])
        expected = pool.apply(kind, **args)
        case['operations'].append({'kind': kind, **args, 'expected': {**expected, **pool.state()}})
    for i, owner in enumerate(accounts):
        add('mint', owner=owner, lower=-(4+i)*spacing, upper=(4+i)*spacing, amount=10**9 + i*10**8)
    # Guarantee a crossing and a limit abort independently of random choices.
    step = delta_x(Q, tick_price(-spacing), 10**9, True)
    add('swap', down=True, exact_in=True,
        amount=(step * 15 + 3) * 1_000_000 // (1_000_000 - fee),
        limit=tick_price(-8*spacing))
    add('swap', down=True, exact_in=True, amount=2**63, limit=tick_price(pool.tick - 1))
    for i in range(count):
        choice = rng.randrange(10)
        owner = rng.choice(accounts)
        idx = accounts.index(owner)
        lower, upper = -(4+idx)*spacing, (4+idx)*spacing
        if choice < 5:
            down = bool(rng.randrange(2)); exact_in = bool(rng.randrange(2))
            # A broad limit exercises ticks while preserving all-or-nothing semantics.
            limit = tick_price(-12*spacing if down else 12*spacing)
            if (down and limit >= pool.price) or (not down and limit <= pool.price): continue
            add('swap', down=down, exact_in=exact_in, amount=rng.randrange(1, 8_000_000), limit=limit)
        elif choice < 7:
            add('mint', owner=owner, lower=lower, upper=upper, amount=rng.randrange(1, 10_000_000))
        elif choice < 9:
            add('burn', owner=owner, lower=lower, upper=upper, amount=rng.randrange(1, 10_000_000))
        else:
            add('collect', owner=owner, lower=lower, upper=upper, cap_x=rng.randrange(0, 10_000_000), cap_y=rng.randrange(0, 10_000_000))
    add('burn', owner='alice', lower=-4*spacing, upper=4*spacing, amount=2**63)
    add('mint', position_id='bob-invalid', owner='bob', lower=1, upper=spacing, amount=1)
    return case

def targeted_cases():
    cases = []
    def setup(name, tick=0, growth=None):
        pool = Pool(3000 if abs(tick) < 400000 else 100, tick)
        case = {'id': name, 'fee_rate': pool.fee_rate, 'spacing': pool.spacing,
                'initial_tick': tick, 'accounts': ['alice', 'bob'], 'operations': []}
        if growth is not None:
            pool.growth = growth[:]
            case['initial_state_override'] = {'fee_growth': growth[:], 'model_only': True}
        def add(kind, **args):
            expected = pool.apply(kind, **args)
            case['operations'].append({'kind': kind, **args, 'expected': {**expected, **pool.state()}})
            return expected
        cases.append(case)
        return pool, add
    def pos(add, kind, ident, lower, upper, amount, owner='alice'):
        return add(kind, position_id=ident, owner=owner, lower=lower, upper=upper, amount=amount)

    # Adjacent positions with a genuine empty interval, successful traversal.
    p, add = setup('target-gap-success')
    pos(add, 'mint', 'a', -60, 60, 10**9)
    pos(add, 'mint', 'b', 120, 240, 10**9, 'bob')
    net = delta_y(Q, tick_price(60), 10**9, True) + 100_000
    r = add('swap', down=False, exact_in=True, amount=(net*1000000+996999)//997000, limit=tick_price(180))
    assert r['status'] == 'success' and any(s['liquidity'] == 0 for s in r['steps']) and p.tick >= 120
    # Same setup, but the specified amount cannot be filled before the gap limit.
    p, add = setup('target-gap-abort')
    pos(add, 'mint', 'a', -60, 60, 10**9)
    pos(add, 'mint', 'b', 120, 240, 10**9, 'bob')
    r = add('swap', down=False, exact_in=True, amount=2**63, limit=tick_price(90))
    assert r['reason'] == 'price_limit_reached' and any(s['liquidity'] == 0 for s in r['steps'])

    p, add = setup('target-boundary-reversal-dust')
    pos(add, 'mint', 'a', -60, 60, 10**9)
    pos(add, 'mint', 'b', 60, 120, 10**9, 'bob')
    net = delta_y(Q, tick_price(60), 10**9, True)
    fee = (net*3000+996999)//997000
    r = add('swap', down=False, exact_in=True, amount=net+fee, limit=tick_price(100))
    assert r['status'] == 'success' and p.price == tick_price(60)
    r = add('swap', down=True, exact_in=True, amount=1, limit=tick_price(30))
    assert r['status'] == 'success' and p.price == tick_price(60) and p.tick == 59

    for down in (True, False):
        for exact_in in (True, False):
            p, add = setup(f'target-bound-limit-{down}-{exact_in}')
            pos(add, 'mint', 'a', -60, 60, 10**9)
            r = add('swap', down=down, exact_in=exact_in, amount=1, limit=MIN_PRICE if down else MAX_PRICE)
            assert r['reason'] == 'invalid_price_limit'

    p, add = setup('target-position-reinit')
    pos(add, 'mint', 'a1', -60, 60, 10**9)
    pos(add, 'mint', 'a2', -60, 60, 10**9)
    pos(add, 'burn', 'a1', -60, 60, 10**9)
    pos(add, 'burn', 'a2', -60, 60, 10**9)
    for ident in ('a1', 'a2'):
        add('collect', position_id=ident, owner='alice', lower=-60, upper=60, cap_x=2**64-1, cap_y=2**64-1)
    assert p.reserves == [0, 0] or all(x <= 2 for x in p.reserves)
    pos(add, 'mint', 'a1', -60, 60, 10**9)
    assert p.ticks[-60]['gross'] == 10**9

    for tick in (-443630, 443630):
        p, add = setup(f'target-near-bound-{tick}', tick)
        lower, upper = ((-443634, -443620) if tick < 0 else (443620, 443634))
        pos(add, 'mint', 'a', lower, upper, 10**9)
        down = tick > 0
        r = add('swap', down=down, exact_in=False, amount=1, limit=tick_price(tick-2 if down else tick+2))
        assert r['status'] == 'success' and r['amount_out'] == 1 and p.price != tick_price(tick)

    p, add = setup('target-fee-wrap-synthetic', growth=[MOD-1, 0])
    pos(add, 'mint', 'a', -60, 60, 10**9)
    pos(add, 'mint', 'b', -120, -60, 10**9, 'bob')
    r = add('swap', down=True, exact_in=True, amount=4_000_000, limit=tick_price(-100))
    assert r['status'] == 'success' and p.growth[0] < MOD-1 and p.tick < -60
    return cases

def split_aborts(case):
    # A Move test cannot catch an abort and continue inside the transaction.
    prefix, scenarios = [], []
    for operation in case['operations']:
        if operation['expected']['status'] == 'abort':
            scenario = {**case, 'id': f"{case['id']}-abort-{len(scenarios)}", 'operations': prefix + [operation]}
            scenarios.append(scenario)
        else:
            prefix.append(operation)
    return [{**case, 'operations': prefix}, *scenarios]

def generate(seeds, count):
    cases = [case for s in seeds for f in TIERS for case in split_aborts(make_case(s, f, count))]
    cases.extend(targeted_cases())
    return encode({'version': 1, 'seeds': seeds, 'cases': cases})

if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--seeds', default='1,2,3')
    parser.add_argument('--steps', type=int, default=50)
    parser.add_argument('--output', default='vectors.json')
    args = parser.parse_args()
    with open(args.output, 'w') as out:
        json.dump(generate([int(s) for s in args.seeds.split(',')], args.steps), out, indent=2)
        out.write('\n')
