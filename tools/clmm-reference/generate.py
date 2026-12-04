#!/usr/bin/env python3
"""Emit deterministic self-contained cases. Run with Python 3."""
import argparse
import json
import random
from model import Pool, TIERS, Q, tick_price, delta_x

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
            args['position_id'] = args['owner']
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
    add('mint', owner='bob', lower=1, upper=spacing, amount=1)
    return case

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
