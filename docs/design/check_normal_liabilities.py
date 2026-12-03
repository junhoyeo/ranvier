"""Bounded design check, not a custody or proof implementation.

Represented Alpha only; TaoCoin gas and storage charges are outside this model.
Unit-sized operations, ≤3 deposits, zero funded genesis, exact native transfers.
No beneficiary identities, inclusion proofs, impaired reserves, locks or terminal states.
Run: python3 docs/design/check_normal_liabilities.py
"""

from collections import Counter, deque
from typing import NamedTuple


class State(NamedTuple):
    deposited: int = 0
    consumed: int = 0
    supply: int = 0
    issued: tuple = (0, 0, 0, 0)  # withdrawal, refund, provider payout, burn
    paid: tuple = (0, 0, 0, 0)
    reserve: int = 0  # updated from modeled native operations, not derived from the books


def increment(vector, k):
    return tuple(n + int(i == k) for i, n in enumerate(vector))


def transitions(s):
    if s.deposited < 3:
        yield "deposit", s._replace(deposited=s.deposited + 1, reserve=s.reserve + 1)
    if s.consumed < s.deposited:
        yield "mint", s._replace(consumed=s.consumed + 1, supply=s.supply + 1)
        yield "refund", s._replace(consumed=s.consumed + 1, issued=increment(s.issued, 1))
    if s.supply:
        for k in (0, 2, 3):
            yield "issue", s._replace(supply=s.supply - 1, issued=increment(s.issued, k))
    for k, (i, p) in enumerate(zip(s.issued, s.paid)):
        if p < i:
            yield "pay", s._replace(paid=increment(s.paid, k), reserve=s.reserve - 1)


def main():
    pending = deque([State()])
    seen = {State()}
    edges = Counter()
    while pending:
        s = pending.popleft()
        if not (0 <= s.consumed <= s.deposited and s.supply >= 0 and
                all(0 <= p <= i for i, p in zip(s.issued, s.paid)) and
                s.supply + sum(s.issued) == s.consumed and
                s.reserve == s.deposited - sum(s.paid) ==
                s.supply + sum(s.issued) - sum(s.paid) + s.deposited - s.consumed):
            raise ValueError(f"accounting mismatch: {s}")
        for name, child in transitions(s):
            edges[name] += 1
            if child not in seen:
                seen.add(child)
                pending.append(child)
    print(f"PASS: {len(seen)} reachable normal-mode states, {sum(edges.values())} edges; {dict(edges)}")


if __name__ == "__main__":
    main()
