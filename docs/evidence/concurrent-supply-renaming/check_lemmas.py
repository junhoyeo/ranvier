# /// script
# requires-python = ">=3.10"
# dependencies = ["z3-solver==4.13.4.0"]
# ///
"""Relational lemmas for a restricted model, not a Move VM, allocator or proof of Ranvier."""
from z3 import (Array, BitVec, BitVecSort, BitVecVal, Bool, Concat, Extract,
                If, Int, Not, Or, And, Select, Solver, Store, ULE, ZeroExt,
                sat, unsat)


def check(name, conditions, bad, expected=unsat):
    solver = Solver()
    solver.add(*conditions, bad)
    result = solver.check()
    if result != expected:
        raise RuntimeError(f"{name}: got {result}, expected {expected}")
    print(f"{name}: {result}")


def little_endian(value):
    return Concat(*[Extract(i+7, i, value) for i in range(0, value.size(), 8)])


def bounded_step(value, maximum, amount, operation):
    # Widen before addition; subtraction compares before subtracting. No wrapping balance is accepted.
    if operation == 'try_add':
        ok = ULE(ZeroExt(1, value) + ZeroExt(1, amount), ZeroExt(1, maximum))
        return ok, If(ok, value + amount, value)
    if operation == 'try_sub':
        ok = ULE(amount, value)
        return ok, If(ok, value - amount, value)
    raise ValueError(f"not in the u128 profile: {operation}")


def main():
    # gen_id_start_value(true): rand 0.7's exclusive upper bound is 1000. These are arbitrary
    # mathematical variables over both allowed ranges, not inputs to any actual allocator.
    p, q, n, i, j = [Int(s) for s in ('prefix_a', 'prefix_b', 'count', 'i', 'j')]
    a, b = p * 1_000_000, q * 1_000_000
    ranges = [1 <= p, p < 1000, 1 <= q, q < 1000, 0 < n,
              a+n < 2**32, b+n < 2**32]
    trans = lambda x: b + (x - a)
    inside = lambda start, x: And(start <= x, x < start+n)
    check('range check commutes in both directions', ranges, inside(a,i) != inside(b,trans(i)))
    check('fresh next counter and inverse', ranges + [inside(a,i)],
          Or(trans(a+n) != b+n, a+(trans(i)-b) != i))
    check('equality and index order over live keys', ranges+[inside(a,i),inside(a,j)],
          Or((i==j)!=(trans(i)==trans(j)), (i<j)!=(trans(i)<trans(j))))

    # One live u128 field. DelayedFieldID::as_u64: high 32 bits index, low 32 bits width.
    # On u128 serialization the other 64 bits are zero. max_value stays a plain u128.
    ia, ib = BitVec('idx_a',32), BitVec('idx_b',32)
    width = BitVecVal(16,32)
    ha, hb = Concat(ia,width), Concat(ib,width)
    maximum, base, mint, burn = [BitVec(s,128) for s in ('max','base','mint','burn')]
    def raw_member(handle):
        return Concat(little_endian(ZeroExt(64,handle)),little_endian(maximum))
    def decode_handle(member):
        return Extract(63,0,little_endian(Extract(255,128,member)))
    rawa, rawb = raw_member(ha), raw_member(hb)
    check('typed temporary member decodes original key and width', [],
          Or(decode_handle(rawa)!=ha,decode_handle(rawb)!=hb,
             Extract(31,0,decode_handle(rawa))!=width))
    # Different final slots can be present in another group's read set. The same ordinal test used
    # by membership/disjointness must survive relocation, including a nonmatch.
    changed_slot = Int('changed_slot')
    check('touched-ID membership: other or same live slot',
          ranges + [inside(a,i), inside(a,j), inside(a,changed_slot)],
          Or(i==changed_slot, j==changed_slot) !=
          Or(trans(i)==trans(changed_slot), trans(j)==trans(changed_slot)))
    check('raw temporary bytes can differ (expected counterexample)',
          [ia==372000000,ib==561000000], rawa!=rawb, sat)

    # Off-domain entries may differ arbitrarily. Reads here must use the allocation produced by
    # the lift, not an unverified raw key. The map payload is the same authenticated logical value.
    A = Store(Array('old_a',BitVecSort(64),BitVecSort(128)),ha,base)
    B = Store(Array('old_b',BitVecSort(64),BitVecSort(128)),hb,base)
    for case,ops in [('success body + fee', [('try_add',mint),('try_sub',burn)]),
                     ('kept body abort, fee only', [('try_sub',burn)])]:
        left,right=A,B
        branches=[]
        for op, amount in ops:
            ok_l,v_l=bounded_step(Select(left,ha),maximum,amount,op)
            ok_r,v_r=bounded_step(Select(right,hb),maximum,amount,op)
            branches.append(ok_l!=ok_r)
            left,right=Store(left,ha,v_l),Store(right,hb,v_r)
        # Force the identifiers to go through the temporary byte encoding before reverse lookup.
        final_l=Select(left,decode_handle(rawa)); final_r=Select(right,decode_handle(rawb))
        mat_l=Concat(little_endian(final_l),little_endian(maximum))
        mat_r=Concat(little_endian(final_r),little_endian(maximum))
        check(case+' — bounds/results and exchanged member bytes', [ULE(base,maximum)],
              Or(*branches,mat_l!=mat_r))

    # Single-slot set intersection used in selecting an exchange-only group read. Explicit writes
    # and skip lists are by logical storage key (equal between runs), not raw identifier bytes.
    changed, skipped, has_member = [Bool(s) for s in ('changed','skip_key','contains_member')]
    def needs_exchange(handle,member):
        # All false except potentially this slot; other captured groups have no delayed IDs here.
        return And(Not(skipped),has_member,changed,decode_handle(member)==handle)
    need_a,need_b=needs_exchange(ha,rawa),needs_exchange(hb,rawb)
    # Preserve source selection, not just deposit values: None and Some(0,0,0) are distinct.
    explicit = Bool('direct_write')
    old_meta = BitVec('persisted_parent_metadata',256)
    written_meta = BitVec('explicit_write_metadata',256)
    omitted = BitVec('not_in_write_set',256)
    def choose(need):
        return If(explicit,written_meta,If(need,old_meta,omitted))
    check('exchange key selection and metadata provenance', [],
          Or(need_a!=need_b,choose(need_a)!=choose(need_b)))

    # Show the initial state correspondence is a substantive premise.
    unbound=Array('no_provenance',BitVecSort(64),BitVecSort(128))
    check('range/width alone cannot establish the base (expected counterexample)',
          [ia==372000000,ib==561000000], Select(A,ha)!=Select(unbound,hb), sat)


if __name__ == '__main__':
    main()
