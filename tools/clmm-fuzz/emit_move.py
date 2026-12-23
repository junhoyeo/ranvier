#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Emit deterministic test-only Move replay modules from independent model JSON."""
import json
import re
import sys
from pathlib import Path

MAX_U64 = 18446744073709551615

def integer(value):
    if type(value) is int:
        return value
    if isinstance(value, str) and re.fullmatch(r"-?(0|[1-9][0-9]*)", value):
        return int(value)
    raise ValueError(f"not an exact JSON integer: {value!r}")

def tick(value):
    n = integer(value)
    return f"i32::neg_from({-n})" if n < 0 else f"i32::from({n})"

def signed(value):
    n = integer(value)
    return f"i128::neg_from({-n})" if n < 0 else f"i128::from({n})"

def uid(case):
    name = re.sub(r"[^a-zA-Z0-9_]", "_", case["id"])
    if not name or len(name) > 70:
        raise ValueError("invalid case id")
    return "case_" + name

def emit_case(case, *, prefix_only=False):
    ops = case["operations"][:-1] if prefix_only else case["operations"]
    if not ops and not prefix_only:
        raise ValueError("empty replay case")
    abort = not prefix_only and ops[-1]["expected"]["status"] == "abort"
    if any(op["expected"]["status"] != "success" for op in ops[:-1]):
        raise ValueError("abort must terminate its case")
    reasons = {
        "invalid_ticks": (4, "tick"),
        "insufficient_position_liquidity": (1, "liquidity_math"),
        "insufficient_liquidity": (10, "pool"),
        "price_limit_reached": (10, "pool"),
        "invalid_price_limit": (9, "pool"),
    }
    lines = ["    #[test(admin = @defi_local, framework = @0x1, alice = @0x44, bob = @0x45, carol = @0x46)]"]
    if abort:
        reason = ops[-1]["expected"]["reason"]
        if reason not in reasons:
            raise ValueError(f"unmapped abort reason {reason}")
        code, module = reasons[reason]
        lines.append(f"    #[expected_failure(abort_code = {code}, location = flowx_clmm::{module})]")
    lines.extend([
        f"    fun {uid(case)}{'_prefix' if prefix_only else ''}(admin: signer, framework: signer, alice: signer, bob: signer, carol: signer) {{",
        "        timestamp::set_time_has_started_for_testing(&framework);",
        "        assets::initialize_for_test(&admin);",
        "        let package_admin = account::create_signer_for_test(@flowx_clmm);",
        "        pool::initialize_policy_for_test(&package_admin);",
        "        let x = fixture_x(); let y = fixture_y();",
        "        pool::approve_asset(&package_admin, x); pool::approve_asset(&package_admin, y);",
    ])
    for who in ("alice", "bob", "carol"):
        lines.append(f"        assets::mint(&admin, object::object_address(&x), signer::address_of(&{who}), 100000000000000000);")
        lines.append(f"        assets::mint(&admin, object::object_address(&y), signer::address_of(&{who}), 100000000000000000);")
    lines.append(f"        let p = pool::create(&alice, x, y, {integer(case['fee_rate'])}, {integer(case['spacing'])}, tick_math::get_sqrt_price_at_tick({tick(case['initial_tick'])}));")
    lines.append("        let previous_growth_x = 0u128; let previous_growth_y = 0u128;")
    if not ops:
        initial = case.get("initial_state")
        if initial is None or initial["positions"] or initial["initialized_ticks"]:
            raise ValueError("empty prefix requires a fresh initial_state")
        lines.append(f"        check_pool(p, {integer(initial['price'])}u128, {tick(initial['tick'])}, {integer(initial['active_liquidity'])}u128, {integer(initial['fee_growth_x'])}u128, {integer(initial['fee_growth_y'])}u128, 1);")
        rx, ry = map(integer, initial["reserves"])
        lines.append(f"        assert!(primary_fungible_store::balance(object::object_address(&p), x) == {rx}u64 && primary_fungible_store::balance(object::object_address(&p), y) == {ry}u64, 2);")
    pairs = {}
    # Include all valid endpoints appearing in successful operations; the generator confines
    # liquidity positions to these endpoints, so this is the complete set of possible bits.
    candidates = sorted({integer(op[k]) for op in ops if op["kind"] in ("mint", "burn", "collect") and op["expected"]["status"] == "success" for k in ("lower", "upper")})
    candidate_expr = ", ".join(tick(x) for x in candidates)
    previous_snapshot = case.get("initial_state")
    for step, op in enumerate(ops):
        kind, expected = op["kind"], op["expected"]
        failed = expected["status"] == "abort"
        if kind in ("mint", "burn", "collect"):
            who = op["owner"]
            if who not in ("alice", "bob", "carol"):
                raise ValueError("unexpected owner")
            if failed and expected["reason"] == "invalid_ticks":
                if kind != "mint" or (integer(op["lower"]) % integer(case["spacing"]) == 0 and integer(op["upper"]) % integer(case["spacing"]) == 0):
                    raise ValueError("invalid_ticks mapping is restricted to misalignment")
                lines.append(f"        pool::open_position(&{who}, p, {tick(op['lower'])}, {tick(op['upper'])});")
                continue
            key = op["position_id"]
            if not isinstance(key, str) or not key:
                raise ValueError("invalid position id")
            bounds = (who, integer(op["lower"]), integer(op["upper"]))
            if key not in pairs:
                if kind != "mint":
                    raise ValueError(f"position not opened: {key}")
                name = f"position_{len(pairs)}"
                pairs[key] = (name, bounds)
                lines.append(f"        let {name} = pool::open_position(&{who}, p, {tick(bounds[1])}, {tick(bounds[2])});")
            position, existing_bounds = pairs[key]
            if existing_bounds != bounds:
                raise ValueError(f"position identity changed without transfer: {key}")
            if kind in ("mint", "burn"):
                add = "true" if kind == "mint" else "false"
                lx, ly = (MAX_U64, MAX_U64) if kind == "mint" else (0, 0)
                call = f"pool::modify_liquidity(&{who}, p, {position}, {integer(op['amount'])}u128, {add}, {lx}u64, {ly}u64)"
            else:
                call = f"pool::collect(&{who}, p, {position}, {integer(op['cap_x'])}u64, {integer(op['cap_y'])}u64)"
            if failed:
                lines.append(f"        {call};")
                continue
            lines.append(f"        let (actual_x, actual_y) = {call};")
            lines.append(f"        assert!(actual_x == {integer(expected['amount_x'])} && actual_y == {integer(expected['amount_y'])}, {step * 100 + 1});")
        elif kind == "swap":
            if type(op["down"]) is not bool or type(op["exact_in"]) is not bool:
                raise ValueError("swap direction and mode must be JSON booleans")
            down = str(op["down"]).lower(); exact_in = str(op["exact_in"]).lower()
            trace = expected.get("steps")
            if trace is None:
                raise ValueError("swap trace is required")
            remaining = integer(op["amount"])
            total_input = total_output = total_fee = 0
            if trace and previous_snapshot is None:
                raise ValueError("first swap trace requires a prior model state")
            prior_price = integer(previous_snapshot["price"]) if trace else None
            limit = integer(op["limit"])
            for item in trace:
                remaining_before = integer(item["remaining_before"])
                price_start = integer(item["price_start"])
                price_end = integer(item["price_end"])
                target = integer(item["target"])
                if op["down"]:
                    if not (limit <= target <= price_end <= price_start):
                        raise ValueError("downward swap trace violates price direction or limit")
                elif not (price_start <= price_end <= target <= limit):
                    raise ValueError("upward swap trace violates price direction or limit")
                amount_in = integer(item["amount_in"])
                amount_out = integer(item["amount_out"])
                fee = integer(item["fee"])
                if remaining_before != remaining or (prior_price is not None and price_start != prior_price):
                    raise ValueError("inconsistent model swap trace")
                lines.append(f"        check_swap_step({price_start}u128, {integer(item['target'])}u128, {integer(item['liquidity'])}u128, {remaining_before}u64, {integer(case['fee_rate'])}u64, {exact_in}, {price_end}u128, {amount_in}u64, {amount_out}u64, {fee}u64, {step * 100 + 8});")
                remaining -= amount_in + fee if op["exact_in"] else amount_out
                if remaining < 0:
                    raise ValueError("swap trace consumes more than remaining")
                total_input += amount_in + fee
                total_output += amount_out
                total_fee += fee
                prior_price = price_end
            if not failed and (remaining != 0 or total_input != integer(expected["amount_in"]) or total_output != integer(expected["amount_out"]) or total_fee != integer(expected["fee"]) or prior_price != integer(expected["price"])):
                raise ValueError("swap trace totals do not match model result")
            limit_amount = 0 if op["exact_in"] else MAX_U64
            call = f"pool::swap(&alice, p, {down}, {exact_in}, {integer(op['amount'])}u64, {integer(op['limit'])}u128, {limit_amount}u64)"
            if failed:
                lines.append(f"        {call};")
                continue
            lines.append(f"        let (actual_in, actual_out) = {call};")
            lines.append(f"        assert!(actual_in == {integer(expected['amount_in'])} && actual_out == {integer(expected['amount_out'])}, {step * 100 + 2});")
        else:
            raise ValueError(f"unknown operation {kind}")
        lines.append(f"        check_pool(p, {integer(expected['price'])}u128, {tick(expected['tick'])}, {integer(expected['active_liquidity'])}u128, {integer(expected['fee_growth_x'])}u128, {integer(expected['fee_growth_y'])}u128, {step * 100 + 3});")
        rx, ry = map(integer, expected["reserves"])
        lines.append(f"        assert!(primary_fungible_store::balance(object::object_address(&p), x) == {rx}u64 && primary_fungible_store::balance(object::object_address(&p), y) == {ry}u64, {step * 100 + 4});")
        expected_positions = {v['position_id']: v for v in expected['positions']}
        if len(expected_positions) != len(expected['positions']) or set(expected_positions) != set(pairs):
            raise ValueError("model/Move position key set mismatch")
        for key, (name, bounds) in pairs.items():
            v = expected_positions[key]
            if (v['owner'], integer(v['lower']), integer(v['upper'])) != bounds:
                raise ValueError("model position identity changed")
            cx, cy = map(integer, v['last']); ox, oy = map(integer, v['owed'])
            lines.append(f"        check_position({name}, {integer(v['liquidity'])}u128, {cx}u128, {cy}u128, {ox}u64, {oy}u64, {step * 100 + 5});")
        states = {integer(v['tick']): v for v in expected['initialized_ticks']}
        if len(states) != len(expected['initialized_ticks']) or not set(states).issubset(candidates):
            raise ValueError("model tick outside candidate set or duplicate tick")
        for index in candidates:
            v = states.get(index)
            gross = integer(v['gross']) if v else 0
            net = integer(v['net']) if v else 0
            outside = list(map(integer, v['outside'])) if v else [0, 0]
            lines.append(f"        check_tick(p, {tick(index)}, {str(v is not None).lower()}, {gross}u128, {signed(net)}, {outside[0]}u128, {outside[1]}u128, {step * 100 + 6});")
        fee = integer(expected['fee']) if kind == "swap" else 0
        direction = (1 if op['down'] else 2) if kind == "swap" else 0
        lines.append(f"        (previous_growth_x, previous_growth_y) = check_growth(p, previous_growth_x, previous_growth_y, {fee}u64, {direction}, {step * 100 + 7});")
        vector_positions = ", ".join(value[0] for value in pairs.values())
        lines.append(f"        pool::test_invariants(p, vector[{vector_positions}], vector[{candidate_expr}]);")
        previous_snapshot = expected
    lines.append("    }")
    return "\n".join(lines)

HEADER = """// Generated by tools/clmm-fuzz/emit_move.py. Do not edit by hand.
// SPDX-License-Identifier: AGPL-3.0-or-later
#[test_only]
module flowx_clmm::fuzz_vectors {
    use std::signer;
    use aptos_framework::account;
    use aptos_framework::fungible_asset::Metadata;
    use aptos_framework::object::{Self, Object};
    use aptos_framework::primary_fungible_store;
    use aptos_framework::timestamp;
    use defi_local::assets;
    use flowx_clmm::comparator;
    use flowx_clmm::full_math_u128;
    use flowx_clmm::i32::{Self, I32};
    use flowx_clmm::i128::{Self, I128};
    use flowx_clmm::pool::{Self, Pool, Position};
    use flowx_clmm::swap_math;
    use flowx_clmm::tick_math;

    fun check_swap_step(start: u128, target: u128, liquidity: u128, remaining: u64, fee_rate: u64, exact_in: bool,
        expected_price: u128, expected_input: u64, expected_output: u64, expected_fee: u64, code: u64) {
        let (price, input, output, fee) = swap_math::compute_swap_step(start, target, liquidity, remaining, fee_rate, exact_in);
        assert!(price == expected_price && input == expected_input && output == expected_output && fee == expected_fee, code);
    }
    fun check_growth(p: Object<Pool>, last_x: u128, last_y: u128, fee: u64, direction: u8, code: u64): (u128, u128) {
        let (_, _, _, x, y) = pool::test_pool_state(p);
        let dx = full_math_u128::wrapping_sub(x, last_x);
        let dy = full_math_u128::wrapping_sub(y, last_y);
        let bound = (fee as u256) << 64;
        assert!((dx as u256) <= bound && (dy as u256) <= bound, code);
        assert!((direction == 1 || dx == 0) && (direction == 2 || dy == 0), code);
        (x, y)
    }
    fun check_pool(p: Object<Pool>, expected_price: u128, expected_tick: I32, expected_liquidity: u128, expected_x: u128, expected_y: u128, code: u64) {
        let (price, tick, liquidity, x, y) = pool::test_pool_state(p);
        assert!(price == expected_price && i32::eq(tick, expected_tick) && liquidity == expected_liquidity && x == expected_x && y == expected_y, code);
    }
    fun check_position(p: Object<Position>, expected_liquidity: u128, expected_x: u128, expected_y: u128, expected_owed_x: u64, expected_owed_y: u64, code: u64) {
        let (liquidity, x, y, owed_x, owed_y) = pool::test_position_state(p);
        assert!(liquidity == expected_liquidity && x == expected_x && y == expected_y && owed_x == expected_owed_x && owed_y == expected_owed_y, code);
    }
    fun check_tick(p: Object<Pool>, index: I32, expected_initialized: bool, expected_gross: u128, expected_net: I128, expected_x: u128, expected_y: u128, code: u64) {
        let (initialized, gross, net, x, y) = pool::test_tick_state(p, index);
        assert!(initialized == expected_initialized && gross == expected_gross && i128::eq(net, expected_net) && x == expected_x && y == expected_y, code);
    }
    fun fixture_x(): Object<Metadata> {
        let a = assets::btc(); let b = assets::usdc();
        let aa = object::object_address(&a); let bb = object::object_address(&b);
        if (comparator::is_greater_than(&comparator::compare(&aa, &bb))) { a } else { b }
    }
    fun fixture_y(): Object<Metadata> {
        let a = assets::btc(); let b = assets::usdc();
        let aa = object::object_address(&a); let bb = object::object_address(&b);
        if (comparator::is_greater_than(&comparator::compare(&aa, &bb))) { b } else { a }
    }
"""

def main():
    if len(sys.argv) not in (3, 4):
        raise SystemExit("usage: emit_move.py vectors.json output.move [part/parts]")
    def reject_float(value):
        raise ValueError(f"floating-point JSON is not supported: {value}")
    data = json.loads(Path(sys.argv[1]).read_text(), parse_float=reject_float, parse_constant=reject_float)
    if data["version"] != 1:
        raise ValueError("unknown vector schema")
    selected, excluded = [], []
    for case in data["cases"]:
        override = case.get("initial_state_override")
        if override is not None:
            if not isinstance(override, dict) or override.get("model_only") is not True:
                raise ValueError("unsupported initial state override")
            excluded.append(case["id"])
        else:
            selected.append(case)
    print(f"cases={len(selected)} excluded_model_only={len(excluded)} ids={excluded}")
    ids = []
    for case in selected:
        name = uid(case)
        ids.append(name)
        if case["operations"][-1]["expected"]["status"] == "abort":
            ids.append(name + "_prefix")
    if len(ids) != len(set(ids)):
        raise ValueError("duplicate generated test name")
    emitted = []
    state_fields = ("price", "tick", "active_liquidity", "fee_growth_x", "fee_growth_y", "reserves", "positions", "initialized_ticks")
    for case in selected:
        previous = case.get("initial_state")
        for op in case["operations"]:
            expected = op["expected"]
            if expected["status"] == "abort":
                if previous is None:
                    raise ValueError("abort without preceding success requires initial_state")
                if any(expected[field] != previous[field] for field in state_fields):
                    raise ValueError("model abort changed its state snapshot")
            elif expected["status"] != "success":
                raise ValueError("unknown operation status")
            previous = expected
        if case["operations"][-1]["expected"]["status"] == "abort":
            emitted.append(emit_case(case, prefix_only=True))
        emitted.append(emit_case(case))
    if len(sys.argv) == 4:  # "2/8" is every eighth test from the second one on
        part, parts = map(int, sys.argv[3].split("/"))
        if not 1 <= part <= parts:
            raise ValueError("no such part")
        emitted = emitted[part - 1::parts]
    Path(sys.argv[2]).write_text(HEADER + "\n\n".join(emitted) + "\n}\n")

if __name__ == "__main__":
    main()
