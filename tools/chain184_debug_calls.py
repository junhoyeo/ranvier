#!/usr/bin/env python3
"""Partial rooted debug call decoder. Not a verifier or reachability proof."""
import re
import sys
from pathlib import Path


def decode(path):
    text = Path(path).read_text()
    section = lambda start, end: text[text.index(f"    {start}:"):text.index(f"    {end}:")]
    ids = re.findall(r'Identifier\(\s*"([^\"]+)"', section("identifiers", "address_identifiers"))
    modules = re.findall(r'ModuleHandle \{\s*address: AddressIdentifierIndex\((\d+)\),\s*name: IdentifierIndex\((\d+)\)', section("module_handles", "struct_handles"))
    handles = re.findall(r'FunctionHandle \{\s*module: ModuleHandleIndex\((\d+)\),\s*name: IdentifierIndex\((\d+)\)', section("function_handles", "function_instantiations"))
    instantiations = re.findall(r'FunctionInstantiation \{\s*handle: FunctionHandleIndex\((\d+)\),\s*type_parameters: SignatureIndex\((\d+)\)', section("function_instantiations", "field_instantiations"))
    names = [ids[int(modules[int(m)][1])] + "::" + ids[int(n)] for m, n in handles]
    generic = [names[int(i)] for i, _ in instantiations]
    definitions = text[text.index("    function_defs:"):]
    output = {}
    for block in re.split(r'(?=        FunctionDefinition \{)', definitions)[1:]:
        found = re.search(r'function: FunctionHandleIndex\((\d+)\).*?visibility: (\w+).*?is_entry: (\w+)', block, re.S)
        if not found:
            raise ValueError("unparsed definition")
        name = names[int(found[1])]
        ops = re.findall(r'^                        (\w+)(?:\(([^\n]*)\))?,?$', block, re.M)
        calls = []
        for offset, (op, operand) in enumerate(ops):
            if op == "Call":
                calls.append((offset, names[int(operand)]))
            elif op == "CallGeneric":
                calls.append((offset, generic[int(operand)]))
        if name in output:
            raise ValueError("duplicate function")
        output[name] = calls
    if not output:
        raise ValueError(f"no parsed function definitions in {path}")
    return output


def main():
    folder = Path(sys.argv[1])
    prefix = "0" * 63 + "1_"
    issuer = decode(folder / (prefix + "tao_deposit.mv.debug.txt"))
    coin = decode(folder / (prefix + "coin.mv.debug.txt"))
    fa = decode(folder / (prefix + "fungible_asset.mv.debug.txt"))
    # Hand-checked against raw function and instantiation tables of the rooted
    # modules; these controls do not validate every signature or address.
    controls = [
        (issuer, "tao_deposit::consume", (33, "coin::mint")),
        (issuer, "tao_deposit::consume", (34, "coin::deposit")),
        (coin, "coin::coin_to_fungible_asset", (3, "fungible_asset::mint_internal")),
        (fa, "fungible_asset::mint", (4, "fungible_asset::mint_internal")),
        (fa, "fungible_asset::burn", (8, "fungible_asset::burn_internal")),
        (coin, "coin::fungible_asset_to_coin", (17, "fungible_asset::burn_internal")),
    ]
    for decoded, caller, expected in controls:
        if expected not in decoded[caller]:
            raise ValueError(f"known-answer mismatch: {caller} {expected}")
    observed = set()
    for mod in ["fungible_asset", "coin", "dispatchable_fungible_asset", "primary_fungible_store", "aptos_account"]:
        for name, calls in decode(folder / (prefix + mod + ".mv.debug.txt")).items():
            for offset, target in calls:
                if target in ("fungible_asset::mint_internal", "fungible_asset::burn_internal"):
                    observed.add((name, offset, target))
    expected_sites = {
        ("fungible_asset::mint", 4, "fungible_asset::mint_internal"),
        ("fungible_asset::burn", 8, "fungible_asset::burn_internal"),
        ("coin::coin_to_fungible_asset", 3, "fungible_asset::mint_internal"),
        ("coin::fungible_asset_to_coin", 17, "fungible_asset::burn_internal"),
    }
    if observed != expected_sites:
        raise ValueError(f"unexpected direct sites: {observed!r}")
    for name, offset, target in sorted(observed):
        print(f"{name} {offset} {target}")
    print("KNOWN ANSWERS PASS; PARTIAL DEBUG PARSER, NOT A PROOF")


if __name__ == "__main__":
    main()
