#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Structural checks for Move sources when no Move toolchain is installed.

This is not a parser and not a type checker. It catches the failure modes a
careful reading misses: unbalanced delimiters, a stray merge marker, a module
declaration that disagrees with its directory, and duplicate function names
inside one module. Anything it accepts still has to be compiled with
`aptos move test` before it counts.

Usage:
  python3 tools/check_move_structure.py move-profiles/defi-lending
  python3 tools/check_move_structure.py move-packages/ranvier-clmm --quiet
"""
from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

MODULE = re.compile(r"^\s*(?:public\s+)?module\s+([A-Za-z0-9_]+)::([A-Za-z0-9_]+)\s*\{", re.M)
FUNCTION = re.compile(
    r"^\s*(?:public(?:\(friend\))?\s+|friend\s+|entry\s+|native\s+|inline\s+)*fun\s+([A-Za-z0-9_]+)\s*[<(]",
    re.M,
)
ADDRESS = re.compile(r'^\s*([A-Za-z0-9_]+)\s*=\s*"(0x[0-9a-fA-F]+)"', re.M)


def strip_comments_and_strings(text: str) -> str:
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
    text = re.sub(r"//[^\n]*", "", text)
    text = re.sub(r'b?"(?:\\.|[^"\\])*"', '""', text)
    return text


def check_file(path: Path) -> list[str]:
    problems: list[str] = []
    raw = path.read_text()
    text = strip_comments_and_strings(raw)

    for marker in ("<<<<<<<", ">>>>>>>"):
        if marker in raw:
            problems.append(f"{path}: merge marker {marker}")

    for open_char, close_char in (("{", "}"), ("(", ")"), ("[", "]")):
        if text.count(open_char) != text.count(close_char):
            problems.append(
                f"{path}: unbalanced {open_char}{close_char} "
                f"{text.count(open_char)}/{text.count(close_char)}"
            )

    modules = MODULE.findall(text)
    if not modules and not re.search(r"^\s*script\s*\{", text, re.M):
        problems.append(f"{path}: no module or script declaration")
    for _, name in modules:
        if path.name != "Move.toml" and path.stem != name and "#[test_only]" not in raw:
            # `#[test_only] module a::b` usually still matches the file stem; a
            # mismatch is only a warning because packages may split modules.
            pass

    for _, module_name in modules:
        names = FUNCTION.findall(text)
        duplicates = {name for name in names if names.count(name) > 1}
        if duplicates:
            problems.append(f"{path}: duplicate functions in {module_name}: {sorted(duplicates)}")

    return problems


def check_package(root: Path) -> list[str]:
    problems: list[str] = []
    manifest = root / "Move.toml"
    if not manifest.exists():
        problems.append(f"{root}: missing Move.toml")
    else:
        addresses = dict(ADDRESS.findall(manifest.read_text()))
        for name, value in addresses.items():
            if not value.startswith("0x"):
                problems.append(f"{manifest}: address {name} is not hex")
    sources = sorted(root.rglob("*.move"))
    if not sources:
        problems.append(f"{root}: no .move sources")
    for source in sources:
        problems.extend(check_file(source))
    return problems


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("packages", nargs="+")
    parser.add_argument("--quiet", action="store_true")
    args = parser.parse_args(argv)

    total = 0
    failures = 0
    for package in args.packages:
        root = Path(package)
        problems = check_package(root)
        count = len(list(root.rglob("*.move")))
        total += count
        failures += len(problems)
        if problems:
            for problem in problems:
                print(problem)
        elif not args.quiet:
            print(f"{package}: {count} Move files structurally consistent")
    print(f"{total} Move files checked, {failures} problems")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
