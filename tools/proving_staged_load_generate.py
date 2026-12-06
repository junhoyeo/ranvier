#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Generate staged fanout packages for local loading research."""
import argparse
from pathlib import Path
from proving_load_calls_generate import count_modules, publisher_address


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("directory", type=Path)
    p.add_argument("--publisher", type=publisher_address, required=True)
    p.add_argument("--count", type=count_modules, required=True)
    p.add_argument("--batch-size", type=int, required=True)
    a = p.parse_args()
    if a.batch_size <= 0:
        p.error("batch size must be positive")
    a.directory.mkdir()
    groups = list(range(0, a.count, a.batch_size))
    for group, start in enumerate(groups):
        pkg = a.directory / f"loadpkg_{group:04d}"
        (pkg / "sources").mkdir(parents=True)
        (pkg / "Move.toml").write_text(
            f'[package]\nname = "LoadPackage{group:04d}"\nversion = "0.0.0"\n'
            f'license = "AGPL-3.0-or-later"\n\n[addresses]\nfixture = "{a.publisher}"\n')
        for i in range(start, min(start + a.batch_size, a.count)):
            (pkg / "sources" / f"load_{i}.move").write_text(
                '// SPDX-License-Identifier: AGPL-3.0-or-later\n'
                f'module fixture::load_{i} {{ public fun run(x: u64): u64 {{ x + {i + 1} }} }}\n')
    pkg = a.directory / "entrypkg"
    (pkg / "sources").mkdir(parents=True)
    dependencies = "".join(f'LoadPackage{i:04d} = {{ local = "../loadpkg_{i:04d}" }}\n'
                           for i in range(len(groups)))
    (pkg / "Move.toml").write_text(
        f'[package]\nname = "LoadEntry"\nversion = "0.0.0"\nlicense = "AGPL-3.0-or-later"\n'
        f'\n[addresses]\nfixture = "{a.publisher}"\n\n[dependencies]\n{dependencies}')
    calls = "".join(f'        result = fixture::load_{i}::run(result);\n' for i in range(a.count))
    expected = a.count * (a.count + 1) // 2
    (pkg / "sources" / "entry.move").write_text(
        '// SPDX-License-Identifier: AGPL-3.0-or-later\n'
        'module fixture::entry {\n    public entry fun run(_sender: &signer) {\n'
        '        let result = 0;\n' + calls + f'        assert!(result == {expected}, 1);\n'
        '    }\n}\n')


if __name__ == "__main__":
    main()
