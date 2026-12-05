<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

# Proving-work Move fixture generator

`tools/proving_work_generate.py` creates a synthetic Move package for later
compiler, verifier, VM, and proving-work experiments. It uses only the Python
standard library and does not compile or execute Move code.

```sh
python3 tools/proving_work_generate.py /path/to/new-fixture --depth 32 --payload-bytes 16384
```

The output path must not already exist; its parent must exist. The generator
creates it and does not overwrite an existing directory. If generation fails,
the partially generated directory remains and must be handled by the caller.

* `--depth` is required and positive. It is the exact number of modules in a
  linear chain. `chain_0::run` returns its argument, and each later module's
  `run` calls the immediately preceding module. Calling the last module is the
  entry to the full chain. The large module is separate and is not counted in
  the depth.
* `--payload-bytes` is required and nonnegative. It is the exact number of
  ASCII `a` bytes inside the `large::payload` byte-string literal. It is not a
  source-file size or compiled bytecode-size target. Zero produces an empty
  literal. The generated function returns the vector; nothing invokes it
  automatically.

The package has a fixed named address, no external dependencies, and no script
or entry function. It uses the same package manifest shape and module syntax as
this repository's fixtures. The options are workload parameters, not safety
limits. Large values can exhaust disk, memory, compiler limits, VM limits, or
proving resources; choose them for the environment. Compiler optimization,
module loading, verifier behavior, transaction gas, and execution reachability
may affect actual work. A generated source package is not evidence of deployed
bytecode, successful verification, runtime cost, or proof cost. Compilation and
execution compatibility with a particular pinned toolchain must be checked
separately.
