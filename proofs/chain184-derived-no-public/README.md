# Chain184 derived-payment SP1 diagnostic — no public output

This is a non-authorizing local differential control, not a #123 statement, a
verification key, proof, funded profile, custody authorization, or v2
publication. It depends on the #173 chain184 native adapter. The guest calls
that adapter on the actual signed v7 fixture, compares complete native output
and poststate bytes, then compares 1685 independently native-derived fact bytes.
Those bytes include the signed-vector and complete-output SHA3, roots and
versions, per-transaction fees and storage metadata, service balances, total
supply options, physical payer and holding balances, the empty direct-payment
outbox root/count, and **both complete 413-byte Alpha effect rows in the existing
canonical field order**. The source native example cross-checks that row order
against the existing Alpha digest implementation under test-only context.
The guest always panics after comparison and never commits public values. The
fact vector is a diagnostic byte layout, not a public statement or a #123
commitment. The signed-vector hash is not `ordered_inputs`.

The graph uses the separately staged #169 no-numeric-namespace block executor
and opaque Move Value guards. The stage and other patched crates are external
local paths in `Cargo.toml`; this is not a self-contained portable release.
The guest interpreter logged an insecure RNG warning. Full delayed-ID consumer
coverage, random-source audit, predecessor/VK, L1 historical cutoff, genuine
proof, onchain verifier, and funding remain unqualified. No linear connection
is asserted to the distinct chain184 withdrawal fork. Do not use this guest as
a proof program.

## Actual bounded positive run

Guest ELF SHA-256 `7f9b9d52597c91aab890bcf2da0f07ec90ad27297677eab4c2b6453b4938544e`.
Input records, SHA-256:

| Input | SHA-256 |
| --- | --- |
| chain184 v7 parent | `bdad7e79af2941fb29ef696e525ccfb88101624c87655f3a0e7869800891fa89` |
| signed transaction vector | `0a205f72cc49f074d794dab17adf5b893eac8aeca43da189f4ec1b0aa9f7fd33` |
| independent complete native outputs | `df1e3e884a7bd9980f283ba183892cc11a25f7ca3c7682ebe81df2c7dd2123d9` |
| independent v9 poststate | `fc5a0dfde9d7eff2e3fcf5de697a302bb1066501c0fc7f0ffbc5075ccafbad19` |
| native-derived diagnostic facts | `46d5ff0738bb64961e59f87fbe9b0a8af152527e7875233741c67a8a22ed41e0` |

`native-facts-source.json` is the actual independently generated native #173
example output; `native_fact_vector.py` encodes it as the included
`native-facts-v4.bin`. Neither input is used as a substitute for VM execution.
The v7 root is `9b6b22ed7cb0a9b4e423a27b9638139062747834ce159d64df923ffbbaf85917`;
the derived v9 root is `a36f4934f8ab5cd6b7b6a95949bfef05fe5d65e0fa5be331d1b63f1730d5dab1`.
The whole-output SHA3 is `573c8c364df82dbff2f873b0aab50c36cfd2e12928e9039dac9f1f804db13a35`.
Physical holding inflow 146,800 rao includes 144,320 new refundable principal;
2,480 is the observed remainder, not an independently authenticated cumulative
fee counter. Alpha total supply is `None`.

The no-public comparison marker appeared, followed by the required terminal
panic. Guest exit 1, 1,078,318,117 clocks, 94,766 ms, zero public bytes, and no
public file. The actual interpreter PID 31269 was monitored for 635 samples over
97.766 seconds; peak sampled RSS 493,043,712 bytes and physical footprint
491,538,304 bytes. The sampled guard is not a hard memory limit.
`hardened_positive_v2_launcher.py` uses unique paths, verifies all input and ELF
SHA-256 values, denies network, supervises the actual interpreter PID and
fails closed on monitor errors, 180-second timeout, sampled 4 GiB RSS/footprint
or free disk at 13 GiB. The receipt is included. It treats an ESRCH race as
normal termination only if `waitpid` confirms that the child already exited.
The full local log SHA-256 is
`09d65db90544c504f96d8fd729a23eb176392332eacfd001dddede50e76e9580`.
The preceding run reached the same marker but its monitor reported ESRCH; that
receipt remains excluded as a supervised pass, and its logs remain local.

## Bounded negative comparison

A second run changed only the last byte of the expected diagnostic facts (not
the executed parent, signed inputs, output or poststate). The resulting file's
SHA-256 is `fdbd633e723953d522b4c6aa93d04326818e8c9c832ba3db1a0d3f230949316e`.
The guest rejected it specifically at `independent native facts mismatch`; the
positive marker was absent. Guest exit 1, 1,079,493,414 clocks, 94,905 ms, zero
public bytes and no public file. Actual interpreter PID 32381 was supervised
for 636 samples across 97.834 s; peak sampled RSS 486,719,488 bytes and
footprint 485,214,080 bytes. The included negative launcher and receipt use the
same exact-identity, disk and sampled memory controls. This is an equality
negative control only, not a proof-system soundness test.
