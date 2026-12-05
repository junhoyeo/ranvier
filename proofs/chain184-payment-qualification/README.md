# Chain184 signed-payment execution qualification

**Local qualification only. Not #123, L1 admission, a verifier key, an accepted
head, a proof, or a funded policy.** This separate positive-output program does
not modify the forced-panic diagnostics #175/#176. It reads exactly two guest
records: canonical chain184 v7 parent BCS and the canonical signed transaction
vector. It does not read expected outputs, poststate or facts. It pins the
fixture parent root/version and signed-vector SHA3, checks the `Consumed`
instance in that parent, chain/profile/code/holding constraints and signed
transaction scope, executes the #173 native VM adapter, and commits only a
separate qualification commitment after every check. It rejects unsupported
entries, signatures, refunds, feature/gas/config changes and module writes.

The output is **not an authorization**: the pinned root and instance are local
fixture identities, not evidence of L1 acceptance, genesis ancestry,
historical eligibility, finality, a predecessor or a program VK. No cumulative
fee/escrow counter is inferred; physical holding inflow includes refundable
principal. The chain184 signed vector is not a #123 batch envelope. The guest
must be built only with the #169 strict no-numeric-namespace executor and opaque
Value guard graph selected for this local qualification. Those source and entropy audits are still open;
no public output alone establishes a sound proof or funded eligibility. VMConfig
and feature36 checks are enforced in that staged executor on the zkVM path;
native reference execution by itself is not evidence that a different guest
graph enforced them. The guest checks the exact local fixture lengths of 590,752
parent bytes and 871 signed-vector bytes before BCS decoding. `read_vec`
allocates before that check, so the caller must bound records before submission;
the in-guest check cannot prevent allocation by oversized adversarial input.

## Frozen local bytes

All integers are unsigned big-endian; hashes and addresses are raw bytes. The
public output is 91 bytes:

```
D || SHA256(D || BODY)
D = "ranvier/qualification/chain184/signed-payment-execution/v1" || 00
```

`D` is 59 bytes. `BODY` begins with these fields in this exact order:

| Field | Bytes |
| --- | ---: |
| instance, decoded from pinned parent `Consumed` and compared to the local instance | 32 |
| chain ID (184) | 1 |
| framework digest | 32 |
| features bytes SHA3 | 32 |
| gas schedule bytes SHA3 | 32 |
| Alpha fixture module SHA3 | 32 |
| payment vault module SHA3 | 32 |
| digest of every module bytecode in the parent | 32 |
| fee-holding address | 32 |
| signed input count | 8 |
| kept count | 8 |
| execution facts below | variable |

The exact gas/feature/code/holding preimages are bound, not an invented or
L1-authorized fee-policy ID. Before committing, the program also checks both
pinned root and signed vector hash, validates signatures and direct entry,
rechecks poststate feature/gas values and module digest, and rejects *each*
intermediate output touching a module, gas schedule, features config or exact
`Consumed` deposit-cursor key. The consumed state must also be identical at
both endpoints. The total/Coin/FA supply observations must each be present,
consistent and identical at all three boundaries. Net equality does not prove
that no mint and burn occurred within a transaction.

The execution facts have exactly this order:

1. `ranvier/chain184-native-facts/v3` + NUL; signed-vector SHA3, complete
   output BCS SHA3, pre-root and post-root (four 32-byte values); pre-version,
   post-version and fee count (three u64).
2. Two ordered fee records: gas used, gas unit price, storage fee, storage
   refund (four u64), followed by physical transfer, non-storage remainder,
   slot added/removed, byte added/removed (six u128). No cumulative counter is
   inferred.
3. Three ordered Alpha states (before, after success, after kept abort): vault,
   remaining grant, receipts (u64 each), nonce0/nonce1 flags (one byte each),
   provider balance (u64).
4. Three ordered TAO supply records (before and after each transaction), each
   containing total, coin, FA `Option<u128>`. An option is `00` for None or
   `01 || u128` for Some. Next are three payer then three holding balances
   (u64 each).
5. Direct withdrawal obligation count u64, amount u128, canonical empty outbox
   root (32), new refundable principal, physical holding inflow and non-storage
   remainder (three u128). The direct scope requires count and amount zero.
6. Three Alpha supply options in state order (same encoding as above), then row
   count u64 and two ordered Alpha effect rows. Each existing canonical row is
   413 bytes: nine 32-byte digests/addresses, six u64 scalars, status u8,
   abort code u64, and before/after state each encoded as three u64, two u8
   flags and one u64. `alpha_effects::PaymentEffect::append` is the existing
   canonical row serializer. These rows are not a #123 Alpha digest.

For the measured fixture facts are 1685 bytes and BODY is 1958 bytes. The
included `native-facts-source.json` is emitted by the separately run #173
native example. `native_fact_vector.py` encodes it to `native-facts.bin` (SHA256
`46d5ff0738bb64961e59f87fbe9b0a8af152527e7875233741c67a8a22ed41e0`).
`make_native_reference.py` builds the expected public bytes outside the guest;
it requires the independently measured parent module digest as an argument,
never a witness-supplied poststate. The guest itself does not consume this
reference. `Cargo.toml` is a local scratch graph snapshot with absolute paths,
not a portable or audited release.

The bounded native comparison and guest controls below apply only to the exact
ELF and fixture. They do not establish general equivalence, proof soundness or
funded eligibility. No proving or L1 deployment is part of this qualification.

## Native reference observation

The exact local v7 parent independently measured the all-module digest
`60e21b193bc4df2b91137043ce292420637fe8b4e38435c43e1e4bb812e0956a`.
`make_native_reference.py` combined that measured digest with the separately
recorded #173 native facts; it produced the included 91-byte
`reference-public.bin`. The qualification module then executed the signed
vector independently and returned exactly the same bytes. The SHA-256 digest
portion is `8282986f08ebd1b7db0d92dfd541f69b150a8d0d9e4a37414ddf36080024f078`.
A modified signed vector and a mismatched parent were both rejected in the
native control; a changed expected commitment did not compare equal. These
are local fixture comparisons, not proof verification or L1 acceptance.

## Local guest controls

The receipts below are for the **pre-cursor-guard** source/ELF from #183, not
this changed source. This branch must be rebuilt and all controls repeated
before its changed source is considered locally qualified.

The earlier guest source executed with only the pinned parent and signed vector
as guest inputs. Its 91 returned bytes matched `reference-public.bin` outside
the guest. The sample output is a qualification commitment, not an SDK-verified
proof. A changed signed vector and a malformed parent header both stopped with
zero public bytes. The latter is not the canonical wrong-root control described
separately below.

The interpreter ELF SHA-256 was
`42655a930f2d358563dddda40f2b594c28af971c2a44628b53771539825ceb80`.
The positive actual-PID guard recorded 699 samples over 109.557 s, peak sampled
RSS 487,931,904 bytes and footprint 486,426,496 bytes; guest exit 0,
1,205,588,473 clocks, 106,596 ms and 91 public bytes. The signed-vector
mutation rejected with guest exit 1, 18,719,504 clocks, zero public bytes; the
malformed-parent case rejected with guest exit 1, 11,791,967 clocks, zero public
bytes. The actual-PID receipts and runner supervisor are included. RSS and
footprint values are sampled, not hard limits. All three receipts explicitly
set `proof_eligible` false. The SP1 interpreter logged an insecure RNG warning.
No proof, SDK proof verification, L1 deployment or authority is established.

## Canonical wrong-root control

The `chain184_canonical_wrong_parent` native helper takes the pinned v7 parent,
changes only the existing `CurrentTimeMicroseconds` StateValue by +1 us while
preserving metadata, then serializes and deserializes the whole parent again.
The tag and version remain unchanged; the roundtrip matches byte-for-byte.
The sparse root changes to
`d5788da017f1b7188eded96131dde7c4ec5eac60189ff949e3e31a0d51bb9f79`.
The resulting parent SHA-256 is
`a33f0517a8ef64b3726775e67cbad686a27c0eb6252b5c7e40b8ed9b9c2cbe29`.

With this canonical wrong parent and the original signed input, the exact ELF
rejected `parent root mismatch`, guest exit 1, 84,931,713 clocks, 7,158 ms,
zero public bytes and no public file. Actual PID 19008 was monitored for 65
samples over 10.228 s, sampled peak RSS 481,378,304 bytes and footprint
479,872,896 bytes; minimum sampled free disk was 14,448,320,512 bytes. The
included `canonical-parent-v2.json` receipt is the passing retry. An earlier
run logged the same rejection but its monitor failed at exit; its receipt is
excluded, not relabeled. `run_supervisor_canonical_v3.py` adds the #175 bounded
150 ms ESRCH/exit race handling for a future materially changed build; it was
not run for this unchanged ELF and is not evidence of another result.

## Local graph and artifacts

These are local reproducibility pins, not release attestations. The sampled
build used the shared RV64 target, one offline job and a process-group disk
guard. The ELF was produced from this guest source plus the separately staged
#169 graph; the relevant staged source SHA-256 values were `view.rs`
`ae12145634c1b70830be294fdab5084db6c6a1064fdf8c5a646724be8da1a7cf`,
`executor.rs` `38e8aa6ed52cdaf44f23e0eacf0e3dd435806d5dfa42aa220567702dfbd4bac7`,
and `move-vm-types/src/values/values_impl.rs`
`630d3dcf308a0a3a1d948c3a2527b226170532ed3fdb9eab674d8f9d77e7ce39`.
These three hashes alone are not a complete graph pin. The manifest references
local absolute paths; reproduce only after independently preserving the entire
graph and verifying the exact toolchain and source bytes.

The external interpreter runner SHA-256 was
`f9ebcb3492b9e243608afaaea8c1eae73c6daeb0e3e6d507a97578cc72e9e635`.
Actual input SHA-256 values are parent
`bdad7e79af2941fb29ef696e525ccfb88101624c87655f3a0e7869800891fa89` and
signed vector `0a205f72cc49f074d794dab17adf5b893eac8aeca43da189f4ec1b0aa9f7fd33`.
The separately generated public reference SHA-256 is
`fd360064e32f4659b801ef18723093ed4232d8fdf41e2eac6b66ca0d47767ded`.
The verifier-facing qualifier must independently identify the exact program;
this reference cannot authenticate its own ELF, pinned parent, or context.

The included supervisors are exact local scripts with machine-specific paths.
They refuse to overwrite output/log/receipt files, check input/ELF/runner
hashes, deny networking and monitor the actual interpreter PID. They enforce
a 180-second wall timeout, sampled 4 GiB RSS/physical footprint and a 13 GiB
free-disk floor; sampling is not a hard memory cap. The full local logs reside
in `/Users/junhoyeo/ranvier-worktrees/tao-proof-settlement-dec3/chain184-payment-positive-run/`.
No host runner rebuild or shared-cache deletion was performed.
