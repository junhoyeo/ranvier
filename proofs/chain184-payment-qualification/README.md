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
intermediate output touching a module, gas schedule or features config.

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

This source is not verified until native comparison and bounded positive,
mutated-signed-input and mismatched-parent interpreter controls succeed with
the exact ELF and independent reference bytes. No proving or L1 deployment is
part of this qualification.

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

At this revision the guest has not yet been executed; matching native bytes
are not a substitute for the required bounded guest and mutation controls.
