# Chain-184 settlement guest: incomplete, source only

**This is not a settlement-compatible guest yet.** `src/main.rs` always panics
before committing. The sparse projection and sparse envelope adapters are
unbuilt and untested. No proof, measurement, deployment, or authority follows
from this source. The exact publication codec in `encode.py` is independent
of Rust and accepts untrusted JSON; it authenticates nothing. It writes raw
bytes, not hex. The inbox address is the 20-byte inbox, not the vault.

The contract validates the accepted predecessor, height, epoch, prior boundary,
root/version, identity pins, and publication. The guest may take those values
as inputs, but must check internal consistency and derive every effect before
committing. Do not treat the encoder as such a guest.

## Required derivations and present status

| Field | Required source/check | Status |
|---|---|---|
| instance | fixed chain184 instance; match Consumed and contract | sparse check exists; not wired |
| vkey, proof_system | input checked by contract; proof system fixed profile | not wired |
| execution_spec, fee_policy | payment pins 97859ba1b9dae51c4f91dd8e63da729aae320256aeb4439b7a584b6d94f57962 and ce8f2b6be45ebbbaebe4a78881c5f0650e4280df806102db640fe2843a797495; contract checks | envelope spec check only |
| predecessor, height, epoch, mode | contract-checked context; publication matches | not wired |
| old boundary | contract input; Consumed count/digest/total and full Coin+FA supply must match authenticated parent; cumulative counters checked by contract | Consumed and supply exposed; checks not wired |
| pre root/version | witness root/version must match input and envelope | sparse envelope checks fixed parent; statement not wired |
| ordered inputs, input count | SHA3 canonical #182 envelope and decoded count; compare publication | sparse opener checks canonical fixture against expected hash; statement not wired |
| outputs, kept count | SHA3 canonical output vector; count Keep statuses | outputs and digest exposed; statement not wired |
| Alpha effects | canonical typed event/payment rows digest | rows exposed; digest not wired |
| TAO effects | derived old/new boundary and outbox with canonical TAO domain | not wired |
| outbox count/root | derive typed withdrawal/refund events, intent and indexed leaves | payment path only asserts empty; no general withdrawal path |
| new deposit prefix | derive consumed deposit operations from authenticated parent | payment path forbids cursor writes; not wired |
| new full supply | authenticated Coin and FA branches with checked sum after each output | exposed; statement not wired |
| new issued withdrawal/refund counters | old counters plus derived obligations with checked arithmetic | not wired |
| new fee/escrow counters | old counters plus typed output fee/principal/refund deltas with checked arithmetic | fee/principal exposed; attribution not wired |
| post root/version | authenticated sparse write application and kept count | exposed; statement not wired |
| publication ID | SHA256 native-inbox publication/v1 packed fields including chain ID and inbox address; contract checks publication | independent Python codec only |

A withdrawal needs its own execution scope: #182 payment pins cannot be reused.
The current sparse path rejects refunds, cursor writes, different input lengths,
non-pinned parent/vector, untracked supply, and unsupported event layouts.
The 6e54267 withdrawal reference is a separate two-singleton history, not proof
of a compatible two-input batch or of fee/refund attribution. Never synthesize
missing counters or interpret net balances as cumulative counters.

## Verification and later commands

No build, run, sizing, or validation was performed due to the 13 GiB floor.
After separately authorizing resources, implement the missing statement builder
and guest first, add a guest manifest and lockfile, independently review the
adapters, compare `encode.py` with Solidity vectors and the inbox known answer
`42cb597ad9834b41dd784b1519addf50c554a066200cf505fd4d7261da09b017`, then run
positive and adversarial controls for every contract/guest binding. Commands
and process-group resource controls for the **underlying sparse qualification**
are in `../chain184-sparse-qualification/README.md`; those are not commands to
build or measure this nonfunctional settlement scaffold. Once implemented,
adapt those exact guarded build/interpreter/sizing invocations to the new guest,
its pinned ELF, publication inputs and independently generated expected bytes.
Do not use the sparse qualification's 91-byte output as settlement public values.
