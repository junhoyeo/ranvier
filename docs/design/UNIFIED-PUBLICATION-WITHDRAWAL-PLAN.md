# Unified publication-v2 withdrawal qualification plan

Status: **plan only**. No unified guest, proof, accepted head, or payout is
established by this document. This branch is stacked on the chain184 payment
settlement guest; it is not a funded deployment.

## Statement sequence and trust boundary

One guest ELF, one program verification key, one execution spec and one fee
policy must cover both statements. The vault starts with a zero boundary and a
pinned zero-supply VM genesis root. Its accepted head, root, version and
boundary authenticate each statement's old state; its inbox authenticates
publication and deposit-prefix identities. The guest must bind these values
and derive all output fields rather than accepting caller-supplied results.
The private-chain capture must independently establish finality and the inbox
storage proofs. Off-chain fixture data is not an accepted chain history.

1. **Issuance and setup**: consume the eligible real inbox deposit records in
   order, execute the corresponding system deposits and any required signed
   setup transactions from the pinned genesis, and derive the new VM root,
   version, complete outputs, deposit prefix, supply and cumulative counters.
   Only explicitly supported transaction types may run. Any empty outbox or
   Alpha commitment requires a verified effect and authority audit.
2. **Payment and withdrawal**: extend the actual accepted first head; verify
   the ordered signed transactions, authorization, expiry, VM code and policy;
   execute them, including the 40,000-rao withdrawal; derive the complete
   output vector, poststate, supply change, fee/escrow counters, Alpha effects
   and withdrawal obligation. Its leaf index is its zero-based **outbox**
   position, not its transaction position.

Both statements emit precisely `ranvier/tao-proof/publication/v2\0 ||
publication_id || S.encode(statement)`. The proof verifier and vault check the
same emitted bytes and program key. Publication identities are reconstructed
from the actual inbox fields and compared by the contract; state and prefix
continuity are checked against the vault and inbox, not assumed from the host.

## Staged work and gates

- Finish the fresh issuance authority audit: inspect actual typed events and
  write keys, pin the relevant VM code, and justify every possible outbox and
  Alpha effect. The local fresh-issuance sparse differential does not yet
  establish those facts. Do not assign a new policy identity or emit public
  values before this is resolved.
- Integrate deposit/system execution and signed transaction kinds under one
  guest, with a single shared policy and authenticated sparse openings. Check
  output/root parity with full native execution and reject changed deposits,
  roots, signed bytes, publication fields and unused/missing openings.
- Derive all boundary fields and publication encoding; test each field's
  binding and exercise a payment-before-withdrawal outbox inclusion proof.
  Test replay, wrong predecessor, changed beneficiary and conservation.
- Build the exact guest, record its ELF hash and vkey, and prove both statements
  locally. Use a fresh private Subtensor 498 chain with real Aura and GRANDPA
  finality; submit each proof to a pair pinned to that key and the fixed
  chain-adapted verifier. Check head continuity, native balances and reserve
  accounting before and after the single successful claim and replay rejection.
- Obtain independent adversarial review and run the repository gates before
  presenting this as complete. Do not use public chains or public funds.
