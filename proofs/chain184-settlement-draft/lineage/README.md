# Fresh chain184 settlement lineage — source-only plan

No builder in this directory commits or can produce a settlement statement.
`builders.rs` deliberately refuses until reviewed manifest pins and actual
execution-derived effects are available. `issuance_replay.rs` is an **unwired,
uncompiled port** of #166 sparse deposit execution, changing the hardcoded
chain83 genesis to a parameter. Its parameter must come from a manifest whose
hash is a guest-compiled reviewed constant; a prover-selected manifest or hash
is not an authenticated genesis. Dependencies (`deposit_transition`,
`tao_system_dispatch`, `tao_deposit_witness`) have not been ported into this
branch and it is not a runnable or statement-building module.

One versioned fixture manifest must be generated from the **fresh** #178 records
and complete actual replay, then independently reviewed and pinned in each guest.
It must include the chain184 zero genesis root, each adjacent root/version,
canonical signed vectors and digests, profile/module/spec/fee-policy identities,
verified inbox record prefix and all required witness hashes. No placeholder
value or manifest supplied by a prover is a pin. Do not reuse the historical
refund=receiver corpus: #178's actual refund is different, changing prefix and
roots. The current payment guest pins the old v7 root/vector and must be rebuilt
and requalified for the fresh lineage before it can represent step 3.

## Required accepted sequence

1. **Issuance v0→v2.** Start at accepted zero boundary and a separately pinned
   genesis root/version. Obtain the actual eligible inbox records, fold receiver,
   refund account, index and amount in order, authenticate pre-state sparse
   openings, execute each deposit dispatch, and verify full supply, receiver
   credit and Consumed after each output as in the port. Construct statement
   with old zero boundary, new consumed prefix and total supply, actual output
   digest, explicit issuance envelope/effects, and empty outbox only after the
   full event/authority audit. Contract must independently match both prefixes.
2. **Setup v2→v7.** Authenticate predecessor v2 root and boundary, replay the
   exact fresh canonical signed setup envelope, derive all outputs, kept count,
   fees and actual Alpha/TAO effects. Preserve deposit/issued counters and full
   supply only after proving this from each output. Derive v7 root/version and
   carry the first statement's new boundary exactly as old. Identity and exact
   setup fee/escrow policy remain undefined; do not reuse the #182 payment pin.
3. **Payment v7→v9.** Requalify payment execution against the fresh setup root,
   capture a fresh sparse witness and signed envelope, then derive its boundary
   from step 2. The old hardcoded payment v7 fixture cannot be relabeled.
4. **Withdrawal v9→v10.** Requalify the fresh signed burn and derive the
   request from typed event and supply delta, intent and indexed outbox leaf.
   Use a new scoped execution spec and reconcile fees/storage principal; the
   old reference's refund=receiver lineage cannot be used as this history.

At every step the settlement checks old boundary/root/version and predecessor
against the accepted head and stored publication, and the successor is the
SHA256 of full publication-v2 public values. NativePublicationInbox must publish
against the current accepted head; the current immutable-genesis inbox cannot
publish steps 2–4. #178's current source provides storage membership relative to
an assumed root, not L1 finality, deployed code identity or transaction receipt
proof. Establish these separately. No chain184 genesis, roots, VKs, values or
outputs have been independently derived by this branch. No build, test, guest
run or sizing was performed. Source-only port and scaffolding are not complete
issuance/setup statement builders.
