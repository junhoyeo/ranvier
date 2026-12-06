# V3 execute-only parity preparation

Source-only local comparison tool. It compares independently captured native
and guest output bytes and 32-byte raw post-state roots, after checking the
supplied genesis file against an explicitly supplied SHA3-256 digest:

```sh
python3 tools/v3-execute-parity/compare.py GENESIS EXPECTED_SHA3 \
  NATIVE_OUTPUT GUEST_OUTPUT NATIVE_POST_ROOT GUEST_POST_ROOT
```

Both outputs must use the same encoding, and each root must be the root
actually computed by that execution. This comparator does not establish that
outputs or roots came from those executions, that either executed from the
supplied genesis, or that the transaction was accepted. Preserve the capture
commands, input/output hashes, parent and setup history separately. It does not
create a proof, authorize custody, or qualify a deployment.

The unbuilt `v3_synthetic_two_deposits` example accepts the #222 genesis,
a JSON record file, and an empty output directory. Its input has this shape:

```json
{"instance":"<64 hex>","deposits":[
  {"index":0,"receiver":"<64 hex>","refund":"<64 hex>","rao":100000},
  {"index":1,"receiver":"<64 hex>","refund":"<64 hex>","rao":1000000000}
]}
```

The amounts above are unqualified historical test values, not calibrated
requirements. Addresses must come from approved ephemeral test keys. The example
runs two unsigned internal dispatches in order, each with prefix, supply and
receiver readback, and emits one synthetic deposit witness, two outputs, roots
and a v2 parent. It does not authenticate L1 records or create a proof.

The optional final arguments `TEST_PRIVATE_KEY FRESH_RECIPIENT_TEST_PRIVATE_KEY AMOUNT`
make the same invocation run the issued sender's first signed TAO transfer to a
nonissued, previously absent recipient. The key is read from private storage,
not copied to the output. This source checks execution success and recipient
balance, sender net fee, and sequence, but has not been built or run. Guest
parity remains unverified. Preserve the issuance output directory as one lineage; do not
substitute a pre-existing funded parent.

The payment fixture is source-only and unbuilt. An AMM setup adapter is being
developed separately. The genesis has no funded accounts or supplied keys. A fixture must use approved
local test-only keys and explicitly replay documented synthetic issuance and
setup before signed transactions; it must not reuse a prior parent or imply
that local synthetic issuance is authorized in production. Keep keys, snapshots
and outputs outside the repository in private evidence storage.

The historical CLMM raw-output guest does not establish a post-state root;
it cannot be passed off as satisfying this comparator until its execution path
actually computes and exports that root. A digest-only projection also cannot
be compared to raw output bytes.
