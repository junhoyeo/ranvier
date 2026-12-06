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

Payment and AMM capture adapters for the #222 genesis are not yet available.
The genesis has no funded accounts or supplied keys. A fixture must use approved
local test-only keys and explicitly replay documented synthetic issuance and
setup before signed transactions; it must not reuse a prior parent or imply
that local synthetic issuance is authorized in production. Keep keys, snapshots
and outputs outside the repository in private evidence storage.

The historical CLMM raw-output guest does not establish a post-state root;
it cannot be passed off as satisfying this comparator until its execution path
actually computes and exports that root. A digest-only projection also cannot
be compared to raw output bytes.
