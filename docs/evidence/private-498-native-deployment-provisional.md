# Native private 498 settlement pair: provisional deployment

This is the **new**, owner-designated native private chain
`205-native-pilot-4bfd547f`, not the earlier Docker chain. The node is
sandboxed against outbound network, binds RPC/P2P to loopback, and checks
process identity and listener addresses. Inbound isolation relies on those
binds, sampled checks and exclusive trusted-local writers; it is not Docker
`network:none`. No public chain or public funds were used.

Independent Astra review approved CREATE only for the exact `aeae435` native
adapter, immutable run manifest and plan, using the 500-rao private test
reserve. The signer lock was confirmed released after completion. No inbox
deposit, settlement proof or payout has occurred. The following deployment
receipts and read-backs are **provisional RPC observations**, not yet
finality- or inclusion-authenticated chain facts.

| Item | Recorded value |
| --- | --- |
| Verifier CREATE | `0xcf355f38de9bf589bc27996877b2f58ea3c8de01bae791449fa5246a32454841`, block 62, 1,317,891 gas |
| Verifier address | `0xc01Ee7f10EA4aF4673cFff62710E1D7792aBa8f3`; runtime Keccak `0xaaf10f2e6718e4ed6bfb84b14a5f6f4fab73179c111d9c5fa06d48b271ab15cc` |
| Vault CREATE | `0x55bd8dc7d819ae4e66cac68cfddecf4e2eee7ed65614fb5cc7c8dceb2e665d93`, block 63, 4,509,681 gas |
| Vault / inbox | `0x970951a12F975E6762482ACA81E57D5A2A4e73F4` / `0x5eBA1C5821de8FC5DB70336b286C226120dFf497` |
| Move TEST genesis root / version | `0xae5c3b85624286b0b7718cb9a92311f3089f451ea1d4df94f9a7b0bd6b0447e7` / 0 |
| Guest ELF SHA-256 / vkey | `43989f4c072149ee9bc26b06c301f1a838f39a3ac7555161b63f05e6163eb43c` / `0x0049217850c384bce9fde89786b6f1aec356118f5c641f3a05b7191cb89f4f17` |
| ExecutionSpec | `0x89f8a232eee1312fb16e09c955140c22e9cb03f5f05df4a7b9dddaa45a33c9f2` |
| Vault native account / reserve | `0x435572c73d3fd6646057b592aec04fdb6f426e163679b9e8e2674e429e12ae86` / 500 rao |
| Dev signer initial free balance | 2,000,000,000,000 rao, observed from the private dev genesis; no public value |
| Total recorded gas | 5,827,572 × 20 rao = 116,551,440 rao, separate from the 500-rao reserve |
| L1 pre-deploy / deploy block | `0xc76f61a05254856b305ccc412e04d50184e352e74433bca510b1235e507839d5` / `0x78bc800e22aa17ba64f1e70ce5b7554b18787aff0a09b8f4ad90120ccd8c2773` |
| Deployment manifest SHA-256 | `dd03ca4d671eec8088184a5e967b2659b690e32f64df59da9e139ad7a52e5f34` |

The exact constructor calldata, two signed intent journals, receipts, the
alias and `:code` proofs, deployed code proofs, acceptedRoot/version proofs,
node manifest, block-1 preflight capture, and raw parent-code,
MevShield-counter and CurrentReceipts proofs are retained under
`contracts/tao-proof/qualification/evidence/native-498-settlement/` with raw
and stored SHA-256s in `sha256.json`. Large artifacts are losslessly gzip
compressed. The original files remain in
`~/ranvier-worktrees/205-native-pilot-4bfd547f/`.

The retained `deployment-extra-proofs/block62-rpc.json` and
`block63-rpc.json` are unverified raw block RPC observations. Each reports
three extrinsics, but neither the header's ordered extrinsics root nor the
candidate Ethereum transaction/receipt is authenticated by this observation.
The raw #63 proofs under `deployment-strict-proofs/` additionally cover the
vault's mapped native `System.Account`, acceptedHead slot, and inbox records
length. An independent Astra review at `272dfdf` verified these trie values
against the pinned #63 SCALE header: free 500 rao (providers 1, reserved 0,
frozen 0), acceptedHead slot absent (zero), and inbox records length 1 (the
sentinel). Review `strict-inspection-review-272dfdf.md` has SHA-256
`2e54d0c5725aa8ca46773d8f8177ddb8ac96c9f9414e1f4490b702e037dbc307`.
The #63 header has **not yet been verified final** by GRANDPA. The adjacent
`account-info-layout-audit.md` records the metadata-derived SCALE layout and
its limitations; metadata association is not a source-to-Wasm build proof.

The block-1 preflight GRANDPA export and alias / runtime proofs were verified
before CREATE. Snapshot-safe verifier `7e58f32` independently rechecked those
same historical inputs; its result is retained as
`native-plan-finality/preflight-snapshot-7e58f32.json` (SHA-256
`c59dcf347efed87ffe4b7ede42b785bf84babd1883b12f9dafa735d8e5fb360b`).
The later `272dfdf` verifier, which also snapshots the pinned executables,
rechecked block 1 and returned byte-identical result JSON. Neither execution
establishes finality for deployment blocks #62/#63.
The #62/#63 headers and proofs must be linked to a later independently
verified GRANDPA justification. Transaction/receipt inclusion, exact parent
linkage and complete deferred-execution checks remain open. Deposits remain fail-closed until that
gate and a fresh independent review pass. The older Docker-chain evidence is
historical and must not be substituted for this run.
