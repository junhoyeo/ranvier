<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# Escape v3 accounting draft

This is an abstract internal accounting component, **not a deployable vault**.
It does not authenticate any inputs, verify proofs, custody or transfer funds,
or implement the exit claim codec. The test harness is deliberately unsafe and
is never production code. Existing v2 contracts are unchanged.

A safe integration must expose immutable public genesisRoot, genesisVersion,
and executionSpecHash separately from the mutable acceptedRoot, and emit all
three in its constructor event. Immediately after deployment and before any
principal enters or funding is enabled, the deployment procedure must assert
that `0x80c.addressMapping(vault)` equals `Blake2b-256(b"evm:" || vault H160)`;
on mismatch, the deployment is invalid, no funds may enter it, and a fresh
address is required. Claim-time mapping readback remains necessary. This
accounting component implements none of these checks. The referenced runtime
source [returns the registered owner or default](https://github.com/RaoFoundation/subtensor/blob/24df82f16984c684f0380344c27c3715995cb1dd/runtime/src/evm_origin.rs#L78-L80)
and [delegates the default to BlakeTwo256](https://github.com/RaoFoundation/subtensor/blob/24df82f16984c684f0380344c27c3715995cb1dd/runtime/src/evm_origin.rs#L97-L99);
the [Frontier implementation](https://github.com/RaoFoundation/subtensor/blob/24df82f16984c684f0380344c27c3715995cb1dd/vendor/frontier/frame/evm/src/lib.rs#L997-L1005)
constructs the `evm:` preimage. [New alias registration rejects deployed code](https://github.com/RaoFoundation/subtensor/blob/24df82f16984c684f0380344c27c3715995cb1dd/runtime/src/evm_origin.rs#L101-L133).
Matching the default alone does not prove an alias is absent; source identity
and live runtime behavior must be qualified independently. It must atomically source every frozen field
from its own proof-admitted settlement and immutable custody inbox, prohibit admission and
deposits once frozen, and authenticate each deposit refund and each accepted
outbox right. Exit verification must directly authenticate the actual Aptos JMT storage,
full account balance, and registered native AccountId32 recipient against the
same frozen root and pinned version. The direct SHA3-256 precompile, native proof verifier,
storage-key and value semantics, and recipient resource remain unqualified;
no integration is implemented here. Nullifiers must cover every pre-freeze and post-freeze ordinary
outbox delivery; this component cannot establish that by itself. Every debit,
nullifier, actual native payout, and balance/reserve check must be atomic.
The reserve must also include the chain-specific existential deposit, which
is not principal and is intentionally not tracked here. The timeout is 21,600
proposed L1 blocks from deployment or last proof-accepted head, not elapsed
wall time. The exact exit codec and production integration remain open.
Do not deploy or fund this draft.
