# Private 498 settlement pair: provisional deployment

This is a disposable, network-isolated **development** chain, not public
funds, a settled proof, a finalized deployment or a payout. The owner
approved one provisional 500-rao reserve-bearing CREATE after independent
Astra CREATE-only review of `128eda2`. No inbox deposit has been sent.
Deposits remain blocked until the exact pre-deploy and deploy blocks are
GRANDPA-authenticated, their alias/code/state proofs are verified, transaction
inclusion and successful receipts are authenticated, and the resulting gate
is independently reviewed. The assumption during the provisional window is
an isolated chain with one exclusive cooperating dev signer and no other
writers capable of changing runtime, alias or signer state.

The pre-value check verified the #1 GRANDPA justification against the pinned
private genesis and authorities, the predicted vault's alias absence at that
root, and the pinned v498 Wasm. Immediately before and after CREATE the live
RPC mapping equaled Blake2b-256(`evm:` || vault H160), and `EvmAliases` read
absent. Those live reads are cross-checks, not finality proofs. The immediate
pre-deploy/deploy proofs and code/storage proofs were captured but remain
unverified until a later justification. Genesis/root is the private
Subtensor chain, distinct from the Move TEST genesis.

| Item | Recorded value |
| --- | --- |
| Verifier address | `0xc01Ee7f10EA4aF4673cFff62710E1D7792aBa8f3` |
| Verifier CREATE tx | `0xcf355f38de9bf589bc27996877b2f58ea3c8de01bae791449fa5246a32454841`, block 164, 1,317,891 gas |
| Vault address | `0x970951a12F975E6762482ACA81E57D5A2A4e73F4` |
| Vault CREATE tx | `0x55bd8dc7d819ae4e66cac68cfddecf4e2eee7ed65614fb5cc7c8dceb2e665d93`, block 165, 4,509,681 gas |
| Inbox address | `0x5eBA1C5821de8FC5DB70336b286C226120dFf497` |
| Initial native vault reserve | 500 rao (constructor value, private dev funds) |
| Dev signer | public Frontier Alith fixture, funded by private dev genesis; native free balance 2,000,000,000,000 rao |
| Actual gas at recorded 20,000,000,000 wei/gas | 5,827,572 gas × 20 rao/gas = 116,551,440 rao, separate from reserve |
| Pinned verifier runtime Keccak | `0xaaf10f2e6718e4ed6bfb84b14a5f6f4fab73179c111d9c5fa06d48b271ab15cc` |
| Move TEST genesis root/version | `0xae5c3b85624286b0b7718cb9a92311f3089f451ea1d4df94f9a7b0bd6b0447e7` / 0 |
| Guest ELF/vkey | SHA-256 `43989f4c072149ee9bc26b06c301f1a838f39a3ac7555161b63f05e6163eb43c` / `0x0049217850c384bce9fde89786b6f1aec356118f5c641f3a05b7191cb89f4f17` |
| Vault native AccountId32 | `0x435572c73d3fd6646057b592aec04fdb6f426e163679b9e8e2674e429e12ae86` |
| ExecutionSpec | `0x89f8a232eee1312fb16e09c955140c22e9cb03f5f05df4a7b9dddaa45a33c9f2` |
| Inbox epoch / maturity / window / cap | 7 / 2 blocks / 10,000 blocks / 2 records |
| Exact pre-deploy / deploy Substrate hash | `0x352ba4338726ac0ef29d672f557bc443fdf80915a076807d27daaea9077f4d8f` / `0xec45cb65fef502b1c9c39c98dd923422f2c5e8570761b9e3c5dfd5ade4cce575` |

The raw private genesis spec (SHA-256
`408c211359eb8db66de568dd092fb3b64cf77cdefa96f4506f4774f415ce7d16`)
contains Alith's legacy native account at `System.Account` key
`0x26aa394eea5630e07c48ae0c9558cef7b99d880ec681799c0cf30e8886371da9a76d10670623e6d89bd8b1350280a2d5a02a00e549cb104f710d3fe6f2f83e91524d2a40c4ed831658a120883077f9a9`.
Its free-balance field decodes to 2,000,000,000,000 rao. Alith's
`HashedAccounts.EvmAliases` entry is absent from that raw genesis. The driver
observed the same native free balance before deployment; no private transfer
was used. Genesis `eth_getBalance` returned 1,999,999,999,500 rao spendable,
a 500-rao ED difference; that RPC result is only a cross-check.

The initial justified block was #1,
`0x346382519fdc7dd9a5f77fe39a7414a5e2ca6ce7694c6badc2e08babcd1a6fc2`,
with authenticated state root
`0x2e42331ca213e1f1b724ea9aa1028db5bea5cc1ac6cdd4b3ab4773dcaa78f981`.
The committed `initial-finality/` evidence includes the signed-block export,
header, block-1 alias absence proof, and compressed `:code` proof. The offline
GRANDPA, alias and trie verifiers accepted this historical preflight; their
hashes and raw artifact hashes are in the manifest. This does not authenticate
the later deployment block or an execution-time prestate.

The committed `qualification/evidence/private-498-settlement/sha256.json`
lists every raw artifact hash and stored representation. Two large `:code`
proofs are gzip-compressed without loss; hash the decompressed bytes against
that manifest before use. `receipts-block164.json` and
`receipts-block165.json` contain raw `Ethereum.CurrentReceipts` proofs at the
corresponding exact block hashes. They remain unverified until finalized
header ancestry and receipt decoding are independently established. The original raw evidence, including the complete
prebroadcast snapshot, is retained under
`~/ranvier-worktrees/205-private-settlement-chain-2678cb/settlement-evidence-128eda2/`.
The committed `mev-pending-parent-163-readproof-frontier.json` and
`mev-pending-parent-164-readproof-frontier.json` are raw proofs for the pinned
runtime's `MevShield` pending counter at the respective parent blocks. The raw
post-state proofs are `mev-pending-post-164.json` and
`mev-pending-post-165.json`. They
are not yet authenticated by finality or interpreted as a complete
no-intervening-writers proof. Every deferred-execution queue, exact journaled
transaction, and dispatch-precompile path also requires review.

Do not confuse recorded RPC receipts or state reads with independently
verified inclusion or finality.

An independent focused audit of the pinned source, fresh offline solc output,
constructor inputs and saved RPC code is retained as `focused-source-audit.md`
(SHA-256 `c8034f71d1ed3debe5df183fa1164565e3cd58e6e7ab460806b713bf5278f248`);
the revised text was independently reviewed by GPT-6.2 Astra.
It confirmed the fixed selectors and only constructor-created inbox under its
compiler/runtime assumptions. It is not an authenticated execution trace or a
complete deferred-hook audit, and it does not authorize deposits.

## Historical Docker-chain blocker

The owner subsequently authorized a separate fresh native private chain; this
page describes only the earlier Docker chain. Its deployment, head and
unverified proofs must not be relabelled as evidence from the native chain.

After the recorded provisional CREATEs, the chain operator reported finalized
height 517 and began capturing the next justification. Docker's local control
plane then stopped responding to `inspect` and `exec`, and the capture stalled.
The operator stopped only its stuck client commands; the daemon and node were
not intentionally restarted or stopped. The private database is in the
container's tmpfs, so a Docker restart could destroy the only live copy. Chain
liveness and a justification covering blocks 164–165 remain unverified. The
committed block-1 preflight remains valid historical evidence, but it cannot
substitute for a later finalized deployment. No deposit or proof was started.

The recorded driver checked the pinned initcode and code templates and
compared immutable values as a multiset. The independent re-review required
**per-immutable-ID** comparison before deposits; that fix and authenticated
transaction/receipt linkage are still pending. A later source revision must
not be represented as having run at deployment.
