# Ethereum typed actions: local research prototype

This package is an isolated experiment, not a deployment, a qualified guest,
or a lending implementation. `supply` deliberately makes no state change.
The address `0xcafe` and EVM signing chain 1 are local fixture choices, not
production identity or an allowlist. Changing the deployed authentication
function identity changes every derived address and requires migration.

`initialize` installs a local profile at `0xcafe`. It pins the EVM signing
chain, pool and asset metadata. It requires the chain-184 qualifier instance
`0x888aae7782d1d362495064d9e347b67ec10d21cffe8b5defa896286ab85b9bdb`;
this copied identifier does not prove the local VM is chain 184 or establish
an authenticated settlement binding. Production needs a qualified deployment
config or an audited getter for the settlement instance and requalification.

Gas token identity is fixed to metadata object `0xa`. Its symbol and decimals
are read from the on-chain FA metadata, not the publisher's profile. The local
upstream VM uses AptosCoin (APT, 8 decimals); the TaoCoin chain-184 profile has
not been tested here. The qualified VM profile must establish that `0xa` is
actually its gas token. Asset metadata is still publisher-provided test policy,
not a finalized production metadata registry. Symbols use 1–12 uppercase
ASCII letters or digits and decimals are limited to 38. Displays use exact
decimal strings, with insignificant fractional zeros removed, followed by one
space and the symbol. The fee product is computed in u256 from signed u64s.

The EIP-712 `Supply` shape is the issue #191 proposal with `recipient` after
`asset`, without `sequence`, and with `aptosDigest` after `expirationMs`.
The domain name is `Ranvier Supply`, version `1`, with the profile's EVM chain
ID and a standard `bytes32 salt`: Keccak256 of UTF-8
`ranvier.eip712.domain.v1` || instance ID (32 bytes) || module address (32
bytes). The signed `aptosDigest` is the framework's actual AA digest and is not
included in the entry payload. The canonical entry call takes one `vector<u8>`
containing the BCS serialization of Action; its layout is the `Action` struct in
`eip712_account.move`. The abstract signature is BCS of two vectors, action
bytes and a 65-byte r||s||v signature. The AA public key is the BCS vector of
UTF-8 `ranvier.ethereum.eoa.v1` followed by 20 raw wallet bytes. The framework
wraps that key again when deriving the address from FunctionInfo.

The verifier checks the EVM signer, low S, v 27/28, exact entry payload and
arguments, gas price and limit, sender, chain, payer, secondary signers, profile,
displays, and exclusive signed deadline against the on-chain clock. The signed
deadline may be earlier or later than the raw transaction expiration; both are
enforced independently. The signed AA digest binds the actual transaction,
including its sequence and raw expiry, which are not shown as separate fields.
Payer must equal sender and secondary signers must be empty. The context API does
not expose the authenticator variant, so equivalent self-funded FeePayer and
zero-secondary MultiAgent shapes are not ruled out by the verifier. The guest
currently rejects AA entirely; any admission change needs qualification. A real
supply entry must not assume that this authenticator ran: ordinary and other
valid authentication paths can call a public entry function. It needs an
explicit, independently verified authorization boundary before changing state.

The separate `tools/aa-context-probe/move` package contains a deliberately
insecure test authenticator. It must only be published in a disposable local VM
and must never be used to control funds. A successful hash or unit test is not
proof of lending, wallet rendering, or guest qualification.

## Local checks

```sh
/Users/junhoyeo/ranvier-worktrees/merge-coord-ko0cr0/aptos-bin/aptos move test \
  --package-dir move-profiles/ethereum-typed-actions --skip-fetch-latest-git-deps
```

With CLI 7.11.1, four Move tests passed: the independent golden digest and
signature, all field and domain-chain digest mutations, high-S rejection and
formatting boundaries. The separate native harness exercises a real AA
transaction, including success, changed action and signature, high-S,
exclusive signed expiry, and sequence replay. It also rejects 18 independently
re-signed changed actions against the original transaction and a changed wrapper
with a recomputed AA digest and a valid signature over the original action. The test VM uses APT; it does not
qualify chain-184 TaoCoin or production settlement. Independently signed gas
symbol and decimals mismatches aborted. A zero-secondary MultiAgent transaction
succeeded and a nonempty-secondary one aborted. A self-payer FeePayer attempt
failed with `ACCOUNT_AUTHENTICATION_GAS_LIMIT_EXCEEDED`; self-payer FeePayer
is unsupported by this prototype. A distinct fee payer was rejected.
