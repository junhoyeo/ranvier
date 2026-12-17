# Native lending: supply-only Aave fixture

This is a **test-only, separately deployed profile**. It is not part of the
shared `SWAP_FREE` market, is not an audited lending product, and must not be
activated with user funds.

`native_lending::vault` calls the vendored Aave Move pool directly:

1. a market administrator disables Aave borrowing on the configured reserve;
   the vault refuses to create or operate if that reserve later has borrowing
   re-enabled;
2. the vault owner creates a deterministic resource-account vault for that
   one reserve, fixes its delegated agent, a cumulative supply cap and expiry;
3. the owner funds that vault with principal plus a distinct APT fee buffer;
4. the agent can only `supply_from_vault`, which mints aTokens to the vault
   while enforcing expiry, revocation and cumulative cap;
5. the agent can only `withdraw_to_vault`, which burns those receipts and
   returns underlying to that exact vault; and
6. only the fixed owner can revoke delegation, emergency-unwind aToken
   receipts (even after expiry/revocation), and redeem recovered underlying.

There is no entry point for borrowing, repayment, collateral management,
flash loans, rewards, arbitrary calls, unsupported assets, or third-party
recipients. Aave’s global pool still contains those upstream entry points, so
this profile is safe only as a private test configuration where the vault's
signer capability remains inside this module. It must not be interpreted as a
global “borrowing disabled” switch for the upstream pool. The isolated test
configuration explicitly calls Aave's `set_reserve_borrowing(..., false)` and
proves a direct Aave borrow rejects with its `EBORROWING_NOT_ENABLED` error.
The market admin role itself is outside this vault and must remain separately
governed; enabling borrowing after deployment stops all vault actions rather
than silently changing their risk.

## Fee and oracle limits

Aave charges its configured fee in `AptosCoin` from the *caller*. The wrapper
therefore funds a separate APT buffer into the vault and checks the current
fee before each supply/withdraw. It asserts the exact post-call APT delta and
records cumulative spent fee in the vault policy view. A failed fee check
aborts before the Aave call. The wrapper cannot convert the fee to TAO or
sponsor it externally.

Supply and withdrawal do not need a price read in the normal Aave path. The
vendored fixture's local oracle is administrator-controlled, accepts test
timestamps and can use custom prices that bypass age checks. It is not a
production oracle. Debt paths are deliberately absent here; health-factor,
interest, liquidation, and price-validity claims require a separately approved
non-custodial debt profile and a real oracle.

## Reproducible isolated integration test

The test helper lives inside Aave's upstream test package and is intentionally
not imported by the production profile. This command copies the vendor tree to
a temporary directory, overlays this profile and a first-party test there, and
does not modify `move-vendor/aave`:

```sh
python3 tools/native-lending/test_fixture.py --aptos /path/to/aptos-7.11.1
```

It verifies actual Aave reserve setup with borrowing disabled, a non-zero APT
fee and exact APT fee deltas, principal transfer, aToken mint to the
resource-account vault, withdrawal to that vault, post-revocation owner
emergency recovery, and owner redemption. It also checks that an owner is not
implicitly an agent, a cumulative cap rejects additional supply, revocation
stops the agent, and direct Aave debt creation is rejected by the market.
