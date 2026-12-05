# Chain-184 zero-price setup probe

This local diagnostic is not an accepted head or proof. It tested whether
five setup transactions can run before TAO issuance under the existing
strict-zero base, without changing the gas policy. The parent bytes had
SHA-256 `af947ffebec0832cea1311293949f2d2c1436a8a09bda6585c145e121f416335`
and the strict-zero root was `6b850daede54a69fbaeb15739c1c332183fb6769b53e003fd10be876a963ee26`.

At frozen commit `e1b80d8`, the native `chain184_zero_setup_genesis` example
built with `cargo +1.91.1 run --locked --offline --example
chain184_zero_setup_genesis` (shared host target, two build jobs), using a
private copy of the #187 framework package, the retained local fixture sender
and sponsor, batch count 1, and `gas_unit_price = 0`. The VM returned:

```text
[Discard(GAS_UNIT_PRICE_BELOW_MIN_BOUND), Discard(GAS_UNIT_PRICE_BELOW_MIN_BOUND),
 Discard(GAS_UNIT_PRICE_BELOW_MIN_BOUND), Discard(GAS_UNIT_PRICE_BELOW_MIN_BOUND),
 Discard(GAS_UNIT_PRICE_BELOW_MIN_BOUND)]
```

No setup output or candidate genesis was written. This establishes rejection
of this zero-price candidate under this pinned base configuration; it does not
show that all other ways of configuring a genesis are impossible. A fallback
must explicitly enumerate and independently audit every excluded TAO-related
key/member when comparing a prepared zero-supply genesis to the priced setup
replay. No claim of complete-state equality is made for that fallback.
