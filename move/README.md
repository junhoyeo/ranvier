# Verify the vault and payment script

Use Aptos CLI **7.11.1**, the CLI version declared by the `aptos-core` revision in
`Move.toml`. The first run fetches the pinned framework from GitHub. From the
repository root, run:

```sh
aptos --version
aptos move test --package-dir move
aptos move compile --package-dir move
aptos move compile-script --package-dir move --output-file move/build/agent_pay.mv
```

The production module is `move/build/Ranvier/bytecode_modules/payment_vault.mv`.
The last command exports the transaction script (not a module) and prints its
script hash. The CLI defaults to Move 2.2 and emits bytecode v8, supported by
the pinned VM. Build output is ignored by Git. These commands test the vault
and compile the script; they do not publish the module or submit a transaction.

`fund_vault<CoinType>(&owner, amount)` withdraws `amount` from the signing
owner and adds it to that owner's vault. The payment script accepts the agent
signer, vault owner address, capability ID, nonce, recipient address, amount,
and statement digest, in that order.
