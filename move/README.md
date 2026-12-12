# Verify the vault and payment script

Use Aptos CLI **7.11.1**, the CLI version declared by the `aptos-core` revision in
`Move.toml`. The first run fetches the pinned framework from GitHub. From the
repository root, run:

```sh
aptos --version
aptos move test --package-dir move
aptos move compile-script --package-dir move --output-file move/build/agent_pay.mv
aptos move compile --package-dir move --save-metadata
```

The default package contains both `payment_vault.mv` and `exit_recipient.mv` in
`move/build/Ranvier/bytecode_modules/`. The native smoke and benchmark fixtures
publish the modules listed in `package-metadata.bcs` together; do not pair this
metadata with just `payment_vault.mv`. `verify_vm.py` also exercises registration
on fresh simulated state. These local checks do not qualify the authenticated
v3 registration-to-exit path tracked by [#323](https://github.com/junhoyeo/ranvier/issues/323).
`compile-script` exports the transaction script (not a module) and prints its
hash. Run the package compile **after** it so the final package build includes
`package-metadata.bcs`. The CLI defaults to Move 2.2 and emits bytecode v8, supported by
the pinned VM. Build output is ignored by Git. These commands test the vault
and compile the script; they do not publish the module or submit a transaction.

`fund_vault<CoinType>(&funder, vault_addr, amount)` withdraws `amount` from
the signer and adds it to the named vault. Funding does not grant withdrawal
or policy rights. Move callers that already hold a
`Coin<CoinType>` can pass it to `fund_vault_coin(vault_addr, funds)` instead.

The payment script accepts the agent
signer, vault owner address, capability ID, nonce, recipient address, amount,
and statement digest, in that order.

Only the owner can renew a grant. Call `renew_capability` with the agent
address and the new policy. The vault assigns a fresh ID, resets the spent budget,
and accepts nonces in the new window. Transactions naming the old grant cannot
spend against the new one. A nonce keeps the ID of the last grant to consume
it; renewal reuses the existing nonce table. `CapabilityIssued`, `CapabilityRenewed`,
`CapabilityRevoked`, and `PaymentExecuted` are module events. Their emission
does not write a publisher-owned event counter.

This package is tested on fresh state. It does not migrate older vaults
whose nonce tables store boolean values rather than grant IDs.

## Execute the compiled script in a local VM

After running `compile-script` above, run from the repository root:

```sh
python3 move/verify_vm.py --aptos /path/to/aptos-7.11.1
```

This local-only fixture creates new signing keys, provisions the fixed publisher
address in an isolated CLI genesis, and publishes a copy of the package. It forks
the same initial state into two directories to compare payments from independent
vaults. It also compares an old grant payment at the same agent sequence before
and after owner renewal; the CLI signs each envelope separately. It also checks the custody, grant, nonce, receipt count and recipient
balance after rejected scripts. A kept abort still advances the sender sequence
and charges gas. The runner prints its evidence directory. It retains the raw
write sets, events and a `report.json`, not the temporary private keys.

On the pinned VM, independent successful payments each write eight keys, with
two Aptos supply keys in common. No vault, grant, nonce or publisher event
counter is shared. Use `--require-disjoint` to make a nonempty intersection
fail the run. This measures local VM state changes, not network finality or
parallel throughput.
