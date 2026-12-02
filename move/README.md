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
owner and adds it to that owner's vault. Move callers that already hold a
`Coin<CoinType>` can pass it to `fund_vault_with_coin(&owner, funds)` instead.

The payment script accepts the agent
signer, vault owner address, capability ID, nonce, recipient address, amount,
and statement digest, in that order.

Only the owner can replace a grant. Call `replace_capability` with the current
ID and the new policy. The vault assigns a fresh ID, resets the spent budget,
and accepts nonces in the new window. Transactions naming the old grant cannot
spend against the new one. A nonce keeps the ID of the last grant to consume
it; replacement reuses the existing nonce table. `CapabilityIssued`,
`CapabilityRevoked`, and `PaymentExecuted` are module events. Their emission
does not write a publisher-owned event counter.

## Execute the compiled script in a local VM

After running `compile-script` above, run from the repository root:

```sh
python3 move/verify_vm.py --aptos /path/to/aptos-7.11.1
```

This local-only fixture creates new signing keys, provisions the fixed publisher
address in an isolated CLI genesis, and publishes a copy of the package. It forks
the same initial state into two directories to compare payments from independent
vaults. It also checks the custody, grant, nonce, receipt count and recipient
balance after rejected scripts. A kept abort still advances the sender sequence
and charges gas. The runner prints its evidence directory. It retains the raw
write sets, events and a `report.json`, not the temporary private keys.

On the pinned VM, independent successful payments each write eight keys, with
two Aptos supply keys in common. No vault, grant, nonce or publisher event
counter is shared. Use `--require-disjoint` to make a nonempty intersection
fail the run. This measures local VM state changes, not network finality or
parallel throughput.
