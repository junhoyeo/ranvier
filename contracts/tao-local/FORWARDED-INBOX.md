# Private forwarded inbox experiment

This is a separate, disposable test-only fixture. It is not a deployable bridge. The receiving vault has no release method: every transfer to it is irretrievable. Never deploy or fund with real assets.

The intake reads the receiver's native free balance before an internal value transfer and after it, and books a prefix only when the difference exactly equals the requested rao. Unsolicited transfers remain outside the book and do not break the next deposit. The initial instance binds the private chain ID, EVM genesis, intake, receiver vault, TAO and nonzero policy. This is an experimental instance domain, not an agreed funded deployment identifier. The refund account is derived from the public development driver's native mapping. There is no proof acceptance, funded fee accounting, withdrawal or admin recovery.

The [private spec-498 run](../../docs/evidence/tao-forwarded-inbox-498.json) used the earlier harness's pinned Wasm, isolated no-network node and public development identity. It rejected zero and fractional inputs. Two unsolicited 25000-rao payments did not alter prefixes. Vault free balance moved 25000 to 125000 for a 100000-rao deposit, then 150000 to 250001 for a 100001-rao deposit; the book advanced from zero to 100000 and 200001. Python independently recomputed the two prefix digests. This does not establish finality, arbitrary native-account payout, or rollback of a payout.

Reproduce: `forge build --offline --root contracts/tao-local` and `uv run --script contracts/tao-local/qualification/forwarded.py /path/to/pinned/subtensor.wasm /tmp/new-forwarded-report.json`. The runner inherits the pinned runtime, image, isolation and disk checks from `run.py`.
