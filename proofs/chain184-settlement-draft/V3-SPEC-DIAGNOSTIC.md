# V3 compiled-spec diagnostic (source only)

`src/bin/v3-spec-diagnostic.rs` embeds the synthetic wire vector from the
`execution_spec` unit test. It reads no host input and emits no public values.
The profile contains placeholders and arbitrary test values; it is not genesis
or deployment configuration. The embedded digest is SHA3-256 of the v1 spec
domain followed by the exact BCS bytes.

The entrypoint checks the embedded bytes and digest through the shared API, then
attempts finalization. Finalization currently always rejects. This is not a
transition guest, a proving artifact, or evidence that VM configuration is
bound. The guest dependency graph and VM cap overlay are not qualified. No
build, guest execution, or proof is claimed here.
