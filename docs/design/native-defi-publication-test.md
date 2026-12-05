# Native DeFi publication acceptance

The native HTTP and durable ledger payment acceptance fixtures start after the
payment module has been published. They do not show whether an ordinary account
can publish a DeFi package and call it through these interfaces.

The generic native batch decoder checks the parent, chain, execution profile,
and canonical signed transaction encoding; it does not itself restrict payloads
to the fixture payment entry. The VM and profile checks remain authoritative.
The fixture-only payment projection uses a separate allowlist and is not the
generic ledger admission path.

Acceptance must exercise actual signed package publication and a subsequent
application call, validate transaction statuses and resulting state, and compare
the durable ledger and HTTP receipts to independent native execution. Local test
execution does not establish public deployment, settlement, or proof support.
