<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# Legacy batch size controls

`python3 tools/replay-da-bench/generate.py fixtures/chain184-payment-envelope/payment.bcs /tmp/new-batch-controls`
creates three outer-BCS-roundtripped `RVLBAT01` frames, reports their actual
sizes and hashes, and writes a manifest. This is a legacy chain184 fixture, not
a v3 format. The tool copies the two existing fixture signed transactions; it
does not check their signatures. Larger vectors repeat the transactions and
sequence numbers and are therefore not valid executable batches. The current
fixture-pinned decoder also rejects the larger frames. These bytes measure hash
cost by size only; they do not measure guest execution or establish v3 costs.
