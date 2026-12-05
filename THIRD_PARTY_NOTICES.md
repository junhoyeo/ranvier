# Third party notices

Original Ranvier code is licensed under AGPL-3.0-or-later. See LICENSE.
Third-party components retain their own licenses. MIT and Apache-2.0 are
compatible with AGPL-3.0.

The execution backend links against upstream code from the Aptos project. Those
components keep their own license, and the notices below are reproduced for every
copy of this repository.

## aptos-core

- Source: https://github.com/aptos-labs/aptos-core
- Pinned revision: e33e3c1b9e8c4780b488df66fed58ee990de8b16
- License: Apache License, Version 2.0
- License file at the pinned revision: https://github.com/aptos-labs/aptos-core/blob/e33e3c1b9e8c4780b488df66fed58ee990de8b16/LICENSE

The pinned revision is the Apache-2.0 baseline that predates the upstream license
change. The following crates are used from that revision:

- aptos-vm
- aptos-block-executor
- aptos-types
- aptos-storage-interface
- aptos-crypto
- aptos-logger
- aptos-metrics-core
- move-core-types
- move-vm-runtime
- move-vm-types

The Apache License, Version 2.0 applies to this upstream code. Copyright Aptos
Foundation. Parts of the project are originally copyright Meta Platforms, Inc.

The local TEST profile in `move-profiles/taocoin-local-test` modifies the Move
framework from this same revision. Its patch contains upstream source under
Apache-2.0. The materializer copies the pinned `LICENSE` alongside the packages
and marks modified source files. The Rust package builder uses `aptos-framework`
at the same pin. Neither the Move VM nor Block-STM is forked.

## bcs

- Source: https://github.com/aptos-labs/bcs
- Pinned revision: d31fab9d81748e2594be5cd5cdf845786a30562d
- License: Apache License, Version 2.0

The Binary Canonical Serialization crate is used by the Move VM integration to
encode transaction payloads and module arguments.

## Python dependencies

- cryptography: Apache License, Version 2.0 and BSD 3-Clause
- pytest: MIT License (test environment only)
