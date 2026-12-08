<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# Pinned Aptos dependency traversal: source audit

This is a source audit, not an execution, proof, calibration, or claim of
production enforcement. In particular, it does not establish equal event
traces across native and guest execution, cold and warm caches, or staged and
unstaged module storage. The experimental flat meter that counts physical
storage callbacks is not qualified as a canonical proving-work meter.

## Inputs and source scope

* The Aptos dependency is pinned to
  [`e33e3c1b9e8c4780b488df66fed58ee990de8b16`](https://github.com/aptos-labs/aptos-core/tree/e33e3c1b9e8c4780b488df66fed58ee990de8b16).
* The lab fixture and Ranvier's patched Move runtime inspected here are from
  Ranvier commit [`c516de667ced0d6431edc018821f08b11b6accdd`](https://github.com/junhoyeo/ranvier/tree/c516de667ced0d6431edc018821f08b11b6accdd),
  not necessarily the tree containing this note. The reviewed generated
  `.chain184-guest/aptos-vm` is reconstructed from that pinned Aptos tree and
  the lab overlay layers by that commit's
  [`prepare_overlays.py`](https://github.com/junhoyeo/ranvier/blob/c516de667ced0d6431edc018821f08b11b6accdd/proofs/chain184-settlement-draft/prepare_overlays.py).
  Generated paths below refer to that reconstruction; they are not tracked
  source files in this branch. Relevant Aptos VM paths also exist in the pinned
  upstream tree. The findings below distinguish them from Ranvier's patched
  `patches/move-vm-runtime` paths.
* The lab guest selects the fixture files in
  [`proofs/lab-open-user-publish/src/main.rs`](https://github.com/junhoyeo/ranvier/blob/c516de667ced0d6431edc018821f08b11b6accdd/proofs/lab-open-user-publish/src/main.rs).
  Its `features-no-delayed.bcs` is 14 bytes, hex
  `0dbeffffffefdffedfefffffffff`; the first byte encodes 13 feature bytes.
  Its SHA-256 is
  `9f320b621f2d193e27508b56fce86ad7b325a218889e43765b3adcc7c0777933`.
  `gas-v2.bcs` starts with little-endian `2b00000000000000`, so the gas feature
  version is **43**; its SHA-256 is
  `d2e247ca8d365f7f46ebe859fa7750b1e69978789dbf904c9a24b635d5153c31`.
  These are fixture values, not an independently authenticated production
  execution specification.
* Reading the feature bitmap against pinned
  [`aptos_features.rs`](https://github.com/aptos-labs/aptos-core/blob/e33e3c1b9e8c4780b488df66fed58ee990de8b16/types/src/on_chain_config/aptos_features.rs)
  shows `ENABLE_LAZY_LOADING` (95), `ACCOUNT_ABSTRACTION` (85),
  `DERIVABLE_ACCOUNT_ABSTRACTION` (88), `STRUCT_CONSTRUCTORS` (15), and
  `RESOURCE_GROUPS` (9) enabled. The gas version exceeds the pinned
  [`RELEASE_V1_10=15`, `RELEASE_V1_27=31`, and `RELEASE_V1_30=34`](https://github.com/aptos-labs/aptos-core/blob/e33e3c1b9e8c4780b488df66fed58ee990de8b16/aptos-move/aptos-gas-schedule/src/ver.rs).

## Transaction traversal and lazy loading

In the reconstructed `aptos_vm.rs`, `execute_user_transaction_impl` creates a
`TraversalStorage` and a `TraversalContext` for a user transaction and passes
the context through validation, payload execution, publication, and cleanup.
The entry-function path goes through `validate_and_execute_entry_function` and
`load_instantiated_function`. Loader dispatch uses the VM's lazy-loading
configuration. With this fixture, the relevant implementation is
[`patches/move-vm-runtime/src/storage/loader/lazy.rs`](https://github.com/junhoyeo/ranvier/blob/c516de667ced0d6431edc018821f08b11b6accdd/patches/move-vm-runtime/src/storage/loader/lazy.rs).

`LazyLoader::charge_module` first calls
`TraversalContext::visit_if_not_special_module_id`; for the first visit of a
non-special address/name, it calls `unmetered_get_existing_module_size`, then
`charge_dependency(Existing, address, name, size)`. The subsequent module load
uses `unmetered_get_existing_lazily_verified_module`. This order matters: the
size lookup, including whatever storage and deserialization it entails, has
already happened when the gas callback runs. A missing module can fail in the
size lookup without an `Existing` callback. Repeated visits in the same traversal do not call this LazyLoader
`Existing` dependency charge again. Publication's `New` callbacks are a
separate case described below.

The visited set is keyed by address and module name, not by authenticated hash
or committed generation. In
[`module_traversal.rs`](https://github.com/junhoyeo/ranvier/blob/c516de667ced0d6431edc018821f08b11b6accdd/patches/move-vm-runtime/src/module_traversal.rs),
`visit_if_not_special_module_id` and `visit_if_not_special_address` exclude
special addresses entirely. The pinned
[`AccountAddress::is_special`](https://github.com/aptos-labs/aptos-core/blob/e33e3c1b9e8c4780b488df66fed58ee990de8b16/third_party/move/move-core/types/src/account_address.rs)
identifies addresses `0x0` through `0xf`. For example, loading a `0x1` framework
entry does not itself produce an `Existing` dependency callback through this
method.

Lazy loading does **not** traverse every transitive dependency and friend on
entry. Modules are charged when relevant loader operations first visit them.
The same loader also covers loader-mediated function and struct definitions,
type arguments, metadata, and native-result module loads. However, callers
can access module storage without this loader. `NativeContext::module_storage`
exposes unmetered storage in
[`native_functions.rs`](https://github.com/junhoyeo/ranvier/blob/c516de667ced0d6431edc018821f08b11b6accdd/patches/move-vm-runtime/src/native_functions.rs).
The generated VM's `inject_abort_info_if_available` also calls
`unmetered_get_deserialized_module(...).ok().flatten()` before extracting
abort metadata. Under lazy loading it logs when the module was neither special
nor visited. This is not the state-value metadata accessor; errors may be
swallowed, so a separate attempt-failure latch is necessary. A wrapper around
`charge_dependency` therefore cannot be assumed to observe all module access.

## Cache behavior is not yet qualified

The lazy loader deliberately attempts to preserve dependency-gas charging in
specific cache paths. On a cached script, it charges the script's immediate
dependencies before returning the script. On a cached layout, it replays the
saved list of modules in the traversal order. See `LazyLoader`'s
`metered_verify_and_cache_script` and `load_layout_from_cache` in the linked
`lazy.rs`. These are source-level indications of intended gas behavior, not a
measurement or proof of whole-transaction cache-independent proving-work
counts.

By contrast, in the patched
[`module_storage.rs`](https://github.com/junhoyeo/ranvier/blob/c516de667ced0d6431edc018821f08b11b6accdd/patches/move-vm-runtime/src/storage/module_storage.rs),
`unmetered_get_eagerly_verified_module` returns immediately for an already
verified module; an unverified module instead calls
`visit_dependencies_and_verify`, which looks up dependencies. Counting those
physical storage calls can therefore depend on cache state. Staging can also
perform a staged lookup and then fall through to underlying module storage,
so counting at both layers can count one logical operation more than once.
Neither observation establishes a measured difference for any particular lab
fixture. It does rule out assuming physical callback count is canonical.

## Unmetered gas paths share traversal state

The reconstructed Aptos VM's `transaction_validation.rs::run_script_prologue`
constructs `UnmeteredGasMeter` and passes the same transaction traversal context
to the prologue. The success and failure cleanup paths, including fee-statement
emission where enabled, also use `UnmeteredGasMeter` with a traversal context.
The pinned [`UnmeteredGasMeter`](https://github.com/aptos-labs/aptos-core/blob/e33e3c1b9e8c4780b488df66fed58ee990de8b16/third_party/move/move-vm/types/src/gas.rs)
implements `charge_dependency` as `Ok(())`.

Thus a non-special module visited through an unmetered path may already be in
the shared visited set when the production meter is used later. Wrapping only
the production gas meter cannot be assumed to observe that visit. The generated
`aptos_vm.rs::execute_user_transaction_with_custom_gas_meter` offers a meter
injection seam, but it does not by itself replace these explicitly constructed
unmetered meters or bind later observation work to the same attempt. An error
from a dependency gas callback also follows ordinary VM error handling unless
an independent candidate-level failure mechanism is designed.

## Publication and staged storage

In the reconstructed `aptos_vm.rs::resolve_pending_code_publish_and_finish_user_session`:

1. `deserialize_module_bundle` parses the submitted bundle before its
   dependency-gas charges. A publish-work budget must account for and bound
   that earlier work separately.
2. At gas version 43, existing versions of bundle modules are visited only if
   non-special and not already visited. Their sizes are fetched first. An
   absent old module yields no `Existing` charge.
3. Each new bundle blob produces a `DependencyKind::New` call with its byte
   length. The standard Aptos meter filters special addresses when actually
   charging, so a wrapper observing calls and a wrapper observing charged gas
   need not see the same event set.
4. With lazy loading, `charge_package_dependencies` visits only immediate
   non-bundle dependencies; it does not walk their transitive closure. Friends
   must be in the bundle. Additional resource-group references have their own
   non-special, not-yet-visited charge path in
   `verifier/resource_groups.rs`.

[`StagingModuleStorage::create_with_compat_config`](https://github.com/junhoyeo/ranvier/blob/c516de667ced0d6431edc018821f08b11b6accdd/patches/move-vm-runtime/src/storage/publishing.rs)
constructs a separate runtime environment, deserializes staged modules, does
compatibility checks with unmetered old-module reads, and performs local
verification and immediate-dependency linking using unmetered storage calls.
Its comments rely on caller-side charging for relevant dependencies. The
reconstructed `move_vm_ext/session/user_transaction_sessions/user.rs` then
uses the staged storage and shared traversal context for `init_module`;
non-special bundle module IDs have already been visited for lazy loading,
while special IDs are never added to the visited set. Those rules do not
provide a committed hash and generation for a batch-wide first-use key, nor do
they by themselves define an exactly-once staged/base access count.

## Eager loader contrast

The eager loader is **not** selected by this fixture. Its
[`load_instantiated_function`](https://github.com/junhoyeo/ranvier/blob/c516de667ced0d6431edc018821f08b11b6accdd/patches/move-vm-runtime/src/storage/loader/eager.rs)
can call `check_dependencies_and_charge_gas` based on `LegacyLoaderConfig`;
the entry and script config is derived from gas feature-version thresholds.
The corresponding
[`dependencies_gas_charging.rs`](https://github.com/junhoyeo/ranvier/blob/c516de667ced0d6431edc018821f08b11b6accdd/patches/move-vm-runtime/src/storage/dependencies_gas_charging.rs)
walks non-special dependencies and friends in depth-first order, marking each
address/name before fetching its size, charging, and fetching its deserialized
module. Special roots are skipped rather than traversed through. Eager metadata
access is explicitly unmetered for backward compatibility. The eager script
path can deserialize the script before walking dependencies. Switching loader
features therefore changes the schedule and cannot be treated as a harmless
cache toggle.

## Postchecks and unresolved work

The lab's
[`lab_amm_observation.rs`](https://github.com/junhoyeo/ranvier/blob/c516de667ced0d6431edc018821f08b11b6accdd/crates/ranvier-aptos-executor/src/lab_amm_observation.rs)
calls `AptosVM::execute_view_function` for observations. The generated Aptos
VM constructs a new environment, gas meter, and traversal context for that
view call. A batch-owned proving-work context must be carried explicitly into
authorized observations and through witness closure; the transaction context
alone does not cover them.

The later owner decision supersedes the proposed observer approach: use the
pinned Aptos gas schedule plus explicit bounded-cost terms, not a new VM event
hook. Before claiming that bound, the design still must account for special and
absent modules, committed versus staged versions, authenticated identity and
size, failure disposition, and all pre-execution and postcheck work. The
unmetered size-before-charge path above needs an independently justified cap or
schedule/implementation fix. Qualification
needs actual native and RV64 traces across cold and warm caches, staged and
unstaged paths, failures, and publication; source comments or a single fixture
comparison are not enough. This audit did not run those tests.
