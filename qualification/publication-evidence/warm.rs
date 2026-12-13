// SPDX-License-Identifier: AGPL-3.0-or-later
//! Read-only N+1 cold-vs-scoped comparison for the publication diagnostic
//! (issue #310). Diagnostic only: nothing here is reachable from the default
//! executor, warm path, guest or settlement.
//!
//! After a publishing attempt N is committed, the runner holds a one-use
//! `NextViewGrant` naming exactly the modules (id and SHA3-256 of the committed
//! bytes) that attempt wrote. `scoped_call` replays the immediately following
//! ordinary call on the same unchanged state in a fresh cold environment whose
//! own verified-parent scope contains only those modules. It compares the
//! complete `TransactionOutput` BCS with the cold output and discards the
//! scoped output. It never commits and grants nothing to any other step.
use super::NextViewGrant;
use anyhow::{ensure, Context, Result};
use aptos_block_executor::code_cache_global_manager::AptosModuleCacheManager;
use aptos_crypto::HashValue;
use aptos_types::{
    block_executor::{
        config::BlockExecutorConfig, transaction_slice_metadata::TransactionSliceMetadata,
    },
    chain_id::ChainId,
    on_chain_config::{Features, GasScheduleV2, OnChainConfig},
    state_store::{state_key::StateKey, StateView},
    transaction::{SignedTransaction, TransactionOutput, TransactionPayload},
};
use aptos_vm::aptos_vm::AptosVM;
use move_bytecode_verifier::verifier::VerifierConfig;
use move_core_types::language_storage::ModuleId;
use move_vm_runtime::{AssumedVerifiedParentModules, VerifierIdentity, WithRuntimeEnvironment};
use std::collections::BTreeSet;

#[derive(Debug)]
pub(super) struct ScopedReport {
    /// Distinct grant modules whose local verification this scoped environment
    /// skipped through its own scope (observed inside the VM, per environment).
    pub targeted_hits: u32,
}

fn sha3(bytes: &[u8]) -> [u8; 32] {
    *HashValue::sha3_256_of(bytes).as_ref()
}

/// Replay the immediate next ordinary call under the grant. The grant is
/// consumed whether or not the replay succeeds. `root` and `version` are the
/// measured values of `state`.
pub(super) fn scoped_call(
    grant: NextViewGrant,
    state: &(impl StateView + Sync),
    root: [u8; 32],
    version: u64,
    txn: &SignedTransaction,
    index: u32,
    cold: &TransactionOutput,
    expected_verifier: &VerifierConfig,
) -> Result<ScopedReport> {
    ensure!(
        grant.root == root,
        "grant root differs from the current state root"
    );
    ensure!(
        grant.version == version,
        "grant version differs from the current version"
    );
    ensure!(
        grant.verifier_digest == sha3(&bcs::to_bytes(expected_verifier)?),
        "grant verifier identity differs from the trusted pin"
    );
    ensure!(
        grant.index.checked_add(1) == Some(index),
        "grant is not for the immediately following transaction"
    );
    ensure!(
        state.next_version() == version.checked_add(1).context("version exhausted")?,
        "state view is not the grant's next view"
    );
    ensure!(!grant.modules.is_empty(), "empty grant");
    let mut scope = BTreeSet::new();
    for (id, hash) in &grant.modules {
        ensure!(scope.insert(id.clone()), "duplicate module in grant: {id}");
        let row = state
            .get_state_value(&StateKey::module_id(id))?
            .with_context(|| format!("grant module {id} is not in the state"))?;
        ensure!(
            sha3(row.bytes()) == *hash,
            "state row for {id} differs from the grant hash"
        );
    }
    ensure!(grant.covers(txn.payload()), "call is outside the grant");
    let TransactionPayload::EntryFunction(entry) = txn.payload() else {
        unreachable!("covers")
    };
    let target = entry.module().clone();
    ensure!(
        !writes_modules_or_config(cold)?,
        "cold output writes a module or on-chain config"
    );

    let manager = AptosModuleCacheManager::new_with_v3_escrow_verifier(expected_verifier.clone());
    let mut config = BlockExecutorConfig::new_no_block_limit(1);
    config.local.module_cache_config.prefetch_framework_code = false;
    let guard = manager
        .try_lock(
            state,
            &config.local.module_cache_config,
            TransactionSliceMetadata::unknown(),
        )
        .map_err(|status| anyhow::anyhow!("cold environment: {status:?}"))?;
    let env = guard.environment();
    let vm_config = env.vm_config();
    let verifier_bytes = bcs::to_bytes(expected_verifier)?;
    ensure!(
        bcs::to_bytes(&vm_config.verifier_config)? == verifier_bytes
            && *env.verifier_config_bytes() == verifier_bytes,
        "effective verifier configuration differs from the trusted pin"
    );
    let features = Features::fetch_config(state).context("missing Features")?;
    ensure!(
        vm_config.deserializer_config
            == aptos_vm_environment::prod_configs::aptos_prod_deserializer_config(&features),
        "effective deserializer configuration differs from the state's Features"
    );
    ensure!(
        grant.deserializer_digest == sha3(&bcs::to_bytes(&vm_config.deserializer_config)?),
        "grant deserializer identity differs from the effective configuration"
    );
    let runtime = env.runtime_environment();
    for id in &scope {
        ensure!(
            runtime
                .get_module_bytes_override(id.address(), id.name())
                .is_none(),
            "grant module {id} is a built-in override"
        );
    }
    let identity = VerifierIdentity::new(
        vm_config.verifier_config.clone(),
        vm_config.deserializer_config.clone(),
    );
    ensure!(
        runtime.install_assumed_verified_parent(
            AssumedVerifiedParentModules::new(identity, grant.modules.clone())
                .require_matching_config()
        ),
        "scoped parent could not be installed on this environment"
    );

    let (scoped, publication) = AptosVM::ranvier_observe_user_transaction(env, state, txn, index)
        .map_err(|e| anyhow::anyhow!("scoped VM: {e:#}"))?;
    ensure!(publication.is_none(), "scoped replay staged a publication");
    ensure!(
        !writes_modules_or_config(&scoped)?,
        "scoped replay wrote a module or on-chain config"
    );
    let hits: BTreeSet<ModuleId> = runtime.take_scoped_parent_hits().into_iter().collect();
    ensure!(hits.is_subset(&scope), "scoped hit outside the grant");
    ensure!(
        hits.contains(&target),
        "target module was not served by the scoped parent"
    );
    ensure!(
        bcs::to_bytes(&scoped)? == bcs::to_bytes(cold)?,
        "scoped output differs from the cold output"
    );
    drop(guard);
    Ok(ScopedReport {
        targeted_hits: hits.len() as u32,
    })
}

fn writes_modules_or_config(output: &TransactionOutput) -> Result<bool> {
    let config_keys = [
        StateKey::on_chain_config::<Features>()?,
        StateKey::on_chain_config::<GasScheduleV2>()?,
        StateKey::on_chain_config::<ChainId>()?,
    ];
    Ok(output.write_set().write_op_iter().any(|(key, _)| {
        use aptos_types::state_store::state_key::inner::StateKeyInner;
        matches!(key.inner(), StateKeyInner::AccessPath(ap) if ap.is_code())
            || config_keys.contains(key)
    }))
}

#[cfg(test)]
mod tests {
    //! Real-fixture flow: publish, call, upgrade, call on the pinned genesis
    //! parent with public synthetic keys. Ignored by default because it needs the
    //! fixture directory (`input.bcs`, built by publication_evidence_fixture);
    //! run with `--ignored` and `RANVIER_PUBLICATION_FIXTURE=<dir>`.
    use super::*;
    use crate::{snapshot::StateSnapshot, wire::v3_general::TrustedProfile};
    use aptos_types::{
        state_store::{
            state_slot::StateSlot, state_storage_usage::StateStorageUsage, state_value::StateValue,
            StateViewResult, TStateView,
        },
        transaction::{ExecutionStatus, TransactionStatus},
        write_set::TransactionWrite,
    };
    use serde::Deserialize;
    use std::collections::BTreeMap;

    const PROFILE_BYTES: &[u8] = include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../proofs/general-move-v3/profile/profile.bcs"
    ));
    const PROFILE_SHA3: &[u8; 32] = include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../proofs/general-move-v3/profile/profile-sha3.bin"
    ));

    #[derive(Deserialize)]
    struct Parent {
        _tag: [u8; 8],
        version: u64,
        values: StateSnapshot,
    }

    struct View {
        base: StateSnapshot,
        writes: BTreeMap<StateKey, Option<StateValue>>,
        version: u64,
    }

    impl TStateView for View {
        type Key = StateKey;
        fn next_version(&self) -> u64 {
            self.version + 1
        }
        fn get_usage(&self) -> aptos_types::state_store::StateViewResult<StateStorageUsage> {
            Ok(StateStorageUsage::Untracked)
        }
        fn get_state_slot(&self, key: &StateKey) -> StateViewResult<StateSlot> {
            let value = match self.writes.get(key) {
                Some(value) => value.clone(),
                None => self.base.get(key).cloned(),
            };
            Ok(StateSlot::from_db_get(value.map(|v| (0, v))))
        }
    }

    impl View {
        fn apply(&mut self, output: &TransactionOutput) {
            for (key, op) in output.write_set().write_op_iter() {
                self.writes.insert(key.clone(), op.as_state_value());
            }
            self.version += 1;
        }
    }

    struct Staged {
        verifier: Vec<u8>,
        deserializer: Vec<u8>,
        modules: Vec<(ModuleId, Vec<u8>)>,
    }

    fn verifier_pin() -> VerifierConfig {
        let profile = TrustedProfile::from_bytes_owned(PROFILE_BYTES, PROFILE_SHA3).unwrap();
        profile.data().spec.v3_verifier_config().unwrap()
    }

    /// Ordinary cold execution on a fresh environment, as the runner does.
    fn cold(
        view: &View,
        txn: &SignedTransaction,
        index: u32,
    ) -> (TransactionOutput, Option<Staged>) {
        let manager = AptosModuleCacheManager::new_with_v3_escrow_verifier(verifier_pin());
        let mut config = BlockExecutorConfig::new_no_block_limit(1);
        config.local.module_cache_config.prefetch_framework_code = false;
        let guard = manager
            .try_lock(
                view,
                &config.local.module_cache_config,
                TransactionSliceMetadata::unknown(),
            )
            .unwrap();
        let (output, staged) =
            AptosVM::ranvier_observe_user_transaction(guard.environment(), view, txn, index)
                .unwrap();
        let staged = staged.map(|s| {
            let (verifier, deserializer, modules) = s.into_parts();
            Staged {
                verifier,
                deserializer,
                modules: modules.into_iter().collect(),
            }
        });
        (output, staged)
    }

    fn root(view: &View) -> [u8; 32] {
        let mut snapshot = view.base.clone();
        for (key, value) in &view.writes {
            match value {
                Some(v) => {
                    snapshot.insert(key.clone(), v.clone());
                }
                None => {
                    snapshot.remove(key);
                }
            }
        }
        *crate::snapshot::state_commitment(&snapshot)
            .unwrap()
            .as_ref()
    }

    /// The grant the runner would hold after committing publication `index`.
    fn grant_of(staged: &Staged, view: &View, index: u32) -> NextViewGrant {
        NextViewGrant {
            root: root(view),
            version: view.version,
            index,
            verifier_digest: sha3(&staged.verifier),
            deserializer_digest: sha3(&staged.deserializer),
            modules: staged
                .modules
                .iter()
                .map(|(id, b)| (id.clone(), sha3(b)))
                .collect(),
        }
    }

    fn again(g: &NextViewGrant) -> NextViewGrant {
        NextViewGrant {
            root: g.root,
            version: g.version,
            index: g.index,
            verifier_digest: g.verifier_digest,
            deserializer_digest: g.deserializer_digest,
            modules: g.modules.clone(),
        }
    }

    fn run(
        g: NextViewGrant,
        view: &View,
        txn: &SignedTransaction,
        index: u32,
        cold: &TransactionOutput,
    ) -> Result<ScopedReport> {
        scoped_call(
            g,
            view,
            root(view),
            view.version,
            txn,
            index,
            cold,
            &verifier_pin(),
        )
    }

    fn rejects(
        g: NextViewGrant,
        view: &View,
        txn: &SignedTransaction,
        index: u32,
        cold: &TransactionOutput,
        why: &str,
    ) {
        let err = run(g, view, txn, index, cold).unwrap_err();
        assert!(
            format!("{err:#}").contains(why),
            "expected {why:?}, got {err:#}"
        );
    }

    fn kept_status(output: &TransactionOutput) -> &ExecutionStatus {
        match output.status() {
            TransactionStatus::Keep(status) => status,
            other => panic!("not kept: {other:?}"),
        }
    }

    #[test]
    #[ignore = "needs the publication fixture directory"]
    fn real_fixture_scoped_replay() {
        let dir = std::env::var("RANVIER_PUBLICATION_FIXTURE").expect("fixture directory");
        let input = std::fs::read(std::path::Path::new(&dir).join("input.bcs")).unwrap();
        let (parent_bytes, raw): (Vec<u8>, Vec<Vec<u8>>) = bcs::from_bytes(&input).unwrap();
        let parent: Parent = bcs::from_bytes(&parent_bytes).unwrap();
        let txns: Vec<SignedTransaction> =
            raw.iter().map(|t| bcs::from_bytes(t).unwrap()).collect();
        assert_eq!(
            txns.len(),
            6,
            "six signed publication fixture steps required"
        );
        let mut view = View {
            base: parent.values,
            writes: BTreeMap::new(),
            version: parent.version,
        };
        let pin = verifier_pin();

        // 0: an aborted publication stages nothing and so yields no grant.
        let (out, staged) = cold(&view, &txns[0], 0);
        assert!(staged.is_none() && !writes_modules_or_config(&out).unwrap());
        assert!(!matches!(kept_status(&out), ExecutionStatus::Success));
        view.apply(&out);

        // 1: successful publication, grant for exactly its module.
        let (out, staged) = cold(&view, &txns[1], 1);
        let staged = staged.expect("publication staged");
        assert_eq!(staged.modules.len(), 1);
        view.apply(&out);
        let first = grant_of(&staged, &view, 1);

        // 2: first real ordinary call.
        let (call, none) = cold(&view, &txns[2], 2);
        assert!(none.is_none());
        assert!(first.covers(txns[2].payload()) && !first.covers(txns[3].payload()));
        let report =
            run(again(&first), &view, &txns[2], 2, &call).expect("scoped replay of the first call");
        assert_eq!(report.targeted_hits, 1);

        let mut bad = again(&first);
        bad.root = [8; 32];
        rejects(bad, &view, &txns[2], 2, &call, "root");
        let mut bad = again(&first);
        bad.version += 1;
        rejects(bad, &view, &txns[2], 2, &call, "version");
        for wrong in [1, 3] {
            rejects(
                again(&first),
                &view,
                &txns[2],
                wrong,
                &call,
                "immediately following",
            );
        }
        let mut bad = again(&first);
        bad.verifier_digest[0] ^= 1;
        rejects(bad, &view, &txns[2], 2, &call, "verifier identity");
        let mut bad = again(&first);
        bad.deserializer_digest[0] ^= 1;
        rejects(bad, &view, &txns[2], 2, &call, "deserializer identity");
        let mut bad = again(&first);
        bad.modules[0].1[0] ^= 1;
        rejects(bad, &view, &txns[2], 2, &call, "grant hash");
        let mut bad = again(&first);
        bad.modules.clear();
        rejects(bad, &view, &txns[2], 2, &call, "empty grant");
        // A grant for another module of the state does not cover this call.
        let (other_id, other_row) = view
            .base
            .iter()
            .find_map(|(k, v)| match k.inner() {
                aptos_types::state_store::state_key::inner::StateKeyInner::AccessPath(ap)
                    if ap.is_code() =>
                {
                    let id = bcs::from_bytes::<aptos_types::access_path::Path>(&ap.path).ok()?;
                    match id {
                        aptos_types::access_path::Path::Code(id) => Some((id, v.bytes().to_vec())),
                        _ => None,
                    }
                }
                _ => None,
            })
            .expect("framework module");
        let mut bad = again(&first);
        bad.modules = vec![(other_id.clone(), sha3(&other_row))];
        rejects(bad, &view, &txns[2], 2, &call, "outside the grant");
        // The state's current view must be the grant's next view.
        let mut elsewhere = View {
            base: view.base.clone(),
            writes: view.writes.clone(),
            version: view.version + 1,
        };
        let err = scoped_call(
            again(&first),
            &elsewhere,
            root(&view),
            view.version,
            &txns[2],
            2,
            &call,
            &pin,
        )
        .unwrap_err();
        assert!(format!("{err:#}").contains("next view"), "{err:#}");
        elsewhere.version = 0;
        // A tampered cold output is a mismatch, not a success.
        let tampered = TransactionOutput::new(
            call.write_set().clone(),
            call.events().to_vec(),
            call.gas_used() + 1,
            call.status().clone(),
            call.auxiliary_data().clone(),
        );
        rejects(
            again(&first),
            &view,
            &txns[2],
            2,
            &tampered,
            "differs from the cold output",
        );
        view.apply(&call);

        // 3: the upgrade is the next view; the old grant is stale for every later step.
        let (upgrade, staged3) = cold(&view, &txns[3], 3);
        let staged3 = staged3.expect("upgrade staged");
        // The grant of attempt 1 is stale: its own root differs from this view...
        rejects(again(&first), &view, &txns[3], 3, &upgrade, "root");
        // ...and, re-seated to this view, it still is not for the next transaction.
        let mut reseated = again(&first);
        reseated.root = root(&view);
        reseated.version = view.version;
        rejects(
            reseated,
            &view,
            &txns[3],
            3,
            &upgrade,
            "immediately following",
        );
        // Even a grant that does cover the framework publish entry cannot publish.
        let mut publishing = again(&first);
        publishing.index = 2;
        publishing.root = root(&view);
        publishing.version = view.version;
        publishing.modules = vec![(
            ModuleId::new(
                move_core_types::account_address::AccountAddress::ONE,
                "code".parse().unwrap(),
            ),
            sha3(
                view.get_state_value(&StateKey::module_id(&ModuleId::new(
                    move_core_types::account_address::AccountAddress::ONE,
                    "code".parse().unwrap(),
                )))
                .unwrap()
                .unwrap()
                .bytes(),
            ),
        )];
        rejects(publishing, &view, &txns[3], 3, &upgrade, "writes a module");
        view.apply(&upgrade);
        let second = grant_of(&staged3, &view, 3);

        // 4: second real call, against the upgraded bytes.
        let (call2, none) = cold(&view, &txns[4], 4);
        assert!(none.is_none());
        assert!(matches!(
            kept_status(&call2),
            ExecutionStatus::MoveAbort { .. }
        ));
        let report = run(again(&second), &view, &txns[4], 4, &call2)
            .expect("scoped replay of the second call");
        assert_eq!(report.targeted_hits, 1);
        // The stale grant for the original bytes is rejected on the upgraded state.
        // Re-seated to the current view so only the row hash can fail.
        let mut stale = again(&first);
        stale.index = 3;
        stale.version = view.version;
        stale.root = root(&view);
        rejects(stale, &view, &txns[4], 4, &call2, "grant hash");
        // The unmodified old grant fails on its own stale root, version and index.
        rejects(again(&first), &view, &txns[4], 4, &call2, "root");
        let mut old_version = again(&second);
        old_version.version -= 1;
        rejects(old_version, &view, &txns[4], 4, &call2, "version");
        // A grant is for the next transaction only: N+2 is rejected on its index alone.
        view.apply(&call2);
        let later = &txns[5];
        let (later_cold, none) = cold(&view, later, 5);
        assert!(none.is_none());
        let mut reseated = again(&second);
        reseated.root = root(&view);
        reseated.version = view.version;
        rejects(
            reseated,
            &view,
            later,
            5,
            &later_cold,
            "immediately following",
        );
    }
}
