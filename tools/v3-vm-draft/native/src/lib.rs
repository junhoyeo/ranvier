//! Non-authoritative, root-checked local diagnostic runner.
//! This is not a production ledger, funding authority, or proof.
use anyhow::{ensure, Context, Result};
use aptos_types::{transaction::TransactionOutput, vm_status::VMStatus};
use aptos_vm::diagnostic_v3::DiagnosticExecutor;
use ranvier_aptos_executor::wire::{
    batch_digest,
    diagnostic_v3::{
        check_successor, observe_principal, output_digest, snapshot_root, verify_genesis,
    },
};

// Owner-approved *synthetic diagnostic only* candidate, byte-audited independently.
// Source: issuance-45180d13-a-independent-audit/audit.json, SHA-256
// bb52758227206c83799e97bc02572ab219379808b68ea5cbe68afa5c90ede8d7.
// These are not L1 deposits, funding authority, or a production anchor.
type IssuancePin<'a> = (&'a str, &'a str, &'a str, &'a str, &'a str);
// Tuple: parent bytes, output BCS, successor bytes, parent root, successor root.
const REVIEWED_ISSUANCE: &[IssuancePin<'static>] = &[
    (
        "15e5b2719e5d0f0e10baff0e864b189af0f7d59138ed2dab53a71bb23bb1801c",
        "b21f0a3f6f7becc14bf8f0d4fef022d9dde0336638f43e3dd53a149f49a3bbfe",
        "46f62a702761036e2a3515977a52533418f75b19d1dc4d7c0f67d70b5bce9ddb",
        "e3e63359eb0bafe2171f1dd77408d83915c538daaca1370f2b99f6d579af6dae",
        "542771b8db3015cf703580b7b242de89f86a59130539681e3e955b1f8435d6ab",
    ),
    (
        "46f62a702761036e2a3515977a52533418f75b19d1dc4d7c0f67d70b5bce9ddb",
        "025df855b7df6daca0bd3c1251266161b6a9fcf7236218f3eadb1103fda3064d",
        "2d67030dd74e0305733e8a766a074d24b9bb464af1cf9a2747b3ed3a651b554d",
        "542771b8db3015cf703580b7b242de89f86a59130539681e3e955b1f8435d6ab",
        "7b72426ef3984de8f563ee3a6f3753d0193e7e51ccec35b88a8c850de798eeaa",
    ),
    (
        "2d67030dd74e0305733e8a766a074d24b9bb464af1cf9a2747b3ed3a651b554d",
        "8e32c89f920822731a863c179d55b4cc09233e9604b41d5a9228eee5ae473272",
        "e801039683c49d985ab46ad1922a4386c901bd98d53a7b8e9697a89cd8345e36",
        "7b72426ef3984de8f563ee3a6f3753d0193e7e51ccec35b88a8c850de798eeaa",
        "5b4f9a5c2723a299ce46bbd5a57baa41deb23f275e3a999cd2b8c96ff4f5e3d4",
    ),
    (
        "e801039683c49d985ab46ad1922a4386c901bd98d53a7b8e9697a89cd8345e36",
        "b99adcb0405203e1bf09c1bc51200b8063bb075d905dcb4f3c57de4d91f48b82",
        "6d53511ec5dc12f1b34c215ed031da431b37fbb3bc10644be11bf50b81ea2982",
        "5b4f9a5c2723a299ce46bbd5a57baa41deb23f275e3a999cd2b8c96ff4f5e3d4",
        "4d32c9d87d7bdd93ad2d965586f1c430a4298e0914297e97f996cc54707f6a6d",
    ),
];

#[derive(Debug)]
struct UnreviewedIssuance;
impl std::fmt::Display for UnreviewedIssuance {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("issuance transcript is not independently pinned")
    }
}
impl std::error::Error for UnreviewedIssuance {}

fn issuance_is_reviewed(pins: &[IssuancePin<'_>], actual: IssuancePin<'_>) -> bool {
    pins.iter().filter(|pin| **pin == actual).count() == 1
}

// Owner-approved same-host synthetic publication, independently byte-audited.
// Audit SHA-256: c6f33aa16fe7b60a5c945dfd19e924fd81220c441d2a56ba8023dda60c9e6dca.
// These values do not confer L1 or production authority.
const PUBLICATION: (&str, &str, &str, &str, &str, &str) = (
    "6d53511ec5dc12f1b34c215ed031da431b37fbb3bc10644be11bf50b81ea2982",
    "cc0262be5ebc2b07f12a463e0e009cb202eb44761c6650fd183159b3b1856092",
    "30fb99de78197fcbda2735430f77bccac6d4a8a5651e4bc4c066decff4f3cff7",
    "7e428250ade66c9a286e6f86d0669bef8fa12f7088c8bbcf34e6bab48cdd2235",
    "4d32c9d87d7bdd93ad2d965586f1c430a4298e0914297e97f996cc54707f6a6d",
    "b9725635677dd03f37152fca85a0afbeb49e27bc8b6137b941237338214f4bfd",
);

// Five owner-approved, same-host synthetic cases. Independent byte audit:
// refund-dc929b27-a-partial-independent-audit/audit.json SHA-256
// 414b2a18fa44eba6421b8a0d6824557170f12333919bfbb3844c1c79eb283177.
// This is not L1 evidence, independent VM execution, or production authority.
#[derive(Clone, Copy, PartialEq, Eq)]
enum SignedOutcome {
    Success,
    Abort17,
}

#[derive(Clone, Copy)]
struct SignedPin {
    parent: &'static str,
    signed: &'static str,
    output: &'static str,
    successor: &'static str,
    parent_root: &'static str,
    successor_root: &'static str,
    outcome: SignedOutcome,
    control: bool,
}
const REFUND_PINS: &[SignedPin] = &[
    SignedPin {
        parent: "7e428250ade66c9a286e6f86d0669bef8fa12f7088c8bbcf34e6bab48cdd2235",
        signed: "da7aae40c490d004606458c9859d24ba580880b2cefc00d941fc6e872db72f83",
        output: "0f6c5f14fc9bbac44109eabe8a4d08907845569ddcfe0eba9b8a6b41e8159276",
        successor: "d0d0b31355718a963282f458029a7587f382bd12f1120cc51e18eed966611580",
        parent_root: "b9725635677dd03f37152fca85a0afbeb49e27bc8b6137b941237338214f4bfd",
        successor_root: "8f0193ee453acc4d8a3cd8c2fa040f6d9ea59fa19509d7baf674e0fd2d8407e1",
        outcome: SignedOutcome::Success,
        control: false,
    },
    SignedPin {
        parent: "d0d0b31355718a963282f458029a7587f382bd12f1120cc51e18eed966611580",
        signed: "3f58ea22f8a900728e1dfd379b45a71b6faa5f3c39ec118288d6c7f04f9e3357",
        output: "bfb1f8a2c5bf7d505b0413214a34e3df034d93e2c98648e982f2e853f57be64c",
        successor: "a6c748453638a629b8e08d7beffbcf3fbf1650969b2f7e50cb0c23ed3b49555e",
        parent_root: "8f0193ee453acc4d8a3cd8c2fa040f6d9ea59fa19509d7baf674e0fd2d8407e1",
        successor_root: "ef189baf24488fb62a3f1d4f34b39349c43c5e1a453e10956d8418338aeddb3f",
        outcome: SignedOutcome::Success,
        control: false,
    },
    SignedPin {
        parent: "a6c748453638a629b8e08d7beffbcf3fbf1650969b2f7e50cb0c23ed3b49555e",
        signed: "03716d13cf6bc5856e90bca4f718548a705acaf04e21436a8a5e8caa5df0ab7a",
        output: "1f136bd9d8d0724384ec4acacbc051e99631c44bd67abab08a2e22974800bf96",
        successor: "710c053ab28e54f85d1aba302deb40ed883ef67cd2f80a42aecb3e2fe2f7f479",
        parent_root: "ef189baf24488fb62a3f1d4f34b39349c43c5e1a453e10956d8418338aeddb3f",
        successor_root: "9dc3e8bad8dd32538bdbda37e4191aa2a57ee2b474e3e51fec12112df5816d4f",
        outcome: SignedOutcome::Success,
        control: false,
    },
    SignedPin {
        parent: "710c053ab28e54f85d1aba302deb40ed883ef67cd2f80a42aecb3e2fe2f7f479",
        signed: "eab6dbb6d00cb00bf88e9c6ad8362ae13bef203dd60208a880c5e8b39b3dde51",
        output: "991a0ef804b20f1f7472e6973c18056226161f54daaf06500808080177b80489",
        successor: "bae9ec19fbf973b0a12b1b255437bc88d9a62cf1f21ccaba0294e8fa50c73752",
        parent_root: "9dc3e8bad8dd32538bdbda37e4191aa2a57ee2b474e3e51fec12112df5816d4f",
        successor_root: "b52ca72b27c091ce1ebdba41a3fc613637554e88b90ef24dfff4294e7ca64fa8",
        outcome: SignedOutcome::Abort17,
        control: false,
    },
    SignedPin {
        parent: "bae9ec19fbf973b0a12b1b255437bc88d9a62cf1f21ccaba0294e8fa50c73752",
        signed: "6e62f04af2042f5a19004b9e3ef865d297a8a74413dd1df2268c83494ff77851",
        output: "81b35cebd70eb13e320e120e639cba72eb355e886987fd0c6b2efa9bcbe740b1",
        successor: "5aad4180193ab39fbf01c359cbd7e81f77121118e30ef272c2e7766b7b122867",
        parent_root: "b52ca72b27c091ce1ebdba41a3fc613637554e88b90ef24dfff4294e7ca64fa8",
        successor_root: "12f24748a02381706aa12fef44bccf0b849796ef13a5ca097ff5d0ca0a545505",
        outcome: SignedOutcome::Success,
        control: true,
    },
];

/// The VM is private, so callers cannot bypass this runner's root check through it.
pub struct RootCheckedDiagnostic {
    vm: DiagnosticExecutor,
    root: String,
    reviewed_control: bool,
}

impl RootCheckedDiagnostic {
    /// Open only the build-owned fixed diagnostic genesis.
    pub fn open(genesis: &[u8]) -> Result<Self> {
        verify_genesis(genesis)?;
        let root = format!("{:x}", snapshot_root(genesis)?);
        Ok(Self {
            vm: DiagnosticExecutor::open(genesis)?,
            root,
            reviewed_control: false,
        })
    }

    pub fn parent_bcs(&self) -> Result<Vec<u8>> {
        self.vm.parent_bcs()
    }

    pub fn root(&self) -> &str {
        &self.root
    }

    /// Stage exactly the next two fixed synthetic issuance records and commit
    /// the batch only after replaying and root-checking each intermediate state.
    /// This creates no L1 claim or production funding authority.
    pub fn issue_next_batch(&mut self) -> Result<Vec<(TransactionOutput, String)>> {
        self.issue_next_batch_with_pins(REVIEWED_ISSUANCE)
    }

    fn issue_next_batch_with_pins(
        &mut self,
        pins: &[IssuancePin<'_>],
    ) -> Result<Vec<(TransactionOutput, String)>> {
        let before = self.vm.parent_bcs()?;
        ensure!(
            format!("{:x}", snapshot_root(&before)?) == self.root,
            "diagnostic current root changed"
        );
        let staged = self.vm.preview_fixed_issuance_batch()?;
        let checked = (|| -> Result<Vec<(TransactionOutput, String)>> {
            ensure!(staged.len() == 2, "expected exactly two issuance records");
            let mut prior = before;
            let mut expected_root = self.root.clone();
            let mut checked = Vec::with_capacity(2);
            for (output, successor) in staged {
                let parent_hash = batch_digest(&prior);
                let output_hash = output_digest(&output)?;
                let successor_hash = batch_digest(&successor);
                let (parent_root, successor_root) = check_successor(&prior, &output, &successor)?;
                let parent_root = format!("{parent_root:x}");
                let successor_root = format!("{successor_root:x}");
                ensure!(
                    parent_root == expected_root,
                    "issuance parent root mismatch"
                );
                if !issuance_is_reviewed(
                    pins,
                    (
                        &parent_hash,
                        &output_hash,
                        &successor_hash,
                        &parent_root,
                        &successor_root,
                    ),
                ) {
                    return Err(UnreviewedIssuance.into());
                }
                expected_root = successor_root;
                checked.push((output, expected_root.clone()));
                prior = successor;
            }
            ensure!(
                self.vm.pending_parent_bcs()?.as_deref() == Some(prior.as_slice()),
                "issuance pending state mismatch"
            );
            Ok(checked)
        })();
        let checked = match checked {
            Ok(checked) => checked,
            Err(error) => {
                self.vm.discard_pending();
                return Err(error);
            }
        };
        self.vm.commit_pending()?;
        self.root = checked.last().context("empty issuance batch")?.1.clone();
        Ok(checked)
    }

    /// Capture one fixed publication candidate without committing it. This
    /// bypasses reviewed signed pins for local evidence generation only and
    /// is never production authority or a qualified signed transition.
    pub fn capture_publication_candidate(
        &mut self,
        signed_bytes: &[u8],
    ) -> Result<(VMStatus, TransactionOutput, Vec<u8>, String)> {
        let before = self.vm.parent_bcs()?;
        ensure!(
            batch_digest(&before) == REVIEWED_ISSUANCE[3].2 && self.root == REVIEWED_ISSUANCE[3].4,
            "wrong publication parent"
        );
        let (status, output) = self.vm.preview_publication_candidate(signed_bytes)?;
        let checked = (|| -> Result<(Vec<u8>, String)> {
            let pending = self
                .vm
                .pending_parent_bcs()?
                .context("publication did not stage a successor")?;
            let (parent_root, successor_root) = check_successor(&before, &output, &pending)?;
            ensure!(
                format!("{parent_root:x}") == self.root,
                "publication parent root mismatch"
            );
            Ok((pending, format!("{successor_root:x}")))
        })();
        self.vm.discard_pending();
        let (successor, root) = checked?;
        Ok((status, output, successor, root))
    }

    /// Fork a separate non-authoritative candidate chain from the exact
    /// reviewed publication successor. It cannot change this approved runner.
    pub fn fork_fixture_candidates(&self) -> Result<FixtureCandidateChain> {
        let parent = self.vm.parent_bcs()?;
        ensure!(
            batch_digest(&parent) == PUBLICATION.3
                && self.root == PUBLICATION.5
                && format!("{:x}", snapshot_root(&parent)?) == PUBLICATION.5,
            "not at approved publication successor"
        );
        Ok(FixtureCandidateChain {
            vm: self.vm.fork_fixture_candidates()?,
            root: self.root.clone(),
        })
    }

    /// Fork the reviewed control from the fixed post-abort parent. The
    /// original runner remains at that parent for a future OOG branch.
    pub fn fork_control(&self) -> Result<Self> {
        let parent = self.vm.parent_bcs()?;
        let control = REFUND_PINS
            .iter()
            .find(|pin| pin.control)
            .context("missing reviewed control")?;
        ensure!(
            !self.reviewed_control
                && batch_digest(&parent) == control.parent
                && self.root == control.parent_root
                && format!("{:x}", snapshot_root(&parent)?) == control.parent_root,
            "wrong reviewed control fork parent"
        );
        Ok(Self {
            vm: self.vm.fork_reviewed_control()?,
            root: self.root.clone(),
            reviewed_control: true,
        })
    }

    /// Observe the one fixed finite-gas diagnostic on a private fork of the
    /// reviewed post-abort state. No state or normal signed gate is changed.
    /// A caller must retain the trace even if the outcome is unexpected.
    pub fn capture_fixed_charge_probe(
        &self,
        signed_bytes: &[u8],
    ) -> Result<(
        aptos_vm::diagnostic_v3::ChargeProbeTrace,
        Option<TransactionOutput>,
        Option<Vec<u8>>,
        Option<String>,
    )> {
        let parent = self.vm.parent_bcs()?;
        let control = REFUND_PINS
            .iter()
            .find(|pin| pin.control)
            .context("missing reviewed control")?;
        ensure!(
            !self.reviewed_control
                && batch_digest(&parent) == control.parent
                && self.root == control.parent_root
                && format!("{:x}", snapshot_root(&parent)?) == self.root,
            "wrong charge-probe parent"
        );
        let mut probe = self.vm.fork_charge_probe()?;
        let (mut trace, output, successor) = probe.observe_fixed_charge_probe(signed_bytes)?;
        let checked = (|| -> Result<Option<String>> {
            match (&output, &successor) {
                (Some(output), Some(successor)) => {
                    let (before, after) = check_successor(&parent, output, successor)?;
                    ensure!(
                        format!("{before:x}") == self.root,
                        "probe parent root mismatch"
                    );
                    Ok(Some(format!("{after:x}")))
                }
                (None, None) => Ok(None),
                _ => anyhow::bail!("inconsistent probe output/successor"),
            }
        })();
        let root = match checked {
            Ok(root) => root,
            Err(error) => {
                trace.root_check_error = Some(format!("{error:#}"));
                None
            }
        };
        Ok((trace, output, successor, root))
    }

    /// Execute one fixed diagnostic transaction and atomically commit only
    /// after independently replaying its output and recomputing both roots.
    pub fn step(&mut self, signed_bytes: &[u8]) -> Result<(VMStatus, TransactionOutput, String)> {
        let before = self.vm.parent_bcs()?;
        ensure!(
            format!("{:x}", snapshot_root(&before)?) == self.root,
            "diagnostic current root changed"
        );
        let parent_hash = batch_digest(&before);
        let signed_hash = batch_digest(signed_bytes);
        let publication = SignedPin {
            parent: PUBLICATION.0,
            signed: PUBLICATION.1,
            output: PUBLICATION.2,
            successor: PUBLICATION.3,
            parent_root: PUBLICATION.4,
            successor_root: PUBLICATION.5,
            outcome: SignedOutcome::Success,
            control: false,
        };
        let mut matches = std::iter::once(&publication)
            .chain(REFUND_PINS.iter())
            .filter(|pin| {
                pin.parent == parent_hash
                    && pin.signed == signed_hash
                    && pin.parent_root == self.root
                    && pin.control == self.reviewed_control
            });
        let pin = *matches
            .next()
            .context("unreviewed diagnostic signed step")?;
        ensure!(matches.next().is_none(), "ambiguous diagnostic signed step");
        let (status, output) = self.vm.preview(signed_bytes)?;
        let checked = (|| -> Result<String> {
            let pending = self
                .vm
                .pending_parent_bcs()?
                .context("diagnostic step did not stage a kept successor")?;
            let (before_root, after_root) = check_successor(&before, &output, &pending)?;
            use aptos_types::transaction::{ExecutionStatus, TransactionStatus};
            use move_core_types::vm_status::AbortLocation;
            let outcome_matches =
                match (pin.outcome, &status, output.status()) {
                    (
                        SignedOutcome::Success,
                        VMStatus::Executed,
                        TransactionStatus::Keep(ExecutionStatus::Success),
                    ) => true,
                    (
                        SignedOutcome::Abort17,
                        VMStatus::MoveAbort(AbortLocation::Module(module), 17),
                        TransactionStatus::Keep(ExecutionStatus::MoveAbort {
                            location: AbortLocation::Module(output_module),
                            code: 17,
                            ..
                        }),
                    ) => module == output_module
                        && module.address().to_hex_literal()
                            == "0xad8a90ea7bbda704b0c9e2c8a69d727f9e711d93b9a98968d91cc433f5984042"
                        && module.name().as_str() == "refund_slot",
                    _ => false,
                };
            ensure!(outcome_matches, "unexpected diagnostic outcome");
            ensure!(
                output_digest(&output)? == pin.output
                    && batch_digest(&pending) == pin.successor
                    && format!("{before_root:x}") == pin.parent_root
                    && format!("{after_root:x}") == pin.successor_root,
                "diagnostic signed transcript mismatch"
            );
            Ok(format!("{after_root:x}"))
        })();
        let root = match checked {
            Ok(root) => root,
            Err(error) => {
                self.vm.discard_pending();
                return Err(error);
            }
        };
        self.vm.commit_pending()?;
        self.root = root.clone();
        Ok((status, output, root))
    }
}

/// Local candidate output; no field is an L1 claim or approved transition.
pub struct FixtureCandidateResult {
    pub status: VMStatus,
    pub output: TransactionOutput,
    pub parent_bcs: Vec<u8>,
    pub successor_bcs: Vec<u8>,
    pub parent_root: String,
    pub successor_root: String,
    pub principal: ranvier_aptos_executor::storage_principal::StoragePrincipal,
}

/// Private diagnostic state cloned from the reviewed publication successor.
/// Advancement here is for candidate generation only, never production authority.
pub struct FixtureCandidateChain {
    vm: DiagnosticExecutor,
    root: String,
}

impl FixtureCandidateChain {
    pub fn fork_oog_control(&self) -> Result<Self> {
        let parent = self.vm.parent_bcs()?;
        ensure!(
            format!("{:x}", snapshot_root(&parent)?) == self.root,
            "candidate fork root mismatch"
        );
        Ok(Self {
            vm: self.vm.fork_oog_control()?,
            root: self.root.clone(),
        })
    }

    pub fn capture_next(&mut self, signed_bytes: &[u8]) -> Result<FixtureCandidateResult> {
        let parent = self.vm.parent_bcs()?;
        ensure!(
            format!("{:x}", snapshot_root(&parent)?) == self.root,
            "candidate parent root mismatch"
        );
        let (status, output) = self.vm.preview_next_fixture_candidate(signed_bytes)?;
        let checked = (|| -> Result<(Vec<u8>, String, ranvier_aptos_executor::storage_principal::StoragePrincipal)> {
            let successor = self.vm.pending_parent_bcs()?.context("candidate did not stage successor")?;
            let (before, after) = check_successor(&parent, &output, &successor)?;
            ensure!(format!("{before:x}") == self.root, "candidate replay parent mismatch");
            let principal = observe_principal(&parent, &output)?;
            Ok((successor, format!("{after:x}"), principal))
        })();
        let (successor, next_root, principal) = match checked {
            Ok(value) => value,
            Err(error) => {
                self.vm.discard_pending();
                return Err(error);
            }
        };
        self.vm.commit_pending()?;
        let parent_root = std::mem::replace(&mut self.root, next_root.clone());
        Ok(FixtureCandidateResult {
            status,
            output,
            parent_bcs: parent,
            successor_bcs: successor,
            parent_root,
            successor_root: next_root,
            principal,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore = "requires the independently built diagnostic genesis parent"]
    fn fixed_issuance_batches_and_root_mismatch_are_atomic() -> Result<()> {
        let genesis = std::fs::read(std::env::var("RANVIER_DIAGNOSTIC_V3_PARENT")?)?;
        let mut direct = DiagnosticExecutor::open(&genesis)?;
        let before = direct.parent_bcs()?;
        let staged = direct.preview_fixed_issuance_batch()?;
        assert_eq!(staged.len(), 2);
        let mut tampered = staged[0].1.clone();
        tampered.push(0);
        assert!(check_successor(&before, &staged[0].0, &tampered).is_err());
        direct.discard_pending();
        assert_eq!(direct.parent_bcs()?, before);
        assert!(direct.pending_parent_bcs()?.is_none());
        // The raw VM exposes a non-authoritative commit; only the separate
        // reviewed root-checked runner is the qualified diagnostic path.
        direct.preview_fixed_issuance_batch()?;
        direct.commit_pending()?;
        assert_ne!(direct.parent_bcs()?, before);

        let mut runner = RootCheckedDiagnostic::open(&genesis)?;
        let initial_root = runner.root().to_string();
        // The first record matches; corrupt only the second record's output pin.
        let mut bad = REVIEWED_ISSUANCE.to_vec();
        bad[1].1 = "wrong";
        let error = runner.issue_next_batch_with_pins(&bad).unwrap_err();
        assert!(error.downcast_ref::<UnreviewedIssuance>().is_some());
        assert_eq!(runner.parent_bcs()?, genesis);
        assert_eq!(runner.root(), initial_root);
        assert!(runner.vm.pending_parent_bcs()?.is_none());
        // Retrying with the real pins proves the cursor was not advanced.
        let first = runner.issue_next_batch()?;
        assert_eq!(first.len(), 2);
        assert_eq!(runner.root(), REVIEWED_ISSUANCE[1].4);
        let second = runner.issue_next_batch()?;
        assert_eq!(second.len(), 2);
        assert_eq!(runner.root(), REVIEWED_ISSUANCE[3].4);
        let final_parent = runner.parent_bcs()?;
        assert_eq!(batch_digest(&final_parent), REVIEWED_ISSUANCE[3].2);
        assert!(runner.issue_next_batch().is_err());
        assert_eq!(runner.parent_bcs()?, final_parent);
        Ok(())
    }

    #[test]
    #[ignore = "requires fixed diagnostic genesis and audited publication bytes"]
    fn reviewed_publication_commits_and_rejects_mutation_and_replay() -> Result<()> {
        let genesis = std::fs::read(std::env::var("RANVIER_DIAGNOSTIC_V3_PARENT")?)?;
        let signed = std::fs::read(std::env::var("RANVIER_DIAGNOSTIC_PUBLICATION_SIGNED")?)?;
        let mut runner = RootCheckedDiagnostic::open(&genesis)?;
        runner.issue_next_batch()?;
        runner.issue_next_batch()?;
        let before = runner.parent_bcs()?;
        let old_root = runner.root().to_string();
        let mut tampered = signed.clone();
        *tampered.last_mut().context("empty signed transaction")? ^= 1;
        assert!(runner.step(&tampered).is_err());
        assert_eq!(runner.parent_bcs()?, before);
        assert_eq!(runner.root(), old_root);
        let (status, output, root) = runner.step(&signed)?;
        assert!(matches!(status, VMStatus::Executed));
        assert_eq!(output_digest(&output)?, PUBLICATION.2);
        assert_eq!(root, PUBLICATION.5);
        assert_eq!(batch_digest(&runner.parent_bcs()?), PUBLICATION.3);
        let committed = runner.parent_bcs()?;
        let mut candidate = runner.fork_fixture_candidates()?;
        assert!(candidate.fork_oog_control().is_err());
        assert!(candidate.capture_next(&[]).is_err());
        assert!(candidate.vm.pending_parent_bcs()?.is_none());
        assert_eq!(candidate.vm.parent_bcs()?, committed);
        assert_eq!(candidate.root, PUBLICATION.5);
        assert_eq!(runner.parent_bcs()?, committed);
        assert!(runner.step(&signed).is_err());
        assert_eq!(runner.parent_bcs()?, committed);
        assert_eq!(runner.root(), root);
        Ok(())
    }

    #[test]
    #[ignore = "requires fixed genesis, reviewed publication and five audited refund artifacts"]
    fn reviewed_refund_sequence_and_control_fork_are_exact() -> Result<()> {
        let genesis = std::fs::read(std::env::var("RANVIER_DIAGNOSTIC_V3_PARENT")?)?;
        let publication = std::fs::read(std::env::var("RANVIER_DIAGNOSTIC_PUBLICATION_SIGNED")?)?;
        let dir = std::path::PathBuf::from(std::env::var("RANVIER_DIAGNOSTIC_REFUND_DIR")?);
        let mut runner = RootCheckedDiagnostic::open(&genesis)?;
        runner.issue_next_batch()?;
        runner.issue_next_batch()?;
        runner.step(&publication)?;
        assert!(runner.fork_control().is_err());
        for (index, case) in ["create", "delete", "recreate", "abort"].iter().enumerate() {
            let signed = std::fs::read(dir.join(format!("{case}.signed.bcs")))?;
            let before = runner.parent_bcs()?;
            let root = runner.root().to_owned();
            let mut mutated = signed.clone();
            *mutated.last_mut().context("empty signed transaction")? ^= 1;
            assert!(runner.step(&mutated).is_err());
            assert_eq!(runner.parent_bcs()?, before);
            assert_eq!(runner.root(), root);
            let (_, output, post_root) = runner.step(&signed)?;
            assert_eq!(output_digest(&output)?, REFUND_PINS[index].output);
            assert_eq!(post_root, REFUND_PINS[index].successor_root);
            assert_eq!(
                batch_digest(&runner.parent_bcs()?),
                REFUND_PINS[index].successor
            );
            assert!(runner.step(&signed).is_err());
        }
        let before_control = runner.parent_bcs()?;
        let root_before_control = runner.root().to_string();
        let signed_control = std::fs::read(dir.join("oog_control.signed.bcs"))?;
        assert!(runner.step(&signed_control).is_err());
        let mut fork = runner.fork_control()?;
        let (_, output, root) = fork.step(&signed_control)?;
        assert_eq!(output_digest(&output)?, REFUND_PINS[4].output);
        assert_eq!(root, REFUND_PINS[4].successor_root);
        assert_eq!(runner.parent_bcs()?, before_control);
        assert_eq!(runner.root(), root_before_control);
        assert!(fork.step(&signed_control).is_err());
        Ok(())
    }

    #[test]
    fn second_record_mismatch_is_not_reviewed() {
        let pins = [
            ("parent0", "output0", "parent1", "root0", "root1"),
            ("parent1", "output1", "parent2", "root1", "root2"),
        ];
        assert!(issuance_is_reviewed(&pins, pins[0]));
        assert!(!issuance_is_reviewed(
            &pins,
            ("parent1", "altered", "parent2", "root1", "root2")
        ));
        assert!(issuance_is_reviewed(&pins, pins[1]));
        assert!(!issuance_is_reviewed(&[pins[0], pins[0]], pins[0]));
    }

    #[test]
    #[ignore = "requires the independently built diagnostic genesis parent"]
    fn fixed_genesis_is_accepted_by_both_checkers() -> Result<()> {
        let bytes = std::fs::read(std::env::var("RANVIER_DIAGNOSTIC_V3_PARENT")?)?;
        let mut runner = RootCheckedDiagnostic::open(&bytes)?;
        let before = runner.parent_bcs()?;
        let root = runner.root().to_string();
        assert!(runner.step(&[]).is_err());
        assert_eq!(runner.parent_bcs()?, before);
        assert_eq!(runner.root(), root);
        Ok(())
    }
}
