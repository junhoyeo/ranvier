//! Non-authoritative, root-checked local diagnostic runner.
//! This is not a production ledger, funding authority, or proof.
use anyhow::{ensure, Context, Result};
use aptos_types::{transaction::TransactionOutput, vm_status::VMStatus};
use aptos_vm::diagnostic_v3::DiagnosticExecutor;
use ranvier_aptos_executor::wire::{
    batch_digest,
    diagnostic_v3::{check_successor, output_digest, snapshot_root, verify_genesis},
};

// No issuance is qualified until independently reviewed full transcript hashes
// are compiled in. Each tuple is (parent bytes, output BCS, successor bytes).
const REVIEWED_ISSUANCE: &[(&str, &str, &str)] = &[];

#[derive(Debug)]
struct UnreviewedIssuance;
impl std::fmt::Display for UnreviewedIssuance {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("issuance transcript is not independently pinned")
    }
}
impl std::error::Error for UnreviewedIssuance {}

fn issuance_is_reviewed(
    pins: &[(&str, &str, &str)],
    parent: &str,
    output: &str,
    successor: &str,
) -> bool {
    pins.iter()
        .filter(|(p, o, s)| *p == parent && *o == output && *s == successor)
        .count()
        == 1
}

/// The VM is private, so callers cannot bypass this runner's root check through it.
pub struct RootCheckedDiagnostic {
    vm: DiagnosticExecutor,
    root: String,
}

impl RootCheckedDiagnostic {
    /// Open only the build-owned fixed diagnostic genesis.
    pub fn open(genesis: &[u8]) -> Result<Self> {
        verify_genesis(genesis)?;
        let root = format!("{:x}", snapshot_root(genesis)?);
        Ok(Self {
            vm: DiagnosticExecutor::open(genesis)?,
            root,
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
                if !issuance_is_reviewed(
                    REVIEWED_ISSUANCE,
                    &parent_hash,
                    &output_hash,
                    &successor_hash,
                ) {
                    return Err(UnreviewedIssuance.into());
                }
                let (parent_root, successor_root) = check_successor(&prior, &output, &successor)?;
                ensure!(
                    format!("{parent_root:x}") == expected_root,
                    "issuance parent root mismatch"
                );
                expected_root = format!("{successor_root:x}");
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

    /// Execute one fixed diagnostic transaction and atomically commit only
    /// after independently replaying its output and recomputing both roots.
    pub fn step(&mut self, signed_bytes: &[u8]) -> Result<(VMStatus, TransactionOutput, String)> {
        let before = self.vm.parent_bcs()?;
        ensure!(
            format!("{:x}", snapshot_root(&before)?) == self.root,
            "diagnostic current root changed"
        );
        let (status, output) = self.vm.preview(signed_bytes)?;
        let checked = (|| -> Result<String> {
            let pending = self
                .vm
                .pending_parent_bcs()?
                .context("diagnostic step did not stage a kept successor")?;
            let (before_root, after_root) = check_successor(&before, &output, &pending)?;
            ensure!(
                format!("{before_root:x}") == self.root,
                "diagnostic parent root mismatch"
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

        let mut runner = RootCheckedDiagnostic::open(&genesis)?;
        let initial_root = runner.root().to_string();
        // The root-checked runner must not commit before the independently
        // reviewed per-record transcript pins are populated.
        let error = runner.issue_next_batch().unwrap_err();
        assert!(error.downcast_ref::<UnreviewedIssuance>().is_some());
        assert_eq!(runner.parent_bcs()?, genesis);
        assert_eq!(runner.root(), initial_root);
        assert!(runner.vm.pending_parent_bcs()?.is_none());
        // Restaging reaches the same review gate, proving that rollback did
        // not advance the fixed issuance cursor.
        let second_error = runner.issue_next_batch().unwrap_err();
        assert!(second_error.downcast_ref::<UnreviewedIssuance>().is_some());
        assert_eq!(runner.parent_bcs()?, genesis);
        assert_eq!(runner.root(), initial_root);
        assert!(runner.vm.pending_parent_bcs()?.is_none());
        Ok(())
    }

    #[test]
    fn second_record_mismatch_is_not_reviewed() {
        let pins = [
            ("parent0", "output0", "parent1"),
            ("parent1", "output1", "parent2"),
        ];
        assert!(issuance_is_reviewed(&pins, "parent0", "output0", "parent1"));
        assert!(!issuance_is_reviewed(
            &pins, "parent1", "altered", "parent2"
        ));
        assert!(issuance_is_reviewed(&pins, "parent1", "output1", "parent2"));
        assert!(!issuance_is_reviewed(
            &[pins[0], pins[0]],
            "parent0",
            "output0",
            "parent1"
        ));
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
