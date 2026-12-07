//! Non-authoritative, root-checked local diagnostic runner.
//! This is not a production ledger, funding authority, or proof.
use anyhow::{ensure, Context, Result};
use aptos_types::{transaction::TransactionOutput, vm_status::VMStatus};
use aptos_vm::diagnostic_v3::DiagnosticExecutor;
use ranvier_aptos_executor::wire::diagnostic_v3::{check_successor, snapshot_root, verify_genesis};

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
