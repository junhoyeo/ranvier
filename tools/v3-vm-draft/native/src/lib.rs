//! Isolated, unqualified native v3 diagnostic graph.

#[cfg(test)]
mod tests {
    #[test]
    #[ignore = "requires the independently built diagnostic genesis parent"]
    fn fixed_genesis_is_accepted_by_both_checkers() -> anyhow::Result<()> {
        let bytes = std::fs::read(std::env::var("RANVIER_DIAGNOSTIC_V3_PARENT")?)?;
        ranvier_aptos_executor::wire::diagnostic_v3::verify_genesis(&bytes)?;
        aptos_vm::diagnostic_v3::DiagnosticExecutor::open(&bytes)?;
        Ok(())
    }
}
