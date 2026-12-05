// SPDX-License-Identifier: AGPL-3.0-or-later
//! Diagnostic repetition of the embedded core-session Move script.

use move_core_types::vm_status::StatusCode;

#[path = "opcode_matched.rs"]
pub mod matched;

/// Limits diagnostic work; this is not a protocol or proving bound.
pub const MAX_REPETITIONS: u32 = 1_000;

/// Execute the same verified script in a fresh core session per repetition.
/// `abort` selects the script's expected Move abort instead of success.
pub fn run(repetitions: u32, abort: bool) -> Result<(), &'static str> {
    if repetitions > MAX_REPETITIONS {
        return Err("diagnostic repetition limit exceeded");
    }
    let value = if abort { 8 } else { 7 };
    for _ in 0..repetitions {
        match (abort, super::execute(value, 1_000)) {
            (false, Ok(())) => {}
            (true, Err(err))
                if err.major_status() == StatusCode::ABORTED && err.sub_status() == Some(42) => {}
            _ => return Err("unexpected Move result"),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{run, MAX_REPETITIONS};

    #[test]
    fn checks_success_and_abort_results() {
        assert_eq!(run(0, false), Ok(()));
        assert_eq!(run(0, true), Ok(()));
        assert_eq!(run(1, false), Ok(()));
        assert_eq!(run(1, true), Ok(()));
    }

    #[test]
    fn rejects_count_above_diagnostic_cap() {
        assert!(run(MAX_REPETITIONS + 1, false).is_err());
        assert!(run(MAX_REPETITIONS + 1, true).is_err());
    }
}
