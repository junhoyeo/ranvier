// SPDX-License-Identifier: AGPL-3.0-or-later
//! Pin decision of the exact-pin research variant, kept free of VM types so
//! that it can be tested alone:
//! `rustc --edition 2021 --test pin_memo.rs -o /tmp/pin_memo_tests && /tmp/pin_memo_tests`.
//!
//! Each call looks up the modules again. For a fixed module slot and immutable
//! allocation, the helper remembers the previous digest-comparison result,
//! not the result for the whole module view.

use std::sync::Mutex;

/// What module storage returned for one pinned module.
pub enum Lookup<B> {
    Bytes(B),
    Missing,
    Failed,
}

/// How one module was settled on this call (for the host-only counters).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    Remembered,
    Hashed,
    Unreadable,
}

struct Seen<B> {
    bytes: B,
    matches: bool,
}

/// One slot per pinned module. `B` must be an immutable shared buffer such as
/// `bytes::Bytes`: the slot keeps it alive, so an equal pointer and length is
/// the same byte string.
pub struct PinMemo<B> {
    seen: Mutex<Vec<Option<Seen<B>>>>,
}

impl<B: AsRef<[u8]>> PinMemo<B> {
    pub fn new(modules: usize) -> Self {
        Self {
            seen: Mutex::new((0..modules).map(|_| None).collect()),
        }
    }

    /// `true` only if every module is present and hashes to its pinned digest.
    /// Modules are read in order and the first failure ends the call.
    pub fn decide(
        &self,
        pinned: &[&str],
        mut read: impl FnMut(usize) -> Lookup<B>,
        digest: impl Fn(&[u8]) -> String,
        mut note: impl FnMut(Step),
    ) -> bool {
        let mut seen = self.seen.lock().expect("pin memo");
        assert_eq!(seen.len(), pinned.len());
        pinned.iter().enumerate().all(|(index, expected)| {
            let bytes = match read(index) {
                Lookup::Bytes(bytes) => bytes,
                Lookup::Missing | Lookup::Failed => {
                    note(Step::Unreadable);
                    return false;
                }
            };
            if let Some(known) = seen[index]
                .as_ref()
                .filter(|known| same_allocation(known.bytes.as_ref(), bytes.as_ref()))
            {
                note(Step::Remembered);
                return known.matches;
            }
            let matches = digest(bytes.as_ref()) == *expected;
            note(Step::Hashed);
            seen[index] = Some(Seen { bytes, matches });
            matches
        })
    }
}

fn same_allocation(a: &[u8], b: &[u8]) -> bool {
    std::ptr::eq(a.as_ptr(), b.as_ptr()) && a.len() == b.len()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{cell::Cell, sync::Arc};

    type Buffer = Arc<[u8]>;

    fn buffer(text: &str) -> Buffer {
        Arc::from(text.as_bytes())
    }

    /// The bytes as text, so that a "digest" is readable in the tests.
    fn text(bytes: &[u8]) -> String {
        String::from_utf8_lossy(bytes).into_owned()
    }

    enum Item {
        Bytes(Buffer),
        Missing,
        Failed,
    }

    struct Call {
        decision: bool,
        steps: Vec<Step>,
        hashed: usize,
    }

    fn call(memo: &PinMemo<Buffer>, pinned: &[&str], modules: &[Item]) -> Call {
        let hashed = Cell::new(0);
        let mut steps = vec![];
        let decision = memo.decide(
            pinned,
            |index| match &modules[index] {
                Item::Bytes(bytes) => Lookup::Bytes(Arc::clone(bytes)),
                Item::Missing => Lookup::Missing,
                Item::Failed => Lookup::Failed,
            },
            |bytes| {
                hashed.set(hashed.get() + 1);
                text(bytes)
            },
            |step| steps.push(step),
        );
        Call {
            decision,
            steps,
            hashed: hashed.get(),
        }
    }

    #[test]
    fn matching_modules_are_read_again_without_rehashing_the_same_allocation() {
        let memo = PinMemo::new(2);
        let modules = [Item::Bytes(buffer("a")), Item::Bytes(buffer("b"))];
        let first = call(&memo, &["a", "b"], &modules);
        assert!(first.decision);
        assert_eq!(first.steps, [Step::Hashed, Step::Hashed]);
        let second = call(&memo, &["a", "b"], &modules);
        assert!(second.decision);
        assert_eq!(second.steps, [Step::Remembered, Step::Remembered]);
        assert_eq!(second.hashed, 0);
    }

    #[test]
    fn a_nonmatching_digest_fails_and_ends_the_call() {
        let memo = PinMemo::new(3);
        let modules = [
            Item::Bytes(buffer("a")),
            Item::Bytes(buffer("x")),
            Item::Bytes(buffer("c")),
        ];
        let result = call(&memo, &["a", "b", "c"], &modules);
        assert!(!result.decision);
        assert_eq!(result.steps, [Step::Hashed, Step::Hashed]);
    }

    #[test]
    fn a_missing_module_fails() {
        let memo = PinMemo::new(2);
        let modules = [Item::Bytes(buffer("a")), Item::Missing];
        let result = call(&memo, &["a", "b"], &modules);
        assert!(!result.decision);
        assert_eq!(result.steps, [Step::Hashed, Step::Unreadable]);
    }

    #[test]
    fn a_read_failure_fails_and_is_not_remembered() {
        let memo = PinMemo::new(2);
        let a = buffer("a");
        let failing = [Item::Bytes(Arc::clone(&a)), Item::Failed];
        let failed = call(&memo, &["a", "b"], &failing);
        assert!(!failed.decision);
        assert_eq!(failed.steps, [Step::Hashed, Step::Unreadable]);
        let readable = [Item::Bytes(a), Item::Bytes(buffer("b"))];
        let again = call(&memo, &["a", "b"], &readable);
        assert!(again.decision);
        assert_eq!(again.steps, [Step::Remembered, Step::Hashed]);
    }

    #[test]
    fn a_later_call_looks_up_again_and_follows_the_bytes_it_is_given() {
        let memo = PinMemo::new(1);
        let pinned = ["a"];
        assert!(call(&memo, &pinned, &[Item::Bytes(buffer("a"))]).decision);
        // The same content in another allocation is hashed again.
        let other = call(&memo, &pinned, &[Item::Bytes(buffer("a"))]);
        assert!(other.decision);
        assert_eq!(other.steps, [Step::Hashed]);
        // Different content is not covered by the earlier match.
        let changed = call(&memo, &pinned, &[Item::Bytes(buffer("z"))]);
        assert!(!changed.decision);
        assert_eq!(changed.steps, [Step::Hashed]);
        // And a later view with the pinned content matches again.
        assert!(call(&memo, &pinned, &[Item::Bytes(buffer("a"))]).decision);
    }

    #[test]
    fn a_remembered_mismatch_is_not_a_match() {
        let memo = PinMemo::new(1);
        let bytes = buffer("z");
        let modules = [Item::Bytes(bytes)];
        assert!(!call(&memo, &["a"], &modules).decision);
        let again = call(&memo, &["a"], &modules);
        assert!(!again.decision);
        assert_eq!(again.steps, [Step::Remembered]);
    }
}
