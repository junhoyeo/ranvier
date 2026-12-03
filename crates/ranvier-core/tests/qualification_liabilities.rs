//! Bounded financial specification, not a guest, signature check, native adapter or finalizer.
use ranvier_core::settlement_v2::{Digest, Kind, Leaf};
use ranvier_core::sha256::sha256;
use std::collections::BTreeSet;

// Two independent deposit records: (source/represented owner, amount, refund account,
// free-balance recovery account). One record per owner is a fixture bound only.
const AMOUNT: [u64; 2] = [3, 5];
const REFUND_TO: [u8; 2] = [1, 2];
const RECOVER_TO: [u8; 2] = [3, 4];
const INSTANCE: Digest = [70; 32];
const ASSET: Digest = [71; 32];

// Fixed authorized effects, not arbitrary amounts chosen by a relay. Distinct IDs
// even for a refund and a payment derived from the same owner's funds.
#[derive(Clone, Copy, Debug)]
struct Terms {
    owner: usize,
    kind: Kind,
    amount: u64,
    to: u8,
}
fn terms(intent: u8) -> Terms {
    let (owner, kind, amount, to) = match intent {
        0 | 1 => {
            let o = intent as usize;
            (o, Kind::Refund, AMOUNT[o], REFUND_TO[o])
        }
        2 => (0, Kind::Withdrawal, 1, 5),
        3 => (1, Kind::Provider, 2, 6),
        4 => (0, Kind::Burn, 1, 0), // preauthorized test allocation, not a fee schedule
        _ => unreachable!(),
    };
    Terms {
        owner,
        kind,
        amount,
        to,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Right {
    Issued(Digest, u64),
    Free(usize),
    Pending(usize),
}
#[derive(Clone, Copy, Debug)]
enum Step {
    Mint(usize),
    Refund(usize),
    Issue(u8),
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Book {
    log: Vec<usize>,
    cursor: usize,
    head: Digest,
    height: u64,
    free: [u64; 2],
    locked: [u64; 2],
    leaves: Vec<(Digest, Leaf)>,
    issued: [u64; 4],
    paid: [u64; 4],
    terminal: bool,
    spent: BTreeSet<Right>,
    x_free: u64,
    x_pending: u64,
    reserve: u64,
    delivered: [u64; 7], // index 0 is the irrevocable burn disposition
}

impl Book {
    fn deposited(&self) -> u64 {
        self.log.iter().map(|o| AMOUNT[*o]).sum()
    }
    fn owed(&self) -> u64 {
        self.deposited() - self.paid.iter().sum::<u64>() - self.x_free - self.x_pending
    }
    fn covered(&self) -> bool {
        self.reserve >= self.owed()
    }
    fn deposit(&mut self, o: usize) -> bool {
        if self.terminal || !self.covered() || self.log.contains(&o) {
            return false;
        }
        self.log.push(o);
        self.reserve += AMOUNT[o];
        true
    }
    fn freeze(&mut self) -> bool {
        if self.terminal {
            return false;
        }
        self.terminal = true;
        true
    }
    fn top_up(&mut self, amount: u64) {
        self.reserve += amount;
    }

    fn accept(&mut self, parent: Digest, step: Step) -> bool {
        if self.terminal || !self.covered() || parent != self.head {
            return false;
        }
        let (opcode, arg, intent) = match step {
            Step::Mint(o) | Step::Refund(o) => {
                if self.log.get(self.cursor) != Some(&o) {
                    return false;
                }
                self.cursor += 1;
                if matches!(step, Step::Mint(_)) {
                    // Model one unit as application-locked, with no qualified unwind.
                    self.free[o] += AMOUNT[o] - 1;
                    self.locked[o] += 1;
                    (0, o as u8, None)
                } else {
                    (1, o as u8, Some(o as u8))
                }
            }
            Step::Issue(i) => {
                if !(2..=4).contains(&i) || self.leaves.iter().any(|(_, l)| l.intent == [i; 32]) {
                    return false;
                }
                let t = terms(i);
                if self.free[t.owner] < t.amount {
                    return false;
                }
                self.free[t.owner] -= t.amount;
                (2, i, Some(i))
            }
        };
        // Unique modeled predecessor chain; not the Statement V2 ID. Exactly one
        // modeled execution step and at most one outbound leaf per transition.
        let mut input = parent.to_vec();
        input.extend([opcode, arg]);
        self.head = sha256(&input);
        self.height += 1;
        if let Some(i) = intent {
            let t = terms(i);
            self.issued[t.kind as usize] += t.amount;
            self.leaves.push((
                self.head,
                Leaf {
                    instance: INSTANCE,
                    asset: ASSET,
                    epoch: 0,
                    height: self.height,
                    index: 0,
                    intent: [i; 32],
                    kind: t.kind,
                    amount: t.amount,
                    beneficiary: [t.to; 32],
                },
            ));
        }
        true
    }
    fn settle(&mut self, right: Right, exact_native_success: bool) -> bool {
        if !self.covered() || self.spent.contains(&right) {
            return false;
        }
        let (amount, to, kind) = match right {
            Right::Issued(id, index) => {
                let Some((_, l)) = self
                    .leaves
                    .iter()
                    .find(|(h, l)| *h == id && l.index == index)
                else {
                    return false;
                };
                (l.amount, l.beneficiary[0], Some(l.kind))
            }
            Right::Free(o) if self.terminal => (self.free[o], RECOVER_TO[o], None),
            Right::Pending(o) if self.terminal && self.log[self.cursor..].contains(&o) => {
                (AMOUNT[o], REFUND_TO[o], None)
            }
            _ => return false,
        };
        if amount == 0 || !exact_native_success {
            return false;
        }
        self.reserve -= amount;
        self.delivered[to as usize] += amount;
        self.spent.insert(right);
        if let Some(k) = kind {
            self.paid[k as usize] += amount;
        } else if matches!(right, Right::Free(_)) {
            self.x_free += amount;
        } else {
            self.x_pending += amount;
        }
        true
    }
    fn rights(&self) -> Vec<Right> {
        let mut v: Vec<_> = self
            .leaves
            .iter()
            .map(|(h, l)| Right::Issued(*h, l.index))
            .collect();
        for o in 0..2 {
            v.push(Right::Pending(o));
            v.push(Right::Free(o));
        }
        v
    }
    fn check(&self) {
        let mut issued = [0; 4];
        let mut paid = [0; 4];
        let mut source_debits = [0; 2];
        let mut receipts = [0; 7];
        let mut intents = BTreeSet::new();
        let mut valid_spent = BTreeSet::new();
        let mut xf = 0;
        let mut xp = 0;
        for (h, l) in &self.leaves {
            let id = l.intent[0];
            let t = terms(id);
            assert!(intents.insert(id));
            assert_eq!(
                (
                    l.instance,
                    l.asset,
                    l.intent,
                    l.kind,
                    l.amount,
                    l.beneficiary
                ),
                (INSTANCE, ASSET, [id; 32], t.kind, t.amount, [t.to; 32])
            );
            assert!(l.bytes().is_some());
            source_debits[t.owner] += t.amount;
            issued[t.kind as usize] += t.amount;
            let r = Right::Issued(*h, l.index);
            if self.spent.contains(&r) {
                valid_spent.insert(r);
                paid[t.kind as usize] += t.amount;
                receipts[t.to as usize] += t.amount;
            }
        }
        let mut pending = 0;
        for o in 0..2 {
            let consumed = self.log[..self.cursor].contains(&o);
            let unconsumed = self.log[self.cursor..].contains(&o);
            assert_eq!(
                self.free[o] + self.locked[o] + source_debits[o],
                if consumed { AMOUNT[o] } else { 0 }
            );
            let minted = consumed && !intents.contains(&(o as u8));
            assert_eq!(self.locked[o], u64::from(minted));
            if unconsumed {
                pending += AMOUNT[o];
            }
            if self.spent.contains(&Right::Free(o)) {
                assert!(self.terminal && consumed && self.free[o] > 0);
                valid_spent.insert(Right::Free(o));
                receipts[RECOVER_TO[o] as usize] += self.free[o];
                xf += self.free[o];
            }
            if self.spent.contains(&Right::Pending(o)) {
                assert!(self.terminal && unconsumed);
                valid_spent.insert(Right::Pending(o));
                receipts[REFUND_TO[o] as usize] += AMOUNT[o];
                xp += AMOUNT[o];
            }
        }
        assert_eq!(
            (
                &self.spent,
                self.delivered,
                self.issued,
                self.paid,
                self.x_free,
                self.x_pending
            ),
            (&valid_spent, receipts, issued, paid, xf, xp)
        );
        let supply = self.free.iter().chain(&self.locked).sum::<u64>();
        let outstanding: u64 = issued.iter().zip(paid).map(|(i, p)| i - p).sum();
        assert_eq!(self.owed(), supply - xf + outstanding + (pending - xp));
    }
}

fn rejected(b: &mut Book, f: impl FnOnce(&mut Book) -> bool) {
    let before = b.clone();
    assert!(!f(b));
    assert_eq!(*b, before);
}

#[test]
fn historical_prefix_and_competing_successors() {
    let mut b = Book::default();
    assert!(b.deposit(0));
    let parent = b.head;
    let consume_first = Step::Mint(0);
    let competing = Step::Refund(0);
    assert!(b.deposit(1));
    rejected(&mut b, |s| s.deposit(0));
    rejected(&mut b, |s| s.accept(parent, Step::Mint(1))); // no skipping FIFO
    assert!(b.accept(parent, consume_first));
    rejected(&mut b, |s| s.accept(parent, competing));
    assert!(b.accept(b.head, Step::Issue(2)));
    let accepted = b.head;
    let leaf = Right::Issued(accepted, 0);
    rejected(&mut b, |s| s.accept(accepted, Step::Issue(2))); // duplicate intent, current predecessor
    rejected(&mut b, |s| s.settle(leaf, false));
    assert!(b.settle(leaf, true));
    rejected(&mut b, |s| s.settle(leaf, true));
    assert!(b.accept(accepted, Step::Mint(1))); // independent claim did not stale candidate
    rejected(&mut b, |s| s.settle(Right::Issued(accepted, 1), true));
    assert_eq!(b.delivered[5], 1);
    b.check();
}

// Enumerate all executable orderings of the two deposits, their alternative
// consumes, and the three fixed spending intents. At each prefix, freeze and
// enumerate every ordering of all authorized remaining claims. No random seed.
#[derive(Default)]
struct Counts {
    prefixes: usize,
    terminal_orders: usize,
    normal_claims: usize,
}
fn recovery(b: &Book, counts: &mut Counts) {
    b.check();
    let mut advanced = false;
    for right in b.rights() {
        let mut child = b.clone();
        rejected(&mut child, |s| s.settle(right, false));
        if child.settle(right, true) {
            advanced = true;
            assert_eq!(
                (
                    child.height,
                    child.head,
                    child.free,
                    child.locked,
                    child.issued
                ),
                (b.height, b.head, b.free, b.locked, b.issued)
            );
            rejected(&mut child, |s| s.settle(right, true));
            recovery(&child, counts);
        } else {
            assert_eq!(child, *b);
        }
    }
    if !advanced {
        assert_eq!(b.owed(), b.locked.iter().sum::<u64>());
        assert_eq!(b.reserve, b.owed());
        counts.terminal_orders += 1;
    }
}
fn schedules(b: &Book, counts: &mut Counts) {
    b.check();
    assert_eq!(b.reserve, b.owed());
    counts.prefixes += 1;
    let mut frozen = b.clone();
    assert!(frozen.freeze());
    rejected(&mut frozen, |s| s.freeze());
    rejected(&mut frozen, |s| s.deposit(0));
    rejected(&mut frozen, |s| s.accept(s.head, Step::Mint(0)));
    recovery(&frozen, counts);
    for o in 0..2 {
        let mut child = b.clone();
        if child.deposit(o) {
            schedules(&child, counts);
        }
    }
    for step in [
        Step::Mint(0),
        Step::Mint(1),
        Step::Refund(0),
        Step::Refund(1),
        Step::Issue(2),
        Step::Issue(3),
        Step::Issue(4),
    ] {
        let mut child = b.clone();
        if child.accept(b.head, step) {
            schedules(&child, counts);
        }
    }
    // A successful normal claim may precede or follow any further issue/deposit.
    for (h, l) in &b.leaves {
        let right = Right::Issued(*h, l.index);
        let mut child = b.clone();
        rejected(&mut child, |s| s.settle(right, false));
        if child.settle(right, true) {
            counts.normal_claims += 1;
            schedules(&child, counts);
        }
    }
}
#[test]
fn bounded_interleavings() {
    let mut counts = Counts::default();
    schedules(&Book::default(), &mut counts);
    println!("{} normal history prefixes, {} normal claim edges, {} completed terminal schedules (histories, not unique states)",
             counts.prefixes,counts.normal_claims,counts.terminal_orders);
}

#[test]
fn deficit_and_unissued_top_up() {
    let mut b = Book::default();
    assert!(b.deposit(0));
    assert!(b.accept(b.head, Step::Mint(0)));
    assert!(b.accept(b.head, Step::Issue(2)));
    let leaf = Right::Issued(b.head, 0);
    let deposit_cut = b.clone();
    assert!(b.deposit(1));
    b.reserve -= 2;
    b.check();
    assert!(!b.covered());
    let mut missing = deposit_cut;
    missing.reserve -= 2;
    rejected(&mut missing, |s| s.deposit(1));
    rejected(&mut b, |s| s.accept(s.head, Step::Refund(1)));
    rejected(&mut b, |s| s.settle(leaf, true));
    assert!(b.freeze());
    b.top_up(1);
    assert!(!b.covered());
    for right in [leaf, Right::Free(0), Right::Pending(1)] {
        rejected(&mut b, |s| s.settle(right, true));
    }
    let before = b.clone();
    b.top_up(2);
    assert!(b.covered());
    assert_eq!(
        b,
        Book {
            reserve: before.reserve + 2,
            ..before
        }
    );
    for right in [Right::Free(0), leaf, Right::Pending(1)] {
        rejected(&mut b, |s| s.settle(right, false));
        assert!(b.settle(right, true));
        rejected(&mut b, |s| s.settle(right, true));
        b.check();
    }
    assert_eq!((b.reserve, b.owed()), (2, 1)); // one unissued surplus; one locked liability
    assert_eq!(b.delivered, [0, 0, 5, 1, 0, 1, 0]);
}
