//! Draft, value-free V2 encoding. No verification, admission, or custody authority.

pub type Digest = [u8; 32];

#[derive(Default)]
pub struct Prefix {
    pub count: u64,
    pub hash: Digest,
}

/// Publication-time L1 record, not the digest of a candidate statement or proof.
pub struct BatchPublicationV2 {
    pub instance: Digest,
    pub predecessor: Digest,
    pub epoch: u64,
    pub mode: u8,
    pub l1_height: u64,
    pub l1_timestamp_secs: u64,
    pub start: Prefix,
    pub end: u64,
    pub visible_tail: Prefix,
    pub ordered_inputs: Digest,
    pub policy: Digest,
}

impl BatchPublicationV2 {
    pub fn bytes(&self) -> Vec<u8> {
        let mut out = b"ranvier/qualification/batch-publication/v2\0".to_vec();
        out.extend(self.instance);
        out.extend(self.predecessor);
        out.extend(self.epoch.to_be_bytes());
        out.push(self.mode);
        out.extend(self.l1_height.to_be_bytes());
        out.extend(self.l1_timestamp_secs.to_be_bytes());
        out.extend(self.start.count.to_be_bytes());
        out.extend(self.start.hash);
        out.extend(self.end.to_be_bytes());
        out.extend(self.visible_tail.count.to_be_bytes());
        out.extend(self.visible_tail.hash);
        out.extend(self.ordered_inputs);
        out.extend(self.policy);
        out
    }
}

#[derive(Default)]
pub struct Boundary {
    pub version: u64,
    pub state_root: Digest,
    pub deposits: Prefix,
    pub deposited_prefix_amount: u128,
    pub forced: Prefix,
    pub merged_prefix: Digest,
    pub supply: u128,
    pub issued: [u128; 4],
}

impl Boundary {
    fn append(&self, out: &mut Vec<u8>) {
        out.extend(self.version.to_be_bytes());
        out.extend(self.state_root);
        out.extend(self.deposits.count.to_be_bytes());
        out.extend(self.deposits.hash);
        out.extend(self.deposited_prefix_amount.to_be_bytes());
        out.extend(self.forced.count.to_be_bytes());
        out.extend(self.forced.hash);
        out.extend(self.merged_prefix);
        out.extend(self.supply.to_be_bytes());
        for amount in self.issued {
            out.extend(amount.to_be_bytes());
        }
    }
}

#[derive(Default)]
pub struct Statement {
    pub instance: Digest,
    pub asset: Digest,
    pub predecessor: Digest,
    pub height: u64,
    pub epoch: u64,
    pub mode: u8,
    pub old: Boundary,
    pub new: Boundary,
    pub publication_record: Digest,
    pub ordered_inputs: Digest,
    pub context: Digest,
    pub effects: Digest,
    pub outbox_count: u64,
    pub outbox_root: Digest,
    pub outbox_amounts: [u128; 4],
    pub exit_entitlements: Digest,
}

impl Statement {
    pub fn bytes(&self) -> Vec<u8> {
        let mut out = b"ranvier/qualification/statement/v2\0".to_vec();
        out.extend(self.instance);
        out.extend(self.asset);
        out.extend(self.predecessor);
        out.extend(self.height.to_be_bytes());
        out.extend(self.epoch.to_be_bytes());
        out.push(self.mode);
        self.old.append(&mut out);
        self.new.append(&mut out);
        out.extend(self.publication_record);
        out.extend(self.ordered_inputs);
        out.extend(self.context);
        out.extend(self.effects);
        out.extend(self.outbox_count.to_be_bytes());
        out.extend(self.outbox_root);
        for amount in self.outbox_amounts {
            out.extend(amount.to_be_bytes());
        }
        out.extend(self.exit_entitlements);
        out
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Kind {
    Withdrawal,
    Refund,
    Provider,
    Burn,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Leaf {
    pub instance: Digest,
    pub asset: Digest,
    pub epoch: u64,
    pub height: u64,
    pub index: u64,
    pub intent: Digest,
    pub kind: Kind,
    pub amount: u64,
    /// Native beneficiary; all zero for the burn disposition only.
    pub beneficiary: Digest,
}

impl Leaf {
    pub fn bytes(&self) -> Option<Vec<u8>> {
        if self.amount == 0 || (self.kind == Kind::Burn) != (self.beneficiary == [0; 32]) {
            return None;
        }
        let mut out = b"ranvier/qualification/leaf/v2\0".to_vec();
        out.extend(self.instance);
        out.extend(self.asset);
        out.extend(self.epoch.to_be_bytes());
        out.extend(self.height.to_be_bytes());
        out.extend(self.index.to_be_bytes());
        out.extend(self.intent);
        out.push(self.kind as u8);
        out.extend(self.amount.to_be_bytes());
        out.extend(self.beneficiary);
        Some(out)
    }
}
