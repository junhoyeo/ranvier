//! Bytes for a narrow, fixture-specific Alpha effects commitment.
//! These functions encode facts only. The caller must derive them from a
//! verified VM transition; hashing caller-supplied rows proves nothing.
use crate::sha256::Sha256;

pub const DOMAIN: &[u8] = b"ranvier/qualification/fixture-alpha-effects/v1\0";
pub type Digest = [u8; 32];
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PaymentState {
    pub vault: u64,
    pub grant_remaining: u64,
    pub receipts: u64,
    pub nonce0_used: bool,
    pub nonce1_used: bool,
    pub payee_balance: u64,
}
impl PaymentState {
    fn append(self, h: &mut Sha256) {
        h.update(&self.vault.to_be_bytes());
        h.update(&self.grant_remaining.to_be_bytes());
        h.update(&self.receipts.to_be_bytes());
        h.update(&[u8::from(self.nonce0_used), u8::from(self.nonce1_used)]);
        h.update(&self.payee_balance.to_be_bytes());
    }
}
/// One ordered, already verified fixture transaction effect. Status is 0 for
/// success, 1 for kept Move abort; abort_code is zero on success.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PaymentEffect {
    pub signed_sha3: Digest,
    pub asset_type_bcs_sha3: Digest,
    pub metadata: Digest,
    pub fixture_module_sha3: Digest,
    pub vault_module_sha3: Digest,
    pub owner: Digest,
    pub agent: Digest,
    pub sponsor: Digest,
    pub payee: Digest,
    pub sequence: u64,
    pub nonce: u64,
    pub requested: u64,
    pub paid: u64,
    pub grant_id: u64,
    pub grant_total: u64,
    pub status: u8,
    pub abort_code: u64,
    pub before: PaymentState,
    pub after: PaymentState,
}
impl PaymentEffect {
    /// Append the canonical effect-row encoding to an existing SHA-256 stream.
    /// This does not establish an accepted statement or authenticate its context.
    pub fn append(&self, h: &mut Sha256) {
        for v in [
            &self.signed_sha3,
            &self.asset_type_bcs_sha3,
            &self.metadata,
            &self.fixture_module_sha3,
            &self.vault_module_sha3,
            &self.owner,
            &self.agent,
            &self.sponsor,
            &self.payee,
        ] {
            h.update(v);
        }
        for v in [
            self.sequence,
            self.nonce,
            self.requested,
            self.paid,
            self.grant_id,
            self.grant_total,
        ] {
            h.update(&v.to_be_bytes());
        }
        h.update(&[self.status]);
        h.update(&self.abort_code.to_be_bytes());
        self.before.append(h);
        self.after.append(h);
    }
}
/// Fixed-width, BE preimage in effect order. `instance`, epoch and height are
/// public transition context; all other fields must be derived by the guest.
#[allow(clippy::too_many_arguments)] // the preimage is fixed-width by spec; field order is consensus
pub fn digest(
    instance: &Digest,
    epoch: u64,
    height: u64,
    batch_sha3: &Digest,
    outputs_sha3: &Digest,
    pre_root: &Digest,
    post_root: &Digest,
    effects: &[PaymentEffect],
) -> Digest {
    let mut h = Sha256::new();
    h.update(DOMAIN);
    h.update(instance);
    h.update(&epoch.to_be_bytes());
    h.update(&height.to_be_bytes());
    for v in [batch_sha3, outputs_sha3, pre_root, post_root] {
        h.update(v);
    }
    h.update(&(effects.len() as u64).to_be_bytes());
    for effect in effects {
        effect.append(&mut h);
    }
    h.finish()
}
