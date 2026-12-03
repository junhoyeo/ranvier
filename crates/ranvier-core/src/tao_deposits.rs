//! A guest recomputes the consumed suffix with these bytes. Acceptance additionally
//! requires that the old prefix is in the accepted predecessor and the end is an
//! independently authenticated, mature historical prefix from the same L1 vault.
//! This hash alone authenticates neither finality nor the right to issue TaoCoin.
use crate::sha256::Sha256;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TaoDeposit {
    pub move_receiver: [u8; 32],
    pub native_refund_account: [u8; 32],
    pub amount_rao: u64,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DepositPrefix {
    pub count: u64,
    pub digest: [u8; 32],
    pub cumulative_rao: u128,
}

impl DepositPrefix {
    pub fn append(self, instance: &[u8; 32], deposit: &TaoDeposit) -> Option<Self> {
        if deposit.amount_rao == 0 {
            return None;
        }
        let count = self.count.checked_add(1)?;
        let cumulative_rao = self.cumulative_rao.checked_add(deposit.amount_rao.into())?;
        let mut h = Sha256::new();
        h.update(b"ranvier/tao-deposit/v1\0");
        h.update(instance);
        h.update(&self.digest);
        h.update(&self.count.to_be_bytes());
        h.update(&deposit.move_receiver);
        h.update(&deposit.native_refund_account);
        h.update(&deposit.amount_rao.to_be_bytes());
        Some(Self {
            count,
            digest: h.finish(),
            cumulative_rao,
        })
    }

    pub fn verifies_suffix(
        self,
        instance: &[u8; 32],
        deposits: &[TaoDeposit],
        expected_end: Self,
    ) -> bool {
        deposits.iter().try_fold(self, |p, d| p.append(instance, d)) == Some(expected_end)
    }
}
