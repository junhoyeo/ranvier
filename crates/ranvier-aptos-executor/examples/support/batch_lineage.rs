// SPDX-License-Identifier: AGPL-3.0-or-later
//! Select an explicitly compiled host diagnostic. Normal replay always uses retained pins.
use ranvier_aptos_executor::{
    authenticated_state::WitnessState,
    wire::{
        chain184_batch::{self, BatchContext, BatchObservation},
        chain83_alpha::TrustedPins,
    },
};

pub fn execute_batch(
    witness: &WitnessState,
    signed: &[u8],
    pins: &TrustedPins,
    context: &BatchContext,
) -> anyhow::Result<BatchObservation> {
    #[cfg(all(feature = "local-batch-fixtures", not(target_os = "zkvm")))]
    if std::env::var("RANVIER_CHAIN184_TESTLINEAGE").as_deref() == Ok("1") {
        return chain184_batch::execute_fixture_batch(witness, signed, pins, context);
    }
    chain184_batch::execute_batch(witness, signed, pins, context)
}
