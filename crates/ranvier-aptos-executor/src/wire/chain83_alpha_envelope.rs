//! Local qualification composition, not an accepted head or a settlement statement.
use super::{chain83_alpha, chain83_local};
use anyhow::{ensure, Result};
use aptos_crypto::HashValue;

/// Context must be authenticated independently; this adapter does not infer it.
pub struct EffectsContext {
    pub instance: [u8; 32],
    pub epoch: u64,
    pub height: u64,
}

pub struct Projection {
    pub ordered_inputs: [u8; 32],
    pub outputs: [u8; 32],
    pub alpha_effects: [u8; 32],
    pub execution_spec_id: &'static str,
    pub fee_policy_id: &'static str,
    pub transition: chain83_alpha::Observation,
}

/// Checks the envelope against both independently supplied anchor and actual
/// parent, then executes the exact signed order and derives all outputs locally.
/// No VK, predecessor, accepted old boundary, or statement is supplied here.
pub fn execute(
    parent: &[u8],
    envelope: &[u8],
    anchor: &chain83_local::LocalBatchAnchor,
    pins: &chain83_alpha::TrustedPins,
    context: &EffectsContext,
) -> Result<Projection> {
    let checked = chain83_local::verify_chain83_local_batch(envelope, anchor)?;
    let actual = chain83_local::verify_chain83_local(parent, envelope)?;
    ensure!(
        checked.digest() == actual.digest(),
        "envelope digest mismatch"
    );
    ensure!(
        actual.parent_root() == pins.parent_root && actual.parent_version() == pins.parent_version,
        "external parent pin mismatch"
    );
    let signed = bcs::to_bytes(&actual.signed_batch_bcs()?)?;
    let transition = chain83_alpha::execute(parent, &signed, pins)?;
    let ordered_inputs = *actual.digest().as_ref();
    let outputs = *HashValue::sha3_256_of(&transition.outputs_bcs).as_ref();
    let alpha_effects = ranvier_core::alpha_effects::digest(
        &context.instance,
        context.epoch,
        context.height,
        &ordered_inputs,
        &outputs,
        transition.parent_root.as_ref(),
        transition.final_root.as_ref(),
        &transition.alpha_effects,
    );
    Ok(Projection {
        ordered_inputs,
        outputs,
        alpha_effects,
        execution_spec_id: chain83_local::CHAIN83_LOCAL_EXECUTION_SPEC_ID,
        fee_policy_id: chain83_local::CHAIN83_LOCAL_FEE_POLICY_ID,
        transition,
    })
}
