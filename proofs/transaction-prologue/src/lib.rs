//! Signed transaction diagnostics. The payment body can run only after a successful system prologue.
mod abort_cleanup;
mod payment_entry;

use move_core_types::vm_status::VMStatus;
use move_vm_runtime::{module_traversal::TraversalContext, LoadedFunction, Loader};
use move_vm_types::gas::GasMeter;
use ranvier_signed_account_precheck::PrecheckedScript;

/// Only pass the retained sender bytes from this transaction's successful system prologue.
/// Neither equality with the sender nor this function establishes prologue authorization.
pub fn validate_payment_entry(
    tx: &PrecheckedScript,
    post_prologue_sender: &[u8],
    loader: &impl Loader,
    func: &LoadedFunction,
    meter: &mut impl GasMeter,
    traversal: &mut TraversalContext,
) -> Result<Vec<Vec<u8>>, VMStatus> {
    payment_entry::validate(
        tx.chain_id,
        tx.sender,
        &tx.script.code,
        &tx.script.ty_args,
        &tx.script.args,
        post_prologue_sender,
        loader,
        func,
        meter,
        traversal,
    )
}

mod driver;
pub use driver::{run, Stage};
