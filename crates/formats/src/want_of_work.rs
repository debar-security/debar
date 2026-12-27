use debar_platform::input::InputError;

use crate::context::ModuleContext;
use crate::limits::Limit;
use crate::module::ModuleError;

pub fn left_out_for_want_of_work(
    error: ModuleError,
    context: &mut ModuleContext,
) -> Result<(), ModuleError> {
    if !matches!(error, ModuleError::Input(InputError::WorkSpent)) || context.scan_stopped() {
        return Err(error);
    }
    context.reached_beyond_the_reference(Limit::AddedScanTime);
    Ok(())
}
