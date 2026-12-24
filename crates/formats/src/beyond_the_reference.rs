use std::collections::VecDeque;

use debar_platform::input::InputError;

use crate::accounts::ContentOwed;
use crate::byte_store::StoreError;
use crate::context::ModuleContext;
use crate::limits::Limit;
use crate::module::{ModuleError, ModuleOutput, Part};

pub fn read_beyond_the_reference<'o>(
    context: &mut ModuleContext,
    ready: &mut VecDeque<ModuleOutput<'o>>,
    it_is_nothing: fn(ContentOwed),
    read: impl FnOnce(&mut ModuleContext) -> Result<Option<Part<'o>>, ModuleError>,
) -> Result<(), ModuleError> {
    let Some(mut beyond) = context.beyond_the_reference() else {
        return Ok(());
    };
    let owed = beyond.content_owed();
    let made = match beyond.no_place_beyond_the_reference() {
        Some(limit) => Err(refused(limit)),
        None => read(&mut beyond),
    };
    let limit = match made {
        Ok(Some(part)) => {
            context.name_what_was_left_out_of(beyond);
            ready.push_back(owed.handed_on_as(part));
            return Ok(());
        }
        Ok(None) => {
            it_is_nothing(owed);
            context.name_what_was_left_out_of(beyond);
            return Ok(());
        }
        Err(ModuleError::Store(StoreError::Refused(limit))) => limit,
        Err(ModuleError::Input(InputError::WorkSpent)) if !context.scan_stopped() => {
            Limit::AddedScanTime
        }
        Err(error) => return Err(error),
    };
    beyond.left_out_under(limit).settles(owed);
    context.name_what_was_left_out_of(beyond);
    Ok(())
}

pub const fn refused(limit: Limit) -> ModuleError {
    ModuleError::Store(StoreError::Refused(limit))
}
