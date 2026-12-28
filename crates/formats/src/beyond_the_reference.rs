use std::collections::VecDeque;

use debar_image::FoundBy;

use crate::accounts::ContentOwed;
use crate::byte_store::StoreError;
use crate::context::ModuleContext;
use crate::limits::Limit;
use crate::module::{ModuleError, ModuleOutput, Part};
use crate::object::Object;

pub fn read_beyond_the_reference<'o>(object: &Object<'o>, context: &ModuleContext) -> Object<'o> {
    match context.work_beyond_the_reference() {
        Some(work) => object.clone().read_again_and_metered_by(work),
        None => object.clone(),
    }
}

pub fn hand_on_beyond_the_reference<'o>(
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
        Err(ModuleError::Input(failure)) if failure.ends_only_the_object_read() => {
            Limit::ExtraContentFailed
        }
        Err(error) => context.limit_leaving_out_for_want_of_work(error)?,
    };
    beyond.left_out_under(limit).settles(owed);
    context.name_what_was_left_out_of(beyond);
    Ok(())
}

pub const fn refused(limit: Limit) -> ModuleError {
    ModuleError::Store(StoreError::Refused(limit))
}

pub fn contained_beyond_the_reference<T>(
    found_by: FoundBy,
    read: Result<T, ModuleError>,
    context: &mut ModuleContext,
) -> Result<Option<T>, ModuleError> {
    if found_by == FoundBy::TheReference {
        return read.map(Some);
    }
    match read_or_limit_beyond_the_reference(read, context)? {
        Ok(read) => Ok(Some(read)),
        Err(limit) => {
            context.reached_beyond_the_reference(limit);
            Ok(None)
        }
    }
}

pub fn read_or_limit_beyond_the_reference<T>(
    read: Result<T, ModuleError>,
    context: &ModuleContext,
) -> Result<Result<T, Limit>, ModuleError> {
    Ok(Err(match read {
        Ok(read) => return Ok(Ok(read)),
        Err(ModuleError::Store(StoreError::Refused(limit))) => {
            context.limit_of_extra_content(limit)
        }
        Err(ModuleError::Input(failure)) if failure.ends_only_the_object_read() => {
            Limit::ExtraContentFailed
        }
        Err(failure) => context.limit_leaving_out_for_want_of_work(failure)?,
    }))
}
