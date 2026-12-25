use debar_image::FoundBy;
use debar_platform::input::InputError;

use crate::byte_store::StoreError;
use crate::context::ModuleContext;
use crate::limits::Limit;
use crate::module::ModuleError;
use crate::object::Object;

pub fn read_beyond_the_reference<'o>(object: &Object<'o>, context: &ModuleContext) -> Object<'o> {
    match context.work_beyond_the_reference() {
        Some(work) => object.clone().read_again_and_metered_by(work),
        None => object.clone(),
    }
}

pub fn contained_beyond_the_reference<T>(
    found_by: FoundBy,
    read: Result<T, ModuleError>,
    context: &mut ModuleContext,
) -> Result<Option<T>, ModuleError> {
    if found_by == FoundBy::TheReference {
        return read.map(Some);
    }
    let limit = match read {
        Ok(read) => return Ok(Some(read)),
        Err(ModuleError::Input(InputError::WorkSpent)) if !context.scan_stopped() => {
            Limit::AddedScanTime
        }
        Err(ModuleError::Store(StoreError::Refused(limit))) => limit.of_extra_content(),
        Err(ModuleError::Input(failure)) if failure.ends_only_the_object_read() => {
            Limit::ExtraContentFailed
        }
        Err(failure) => return Err(failure),
    };
    context.reached_beyond_the_reference(limit);
    Ok(None)
}
