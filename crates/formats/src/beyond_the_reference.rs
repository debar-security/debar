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
    match read {
        Ok(read) => Ok(Some(read)),
        Err(ModuleError::Input(InputError::WorkSpent))
            if found_by == FoundBy::DebarAlone && !context.scan_stopped() =>
        {
            context.reached_beyond_the_reference(Limit::AddedScanTime);
            Ok(None)
        }
        Err(ModuleError::Store(StoreError::Refused(limit))) if found_by == FoundBy::DebarAlone => {
            context.reached_beyond_the_reference(limit);
            Ok(None)
        }
        Err(ModuleError::Input(failure))
            if found_by == FoundBy::DebarAlone && failure.ends_only_the_object_read() =>
        {
            context.reached_beyond_the_reference(Limit::ExtraContentFailed);
            Ok(None)
        }
        Err(failure) => Err(failure),
    }
}
