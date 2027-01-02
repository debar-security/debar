use debar_image::FoundBy;
use debar_platform::input::InputError;

use crate::beyond_the_reference::contained_beyond_the_reference;
use crate::context::ModuleContext;
use crate::module::{ModuleError, Part, PartBytes, PartRole};
use crate::pdf::extraction::{PageText, PageTextBytes, page_text_bytes};

pub enum ReadAlone<T> {
    Whole(T),
    LeftOut,
    WorkIsSpent,
}

pub fn read_alone<T>(
    read: Result<T, ModuleError>,
    context: &mut ModuleContext,
) -> Result<ReadAlone<T>, ModuleError> {
    let work_is_spent = matches!(read, Err(ModuleError::Input(InputError::WorkSpent)));
    let read = contained_beyond_the_reference(FoundBy::DebarAlone, read, context)?;
    Ok(match read {
        Some(read) => ReadAlone::Whole(read),
        None if work_is_spent => ReadAlone::WorkIsSpent,
        None => ReadAlone::LeftOut,
    })
}

pub fn page_text_alone(
    page_text: PageText<'_>,
    context: &mut ModuleContext,
) -> Option<Result<PageTextBytes, ModuleError>> {
    let mut beyond = context.beyond_the_reference()?;
    let bytes = page_text_bytes(page_text, &mut beyond);
    context.name_what_was_left_out_of(beyond);
    Some(bytes)
}

pub const fn found_by_debar_alone(bytes: PartBytes<'_>) -> Part<'_> {
    Part {
        bytes,
        role: PartRole::Child {
            kind: None,
            found_by: FoundBy::DebarAlone,
        },
    }
}
