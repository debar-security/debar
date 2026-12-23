use debar_platform::input::{InputError, ObjectBytes};

use crate::accounts::{AfterTheWindow, BytesInUse};
use crate::arj::as_the_format_states_it::{Place, Stands, step_at};
use crate::arj::header_searches::ArjHeaderSearches;
use crate::arj::headers::Stated;
use crate::module::ObjectWindow;
use crate::object::Object;

pub fn bytes_in_use(
    archive: &Object<'_>,
    each: &mut dyn FnMut(ObjectWindow) -> AfterTheWindow,
) -> Result<BytesInUse, InputError> {
    let mut searches = ArjHeaderSearches::default();
    let mut next = Some(Place::THE_START);
    while let Some(place) = next {
        let step = step_at(archive, place, &mut searches)?;
        next = step.next;
        let windows = match &step.stands {
            Stands::AnArchive(stated) => [stated.comment, stated.extended, None],
            Stands::AMember(stated) => [
                stated.comment,
                stated.extended,
                Some(data_of(archive, stated)),
            ],
            Stands::Damage => [
                Some(within(archive, place.at, archive.length())),
                None,
                None,
            ],
            Stands::TheEnd => [None; 3],
        };
        for window in windows.into_iter().flatten() {
            if window.length > 0 && each(window) == AfterTheWindow::Stop {
                return Ok(BytesInUse::Stated);
            }
        }
    }
    Ok(BytesInUse::Stated)
}

fn data_of(archive: &Object<'_>, stated: &Stated) -> ObjectWindow {
    within(archive, stated.member.data_at, stated.member.packed_size)
}

fn within(archive: &Object<'_>, offset: u64, length: u64) -> ObjectWindow {
    ObjectWindow {
        offset,
        length: archive.length().saturating_sub(offset).min(length),
    }
}
