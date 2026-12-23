use debar_platform::input::{InputError, ObjectBytes};

use crate::accounts::{AfterTheWindow, BytesInUse};
use crate::lha::after_the_walk::{SearchedArchive, after_the_walk};
use crate::lha::headers::{Header, Read, header_the_reference_reads_at};
use crate::lha::texts_beside_a_member::{beside_the_base_name, unread_in};
use crate::module::ObjectWindow;
use crate::object::Object;

type Each<'e> = &'e mut dyn FnMut(ObjectWindow) -> AfterTheWindow;

pub fn bytes_in_use(archive: &Object<'_>, each: Each<'_>) -> Result<BytesInUse, InputError> {
    let mut at = 0u64;
    while let Read::Header(header) = header_the_reference_reads_at(archive, at)? {
        if in_use_by(archive, &header, each)? == AfterTheWindow::Stop {
            return Ok(BytesInUse::Stated);
        }
        at = header.ends_at();
    }
    let mut searched = SearchedArchive::of(archive.length());
    loop {
        let after = after_the_walk(archive, at, &mut searched)?;
        if let Some(unread) = after.unread
            && each(unread) == AfterTheWindow::Stop
        {
            break;
        }
        let Some(header) = after.next else {
            break;
        };
        if in_use_by(archive, &header, each)? == AfterTheWindow::Stop {
            break;
        }
        at = header.ends_at();
    }
    Ok(BytesInUse::Stated)
}

fn in_use_by(
    archive: &Object<'_>,
    header: &Header,
    each: Each<'_>,
) -> Result<AfterTheWindow, InputError> {
    for window in beside_the_base_name(archive, header)?.into_iter().flatten() {
        if each(window) == AfterTheWindow::Stop {
            return Ok(AfterTheWindow::Stop);
        }
    }
    let mut extensions = header.extensions;
    while let Some(extension) = extensions.next_in(archive)? {
        if let Some(window) = unread_in(archive, header, &extension)?
            && each(window) == AfterTheWindow::Stop
        {
            return Ok(AfterTheWindow::Stop);
        }
    }
    let data = header.data_in(archive);
    if data.length == 0 {
        return Ok(AfterTheWindow::GoOn);
    }
    Ok(each(data))
}
