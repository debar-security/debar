use debar_platform::input::{InputError, ObjectBytes};

use crate::accounts::{AfterTheWindow, BytesInUse};
use crate::after_an_archives_end::first_byte_not_zero;
use crate::cpio::header::{LARGEST_HEADER_BYTES, Layout};
use crate::cpio::name::{LONGEST_NAME_READ, cleaned, is_the_trailer};
use crate::module::ObjectWindow;
use crate::object::Object;
use crate::unix_path::LONGEST_PATH;

const UNITS_FOR_A_HEADER: u64 = 128;

pub fn bytes_in_use(
    archive: &Object<'_>,
    layout: Layout,
    each: &mut dyn FnMut(ObjectWindow) -> AfterTheWindow,
) -> Result<BytesInUse, InputError> {
    let length = archive.length();
    let mut at = 0u64;
    let mut trailer_seen = false;
    let mut buffer = [0u8; LARGEST_HEADER_BYTES];
    let header = buffer.get_mut(..layout.header_bytes()).unwrap_or_default();
    while at < length {
        archive
            .work()
            .charge_within_the_budget(UNITS_FOR_A_HEADER)?;
        header.fill(0);
        let present = header
            .len()
            .min(usize::try_from(length.saturating_sub(at)).unwrap_or(0));
        let is_whole = present == header.len();
        archive.read_at(at, header.get_mut(..present).unwrap_or_default())?;
        if trailer_seen && layout.magic_is_zero(header) {
            if let Some(found) = first_byte_not_zero(archive, at)? {
                each(within(archive, found, length));
            }
            break;
        }
        let Some(parsed) = layout.parse(header).ok().filter(|_| is_whole) else {
            each(within(archive, at, length));
            break;
        };
        let name_at = at.saturating_add(header.length());
        let name = within(archive, name_at, u64::from(parsed.name_size));
        trailer_seen |= is_the_trailers_name(archive, name)?;
        let data_at = name_at.saturating_add(layout.name_with_padding(parsed.name_size));
        let data = within(archive, data_at, u64::from(parsed.file_size));
        let holds_more_than_a_name = name.length > LONGEST_PATH.saturating_add(1);
        if holds_more_than_a_name && each(name) == AfterTheWindow::Stop
            || each(data) == AfterTheWindow::Stop
        {
            break;
        }
        at = data_at.saturating_add(layout.data_and_padding(parsed.file_size));
    }
    Ok(BytesInUse::Stated)
}

fn is_the_trailers_name(archive: &Object<'_>, name: ObjectWindow) -> Result<bool, InputError> {
    let read = name.length.min(LONGEST_NAME_READ);
    let mut bytes = vec![0; usize::try_from(read).unwrap_or(0)];
    archive.read_at(name.offset, &mut bytes)?;
    Ok(is_the_trailer(&cleaned(&bytes)))
}

fn within(archive: &Object<'_>, offset: u64, length: u64) -> ObjectWindow {
    let offset = offset.min(archive.length());
    ObjectWindow {
        offset,
        length: length.min(archive.length().saturating_sub(offset)),
    }
}
