use debar_platform::input::{InputError, ObjectBytes};

use crate::accounts::{AfterTheWindow, BytesInUse};
use crate::after_an_archives_end::first_byte_not_zero;
use crate::cpio::after_the_end::entry_the_end_cuts;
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
                let rest = within(archive, found, length);
                match entry_the_end_cuts(archive, rest)? {
                    Some(cut) if each(rest.up_to(cut.header_at)) == AfterTheWindow::GoOn => {
                        each(cut.data)
                    }
                    Some(_) => AfterTheWindow::Stop,
                    None => each(rest),
                };
            }
            break;
        }
        let Some(parsed) = layout.parse(header).ok().filter(|_| is_whole) else {
            each(within(archive, at, length));
            break;
        };
        let name_at = at.saturating_add(header.length());
        let name = within(archive, name_at, u64::from(parsed.name_size));
        let read = name_read(archive, name)?;
        trailer_seen |= is_the_trailer(&read.as_an_entrys_name());
        let data_at = name_at.saturating_add(layout.name_with_padding(parsed.name_size));
        let data = within(archive, data_at, u64::from(parsed.file_size));
        if each(read.past_the_name) == AfterTheWindow::Stop || each(data) == AfterTheWindow::Stop {
            break;
        }
        at = data_at.saturating_add(layout.data_and_padding(parsed.file_size));
    }
    Ok(BytesInUse::Stated)
}

struct NameRead {
    bytes: Vec<u8>,
    past_the_name: ObjectWindow,
}

impl NameRead {
    fn as_an_entrys_name(&self) -> Vec<u8> {
        let read = usize::try_from(LONGEST_NAME_READ).unwrap_or(usize::MAX);
        cleaned(self.bytes.get(..read).unwrap_or(&self.bytes))
    }
}

fn name_read(archive: &Object<'_>, name: ObjectWindow) -> Result<NameRead, InputError> {
    let longest = LONGEST_PATH.saturating_add(1);
    let mut bytes = vec![0; usize::try_from(name.length.min(longest)).unwrap_or(0)];
    archive.read_at(name.offset, &mut bytes)?;
    let ended_at = bytes.iter().position(|byte| *byte == 0);
    let held = match ended_at {
        Some(ended_at) => u64::try_from(ended_at).unwrap_or(u64::MAX),
        None if name.length > longest => 0,
        None => name.length,
    };
    Ok(NameRead {
        bytes,
        past_the_name: within(archive, name.offset.saturating_add(held), name.length)
            .up_to(name.end()),
    })
}

fn within(archive: &Object<'_>, offset: u64, length: u64) -> ObjectWindow {
    let offset = offset.min(archive.length());
    ObjectWindow {
        offset,
        length: length.min(archive.length().saturating_sub(offset)),
    }
}
