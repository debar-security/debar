use debar_matching::ByteWork;
use debar_platform::input::ObjectBytes;
use memchr::memmem;

use crate::module::ObjectWindow;
use crate::object::Object;
use crate::onenote::bytes::{Cursor, Read};

const HEADER: [u8; 16] = [
    0xe7, 0x16, 0xe3, 0xbd, 0x65, 0x26, 0x11, 0x45, 0xa4, 0xc4, 0x8d, 0x4d, 0x0b, 0x7a, 0x9e, 0xac,
];
const HEADER_LENGTH: u64 = 36;
const READ_AT_ONCE: u64 = 4096;
const UNITS_FOR_A_MARK: u64 = 16;
const BYTES_OF_NEAR_MARKS_FOR_A_UNIT: u64 = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FileData {
    data_at: u64,
    declared: u64,
}

impl FileData {
    fn as_the_reference_reads_it(&self, length: u64) -> Option<ObjectWindow> {
        let declared = self.declared & u64::from(u32::MAX);
        let end = self.data_at.checked_add(declared)?;
        (end <= length).then_some(ObjectWindow {
            offset: self.data_at,
            length: declared,
        })
    }
}

fn file_data_at(object: &Object<'_>, at: u64) -> Read<Option<FileData>> {
    let mut header = Cursor::between(object, at, u64::MAX);
    if header.left() < HEADER_LENGTH || header.take()? != HEADER {
        return Ok(None);
    }
    let declared = header.u64()?;
    Ok(Some(FileData {
        data_at: at.saturating_add(HEADER_LENGTH),
        declared,
    }))
}

struct Marks {
    piece: Vec<u8>,
    piece_at: u64,
}

impl Marks {
    const fn none_read() -> Self {
        Self {
            piece: Vec::new(),
            piece_at: 0,
        }
    }

    fn next(&mut self, object: &Object<'_>, from: u64) -> Read<Option<u64>> {
        let mut from = from;
        loop {
            object.work().charge_within_the_budget(UNITS_FOR_A_MARK)?;
            let held = from
                .checked_sub(self.piece_at)
                .and_then(|skipped| usize::try_from(skipped).ok())
                .and_then(|skipped| self.piece.get(skipped..))
                .filter(|held| held.len() >= HEADER.len());
            if let Some(held) = held {
                if let Some(found) = memmem::find(held, &HEADER) {
                    let found = u64::try_from(found).unwrap_or(u64::MAX);
                    return Ok(Some(from.saturating_add(found)));
                }
                let searched = held.len().saturating_sub(HEADER.len()).saturating_add(1);
                from = from.saturating_add(u64::try_from(searched).unwrap_or(u64::MAX));
            }
            let left = object.length().saturating_sub(from);
            if left < HEADER_LENGTH {
                return Ok(None);
            }
            let length = left.min(READ_AT_ONCE);
            object
                .work()
                .charge_bytes_within_the_budget(ByteWork::Searched, length)?;
            object
                .work()
                .charge_within_the_budget(length.div_ceil(BYTES_OF_NEAR_MARKS_FOR_A_UNIT))?;
            self.piece.resize(usize::try_from(length).unwrap_or(0), 0);
            self.piece_at = from;
            object.read_at(from, &mut self.piece)?;
        }
    }
}

pub struct SearchOfTheReference {
    marks: Marks,
    at: Option<u64>,
}

impl SearchOfTheReference {
    pub const fn from_the_start() -> Self {
        Self {
            marks: Marks::none_read(),
            at: Some(0),
        }
    }

    pub fn next(&mut self, object: &Object<'_>) -> Read<Option<ObjectWindow>> {
        let Some(from) = self.at.take() else {
            return Ok(None);
        };
        let Some(mark) = self.marks.next(object, from)? else {
            return Ok(None);
        };
        let found = file_data_at(object, mark)?
            .and_then(|found| found.as_the_reference_reads_it(object.length()));
        self.at = found.map(|window| window.end());
        Ok(found)
    }
}
