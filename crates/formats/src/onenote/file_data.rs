use debar_matching::ByteWork;
use debar_platform::input::ObjectBytes;
use memchr::memmem;

use crate::module::ObjectWindow;
use crate::object::Object;
use crate::onenote::bytes::{Cursor, Read};

const HEADER: [u8; 16] = [
    0xe7, 0x16, 0xe3, 0xbd, 0x65, 0x26, 0x11, 0x45, 0xa4, 0xc4, 0x8d, 0x4d, 0x0b, 0x7a, 0x9e, 0xac,
];
const FOOTER: [u8; 16] = [
    0x22, 0xa7, 0xfb, 0x71, 0x79, 0x0f, 0x0b, 0x4a, 0xbb, 0x13, 0x89, 0x92, 0x56, 0x42, 0x6b, 0x24,
];
const HEADER_LENGTH: u64 = 36;
const READ_AT_ONCE: u64 = 4096;
const UNITS_FOR_A_MARK: u64 = 16;
const BYTES_OF_NEAR_MARKS_FOR_A_UNIT: u64 = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileData {
    pub data_at: u64,
    pub declared: u64,
    pub footer_at: u64,
}

impl FileData {
    pub fn as_the_reference_reads_it(&self, length: u64) -> Option<ObjectWindow> {
        let declared = self.declared & u64::from(u32::MAX);
        let end = self.data_at.checked_add(declared)?;
        (end <= length).then_some(ObjectWindow {
            offset: self.data_at,
            length: declared,
        })
    }

    pub const fn end(&self) -> u64 {
        self.footer_at.saturating_add(16)
    }

    pub fn whole_in(&self, object: &Object<'_>) -> Read<Option<ObjectWindow>> {
        let mut footer = Cursor::between(object, self.footer_at, u64::MAX);
        if footer.left() < 16 || footer.take()? != FOOTER {
            return Ok(None);
        }
        Ok(Some(ObjectWindow {
            offset: self.data_at,
            length: self.declared,
        }))
    }
}

pub fn file_data_at(object: &Object<'_>, at: u64) -> Read<Option<FileData>> {
    let mut header = Cursor::between(object, at, u64::MAX);
    if header.left() < HEADER_LENGTH || header.take()? != HEADER {
        return Ok(None);
    }
    let declared = header.u64()?;
    let data_at = at.saturating_add(HEADER_LENGTH);
    let padding = HEADER_LENGTH.wrapping_add(declared).wrapping_neg() & 0b111;
    Ok(Some(FileData {
        data_at,
        declared,
        footer_at: data_at.saturating_add(declared).saturating_add(padding),
    }))
}

pub struct Marks {
    piece: Vec<u8>,
    piece_at: u64,
}

impl Marks {
    pub const fn none_read() -> Self {
        Self {
            piece: Vec::new(),
            piece_at: 0,
        }
    }

    pub fn next(&mut self, object: &Object<'_>, from: u64) -> Read<Option<u64>> {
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
