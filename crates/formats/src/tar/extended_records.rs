use debar_matching::ByteWork;
use debar_platform::input::{InputError, ObjectBytes};

use crate::module::ObjectWindow;
use crate::object::Object;

const LONGEST_EXTENDED_RECORD: usize = 96 * 1024;
const LONGEST_RECORD_START: usize = 32;
const RECORDS_READ_AT_ONCE: u64 = 192 * 1024;
const UNITS_FOR_A_RECORD: u64 = 4;
const SIZE: &[u8] = b"size";
const START_OF_A_SPARSE_FILES_KEYS: &[u8] = b"GNU.sparse.";
const OTHER_KEYS_OF_A_SPARSE_FILE: [&[u8]; 2] = [b"SCHILY.realsize", b"SUN.holesdata"];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StatedByRecords {
    pub every_byte_is_of_a_record: bool,
    pub size: StatedSize,
    pub of_a_sparse_file: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StatedSize {
    None,
    Of(u64),
    Unreadable,
}

impl StatedSize {
    pub const fn or(self, other: Self) -> Self {
        match self {
            Self::None => other,
            Self::Of(_) | Self::Unreadable => self,
        }
    }

    pub fn with(self, later: Self) -> Self {
        match (self, later) {
            (earlier, Self::None) => earlier,
            (Self::None, later) => later,
            (Self::Of(earlier), Self::Of(later)) if earlier == later => Self::Of(later),
            (Self::Of(_) | Self::Unreadable, Self::Of(_) | Self::Unreadable) => Self::Unreadable,
        }
    }

    fn written_as(value: &[u8]) -> Self {
        if value.is_empty() || !value.iter().all(u8::is_ascii_digit) {
            return Self::Unreadable;
        }
        std::str::from_utf8(value)
            .ok()
            .and_then(|digits| digits.parse().ok())
            .map_or(Self::Unreadable, Self::Of)
    }
}

pub fn stated_by_the_records_in(
    archive: &Object<'_>,
    data: ObjectWindow,
) -> Result<StatedByRecords, InputError> {
    let mut stated = StatedByRecords {
        every_byte_is_of_a_record: true,
        size: StatedSize::None,
        of_a_sparse_file: false,
    };
    let mut at = data.offset;
    let mut piece = Vec::new();
    while at < data.end() {
        let left = data.end().saturating_sub(at);
        let read = left.min(RECORDS_READ_AT_ONCE);
        archive
            .work()
            .charge_bytes_within_the_budget(ByteWork::Decoded, read)?;
        piece.resize(usize::try_from(read).unwrap_or(0), 0);
        archive.read_at(at, &mut piece)?;
        let mut whole = 0usize;
        while let Some(record) = piece.get(whole..).and_then(first_record) {
            archive
                .work()
                .charge_within_the_budget(UNITS_FOR_A_RECORD)?;
            stated.add(record);
            whole = whole.saturating_add(record.len());
        }
        if whole == 0 {
            stated.every_byte_is_of_a_record = false;
            break;
        }
        at = at.saturating_add(u64::try_from(whole).unwrap_or(u64::MAX));
    }
    Ok(stated)
}

impl StatedByRecords {
    fn add(&mut self, record: &[u8]) {
        let mut key_and_value = record
            .splitn(2, |byte| *byte == b' ')
            .nth(1)
            .unwrap_or_default()
            .splitn(2, |byte| *byte == b'=');
        let key = key_and_value.next().unwrap_or_default();
        let value = key_and_value.next().unwrap_or_default();
        if key == SIZE {
            let value = value.strip_suffix(b"\n").unwrap_or(value);
            self.size = self.size.with(StatedSize::written_as(value));
        }
        self.of_a_sparse_file |= key.starts_with(START_OF_A_SPARSE_FILES_KEYS)
            || OTHER_KEYS_OF_A_SPARSE_FILE.contains(&key);
    }
}

fn first_record(rest: &[u8]) -> Option<&[u8]> {
    rest.get(..record_length(rest)?)
        .filter(|record| record.ends_with(b"\n"))
}

fn record_length(rest: &[u8]) -> Option<usize> {
    let digits = rest
        .iter()
        .take(LONGEST_RECORD_START)
        .position(|byte| *byte == b' ')?;
    let length: usize = std::str::from_utf8(rest.get(..digits)?)
        .ok()?
        .parse()
        .ok()?;
    let shortest = digits.saturating_add(3);
    (shortest..=LONGEST_EXTENDED_RECORD)
        .contains(&length)
        .then_some(length)
}
