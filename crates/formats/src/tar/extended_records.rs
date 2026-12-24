use debar_matching::ByteWork;
use debar_platform::input::{InputError, ObjectBytes};

use crate::module::ObjectWindow;
use crate::object::Object;
use crate::tar::header::{blocks_for, is_c_space};

const LONGEST_EXTENDED_RECORD: usize = 96 * 1024;
const LONGEST_RECORD_START: usize = 32;
const RECORDS_READ_AT_ONCE: u64 = 192 * 1024;
const UNITS_FOR_A_RECORD: u64 = 4;
const UNITS_FOR_A_LINE: u64 = 4;
const SEARCHED_AT_ONCE: u64 = 64 * 1024;
const LONGEST_START_OF_A_LINE: usize = 128;
const LONGEST_KEY: usize = 16;
const SIZE: &[u8] = b"size=";
const PATH: &[u8] = b"path=";
const KEYS_OF_A_SPARSE_FILE: [&[u8]; 3] = [b"GNU.sparse.", b"SCHILY.realsize=", b"SUN.holesdata="];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StatedInBlocks {
    pub size: StatedSize,
    pub names_a_folder: Option<bool>,
    pub of_a_sparse_file: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StatedSize {
    None,
    Of(u64),
    Unreadable,
}

impl StatedSize {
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

pub fn every_byte_is_of_a_record(
    archive: &Object<'_>,
    data: ObjectWindow,
) -> Result<bool, InputError> {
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
            whole = whole.saturating_add(record.len());
        }
        if whole == 0 {
            return Ok(false);
        }
        at = at.saturating_add(u64::try_from(whole).unwrap_or(u64::MAX));
    }
    Ok(true)
}

pub fn stated_in_the_blocks_of(
    archive: &Object<'_>,
    data: ObjectWindow,
) -> Result<StatedInBlocks, InputError> {
    let mut stated = StatedInBlocks {
        size: StatedSize::None,
        names_a_folder: None,
        of_a_sparse_file: false,
    };
    let end = data
        .offset
        .saturating_add(blocks_for(data.length))
        .min(archive.length());
    let mut at = data.offset;
    let mut piece = Vec::new();
    let mut start_of_a_line = Vec::with_capacity(LONGEST_START_OF_A_LINE);
    let mut last_of_a_line = None;
    while at < end {
        let read = end.saturating_sub(at).min(SEARCHED_AT_ONCE);
        archive
            .work()
            .charge_bytes_within_the_budget(ByteWork::Decoded, read)?;
        piece.resize(usize::try_from(read).unwrap_or(0), 0);
        archive.read_at(at, &mut piece)?;
        let written = piece
            .iter()
            .rposition(|byte| *byte != 0)
            .map_or(0, |last| last.saturating_add(1));
        let ends_in_zeros = written < piece.len();
        let mut lines = piece
            .get(..written)
            .unwrap_or_default()
            .split(|byte| matches!(byte, b'\n' | 0))
            .peekable();
        while let Some(line) = lines.next() {
            archive.work().charge_within_the_budget(UNITS_FOR_A_LINE)?;
            let room = LONGEST_START_OF_A_LINE.saturating_sub(start_of_a_line.len());
            start_of_a_line.extend_from_slice(line.get(..room).unwrap_or(line));
            last_of_a_line = line.last().copied().or(last_of_a_line);
            if ends_in_zeros || lines.peek().is_some() {
                stated.add(&start_of_a_line, last_of_a_line.take());
                start_of_a_line.clear();
            }
        }
        at = at.saturating_add(read);
    }
    stated.add(&start_of_a_line, last_of_a_line);
    Ok(stated)
}

impl StatedInBlocks {
    fn add(&mut self, line: &[u8], last: Option<u8>) {
        let is_cut = line.len() == LONGEST_START_OF_A_LINE;
        let Some(key_and_value) = after_a_length(line) else {
            return;
        };
        let may_hold_any_key = is_cut && key_and_value.len() < LONGEST_KEY;
        if key_and_value.starts_with(PATH) {
            self.names_a_folder = Some(last == Some(b'/') || self.names_a_folder.unwrap_or(false));
        }
        if may_hold_any_key {
            self.size = StatedSize::Unreadable;
        } else if let Some(value) = key_and_value.strip_prefix(SIZE) {
            self.size = self.size.with(if is_cut {
                StatedSize::Unreadable
            } else {
                StatedSize::written_as(value)
            });
        }
        self.of_a_sparse_file |= KEYS_OF_A_SPARSE_FILE
            .iter()
            .any(|key| key_and_value.starts_with(key));
    }
}

fn after_a_length(line: &[u8]) -> Option<&[u8]> {
    let is_of_a_length = |byte: &u8| byte.is_ascii_digit() || *byte == b'+' || is_c_space(*byte);
    let length = line.iter().take_while(|byte| is_of_a_length(byte)).count();
    let (length, key_and_value) = line.split_at_checked(length)?;
    let is_a_length = length.iter().any(u8::is_ascii_digit)
        && length.last().is_some_and(|byte| is_c_space(*byte));
    let is_all_there_is = key_and_value.is_empty() && !length.is_empty();
    (is_a_length || is_all_there_is).then_some(key_and_value)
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
