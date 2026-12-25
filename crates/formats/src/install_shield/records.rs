use debar_platform::input::InputError;

use crate::install_shield::cabinet_tables::starts_like_a_cabinet;
use crate::install_shield::read_ahead::ReadAhead;
use crate::module::ObjectWindow;
use crate::object::Object;

const STRINGS: usize = 4;
const STRING_LOOKED_FOR_WITHIN: usize = 2048;
const READ_AT_ONCE: u64 = 8192;
const UNITS_FOR_A_RECORD: u64 = 16;
const STRING_BYTES_FOR_A_UNIT: usize = 2;
const NUMBERED_NAME_STARTS: &[u8] = b"data";
const HEADER_NAME_ENDS: &[u8] = b"1.hdr";
const CABINET_NAME_ENDS: &[u8] = b".cab";
const HIGHEST_CABINET_NUMBER: u64 = 65_535;
const LONGEST_PATH_OF_WINDOWS: usize = 260;
const SHORTEST_NAME_OF_A_FILE: usize = 3;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LastRecord {
    IsFollowedByAByte,
    MayEndTheObject,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NamedAs {
    TheHeader,
    TheCabinet(u32),
    AnyOtherFile,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum LooksLike {
    AnyRecord,
    AFileWithAPath,
    AFileOfAnInstaller,
}

pub struct Record {
    pub name: Vec<u8>,
    pub named_as: NamedAs,
    looks_like: LooksLike,
    name_is_plain: bool,
    pub strings_hold_more_than_a_path: bool,
    pub data: ObjectWindow,
}

impl Record {
    pub fn is_named_and_holds_something(&self) -> bool {
        self.data.length > 0 && !self.name.is_empty() && self.name_is_plain
    }

    pub fn holds_a_marked_cabinet(&self, object: &Object<'_>) -> Result<bool, InputError> {
        if self.named_as == NamedAs::AnyOtherFile {
            return Ok(false);
        }
        starts_like_a_cabinet(object, self.data)
    }

    pub fn is_plausibly_a_file(&self) -> bool {
        self.looks_like >= LooksLike::AFileWithAPath && !self.name.is_empty() && self.name_is_plain
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Evidence {
    None,
    OneFile,
    AnInstaller,
}

#[derive(Debug, Clone, Copy)]
pub struct EvidenceOfAnInstaller {
    so_far: Evidence,
}

impl EvidenceOfAnInstaller {
    pub const fn none_yet() -> Self {
        Self {
            so_far: Evidence::None,
        }
    }

    pub fn is_enough(self) -> bool {
        self.so_far == Evidence::AnInstaller
    }

    pub const fn a_mark_was_seen(&mut self) {
        self.so_far = Evidence::AnInstaller;
    }

    pub fn note(&mut self, record: &Record, object: &Object<'_>) -> Result<(), InputError> {
        if self.is_enough() {
            return Ok(());
        }
        let is_a_file =
            record.is_named_and_holds_something() && record.name.len() >= SHORTEST_NAME_OF_A_FILE;
        if record.looks_like == LooksLike::AFileOfAnInstaller
            || (is_a_file && self.so_far == Evidence::OneFile)
            || record.holds_a_marked_cabinet(object)?
        {
            self.so_far = Evidence::AnInstaller;
        } else {
            self.so_far = if is_a_file {
                Evidence::OneFile
            } else {
                Evidence::None
            };
        }
        Ok(())
    }
}

fn is_evidently_a_file(name: &[u8], path: &[u8], version: &[u8]) -> bool {
    let has_an_extension = name
        .iter()
        .rposition(|byte| *byte == b'.')
        .is_some_and(|at| at > 0 && at.saturating_add(1) < name.len());
    has_an_extension
        && is_plain(name)
        && is_plain(path)
        && !path.is_empty()
        && version
            .iter()
            .all(|byte| byte.is_ascii_digit() || matches!(byte, b'.' | b',' | b' '))
}

fn is_plain(text: &[u8]) -> bool {
    text.len() <= LONGEST_PATH_OF_WINDOWS && text.iter().all(|byte| *byte >= b' ')
}

fn named_as(name: &[u8]) -> NamedAs {
    let Some((start, rest)) = name.split_at_checked(NUMBERED_NAME_STARTS.len()) else {
        return NamedAs::AnyOtherFile;
    };
    if !start.eq_ignore_ascii_case(NUMBERED_NAME_STARTS) {
        return NamedAs::AnyOtherFile;
    }
    if rest.eq_ignore_ascii_case(HEADER_NAME_ENDS) {
        return NamedAs::TheHeader;
    }
    match number_at_the_start_of(rest) {
        Some((number @ 1..=HIGHEST_CABINET_NUMBER, end))
            if end.eq_ignore_ascii_case(CABINET_NAME_ENDS) =>
        {
            u32::try_from(number).map_or(NamedAs::AnyOtherFile, NamedAs::TheCabinet)
        }
        _ => NamedAs::AnyOtherFile,
    }
}

fn number_at_the_start_of(text: &[u8]) -> Option<(u64, &[u8])> {
    let text = after_the_blanks(text);
    let (negative, digits) = match text.split_first() {
        Some((b'-', rest)) => (true, rest),
        Some((b'+', rest)) => (false, rest),
        _ => (false, text),
    };
    let count = digits
        .iter()
        .take_while(|byte| byte.is_ascii_digit())
        .count();
    let (digits, rest) = digits.split_at_checked(count)?;
    if digits.is_empty() {
        return None;
    }
    let leading_zeros = digits.iter().take_while(|digit| **digit == b'0').count();
    let mut number = 0u64;
    for digit in digits.iter().skip(leading_zeros) {
        number = number
            .saturating_mul(10)
            .saturating_add(u64::from(digit.saturating_sub(b'0')));
        if number >= i64::MAX.unsigned_abs() || (negative && number > 0) {
            return None;
        }
    }
    Some((number, rest))
}

fn after_the_blanks(text: &[u8]) -> &[u8] {
    let blanks = text
        .iter()
        .take_while(|byte| matches!(byte, b' ' | b'\t'..=b'\r'))
        .count();
    text.get(blanks..).unwrap_or_default()
}

pub struct Records<'o> {
    ahead: ReadAhead<'o>,
    next_at: u64,
    last_record: LastRecord,
    cabinet_cut_short: Option<ObjectWindow>,
}

struct Strings {
    ends: [usize; STRINGS],
}

impl<'o> Records<'o> {
    pub const fn starting_at(object: Object<'o>, next_at: u64, last_record: LastRecord) -> Self {
        Self {
            ahead: ReadAhead::of(object, READ_AT_ONCE),
            next_at,
            last_record,
            cabinet_cut_short: None,
        }
    }

    pub const fn next_at(&self) -> u64 {
        self.next_at
    }

    pub fn ended_at_a_cabinet_cut_short(&self, object: &Object<'_>) -> Result<bool, InputError> {
        match self.cabinet_cut_short {
            Some(what_is_left) => starts_like_a_cabinet(object, what_is_left),
            None => Ok(false),
        }
    }

    fn charge_looking_at(&self, bytes: usize) -> Result<(), InputError> {
        self.ahead.charge(
            UNITS_FOR_A_RECORD.saturating_add(as_count(bytes.div_ceil(STRING_BYTES_FOR_A_UNIT))),
        )
    }

    pub fn next(&mut self) -> Result<Option<Record>, InputError> {
        let at = self.next_at;
        let left = self.ahead.length().saturating_sub(at);
        if left == 0 {
            return Ok(None);
        }
        let mut looked = strings_in(self.ahead.as_much_as_is_held(at));
        if looked.is_err() {
            self.charge_looking_at(looked.map_or_else(|scanned| scanned, |_| 0))?;
            self.ahead.refill(at)?;
            looked = strings_in(self.ahead.as_much_as_is_held(at));
        }
        let strings = match looked {
            Ok(strings) => strings,
            Err(scanned) => {
                self.charge_looking_at(scanned)?;
                return Ok(None);
            }
        };
        let [name_ends, path_ends, version_ends, size_ends] = strings.ends;
        let strings_length = size_ends.saturating_add(1);
        self.charge_looking_at(strings_length)?;
        let held = self.ahead.as_much_as_is_held(at);
        let size = held
            .get(version_ends.saturating_add(1)..size_ends)
            .and_then(number_at_the_start_of);
        let Some((length, [])) = size else {
            return Ok(None);
        };
        let strings_length = as_count(strings_length);
        let end = strings_length.saturating_add(length);
        let fits = match self.last_record {
            LastRecord::IsFollowedByAByte => end < left,
            LastRecord::MayEndTheObject => end <= left,
        };
        let name = held.get(..name_ends).unwrap_or_default().to_vec();
        if !fits {
            self.cabinet_cut_short =
                (named_as(&name) != NamedAs::AnyOtherFile).then_some(ObjectWindow {
                    offset: at.saturating_add(strings_length),
                    length: left.saturating_sub(strings_length),
                });
            return Ok(None);
        }
        let text =
            |from: usize, to: usize| held.get(from.saturating_add(1)..to).unwrap_or_default();
        let path = text(name_ends, path_ends);
        let looks_like =
            if length > 0 && is_evidently_a_file(&name, path, text(path_ends, version_ends)) {
                LooksLike::AFileOfAnInstaller
            } else if path.is_empty() {
                LooksLike::AnyRecord
            } else {
                LooksLike::AFileWithAPath
            };
        self.next_at = at.saturating_add(end);
        Ok(Some(Record {
            named_as: named_as(&name),
            name_is_plain: is_plain(&name),
            looks_like,
            name,
            strings_hold_more_than_a_path: held
                .get(..size_ends)
                .unwrap_or_default()
                .split(|byte| *byte == 0)
                .any(|text| !is_plain(text)),
            data: ObjectWindow {
                offset: at.saturating_add(strings_length),
                length,
            },
        }))
    }
}

fn strings_in(held: &[u8]) -> Result<Strings, usize> {
    let mut ends = [0; STRINGS];
    let mut start = 0usize;
    for end in &mut ends {
        let looked_at = held.get(start..).unwrap_or_default();
        let looked_at = looked_at
            .get(..STRING_LOOKED_FOR_WITHIN)
            .unwrap_or(looked_at);
        let Some(length) = looked_at.iter().position(|byte| *byte == 0) else {
            return Err(start.saturating_add(looked_at.len()));
        };
        *end = start.saturating_add(length);
        start = end.saturating_add(1);
    }
    Ok(Strings { ends })
}

fn as_count(length: usize) -> u64 {
    u64::try_from(length).unwrap_or(u64::MAX)
}
