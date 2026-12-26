use debar_platform::input::{InputError, ObjectBytes};

use crate::after_an_archives_end::behind_the_blanks;
use crate::little_endian::{Fields, read_within};
use crate::module::ObjectWindow;
use crate::object::Object;

const HEADER_BYTES: u64 = 8;
const UNITS_FOR_A_RECORD: u64 = 48;
const START_OF_THE_FILE: u16 = 0xf001;
const MACROS: u16 = 0xf007;
const END_OF_THE_FILE: u16 = 0xf00b;
const KEYS_AND_COMMANDS: u16 = 0xf00d;
const BYTES_BEFORE_A_SIGNATURE: u64 = 16;
const ZLIB_HEADER_BYTES: u64 = 2;
const USUAL_STARTS: [u64; 2] = [0x32, 0x22a];
const START_SOUGHT_WITHIN: u64 = 4 * 1024;
const BYTES_SOUGHT_FOR_A_UNIT: u64 = 16;

pub struct Place {
    pub starts_at: u64,
    pub is_said_by_a_record: bool,
}

pub struct PlacesOfPackedData {
    record_at: u64,
    a_record_said_one: bool,
    unread: bool,
    bytes_of_no_record_from: Option<u64>,
    looks_like_one: Option<u64>,
    may_be_a_text: bool,
}

struct Record {
    kind: u16,
    contents: ObjectWindow,
}

impl PlacesOfPackedData {
    pub fn of(file: &Object<'_>, first_record_at: u64) -> Result<Self, InputError> {
        let first_bytes = bytes_searched(file, 0)?;
        let usual_start = USUAL_STARTS.into_iter().find(|start| {
            usize::try_from(*start)
                .ok()
                .and_then(|at| first_bytes.get(at..at.checked_add(2)?))
                .is_some_and(starts_a_zlib_stream)
        });
        Ok(Self {
            record_at: first_record_at,
            a_record_said_one: false,
            unread: true,
            bytes_of_no_record_from: None,
            looks_like_one: usual_start
                .or_else(|| first_start_of_a_zlib_stream(&first_bytes, first_record_at)),
            may_be_a_text: !first_bytes.contains(&0),
        })
    }

    pub fn next(&mut self, file: &Object<'_>) -> Result<Option<Place>, InputError> {
        let mut behind_a_signature = None;
        while let Some(record) = record_at(self.record_at, file)? {
            let end = record.contents.end();
            if let START_OF_THE_FILE | KEYS_AND_COMMANDS | END_OF_THE_FILE = record.kind {
                self.record_at = end;
                self.unread &= record.kind != END_OF_THE_FILE;
                continue;
            }
            let said = what_a_record_says(&record, file)?;
            let Some(starts_at) = said.data_starts_at else {
                if record.kind == MACROS {
                    self.unread = true;
                    let searched = bytes_searched(file, said.signature_ends_at)?;
                    behind_a_signature = first_start_of_a_zlib_stream(&searched, 0)
                        .map(|at| said.signature_ends_at.saturating_add(at));
                }
                break;
            };
            self.record_at = end;
            self.a_record_said_one = true;
            self.unread = false;
            return Ok(Some(Place {
                starts_at,
                is_said_by_a_record: true,
            }));
        }
        if self.record_at != file.length() {
            if !self.unread {
                self.bytes_of_no_record_from.get_or_insert(self.record_at);
            }
            self.record_at = file.length();
        }
        Ok(behind_a_signature
            .or_else(|| self.looks_like_one.take())
            .map(|starts_at| Place {
                starts_at,
                is_said_by_a_record: false,
            }))
    }

    pub fn unpacked(&mut self, place: &Place, lies: ObjectWindow, is_sound: bool) {
        let is_what_the_file_packs = place.is_said_by_a_record || !self.a_record_said_one;
        if is_sound && is_what_the_file_packs && self.record_at != lies.end() {
            self.bytes_of_no_record_from.get_or_insert(lies.end());
        }
        self.record_at = self.record_at.max(lies.end());
        self.looks_like_one = self
            .looks_like_one
            .filter(|at| !(lies.offset..lies.end()).contains(at));
    }

    pub fn bytes_of_no_record(
        &self,
        file: &Object<'_>,
    ) -> Result<Option<ObjectWindow>, InputError> {
        let Some(from) = self
            .bytes_of_no_record_from
            .filter(|from| *from < file.length())
        else {
            return Ok(None);
        };
        Ok(behind_the_blanks(file, from)?.map(|blanks| ObjectWindow {
            offset: blanks.first_other_byte_at,
            length: file.length().saturating_sub(blanks.first_other_byte_at),
        }))
    }

    pub const fn leave_something_unread(&self) -> bool {
        self.unread && !self.may_be_a_text
    }
}

fn record_at(at: u64, file: &Object<'_>) -> Result<Option<Record>, InputError> {
    file.work().charge_within_the_budget(UNITS_FOR_A_RECORD)?;
    Ok(read_within(file, at, HEADER_BYTES)?.map(|header| {
        let fields = Fields::of(&header);
        Record {
            kind: fields.u16_at(2),
            contents: ObjectWindow {
                offset: at.saturating_add(HEADER_BYTES),
                length: u64::from(fields.u32_at(4)),
            },
        }
    }))
}

struct SaidByARecord {
    signature_ends_at: u64,
    data_starts_at: Option<u64>,
}

fn what_a_record_says(record: &Record, file: &Object<'_>) -> Result<SaidByARecord, InputError> {
    let contents = record.contents;
    let Some(said) = read_within(file, contents.offset, BYTES_BEFORE_A_SIGNATURE)? else {
        return Ok(SaidByARecord {
            signature_ends_at: contents.offset,
            data_starts_at: None,
        });
    };
    let fields = Fields::of(&said);
    let signature_ends_at = contents
        .offset
        .saturating_add(BYTES_BEFORE_A_SIGNATURE)
        .saturating_add(u64::from(fields.u32_at(8)));
    let start = signature_ends_at.saturating_add(u64::from(fields.u32_at(0)));
    let is_within_the_record = start.saturating_add(ZLIB_HEADER_BYTES) <= contents.end();
    let starts_there = is_within_the_record
        && read_within(file, start, ZLIB_HEADER_BYTES)?
            .is_some_and(|bytes| starts_a_zlib_stream(&bytes));
    Ok(SaidByARecord {
        signature_ends_at,
        data_starts_at: starts_there.then_some(start),
    })
}

fn bytes_searched(file: &Object<'_>, from: u64) -> Result<Vec<u8>, InputError> {
    let length = file.length().saturating_sub(from).min(START_SOUGHT_WITHIN);
    file.work()
        .charge_within_the_budget(length.div_ceil(BYTES_SOUGHT_FOR_A_UNIT))?;
    let mut searched = vec![0u8; usize::try_from(length).unwrap_or(0)];
    if length > 0 {
        file.read_at(from, &mut searched)?;
    }
    Ok(searched)
}

fn first_start_of_a_zlib_stream(bytes: &[u8], from: u64) -> Option<u64> {
    (0u64..)
        .zip(bytes.windows(2))
        .skip_while(|(at, _)| *at < from)
        .find(|(_, bytes)| starts_a_zlib_stream(bytes))
        .map(|(at, _)| at)
}

fn starts_a_zlib_stream(bytes: &[u8]) -> bool {
    let [method, flags] = *bytes else {
        return false;
    };
    method & 0x0f == 8
        && method >> 4 <= 7
        && flags & 0x20 == 0
        && u16::from_be_bytes([method, flags]).is_multiple_of(31)
}
