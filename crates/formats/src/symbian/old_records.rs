use debar_platform::input::{InputError, ObjectBytes};

use crate::little_endian::{Fields, read_within};
use crate::module::ObjectWindow;
use crate::object::Object;

const HEADER_AT: u64 = 16;
pub const HEADER_BYTES_THE_REFERENCE_READS: u64 = 68;
pub const HEADER_END_FOR_THE_REFERENCE: u64 = HEADER_AT + HEADER_BYTES_THE_REFERENCE_READS;
const FIRST_VERSION_HEADER_END: u64 = 68;
const LATER_HEADER_END: u64 = 100;
const FIRST_LATER_VERSION: u32 = 200;
const FILES_ARE_NOT_PACKED: u16 = 0x0008;
const UNITS_FOR_A_RECORD: u64 = 16;
const WORDS_FOR_A_UNIT: u64 = 1;
const BYTES_OF_A_WORD: u64 = 4;

pub const NULL_FILE: u32 = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    pub languages: u16,
    pub files: u16,
    pub required_packages: u16,
    pub capabilities: u16,
    pub version: u32,
    pub flags: u16,
    pub languages_at: u64,
    pub records_at: u64,
    pub required_packages_at: u64,
    pub certificates_at: u64,
    pub names_at: u64,
    pub signature_at: u64,
    pub capabilities_at: u64,
}

impl Header {
    pub fn of(object: &Object<'_>) -> Result<Option<Self>, InputError> {
        let length = object
            .length()
            .saturating_sub(HEADER_AT)
            .min(HEADER_BYTES_THE_REFERENCE_READS);
        if HEADER_AT.saturating_add(length) < FIRST_VERSION_HEADER_END {
            return Ok(None);
        }
        let Some(bytes) = read_within(object, HEADER_AT, length)? else {
            return Ok(None);
        };
        let fields = Fields::of(&bytes);
        let place = |at: usize| u64::from(fields.u32_at(at));
        Ok(Some(Self {
            languages: fields.u16_at(2),
            files: fields.u16_at(4),
            required_packages: fields.u16_at(6),
            capabilities: fields.u16_at(14),
            version: fields.u32_at(16),
            flags: fields.u16_at(20),
            languages_at: place(32),
            records_at: place(36),
            required_packages_at: place(40),
            certificates_at: place(44),
            names_at: place(48),
            signature_at: place(52),
            capabilities_at: place(56),
        }))
    }

    pub const fn files_are_packed(&self) -> bool {
        self.flags & FILES_ARE_NOT_PACKED == 0
    }

    pub const fn is_of_the_first_version(&self) -> bool {
        self.version < FIRST_LATER_VERSION
    }

    pub const fn is_read_alike(&self) -> bool {
        self.languages == 1 && !self.is_of_the_first_version()
    }

    pub const fn end(&self) -> u64 {
        if self.is_of_the_first_version() {
            FIRST_VERSION_HEADER_END
        } else {
            LATER_HEADER_END
        }
    }
}

pub struct Words<'o> {
    object: Object<'o>,
    at: u64,
}

impl<'o> Words<'o> {
    pub const fn from(object: Object<'o>, at: u64) -> Self {
        Self { object, at }
    }

    pub const fn at(&self) -> u64 {
        self.at
    }

    pub const fn skip(&mut self, bytes: u64) {
        self.at = self.at.saturating_add(bytes);
    }

    pub fn passed_over(&mut self, count: u16) -> Option<Self> {
        let length = u64::from(count).saturating_mul(BYTES_OF_A_WORD);
        if length > self.object.length().saturating_sub(self.at) {
            return None;
        }
        let passed_over = Self::from(self.object.clone(), self.at);
        self.skip(length);
        Some(passed_over)
    }

    pub fn next(&mut self) -> Result<Option<u32>, InputError> {
        Ok(self.several(1)?.and_then(|words| words.first().copied()))
    }

    pub fn several(&mut self, count: u16) -> Result<Option<Vec<u32>>, InputError> {
        let words = u64::from(count);
        self.object.work().charge_within_the_budget(
            UNITS_FOR_A_RECORD.saturating_add(words.div_ceil(WORDS_FOR_A_UNIT)),
        )?;
        let length = words.saturating_mul(BYTES_OF_A_WORD);
        let Some(bytes) = read_within(&self.object, self.at, length)? else {
            return Ok(None);
        };
        self.skip(length);
        Ok(Some(
            bytes
                .as_chunks::<4>()
                .0
                .iter()
                .map(|word| u32::from_le_bytes(*word))
                .collect(),
        ))
    }
}

pub fn window(length: u32, offset: u32) -> ObjectWindow {
    ObjectWindow {
        offset: u64::from(offset),
        length: u64::from(length),
    }
}
