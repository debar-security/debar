use std::collections::BTreeSet;

use debar_platform::input::{InputError, ObjectBytes as _};

use crate::little_endian::{Fields, read_within};
use crate::object::Object;
use crate::zip::decoded::Method;
use crate::zip::headers::{BZIP2, DEFLATED, DEFLATED_64, ENCRYPTED, LOCAL_HEADER_LENGTH, Record};
use crate::zip::imploded::ImplodedShape;
use crate::zip::listed_passwords::encrypted_data::{CheckBytes, ENCRYPTION_HEADER_LENGTH};

pub const STORED: u16 = 0;
const IMPLODED: u16 = 6;
const LARGE_IMPLODE_WINDOW: u16 = 0x0002;
const IMPLODED_LITERAL_CODE: u16 = 0x0004;
pub const SIZES_IN_A_DATA_DESCRIPTOR: u16 = 0x0008;
const STRONG_ENCRYPTION: u16 = 0x0040;
const FIELDS_ENCRYPTED: u16 = 0x2000;
pub const DATA_DESCRIPTOR_MAGIC: [u8; 4] = *b"PK\x07\x08";
const HALF_OF_A_CHECK: u32 = 16;
const BYTES_BEHIND_THE_DATA_READ: u64 = 8;

pub const fn is_traditional(flags: u16) -> bool {
    flags & (ENCRYPTED | STRONG_ENCRYPTION | FIELDS_ENCRYPTED) == ENCRYPTED
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HowPacked {
    Stored,
    By(Method),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct ReadOneWay {
    pub data_at: u64,
    pub packed: u64,
    pub method: u16,
    shape: u16,
    real_where_reading_goes_by_it: u64,
}

impl ReadOneWay {
    pub fn of(data_at: u64, packed: u64, method: u16, flags: u16, real: u64) -> Option<Self> {
        let content_packed = packed.checked_sub(ENCRYPTION_HEADER_LENGTH)?;
        let (shape, real_where_reading_goes_by_it) = match method {
            STORED => (0, u64::from(content_packed < real)),
            DEFLATED | DEFLATED_64 | BZIP2 => (0, 0),
            IMPLODED => (flags & (LARGE_IMPLODE_WINDOW | IMPLODED_LITERAL_CODE), real),
            _ => return None,
        };
        Some(Self {
            data_at,
            packed,
            method,
            shape,
            real_where_reading_goes_by_it,
        })
    }

    pub fn ways(&self) -> &'static [fn(&Self) -> HowPacked] {
        match self.method {
            STORED if self.real_where_reading_goes_by_it != 0 => {
                &[|_| HowPacked::By(Method::Deflate), |_| HowPacked::Stored]
            }
            STORED => &[|_| HowPacked::Stored],
            DEFLATED => &[|_| HowPacked::By(Method::Deflate)],
            DEFLATED_64 => &[|_| HowPacked::By(Method::Deflate64)],
            BZIP2 => &[|_| HowPacked::By(Method::Bzip2)],
            _ => &[|read| {
                HowPacked::By(Method::Implode {
                    shape: ImplodedShape {
                        large_window: read.shape & LARGE_IMPLODE_WINDOW != 0,
                        literal_code: read.shape & IMPLODED_LITERAL_CODE != 0,
                    },
                    declared_size: read.real_where_reading_goes_by_it,
                })
            }],
        }
    }

    pub const fn packed_content(&self) -> u64 {
        self.packed.saturating_sub(ENCRYPTION_HEADER_LENGTH)
    }

    pub const fn says_its_data_is_compressed(&self) -> bool {
        self.method != STORED
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Statement {
    pub read: ReadOneWay,
    pub position: u64,
    pub first_position: u64,
    pub check: CheckBytes,
    pub checks_told: [Option<u32>; 3],
}

impl Statement {
    pub fn of(
        record: &Record,
        position: u64,
        archive: &Object<'_>,
    ) -> Result<Option<Self>, InputError> {
        if !is_traditional(record.flags) || record.end() > archive.length() {
            return Ok(None);
        }
        let data_at = record.data_offset();
        let Some(read) = ReadOneWay::of(
            data_at,
            record.compressed_size,
            record.method,
            record.flags,
            record.real_size,
        ) else {
            return Ok(None);
        };
        let Some(header) = read_within(archive, record.offset, LOCAL_HEADER_LENGTH)? else {
            return Ok(None);
        };
        let header = Fields::of(&header);
        Ok(Some(Self {
            read,
            position,
            first_position: position,
            check: CheckBytes::told_by(&header),
            checks_told: checks_told(&header, record.end(), archive)?,
        }))
    }
}

pub fn told_with_nothing_there(header: &Fields<'_>) -> [u32; 2] {
    [0, u32::from(header.u16_at(10)) << HALF_OF_A_CHECK]
}

fn checks_told(
    header: &Fields<'_>,
    data_ends_at: u64,
    archive: &Object<'_>,
) -> Result<[Option<u32>; 3], InputError> {
    let follows_the_data = header.u16_at(6) & SIZES_IN_A_DATA_DESCRIPTOR != 0;
    let in_the_header = Some(header.u32_at(14))
        .filter(|check| !follows_the_data || !told_with_nothing_there(header).contains(check));
    let behind =
        read_within(archive, data_ends_at, BYTES_BEHIND_THE_DATA_READ)?.unwrap_or_default();
    let past_its_mark = behind
        .strip_prefix(DATA_DESCRIPTOR_MAGIC.as_slice())
        .map(|told| Fields::of(told).u32_at(0));
    let unmarked = (follows_the_data && behind.len() >= size_of::<u32>())
        .then(|| Fields::of(&behind).u32_at(0));
    Ok([in_the_header, past_its_mark, unmarked])
}

pub struct ToldOfOneReading {
    pub checks: BTreeSet<CheckBytes>,
    pub contents: BTreeSet<u32>,
}

impl ToldOfOneReading {
    pub fn by(statements: &[Statement]) -> Self {
        Self {
            checks: statements.iter().map(|told| told.check).collect(),
            contents: statements
                .iter()
                .flat_map(|told| told.checks_told)
                .flatten()
                .collect(),
        }
    }

    pub fn last_bytes(&self) -> BTreeSet<u8> {
        self.contents
            .iter()
            .map(|check| {
                let [.., last] = check.to_le_bytes();
                last
            })
            .chain(self.checks.iter().map(|check| check.last()))
            .collect()
    }
}
