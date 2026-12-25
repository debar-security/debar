use debar_platform::input::{InputError, ObjectBytes};

use crate::byte_store::{Production, write_within};
use crate::deflate_decoder::{DeflateDecoder, DeflateStop};
use crate::install_shield::inflated_bytes::charge_inflated;
use crate::install_shield::scrambled_names::{NAME_BYTES, Unscrambler};
use crate::little_endian::{Fields, read_within};
use crate::module::{ModuleError, ObjectWindow};
use crate::object::Object;

pub const MARK_BYTES: u64 = 14;
pub const PACKAGE_HEADER_BYTES: u64 = 32;
pub const FILE_HEADER_BYTES: u64 = 312;
const FIRST_ZERO_AT: usize = 8;
const FLAGS_AT: usize = 260;
const ZLIB_HEADER_BYTES: u64 = 2;
const ZLIB_HEADER_DIVIDES_BY: u16 = 31;
const DATA_LENGTH_AT: usize = 268;
const NAMED_FILE_HEADER_BYTES: u64 = 24;
const NAMED_FLAGS_AT: usize = 4;
const NAMED_DATA_LENGTH_AT: usize = 10;
pub const LONGEST_NAME_BYTES: u64 = 520;
const MARK_GOES_ON_AT: u64 = 14 + 292;
const MARK_GOES_ON_FOR: u64 = 21;
const HIGHEST_KNOWN_FLAGS: u32 = 7;
const PIECE_BYTES: usize = 8192;
const UNSCRAMBLED_FOR_A_UNIT: u64 = 32;
const UNITS_FOR_A_FILE: u64 = 192;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NamesLie {
    InFieldsOfOneLength,
    BehindTheirOwnLength,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PackageHeader {
    Counts(u32),
    WithFieldsTheReferenceRefuses { count: u32 },
    CutShort,
}

pub fn package_header(
    object: &Object<'_>,
    marked_at: u64,
    names_lie: NamesLie,
) -> Result<PackageHeader, InputError> {
    let header_at = marked_at.saturating_add(MARK_BYTES);
    let Some(header) = read_within(object, header_at, PACKAGE_HEADER_BYTES)? else {
        return Ok(PackageHeader::CutShort);
    };
    let count = match names_lie {
        NamesLie::InFieldsOfOneLength => Fields::of(&header).u32_at(0),
        NamesLie::BehindTheirOwnLength => u32::from(Fields::of(&header).u16_at(0)),
    };
    let zeros = header.get(FIRST_ZERO_AT..).unwrap_or_default();
    Ok(if zeros.iter().all(|byte| *byte == 0) {
        PackageHeader::Counts(count)
    } else {
        PackageHeader::WithFieldsTheReferenceRefuses { count }
    })
}

pub fn is_opened_by_the_reference_at(object: &Object<'_>, at: u64) -> Result<bool, InputError> {
    let Some(start) = read_within(object, at.saturating_add(MARK_GOES_ON_AT), MARK_GOES_ON_FOR)?
    else {
        return Ok(false);
    };
    let fields = Fields::of(&start);
    Ok(fields.u32_at(0) == 6
        && fields.u32_at(4) == 0
        && fields.u32_at(16) == 0
        && start.last() == Some(&1))
}

pub struct EncodedFile {
    pub fields_read: [ObjectWindow; 3],
    pub data: ObjectWindow,
    pub is_stored: bool,
    pub is_encoded_in_a_known_way: bool,
    name: Vec<u8>,
}

impl EncodedFile {
    pub fn header_at(object: &Object<'_>, at: u64) -> Result<Option<Self>, InputError> {
        let Some(header) = read_within(object, at, FILE_HEADER_BYTES)? else {
            return Ok(None);
        };
        object.work().charge_within_the_budget(UNITS_FOR_A_FILE)?;
        let fields = Fields::of(&header);
        let name = header.get(..NAME_BYTES).unwrap_or_default();
        let name_ends = name
            .iter()
            .position(|byte| *byte == 0)
            .map_or(NAME_BYTES, |end| end.saturating_add(1));
        let low = u64::from(fields.u32_at(DATA_LENGTH_AT));
        let high = u64::from(fields.u32_at(DATA_LENGTH_AT.saturating_add(4)));
        Ok(Some(Self {
            fields_read: [
                field(at, 0, name_ends),
                field(at, FLAGS_AT, 4),
                field(at, DATA_LENGTH_AT, 8),
            ],
            is_stored: fields.u32_at(FLAGS_AT) == 0,
            is_encoded_in_a_known_way: fields.u32_at(FLAGS_AT) <= HIGHEST_KNOWN_FLAGS,
            data: ObjectWindow {
                offset: at.saturating_add(FILE_HEADER_BYTES),
                length: low | (high << 32),
            },
            name: name.get(..name_ends).unwrap_or_default().to_vec(),
        }))
    }

    pub fn behind_its_length_at(object: &Object<'_>, at: u64) -> Result<Option<Self>, InputError> {
        let Some(header) = read_within(object, at, NAMED_FILE_HEADER_BYTES)? else {
            return Ok(None);
        };
        object.work().charge_within_the_budget(UNITS_FOR_A_FILE)?;
        let fields = Fields::of(&header);
        let name_length = u64::from(fields.u32_at(0));
        if name_length > LONGEST_NAME_BYTES {
            return Ok(None);
        }
        let name_at = at.saturating_add(NAMED_FILE_HEADER_BYTES);
        let Some(name) = read_within(object, name_at, name_length)? else {
            return Ok(None);
        };
        let name: Vec<u8> = name
            .as_chunks::<2>()
            .0
            .iter()
            .map(|[low, _]| *low)
            .collect();
        Ok(Some(Self {
            fields_read: [
                field(at, 0, 8),
                field(at, NAMED_DATA_LENGTH_AT, 4),
                ObjectWindow {
                    offset: name_at,
                    length: name_length,
                },
            ],
            data: ObjectWindow {
                offset: name_at.saturating_add(name_length),
                length: u64::from(fields.u32_at(NAMED_DATA_LENGTH_AT)),
            },
            is_stored: fields.u32_at(NAMED_FLAGS_AT) == 0,
            is_encoded_in_a_known_way: fields.u32_at(NAMED_FLAGS_AT) <= HIGHEST_KNOWN_FLAGS,
            name,
        }))
    }

    pub fn next_at(
        object: &Object<'_>,
        at: u64,
        names_lie: NamesLie,
    ) -> Result<Option<Self>, InputError> {
        match names_lie {
            NamesLie::InFieldsOfOneLength => Self::header_at(object, at),
            NamesLie::BehindTheirOwnLength => Self::behind_its_length_at(object, at),
        }
    }

    pub fn holds_nothing(&self) -> bool {
        self.data.length == 0 && self.is_named_plausibly()
    }

    pub fn is_whole_in(&self, object: &Object<'_>) -> bool {
        self.is_named() && self.data.length > 0 && self.lies_within(object)
    }

    pub fn is_named(&self) -> bool {
        self.name.first().is_some_and(|byte| *byte != 0)
    }

    pub fn is_named_plausibly(&self) -> bool {
        self.is_named()
            && self
                .name
                .strip_suffix(b"\0")
                .unwrap_or(&self.name)
                .iter()
                .all(|byte| *byte >= b' ')
    }

    pub fn may_be_scrambled_all_the_same(&self, object: &Object<'_>) -> Result<bool, InputError> {
        let (Some(start), Some(mut unscrambler)) = (
            read_within(object, self.data.offset, ZLIB_HEADER_BYTES)?,
            Unscrambler::for_the_name(&self.name),
        ) else {
            return Ok(false);
        };
        let mut start = start;
        unscrambler.unscramble(&mut start);
        Ok(match start.as_slice() {
            [method @ 0x78, check] => {
                u16::from_be_bytes([*method, *check]).is_multiple_of(ZLIB_HEADER_DIVIDES_BY)
            }
            _ => false,
        })
    }

    pub fn lies_within(&self, object: &Object<'_>) -> bool {
        self.data.length <= object.length().saturating_sub(self.data.offset)
    }
}

fn field(header_at: u64, at: usize, length: usize) -> ObjectWindow {
    ObjectWindow {
        offset: header_at.saturating_add(as_count(at)),
        length: as_count(length),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BeforeTheDamage {
    KeptAsTheReferenceKeepsIt,
    AllKept,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamEnd {
    AtItsOwnEnd,
    WithItsData,
    AtTheDamage,
    PastTheMostWritten,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Unpacked {
    pub data_read: u64,
    pub data_in_the_stream: u64,
    pub end: StreamEnd,
}

pub fn unpack(
    object: &Object<'_>,
    file: &EncodedFile,
    before_the_damage: BeforeTheDamage,
    most_written: u64,
    production: &mut dyn Production,
) -> Result<Unpacked, ModuleError> {
    let available = file
        .data
        .length
        .min(object.length().saturating_sub(file.data.offset));
    let mut unpacked = Unpacked {
        data_read: 0,
        data_in_the_stream: 0,
        end: StreamEnd::WithItsData,
    };
    let Some(mut unscrambler) = Unscrambler::for_the_name(&file.name) else {
        return Ok(unpacked);
    };
    let mut inflating = DeflateDecoder::zlib(object.work());
    let mut piece = Vec::with_capacity(PIECE_BYTES);
    let mut output = Vec::with_capacity(PIECE_BYTES);
    while unpacked.data_read < available {
        let length = available
            .saturating_sub(unpacked.data_read)
            .min(as_count(PIECE_BYTES));
        object
            .work()
            .charge_within_the_budget(length.div_ceil(UNSCRAMBLED_FOR_A_UNIT))?;
        piece.resize(usize::try_from(length).unwrap_or(0), 0);
        object.read_at(
            file.data.offset.saturating_add(unpacked.data_read),
            &mut piece,
        )?;
        unscrambler.unscramble(&mut piece);
        unpacked.data_read = unpacked.data_read.saturating_add(length);
        let mut left = piece.as_slice();
        loop {
            output.clear();
            let decoded = inflating.decode(left, &mut output, PIECE_BYTES);
            left = left.get(decoded.used..).unwrap_or_default();
            unpacked.data_in_the_stream = unpacked.data_read.saturating_sub(as_count(left.len()));
            charge_inflated(object, output.len())?;
            let damaged = match decoded.stop {
                DeflateStop::Corrupt | DeflateStop::NeedsADictionary => true,
                DeflateStop::WorkSpent => return Err(InputError::WorkSpent.into()),
                DeflateStop::OutputFull | DeflateStop::InputShort | DeflateStop::StreamEnd => false,
            };
            if damaged && before_the_damage == BeforeTheDamage::KeptAsTheReferenceKeepsIt {
                unpacked.end = StreamEnd::AtTheDamage;
                return Ok(unpacked);
            }
            write_within(production, &output, most_written)?;
            if damaged {
                unpacked.end = StreamEnd::AtTheDamage;
                return Ok(unpacked);
            }
            if production.length() >= most_written {
                unpacked.end = StreamEnd::PastTheMostWritten;
                return Ok(unpacked);
            }
            match decoded.stop {
                DeflateStop::StreamEnd => {
                    unpacked.end = StreamEnd::AtItsOwnEnd;
                    return Ok(unpacked);
                }
                DeflateStop::OutputFull => {}
                DeflateStop::InputShort
                | DeflateStop::Corrupt
                | DeflateStop::NeedsADictionary
                | DeflateStop::WorkSpent => break,
            }
        }
    }
    Ok(unpacked)
}

fn as_count(length: usize) -> u64 {
    u64::try_from(length).unwrap_or(u64::MAX)
}
