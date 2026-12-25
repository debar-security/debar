use debar_platform::input::{InputError, ObjectBytes};

use crate::accounts::DecodingEnd;
use crate::byte_store::{Production, write_within};
use crate::inflater::{Inflated, InflatedFormat, Inflater};
use crate::little_endian::Fields;
use crate::module::ModuleError;
use crate::object::Object;
use crate::stated_twice::StatedTwice;
use crate::strided_bytes::Strided;

const MAGIC: [u8; 8] = [0x37, 0xe4, 0x53, 0x96, 0xc9, 0xdb, 0xd6, 0x07];
const MAGIC_OF_THE_SECOND_VERSION: [u8; 8] = [0xef, 0x22, 0x55, 0xa1, 0xbc, 0x1b, 0x95, 0xa0];
const HEADER_BYTES: usize = 16;
const HEADER_LENGTH: u64 = 16;
const UNPACKED_SIZE_AT: usize = 8;
const POINTER_BYTES: u64 = 4;
const BLOCK_SIZE_LOGS: std::ops::RangeInclusive<u8> = 9..=30;
const FIRST_ALGORITHM: &[u8] = b"pz";
const SECOND_ALGORITHM: &[u8] = b"PZ";
const UNITS_TO_BEGIN_A_FILE: u64 = 4_000;
const PACKED_READ_BYTES: usize = 8 * 1024;
const UNPACKED_WRITE_BYTES: usize = 16 * 1024;
const UNITS_FOR_A_BLOCK: u64 = 160;
const ZEROS_WRITTEN_FOR_A_UNIT: u64 = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PackedAs {
    BlocksOfDeflate(Packed),
    TheSecondVersion,
    BlocksOfASizeNoWriterUses,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Packed {
    unpacked_bytes: u64,
    pointers_at: u64,
    block_bytes: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unpacked {
    Whole,
    CutAtTheLargestFile,
    UpToTheDamage,
}

impl Unpacked {
    pub const fn ended(self) -> DecodingEnd {
        match self {
            Self::Whole => DecodingEnd::WhereTheFormatEndsIt,
            Self::CutAtTheLargestFile | Self::UpToTheDamage => DecodingEnd::BeforeIt,
        }
    }
}

pub fn packed_as_it_states(
    object: &Object<'_>,
    run: Strided,
) -> Result<Option<PackedAs>, InputError> {
    if run.length < HEADER_LENGTH {
        return Ok(None);
    }
    object
        .window(run.starts_at(), HEADER_LENGTH)
        .map_or(Ok(None), |header| packed_as(&header))
}

pub fn packed_as(file: &Object<'_>) -> Result<Option<PackedAs>, InputError> {
    let mut header = [0u8; HEADER_BYTES];
    if file.length() < header.as_slice().length() {
        return Ok(None);
    }
    file.read_at(0, &mut header)?;
    if header.starts_with(&MAGIC_OF_THE_SECOND_VERSION) {
        return Ok(Some(PackedAs::TheSecondVersion));
    }
    let [.., header_words, block_size_log, _, _] = header;
    Ok(header.starts_with(&MAGIC).then(|| {
        PackedAs::in_blocks(
            Fields::of(&header).u32_at(UNPACKED_SIZE_AT),
            header_words,
            block_size_log,
        )
    }))
}

impl PackedAs {
    pub fn stated_by_a_name(field: &[u8], is_contradicted: &mut bool) -> Option<Self> {
        if field.starts_with(SECOND_ALGORITHM) {
            return Some(Self::TheSecondVersion);
        }
        let [_, _, header_words, block_size_log, ..] = *field else {
            return None;
        };
        field.starts_with(FIRST_ALGORITHM).then(|| {
            let unpacked_bytes =
                StatedTwice::at(field, 4).one_naming_a_contradiction(is_contradicted);
            Self::in_blocks(unpacked_bytes, header_words, block_size_log)
        })
    }

    fn in_blocks(unpacked_bytes: u32, header_words: u8, block_size_log: u8) -> Self {
        if BLOCK_SIZE_LOGS.contains(&block_size_log) {
            Self::BlocksOfDeflate(Packed {
                unpacked_bytes: u64::from(unpacked_bytes),
                pointers_at: u64::from(header_words).saturating_mul(POINTER_BYTES),
                block_bytes: 1u64 << block_size_log,
            })
        } else {
            Self::BlocksOfASizeNoWriterUses
        }
    }
}

impl Packed {
    pub fn unpacked_into(
        &self,
        production: &mut dyn Production,
        file: &Object<'_>,
        largest_file: Option<u64>,
    ) -> Result<Unpacked, ModuleError> {
        let most = largest_file.unwrap_or(u64::MAX).min(self.unpacked_bytes);
        file.work()
            .charge_within_the_budget(UNITS_TO_BEGIN_A_FILE)?;
        let mut inflater = Inflater::new(InflatedFormat::Zlib, file.work());
        let mut pointer_at = self.pointers_at;
        while production.length() < most {
            file.work().charge_within_the_budget(UNITS_FOR_A_BLOCK)?;
            let mut pointers = [0u8; 8];
            if !read_if_there(file, pointer_at, &mut pointers)? {
                return Ok(Unpacked::UpToTheDamage);
            }
            let fields = Fields::of(&pointers);
            let (start, end) = (u64::from(fields.u32_at(0)), u64::from(fields.u32_at(4)));
            let block = self
                .block_bytes
                .min(self.unpacked_bytes.saturating_sub(production.length()));
            let whole = if start == end {
                zeros_written(production, file, block, most)?;
                true
            } else {
                inflater.reset(InflatedFormat::Zlib);
                block_inflated(&mut inflater, production, file, (start, end), block, most)?
            };
            if !whole {
                return Ok(Unpacked::UpToTheDamage);
            }
            pointer_at = pointer_at.saturating_add(POINTER_BYTES);
        }
        Ok(if most < self.unpacked_bytes {
            Unpacked::CutAtTheLargestFile
        } else {
            Unpacked::Whole
        })
    }
}

fn zeros_written(
    production: &mut dyn Production,
    file: &Object<'_>,
    length: u64,
    most: u64,
) -> Result<(), ModuleError> {
    let zeros = [0u8; UNPACKED_WRITE_BYTES];
    let mut left = usize::try_from(length).unwrap_or(0);
    while left > 0 {
        let now = zeros.get(..left).unwrap_or(&zeros);
        file.charge_decoded(now.len())?;
        file.work().charge_within_the_budget(
            u64::try_from(now.len())
                .unwrap_or(u64::MAX)
                .div_ceil(ZEROS_WRITTEN_FOR_A_UNIT),
        )?;
        write_within(production, now, most)?;
        left = left.saturating_sub(now.len());
    }
    Ok(())
}

fn block_inflated(
    inflater: &mut Inflater,
    production: &mut dyn Production,
    file: &Object<'_>,
    (start, end): (u64, u64),
    block: u64,
    most: u64,
) -> Result<bool, ModuleError> {
    let mut packed = [0u8; PACKED_READ_BYTES];
    let mut unpacked = [0u8; UNPACKED_WRITE_BYTES];
    let (mut at, end) = (start, end.min(file.length()));
    let mut unread: &[u8] = &[];
    let mut left = block;
    loop {
        if unread.is_empty() && at < end {
            let now = usize::try_from(end.saturating_sub(at))
                .unwrap_or(usize::MAX)
                .min(packed.len());
            let fresh = packed.get_mut(..now).unwrap_or_default();
            file.read_at(at, fresh)?;
            at = at.saturating_add(fresh.as_ref().length());
            unread = fresh;
        }
        let (read_before, made_before) = (inflater.total_in(), inflater.total_out());
        let room = usize::try_from(left)
            .unwrap_or(usize::MAX)
            .min(unpacked.len());
        let outcome = inflater.inflate(unread, unpacked.get_mut(..room).unwrap_or_default());
        let read = usize::try_from(inflater.total_in().saturating_sub(read_before)).unwrap_or(0);
        let made = usize::try_from(inflater.total_out().saturating_sub(made_before)).unwrap_or(0);
        unread = unread.get(read..).unwrap_or_default();
        let fresh = unpacked.get(..made).unwrap_or_default();
        file.charge_decoded(made)?;
        write_within(production, fresh, most)?;
        left = left.saturating_sub(fresh.length());
        if left == 0 {
            return Ok(true);
        }
        match outcome {
            Inflated::Progressed => {}
            Inflated::WorkSpent => return Err(InputError::WorkSpent.into()),
            Inflated::Stalled if at < end && unread.is_empty() => {}
            Inflated::Stalled | Inflated::Ended | Inflated::Corrupt => return Ok(false),
        }
    }
}

fn read_if_there(file: &Object<'_>, at: u64, into: &mut [u8]) -> Result<bool, InputError> {
    let wanted = into.as_ref().length();
    if at.checked_add(wanted).is_none_or(|end| end > file.length()) {
        return Ok(false);
    }
    file.read_at(at, into)?;
    Ok(true)
}
