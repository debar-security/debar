use debar_matching::DecodingWork;

use crate::module::ModuleError;
use crate::object::Object;
use crate::rar::rar_bits::PackedBits;
use crate::rar::rar5_filters::FilterKind;

const NUMBER_BYTES_BITS: u32 = 2;
const KIND_BITS: u32 = 3;
const DELTA_CHANNELS_BITS: u32 = 5;
pub const LARGEST_FILTER_BLOCK: u32 = 0x40_0000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FilteredBlock {
    Transformed(FilterKind),
    LeftOut,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FilterRecord {
    pub start: u32,
    pub length: u32,
    pub block: FilteredBlock,
}

impl FilterRecord {
    pub const fn is_too_long_to_apply(&self) -> bool {
        self.length > LARGEST_FILTER_BLOCK
    }
}

pub fn filter_record(
    bits: &mut PackedBits<'_>,
    packed: &Object<'_>,
) -> Result<Option<FilterRecord>, ModuleError> {
    packed.charge_decoding(DecodingWork::RarFilterRead { bytes: 0 })?;
    if bits.beyond_the_data() {
        return Ok(None);
    }
    Ok(Some(FilterRecord {
        start: counted_number(bits)?,
        length: counted_number(bits)?,
        block: filtered_block(bits)?,
    }))
}

fn counted_number(bits: &mut PackedBits<'_>) -> Result<u32, ModuleError> {
    let bytes = one_more_than(bits.bits(NUMBER_BYTES_BITS)?);
    Ok(bits.number_least_byte_first(bytes)?)
}

fn filtered_block(bits: &mut PackedBits<'_>) -> Result<FilteredBlock, ModuleError> {
    Ok(FilteredBlock::Transformed(match bits.bits(KIND_BITS)? {
        0 => FilterKind::Delta {
            channels: one_more_than(bits.bits(DELTA_CHANNELS_BITS)?),
        },
        1 => FilterKind::X86Calls,
        2 => FilterKind::X86CallsAndJumps,
        3 => FilterKind::ArmCalls,
        _ => return Ok(FilteredBlock::LeftOut),
    }))
}

fn one_more_than(stored: u32) -> usize {
    usize::try_from(stored).unwrap_or(0).saturating_add(1)
}
