use debar_platform::input::{InputError, ObjectBytes};

use crate::executable_layout::{PackingLayout, PackingSection};
use crate::little_endian::read_within;
use crate::object::Object;

const ENTRY_BYTES_BEFORE_PETITE: u64 = 200;
const MOVES_AN_ADDRESS: u8 = 0xb8;
const MOVE_BYTES: u64 = 5;
const LEVEL_ZERO_AT: u64 = 0x80;
const LEVEL_ZERO: u32 = 0x163c_988d;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Version {
    TwoPointOne,
    TwoPointTwo,
}

impl Version {
    pub const fn table_offset(self) -> u32 {
        match self {
            Self::TwoPointOne => 0x178,
            Self::TwoPointTwo => 0x1b8,
        }
    }

    pub const fn code_length(self) -> u32 {
        match self {
            Self::TwoPointOne => 0x323,
            Self::TwoPointTwo => 0x355,
        }
    }

    pub const fn relocations_skew(self) -> u32 {
        match self {
            Self::TwoPointOne => 0x34,
            Self::TwoPointTwo => 0x35,
        }
    }

    pub const fn walks_the_imports(self) -> bool {
        match self {
            Self::TwoPointOne => false,
            Self::TwoPointTwo => true,
        }
    }

    pub fn sections_given(self, sections: &[PackingSection]) -> Option<&[PackingSection]> {
        match self {
            Self::TwoPointOne => sections.split_last().map(|(_, given)| given),
            Self::TwoPointTwo => Some(sections),
        }
    }
}

pub fn recognised(
    object: &Object<'_>,
    layout: &PackingLayout,
) -> Result<Option<Version>, InputError> {
    let Some(entry) = read_within(object, u64::from(layout.entry_point), MOVE_BYTES)? else {
        return Ok(None);
    };
    let Some((&MOVES_AN_ADDRESS, immediate)) = entry.split_first() else {
        return Ok(None);
    };
    let Ok(immediate) = <[u8; 4]>::try_from(immediate) else {
        return Ok(None);
    };
    let moved = u32::from_le_bytes(immediate);
    let named =
        |section: &PackingSection| section.virtual_address.wrapping_add(layout.image_base) == moved;
    Ok(match layout.sections.as_slice() {
        [.., last] if named(last) => Some(Version::TwoPointTwo),
        [.., second_last, _] if named(second_last) => Some(Version::TwoPointOne),
        _ => None,
    })
}

pub fn reaches_petite(object: &Object<'_>, layout: &PackingLayout) -> bool {
    object
        .length()
        .saturating_sub(u64::from(layout.entry_point))
        >= ENTRY_BYTES_BEFORE_PETITE
}

pub fn compressed_at_level_zero(
    object: &Object<'_>,
    layout: &PackingLayout,
) -> Result<bool, InputError> {
    let at = u64::from(layout.entry_point).saturating_add(LEVEL_ZERO_AT);
    let word = read_within(object, at, 4)?
        .and_then(|bytes| <[u8; 4]>::try_from(bytes).ok())
        .map(u32::from_le_bytes);
    Ok(word == Some(LEVEL_ZERO))
}
