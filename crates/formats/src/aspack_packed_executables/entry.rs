use debar_platform::input::{InputError, ObjectBytes};

use crate::executable_layout::PackingLayout;
use crate::little_endian::read_within;
use crate::object::Object;

const ENTRY_BYTES_BEFORE_ASPACK: u64 = 200;
const FEWEST_BYTES_FROM_THE_ENTRY_TO_THE_END: u64 = 0x749;
const ENTRY_BYTES: [u8; 8] = [0x60, 0xe8, 0x03, 0x00, 0x00, 0x00, 0xe9, 0xeb];
const VERSION_MARKER: [u8; 6] = [0x68, 0x00, 0x00, 0x00, 0x00, 0xc3];
const ENTRY_BYTES_TESTED: u64 = 0x431;
const VERSIONS_IN_TEST_ORDER: [Version; 3] = [
    Version::TwoTwelve,
    Version::BeforeTwoFortyTwo,
    Version::TwoFortyTwo,
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Version {
    TwoTwelve,
    BeforeTwoFortyTwo,
    TwoFortyTwo,
}

pub struct StubOffsets {
    pub block_table: u32,
    pub length_and_distance_table: u32,
    pub call_marker: u32,
    pub original_entry_point: u32,
}

impl Version {
    const fn marker_at(self) -> usize {
        match self {
            Self::TwoTwelve => 0x3b9,
            Self::BeforeTwoFortyTwo => 0x41f,
            Self::TwoFortyTwo => 0x42b,
        }
    }

    pub const fn stub_offsets(self) -> StubOffsets {
        match self {
            Self::TwoTwelve => StubOffsets {
                block_table: 0x57c,
                length_and_distance_table: 0x6d6,
                call_marker: 0x148,
                original_entry_point: 0x39b,
            },
            Self::BeforeTwoFortyTwo => StubOffsets {
                block_table: 0x5d8,
                length_and_distance_table: 0x732,
                call_marker: 0x13a,
                original_entry_point: 0x401,
            },
            Self::TwoFortyTwo => StubOffsets {
                block_table: 0x5e4,
                length_and_distance_table: 0x73e,
                call_marker: 0x148,
                original_entry_point: 0x40d,
            },
        }
    }

    pub const fn descriptor_bytes(self) -> u32 {
        match self {
            Self::TwoTwelve => 8,
            Self::BeforeTwoFortyTwo | Self::TwoFortyTwo => 12,
        }
    }

    pub const fn skips_unsized_descriptors(self) -> bool {
        match self {
            Self::TwoTwelve => false,
            Self::BeforeTwoFortyTwo | Self::TwoFortyTwo => true,
        }
    }
}

pub fn recognised(
    object: &Object<'_>,
    layout: &PackingLayout,
) -> Result<Option<Version>, InputError> {
    let bytes_from_the_entry = object
        .length()
        .saturating_sub(u64::from(layout.entry_point));
    if bytes_from_the_entry < ENTRY_BYTES_BEFORE_ASPACK
        || bytes_from_the_entry < FEWEST_BYTES_FROM_THE_ENTRY_TO_THE_END
    {
        return Ok(None);
    }
    let Some(entry) = read_within(object, u64::from(layout.entry_point), ENTRY_BYTES_TESTED)?
    else {
        return Ok(None);
    };
    if !entry.starts_with(&ENTRY_BYTES) {
        return Ok(None);
    }
    Ok(VERSIONS_IN_TEST_ORDER.into_iter().find(|version| {
        let at = version.marker_at();
        at.checked_add(VERSION_MARKER.len())
            .and_then(|end| entry.get(at..end))
            .is_some_and(|found| found == VERSION_MARKER)
    }))
}
