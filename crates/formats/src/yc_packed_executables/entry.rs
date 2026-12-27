use debar_platform::input::{InputError, ObjectBytes};

use crate::executable_layout::{PackingLayout, PackingSection};
use crate::little_endian::{Fields, read_within};
use crate::object::Object;

const ENTRY_OFFSET_IN_THE_PACKER: u32 = 0x60;
const ENTRY_BYTES_TESTED: u64 = 0x76;
const FEWEST_SECTIONS: usize = 2;
const COUNT_ABOVE: u32 = 0x800;
const COUNT_BELOW: u32 = 0x2000;
const STORES_AND_LOOPS: [u8; 3] = [0xaa, 0xe2, 0xcc];
pub const FIRST_LAYER_AT: u32 = 0xc6;
pub const FIRST_DECRYPTOR_AT: u32 = 0x93;

struct EntryForm {
    fixed: &'static [(usize, &'static [u8])],
    check: Check,
    count: Count,
    packer_offset: u32,
    marker_at: usize,
    second_decryptor_at: u32,
}

struct Check {
    base: u32,
    subtracted_at: usize,
    added_at: usize,
    expected: u32,
}

enum Count {
    Difference {
        minuend_at: usize,
        subtrahend_at: usize,
    },
    Word {
        at: usize,
    },
}

const ENTRY_FORMS: [EntryForm; 3] = [
    EntryForm {
        fixed: &[
            (
                0,
                &[
                    0x55, 0x8b, 0xec, 0x53, 0x56, 0x57, 0x60, 0xe8, 0x00, 0x00, 0x00, 0x00, 0x5d,
                    0x81, 0xed,
                ],
            ),
            (
                0x26,
                &[
                    0x8d, 0x3a, 0x8b, 0xf7, 0x33, 0xc0, 0xeb, 0x04, 0x90, 0xeb, 0x01, 0xc2, 0xac,
                ],
            ),
            (0x13, &[0xb9]),
            (0x18, &[0x81, 0xe9]),
            (0x1e, &[0x8b, 0xd5, 0x81, 0xc2]),
        ],
        check: Check {
            base: 0x6c,
            subtracted_at: 0x0f,
            added_at: 0x22,
            expected: 0xc6,
        },
        count: Count::Difference {
            minuend_at: 0x14,
            subtrahend_at: 0x1a,
        },
        packer_offset: 0,
        marker_at: 0x63,
        second_decryptor_at: 0x457,
    },
    EntryForm {
        fixed: &[
            (0, &[0x55, 0x8b, 0xec, 0x83, 0xec, 0x40, 0x53, 0x56, 0x57]),
            (0x17, &[0xe8, 0x00, 0x00, 0x00, 0x00, 0x5d, 0x81, 0xed]),
            (0x23, &[0xb9]),
        ],
        check: Check {
            base: 0x6c,
            subtracted_at: 0x1f,
            added_at: 0x32,
            expected: 0xc6,
        },
        count: Count::Difference {
            minuend_at: 0x24,
            subtrahend_at: 0x2a,
        },
        packer_offset: 0x10,
        marker_at: 0x73,
        second_decryptor_at: 0x457,
    },
    EntryForm {
        fixed: &[
            (0, &[0x60, 0xe8, 0x00, 0x00, 0x00, 0x00, 0x5d, 0x81, 0xed]),
            (0x0d, &[0xb9]),
            (0x12, &[0x8d, 0xbd]),
            (0x18, &[0x8b, 0xf7, 0xac]),
        ],
        check: Check {
            base: 0x66,
            subtracted_at: 0x09,
            added_at: 0x14,
            expected: 0xae,
        },
        count: Count::Word { at: 0x0e },
        packer_offset: 0u32.wrapping_sub(0x18),
        marker_at: 0x4b,
        second_decryptor_at: 0x3ea,
    },
];

impl EntryForm {
    fn fixed_bytes_hold(&self, entry: &[u8]) -> bool {
        self.fixed.iter().all(|&(at, bytes)| {
            at.checked_add(bytes.len())
                .and_then(|end| entry.get(at..end))
                .is_some_and(|found| found == bytes)
        })
    }

    fn count_in(&self, entry: &[u8]) -> u32 {
        let fields = Fields::of(entry);
        let check = &self.check;
        let checked = check
            .base
            .wrapping_sub(fields.u32_at(check.subtracted_at))
            .wrapping_add(fields.u32_at(check.added_at));
        if checked != check.expected {
            return 0;
        }
        match self.count {
            Count::Difference {
                minuend_at,
                subtrahend_at,
            } => fields
                .u32_at(minuend_at)
                .wrapping_sub(fields.u32_at(subtrahend_at)),
            Count::Word { at } => fields.u32_at(at),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FirstLayer {
    InTheFile,
    RunsPastTheLastPosition,
    StartsPastTheLastPosition,
}

impl FirstLayer {
    const fn placed(packer_at: u32, bytes: u32) -> Self {
        match packer_at.checked_add(FIRST_LAYER_AT) {
            None => Self::StartsPastTheLastPosition,
            Some(starts_at) if starts_at.checked_add(bytes).is_none() => {
                Self::RunsPastTheLastPosition
            }
            Some(_) => Self::InTheFile,
        }
    }
}

pub struct Recognised {
    pub packer: PackingSection,
    pub packer_at: u32,
    pub first_layer_bytes: u32,
    pub first_layer: FirstLayer,
    pub second_decryptor_at: u32,
}

pub fn recognised(
    object: &Object<'_>,
    layout: &PackingLayout,
) -> Result<Option<Recognised>, InputError> {
    let Some(&packer) = layout.sections.last() else {
        return Ok(None);
    };
    if layout.sections.len() < FEWEST_SECTIONS
        || layout.entry_point_address
            != packer
                .virtual_address
                .wrapping_add(ENTRY_OFFSET_IN_THE_PACKER)
    {
        return Ok(None);
    }
    let Some(entry) = read_within(object, u64::from(layout.entry_point), ENTRY_BYTES_TESTED)?
    else {
        return Ok(None);
    };
    let Some((form, first_layer_bytes)) = entry_form(&entry) else {
        return Ok(None);
    };
    let marker = form
        .marker_at
        .checked_add(STORES_AND_LOOPS.len())
        .and_then(|end| entry.get(form.marker_at..end));
    let packer_at = packer.start.wrapping_add(form.packer_offset);
    let first_layer_end = packer_at
        .wrapping_add(FIRST_LAYER_AT)
        .wrapping_add(first_layer_bytes);
    if first_layer_bytes <= COUNT_ABOVE
        || first_layer_bytes >= COUNT_BELOW
        || marker != Some(&STORES_AND_LOOPS[..])
        || object.length() < u64::from(first_layer_end)
    {
        return Ok(None);
    }
    Ok(Some(Recognised {
        packer,
        packer_at,
        first_layer_bytes,
        first_layer: FirstLayer::placed(packer_at, first_layer_bytes),
        second_decryptor_at: form.second_decryptor_at,
    }))
}

fn entry_form(entry: &[u8]) -> Option<(&'static EntryForm, u32)> {
    let mut found = None;
    for form in &ENTRY_FORMS {
        if found.is_some_and(|(_, count)| count != 0) {
            break;
        }
        if form.fixed_bytes_hold(entry) {
            found = Some((form, form.count_in(entry)));
        }
    }
    found
}
