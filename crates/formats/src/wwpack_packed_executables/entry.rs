use debar_platform::input::InputError;

use crate::executable_layout::PackingLayout;
use crate::little_endian::read_within;
use crate::object::Object;

const FEWEST_SECTIONS: usize = 2;
const ENTRY_HEAD: [u8; 7] = [0x53, 0x55, 0x8b, 0xe8, 0x33, 0xdb, 0xeb];
const ENTRY_TAIL_AT: usize = 0x68;
const ENTRY_TAIL: [u8; 19] = [
    0xe8, 0x00, 0x00, 0x00, 0x00, 0x58, 0x2d, 0x6d, 0x00, 0x00, 0x00, 0x50, 0x60, 0x33, 0xc9, 0x50,
    0x58, 0x50, 0x50,
];
const ENTRY_BYTES_TESTED: u64 = 0x7b;

pub fn recognised(object: &Object<'_>, layout: &PackingLayout) -> Result<bool, InputError> {
    let Some(packer) = layout.sections.last() else {
        return Ok(false);
    };
    if layout.sections.len() < FEWEST_SECTIONS
        || layout.entry_point_address != packer.virtual_address
    {
        return Ok(false);
    }
    let Some(entry) = read_within(object, u64::from(layout.entry_point), ENTRY_BYTES_TESTED)?
    else {
        return Ok(false);
    };
    let tail = ENTRY_TAIL_AT
        .checked_add(ENTRY_TAIL.len())
        .and_then(|end| entry.get(ENTRY_TAIL_AT..end));
    Ok(entry.starts_with(&ENTRY_HEAD) && tail == Some(&ENTRY_TAIL[..]))
}
