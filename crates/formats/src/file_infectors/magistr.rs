use debar_platform::input::InputError;
use memchr::memmem;

use super::Suspect;
use crate::charged_instructions::charge_instructions;
use crate::facts::{FileInfector, MagistrBody};
use crate::little_endian::read_within;

const WRITABLE: u32 = 0x8000_0000;
const SEARCHED_BYTES: u64 = 4096;
const SEARCHED_FOR_A_CALL: usize = 4091;
const LOWEST_BYTE: u32 = 0xff;

struct Variant {
    fewest_bytes: u32,
    size_ends_in: u32,
    from_the_end: u32,
    call: [u8; 5],
    named: fn(MagistrBody) -> FileInfector,
}

const VARIANTS: [Variant; 2] = [
    Variant {
        fewest_bytes: 0x612c,
        size_ends_in: 0xec,
        from_the_end: 0x7000,
        call: [0xe8, 0x2c, 0x61, 0, 0],
        named: FileInfector::MagistrA,
    },
    Variant {
        fewest_bytes: 0x7000,
        size_ends_in: 0xed,
        from_the_end: 0x8000,
        call: [0xe8, 0x04, 0x72, 0, 0],
        named: FileInfector::MagistrB,
    },
];

pub fn marks(suspect: &Suspect<'_, '_>) -> Result<Option<FileInfector>, InputError> {
    let last = suspect.last;
    if suspect.executable.sections.len() < 2 || last.characteristics & WRITABLE == 0 {
        return Ok(None);
    }
    let in_memory = last.declared_virtual_size;
    let (in_the_file, body) = if last.length < last.declared_length {
        (last.declared_length, MagistrBody::Damaged)
    } else {
        (last.length, MagistrBody::Whole)
    };
    let Some(variant) = VARIANTS.iter().find(|variant| {
        in_memory.min(in_the_file) >= variant.fewest_bytes
            && in_memory & LOWEST_BYTE == variant.size_ends_in
    }) else {
        return Ok(None);
    };
    let searched_at = last
        .start
        .wrapping_add(in_the_file)
        .wrapping_sub(in_the_file.min(variant.from_the_end));
    let Some(searched) = read_within(suspect.object, u64::from(searched_at), SEARCHED_BYTES)?
    else {
        return Ok(None);
    };
    charge_instructions(&suspect.work, SEARCHED_BYTES)?;
    let calls = searched.get(..SEARCHED_FOR_A_CALL).unwrap_or_default();
    Ok(memmem::find(calls, &variant.call).map(|_| (variant.named)(body)))
}
