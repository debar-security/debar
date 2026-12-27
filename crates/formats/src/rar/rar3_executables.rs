const CALL: u8 = 0xe8;
const JUMP: u8 = 0xe9;
const IMAGE_BYTES: u32 = 1 << 24;
const BUNDLE_BYTES: usize = 16;
const BYTES_IN_A_BUNDLE_NUMBER: u32 = 16;
const BYTES_FROM_THE_LAST_BUNDLE_TO_THE_END: usize = 21;
const TEMPLATE_BITS: u128 = 0x1f;
const FIRST_SLOT_AT_BIT: u32 = 5;
const SLOT_BITS: u32 = 41;
const SECOND_SLOT_AT_BIT: u32 = FIRST_SLOT_AT_BIT + SLOT_BITS;
const THIRD_SLOT_AT_BIT: u32 = SECOND_SLOT_AT_BIT + SLOT_BITS;
const MAJOR_OPCODE_AT_BIT: u32 = 37;
const MAJOR_OPCODE_BITS: u128 = 0xf;
const RELATIVE_CALL: u128 = 5;
const TARGET_AT_BIT: u32 = 13;
const TARGET_BITS: u128 = 0xf_ffff;

pub fn calls_made_relative(block: &mut [u8], block_in_the_file: u32) {
    displacements_restored(block, block_in_the_file, |byte| byte == CALL);
}

pub fn calls_and_jumps_made_relative(block: &mut [u8], block_in_the_file: u32) {
    displacements_restored(block, block_in_the_file, |byte| matches!(byte, CALL | JUMP));
}

fn displacements_restored(
    block: &mut [u8],
    block_in_the_file: u32,
    is_the_opcode: impl Fn(u8) -> bool,
) {
    let mut field_in_the_file = block_in_the_file;
    let mut rest = block;
    while let Some(opcode_at) = rest.iter().position(|byte| is_the_opcode(*byte)) {
        let field_at = opcode_at.saturating_add(1);
        let Some((field, after)) = rest
            .get_mut(field_at..)
            .and_then(|from_the_field| from_the_field.split_first_chunk_mut::<4>())
        else {
            return;
        };
        field_in_the_file =
            field_in_the_file.wrapping_add(u32::try_from(field_at).unwrap_or(u32::MAX));
        *field = displacement(u32::from_le_bytes(*field), field_in_the_file).to_le_bytes();
        field_in_the_file = field_in_the_file.wrapping_add(4);
        rest = after;
    }
}

const fn displacement(stored: u32, field_in_the_file: u32) -> u32 {
    if stored < IMAGE_BYTES {
        return stored.wrapping_sub(field_in_the_file);
    }
    let before_the_file = stored.cast_signed().is_negative()
        && !stored
            .wrapping_add(field_in_the_file)
            .cast_signed()
            .is_negative();
    if before_the_file {
        stored.wrapping_add(IMAGE_BYTES)
    } else {
        stored
    }
}

pub fn itanium_calls_made_relative(block: &mut [u8], block_in_the_file: u32) {
    let bundles = block
        .len()
        .saturating_sub(BYTES_FROM_THE_LAST_BUNDLE_TO_THE_END)
        .div_ceil(BUNDLE_BYTES);
    let first_bundle = block_in_the_file / BYTES_IN_A_BUNDLE_NUMBER;
    let (whole_bundles, _) = block.as_chunks_mut::<BUNDLE_BYTES>();
    for (bundle, number) in whole_bundles.iter_mut().take(bundles).zip(first_bundle..) {
        let stored = u128::from_le_bytes(*bundle);
        let slots = branch_slots(stored & TEMPLATE_BITS);
        if !slots.is_empty() {
            let relative = slots.iter().fold(stored, |bundle, slot_at| {
                slot_made_relative(bundle, *slot_at, number)
            });
            *bundle = relative.to_le_bytes();
        }
    }
}

const fn branch_slots(template: u128) -> &'static [u32] {
    match template {
        0x10 | 0x11 | 0x18 | 0x19 | 0x1c | 0x1d => &[THIRD_SLOT_AT_BIT],
        0x12 | 0x13 => &[SECOND_SLOT_AT_BIT, THIRD_SLOT_AT_BIT],
        0x16 | 0x17 => &[FIRST_SLOT_AT_BIT, SECOND_SLOT_AT_BIT, THIRD_SLOT_AT_BIT],
        _ => &[],
    }
}

fn slot_made_relative(bundle: u128, slot_at: u32, bundle_number: u32) -> u128 {
    let instruction = bundle >> slot_at;
    if instruction >> MAJOR_OPCODE_AT_BIT & MAJOR_OPCODE_BITS != RELATIVE_CALL {
        return bundle;
    }
    let target = instruction >> TARGET_AT_BIT & TARGET_BITS;
    let relative = target.wrapping_sub(u128::from(bundle_number)) & TARGET_BITS;
    bundle ^ (target ^ relative) << TARGET_AT_BIT << slot_at
}
