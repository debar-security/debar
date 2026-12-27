use debar_matching::{UnpackingStep, WorkMeter};

use crate::aspack_packed_executables::codes::{Undecoded, found};
use crate::aspack_packed_executables::decompressor::{
    Block, DISTANCE_SLOTS, LengthAndDistanceTable, decoded_block,
};
use crate::aspack_packed_executables::entry::Version;
use crate::context::ModuleContext;
use crate::packed_executables::working_image::WorkingImage;

const ZEROS_AFTER_A_BLOCK: u32 = 0x10e;
const DISTANCE_EXTRA_BITS_AT: u32 = 0x38;
const LONGEST_BLOCK_LEFT_UNFIXED: u32 = 7;
const CALLS: [u8; 2] = [0xe8, 0xe9];
const POSITIONS_LEFT_AT_THE_END: u32 = 6;
const FIXED_OPERAND_BYTES: u32 = 4;
const WORDS_OF_A_DESCRIPTOR: u64 = 2;

pub enum Walk {
    Ended,
    Failed,
    CopyRefused,
}

pub fn walked(
    image: &mut WorkingImage<'_, '_>,
    entry: u32,
    version: Version,
    context: &ModuleContext,
    work: &WorkMeter,
) -> Result<Walk, Undecoded> {
    let offsets = version.stub_offsets();
    let table = length_and_distance_table(image, entry, offsets.length_and_distance_table);
    let mut at = u64::from(entry).saturating_add(u64::from(offsets.block_table));
    let mut fix_up_pending = true;
    loop {
        let Some((address, length)) = descriptor(image, at) else {
            return Ok(Walk::Failed);
        };
        if address == 0 {
            return Ok(Walk::Ended);
        }
        let Some(block_at) = within(image, address, length) else {
            return Ok(Walk::Failed);
        };
        let copy_length = u64::from(length).saturating_add(u64::from(ZEROS_AFTER_A_BLOCK));
        let Ok(_copy_memory) = context.decoder_memory_charged(copy_length) else {
            return Ok(Walk::CopyRefused);
        };
        let copy = found(copied(image, block_at, length))?;
        let block = Block {
            at: block_at,
            length,
            copy: &copy,
        };
        match decoded_block(image, &block, &table, work) {
            Ok(()) => {}
            Err(Undecoded::Damaged) => return Ok(Walk::Failed),
            Err(stopped @ Undecoded::Stopped(_)) => return Err(stopped),
        }
        if fix_up_pending && length > LONGEST_BLOCK_LEFT_UNFIXED {
            let marker_at = found(
                usize::try_from(u64::from(entry).saturating_add(u64::from(offsets.call_marker)))
                    .ok()
                    .filter(|&at| image.byte(at).is_some()),
            )?;
            found(calls_fixed_up(image, block_at, length, marker_at))?;
            fix_up_pending = false;
        }
        at = at.saturating_add(u64::from(version.descriptor_bytes()));
        while version.skips_unsized_descriptors() && unsized_descriptor_at(image, at) {
            found(image.taken(UnpackingStep::WordRead, WORDS_OF_A_DESCRIPTOR))?;
            at = at.saturating_add(u64::from(version.descriptor_bytes()));
        }
    }
}

fn length_and_distance_table(
    image: &WorkingImage<'_, '_>,
    entry: u32,
    offset: u32,
) -> LengthAndDistanceTable {
    let mut distance_bases = [0u32; DISTANCE_SLOTS];
    let mut base = 0u32;
    for (slot, distance_base) in (0u32..).zip(&mut distance_bases) {
        *distance_base = base;
        let extra_bits_at = entry
            .wrapping_add(slot)
            .wrapping_add(offset)
            .wrapping_add(DISTANCE_EXTRA_BITS_AT);
        let extra_bits = usize::try_from(extra_bits_at)
            .ok()
            .and_then(|at| image.byte(at));
        if let Some(extra_bits) = extra_bits {
            base = base.wrapping_add(1u32.wrapping_shl(u32::from(extra_bits)));
        }
    }
    LengthAndDistanceTable {
        at: u64::from(entry).saturating_add(u64::from(offset)),
        distance_bases,
    }
}

fn descriptor(image: &WorkingImage<'_, '_>, at: u64) -> Option<(u32, u32)> {
    let at = usize::try_from(at).ok()?;
    Some((image.word(at)?, image.word(at.checked_add(4)?)?))
}

fn unsized_descriptor_at(image: &WorkingImage<'_, '_>, at: u64) -> bool {
    descriptor(image, at).is_some_and(|(_, length)| length.wrapping_add(ZEROS_AFTER_A_BLOCK) == 0)
}

fn within(image: &WorkingImage<'_, '_>, address: u32, length: u32) -> Option<usize> {
    let start = usize::try_from(address).ok()?;
    let end = start.checked_add(usize::try_from(length).ok()?)?;
    (length > 0 && end <= image.length()).then_some(start)
}

fn copied(image: &mut WorkingImage<'_, '_>, block_at: usize, length: u32) -> Option<Vec<u8>> {
    let length = usize::try_from(length).ok()?;
    let zeros = usize::try_from(ZEROS_AFTER_A_BLOCK).ok()?;
    let mut copy = Vec::with_capacity(length.checked_add(zeros)?);
    image.copied_into(block_at, length, &mut copy)?;
    image.charge(u64::from(ZEROS_AFTER_A_BLOCK))?;
    copy.resize(copy.len().checked_add(zeros)?, 0);
    Some(copy)
}

fn calls_fixed_up(
    image: &mut WorkingImage<'_, '_>,
    block_at: usize,
    length: u32,
    marker_at: usize,
) -> Option<()> {
    let end = length.checked_sub(POSITIONS_LEFT_AT_THE_END)?;
    let mut offset = 0u32;
    while offset < end {
        image.taken(UnpackingStep::PlaceLookedAt, 1)?;
        let at = block_at.checked_add(usize::try_from(offset).ok()?)?;
        let operand_at = at.checked_add(1)?;
        if CALLS.contains(&image.byte(at)?) && image.byte(operand_at)? == image.byte(marker_at)? {
            let target = image.word(operand_at)?.wrapping_shr(8);
            for (step, byte) in (0usize..).zip(target.wrapping_sub(offset).to_le_bytes()) {
                image.put(operand_at.checked_add(step)?, byte)?;
            }
            offset = offset.checked_add(FIXED_OPERAND_BYTES)?;
        }
        offset = offset.checked_add(1)?;
    }
    Some(())
}
