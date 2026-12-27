use debar_platform::input::{InputError, ObjectBytes};

use crate::held_bytes::BoundedMemory;
use crate::hfs_plus::fork_in_place::{ForkInPlace, Placed};
use crate::hfs_plus::volume::{Fork, Volume};
use crate::module::ObjectWindow;
use crate::object::Object;

const MARK_NO_EXTENT_HAS_TWICE: u32 = 0x1000_0000;
const BYTES_AN_OFFSET_REACHES: u64 = 1 << 32;

pub enum ForkRead<'o> {
    Fork(Box<ForkInPlace<'o>>),
    EndsTheWalk,
}

pub fn place_of_a_block(volume: &Volume, block: u32) -> u64 {
    u64::from(block.wrapping_mul(volume.block_size))
}

pub fn fork_as_the_reference_reads_it<'o>(
    object: &Object<'o>,
    volume: &Volume,
    fork: &Fork,
    memory: &BoundedMemory,
) -> Result<ForkRead<'o>, InputError> {
    let mut read = ForkInPlace::empty(object.clone(), memory);
    let mut left = fork.length;
    for extent in fork.extents {
        if left == 0 {
            break;
        }
        if extent.first_block == 0 || extent.blocks == 0 {
            return Ok(ForkRead::Fork(Box::new(read)));
        }
        if extent.first_block & extent.blocks & MARK_NO_EXTENT_HAS_TWICE != 0 {
            return Ok(ForkRead::EndsTheWalk);
        }
        let last_block = extent
            .first_block
            .wrapping_add(extent.blocks)
            .wrapping_sub(1);
        if [extent.first_block, last_block, extent.blocks]
            .iter()
            .any(|number| *number > volume.blocks)
        {
            return Ok(ForkRead::EndsTheWalk);
        }
        let mut block = u64::from(extent.first_block);
        while block <= u64::from(last_block) && left > 0 {
            let Some(taken) = next_stretch(object, volume, block, last_block, left) else {
                return Ok(ForkRead::EndsTheWalk);
            };
            if read.goes_on_in(taken.window)? == Placed::NoRoom {
                return Ok(ForkRead::EndsTheWalk);
            }
            left = left.saturating_sub(taken.window.length);
            block = block.saturating_add(taken.blocks);
        }
    }
    Ok(if left == 0 {
        ForkRead::Fork(Box::new(read))
    } else {
        ForkRead::EndsTheWalk
    })
}

struct Stretch {
    window: ObjectWindow,
    blocks: u64,
}

fn next_stretch(
    object: &Object<'_>,
    volume: &Volume,
    block: u64,
    last_block: u32,
    left: u64,
) -> Option<Stretch> {
    let block_size = u64::from(volume.block_size);
    let place = place_of_a_block(volume, u32::try_from(block).ok()?);
    let before_offsets_begin_again =
        volume.block_holding(BYTES_AN_OFFSET_REACHES.saturating_sub(place));
    let blocks = u64::from(last_block)
        .saturating_sub(block)
        .saturating_add(1)
        .min(before_offsets_begin_again)
        .min(left.div_ceil(block_size));
    let whole_blocks = blocks.saturating_mul(block_size);
    if place.saturating_add(whole_blocks) > object.length() {
        return None;
    }
    let taken = whole_blocks.min(left);
    Some(Stretch {
        window: ObjectWindow {
            offset: place,
            length: taken,
        },
        blocks,
    })
}
