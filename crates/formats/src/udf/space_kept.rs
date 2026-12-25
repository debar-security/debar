use debar_platform::input::InputError;

use crate::held_bytes::BoundedMemory;
use crate::iso_9660::kept_for_the_writer::is_long_enough_to_hold_content;
use crate::iso_9660::structures_used::StructuresUsed;
use crate::iso_9660::volume::Volume;
use crate::little_endian::Fields;
use crate::object::Object;
use crate::udf::descriptor_tags::{SPACE_BITMAP, Tag, UNALLOCATED_SPACE_ENTRY, units_to_check};
use crate::udf::extents::{Extents, ReadHere};
use crate::udf::file_entries::Place;
use crate::udf::partitions::{Partitions, Placed, StretchOfBlocks};

const BITMAP_HEAD_BYTES: usize = 24;
const BLOCKS_COUNTED_AT: usize = 16;
const BITMAP_LENGTH_AT: usize = 20;
const STRETCHES_LENGTH_AT: usize = 36;
const STRETCHES_AT: usize = 40;
const STRETCH_BYTES: usize = 8;
const LENGTH_BITS: u32 = 0x3fff_ffff;
const BITS_READ_AT_ONCE: usize = 512;
const UNITS_FOR_SOME_BITS: u64 = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FreeBlocks {
    pub partition: u16,
    pub first: u64,
    pub count: u64,
}

pub enum FreeSpace {
    InABitmap(BitmapBeingRead),
    InStretches {
        partition: u16,
        entry: Vec<u8>,
        at: usize,
        kept_there: Option<Extents>,
    },
}

pub struct BitmapBeingRead {
    partition: u16,
    bitmap: Extents,
    blocks: u64,
    next: u64,
}

pub struct SpaceAround<'s, 'o> {
    pub partitions: &'s Partitions,
    pub volume: &'s Volume,
    pub used: &'s StructuresUsed,
    pub memory: &'s BoundedMemory,
    pub object: &'s Object<'o>,
}

impl FreeSpace {
    pub fn stated_at(
        place: Place,
        length: u32,
        around: &SpaceAround<'_, '_>,
    ) -> Result<Option<Self>, InputError> {
        let mut table = Extents::within(around.memory);
        let stretch = StretchOfBlocks {
            block: place.block,
            length: u64::from(length),
        };
        let placed = around.partitions.place(
            place.partition,
            stretch,
            around.volume,
            around.object,
            &mut table,
        )?;
        if placed == Placed::NoRoom {
            return Ok(None);
        }
        if let Some(bitmap) = BitmapBeingRead::of(place.partition, &table, around)? {
            return Ok(Some(Self::InABitmap(bitmap)));
        }
        let mut entry = vec![0u8; usize::try_from(around.partitions.block_bytes()).unwrap_or(0)];
        around
            .object
            .work()
            .charge_within_the_budget(units_to_check(entry.len()))?;
        let is_there =
            around
                .partitions
                .read_a_block(place, &mut entry, around.volume, around.object)?
                == ReadHere::Whole;
        if !is_there || !Tag::of(&entry).is(UNALLOCATED_SPACE_ENTRY) {
            return Ok(None);
        }
        let length =
            usize::try_from(Fields::of(&entry).u32_at(STRETCHES_LENGTH_AT)).unwrap_or(usize::MAX);
        entry.truncate(STRETCHES_AT.saturating_add(length));
        let stretches = entry.get(STRETCHES_AT..).unwrap_or_default();
        let is_kept = is_long_enough_to_hold_content(stretches);
        let kept_there = if is_kept {
            let as_u64 = |bytes: usize| u64::try_from(bytes).unwrap_or(u64::MAX);
            table.part(as_u64(STRETCHES_AT), as_u64(stretches.len()), around.memory)
        } else {
            None
        };
        let used_up_to = if is_kept { STRETCHES_AT } else { entry.len() };
        around.partitions.was_used(
            place,
            0..used_up_to,
            around.volume,
            around.used,
            around.object,
        )?;
        Ok(Some(Self::InStretches {
            partition: place.partition,
            entry,
            at: STRETCHES_AT,
            kept_there,
        }))
    }

    pub fn what_it_holds_itself(
        &mut self,
        around: &SpaceAround<'_, '_>,
    ) -> Result<Option<Extents>, InputError> {
        match self {
            Self::InABitmap(BitmapBeingRead { bitmap, .. }) => {
                bitmap.filled_part(around.volume, around.object, around.memory)
            }
            Self::InStretches { kept_there, .. } => Ok(kept_there.take()),
        }
    }

    pub fn next(&mut self, around: &SpaceAround<'_, '_>) -> Result<Option<FreeBlocks>, InputError> {
        match self {
            Self::InABitmap(bitmap) => bitmap.next(around),
            Self::InStretches {
                partition,
                entry,
                at,
                ..
            } => {
                let end = at.saturating_add(STRETCH_BYTES);
                let Some(stretch) = entry.get(*at..end) else {
                    return Ok(None);
                };
                *at = end;
                let fields = Fields::of(stretch);
                let length = u64::from(fields.u32_at(0) & LENGTH_BITS);
                let block_bytes = around.partitions.block_bytes().max(1);
                Ok((length > 0).then(|| FreeBlocks {
                    partition: *partition,
                    first: u64::from(fields.u32_at(4)),
                    count: length.div_ceil(block_bytes),
                }))
            }
        }
    }
}

impl BitmapBeingRead {
    pub fn of(
        partition: u16,
        bitmap: &Extents,
        around: &SpaceAround<'_, '_>,
    ) -> Result<Option<Self>, InputError> {
        let mut head = [0u8; BITMAP_HEAD_BYTES];
        let is_one = bitmap.read_at(0, &mut head, around.volume, around.object)? == ReadHere::Whole
            && Tag::of(&head).is(SPACE_BITMAP);
        if !is_one {
            return Ok(None);
        }
        let head_bytes = u64::try_from(BITMAP_HEAD_BYTES).unwrap_or(0);
        let fields = Fields::of(&head);
        let length = u64::from(fields.u32_at(BITMAP_LENGTH_AT));
        bitmap.were_used(
            0,
            head_bytes.saturating_add(length),
            around.volume,
            around.used,
        );
        Ok(bitmap
            .part(head_bytes, length, around.memory)
            .map(|bitmap| Self {
                partition,
                blocks: u64::from(fields.u32_at(BLOCKS_COUNTED_AT))
                    .min(bitmap.length().saturating_mul(8)),
                bitmap,
                next: 0,
            }))
    }

    fn next(&mut self, around: &SpaceAround<'_, '_>) -> Result<Option<FreeBlocks>, InputError> {
        let Some(first) = self.next_block_that_is(true, around)? else {
            return Ok(None);
        };
        self.next = first;
        let end = self
            .next_block_that_is(false, around)?
            .unwrap_or(self.blocks);
        self.next = end;
        Ok(Some(FreeBlocks {
            partition: self.partition,
            first,
            count: end.saturating_sub(first),
        }))
    }

    fn next_block_that_is(
        &self,
        free: bool,
        around: &SpaceAround<'_, '_>,
    ) -> Result<Option<u64>, InputError> {
        let mut block = self.next;
        let passed = if free { 0 } else { u8::MAX };
        while block < self.blocks {
            around
                .object
                .work()
                .charge_within_the_budget(UNITS_FOR_SOME_BITS)?;
            let mut bits = [0u8; BITS_READ_AT_ONCE];
            let read =
                self.bitmap
                    .read_up_to(block / 8, &mut bits, around.volume, around.object)?;
            if read == 0 {
                return Ok(None);
            }
            let mut within = block % 8;
            let first = block.saturating_sub(within);
            for (nth, byte) in (0u64..).zip(bits.get(..read).unwrap_or_default()) {
                let hidden = passed ^ byte;
                let left = u64::from((hidden >> within).trailing_zeros().min(8));
                if hidden >> within != 0 {
                    let found = first
                        .saturating_add(nth.saturating_mul(8))
                        .saturating_add(within)
                        .saturating_add(left);
                    return Ok((found < self.blocks).then_some(found));
                }
                within = 0;
            }
            block = first.saturating_add(u64::try_from(read).unwrap_or(u64::MAX).saturating_mul(8));
        }
        Ok(None)
    }
}
