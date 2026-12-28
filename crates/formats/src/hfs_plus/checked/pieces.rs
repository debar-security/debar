use std::cmp::Ordering;

use crate::big_endian::big_endian_u32;
use crate::charged_list::ChargedList;
use crate::held_bytes::BoundedMemory;
use crate::hfs_plus::checked::tree_in_order::{Record, RecordsOfATree, each_record_in_order};
use crate::hfs_plus::checked::{Checked, Stopped, agreed, held};
use crate::hfs_plus::forks::KindOfFork;
use crate::hfs_plus::volume::{
    Extent, ExtentRecord, Fork, HEADER_AT, HEADER_BYTES, Volume, extents_at,
};
use crate::object::Object;

const FILE_OF_BAD_BLOCKS: u32 = 5;
const KEY_BYTES: u16 = 10;
const NUMBER_AT: usize = 2;
const FIRST_BLOCK_AT: usize = 6;
const RECORD_BYTES: usize = 64;
const SPARE_HEADER_FROM_THE_END: u64 = 1024;
const UNITS_FOR_A_PIECE: u64 = 4;
const UNITS_FOR_A_PIECE_SORTED: u64 = 16;
const UNITS_FOR_A_RECORD_LOOKED_UP: u64 = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Place {
    number: u32,
    is_a_resource_fork: bool,
    first_block: u32,
}

pub struct Pieces<'v, 'o> {
    object: &'v Object<'o>,
    volume: &'v Volume,
    further: ChargedList<(Place, ExtentRecord)>,
    further_followed: usize,
    placed: ChargedList<Extent>,
}

#[derive(Default)]
pub struct Followed {
    pub blocks: u32,
    pub goes_on: bool,
}

impl<'v, 'o> Pieces<'v, 'o> {
    pub fn of(object: &'v Object<'o>, volume: &'v Volume, memory: &BoundedMemory) -> Checked<Self> {
        let mut pieces = Self {
            object,
            volume,
            further: ChargedList::within(memory),
            further_followed: 0,
            placed: ChargedList::within(memory),
        };
        let header_ends_at = HEADER_AT.saturating_add(u64::try_from(HEADER_BYTES).unwrap_or(0));
        let last_of_the_header = pieces.block_holding(header_ends_at.saturating_sub(1))?;
        let first_of_the_spare = pieces
            .block_holding(volume.length().saturating_sub(SPARE_HEADER_FROM_THE_END))?
            .max(last_of_the_header.saturating_add(1));
        pieces.placed_at(0, last_of_the_header.saturating_add(1))?;
        pieces.placed_at(
            first_of_the_spare,
            volume.blocks.saturating_sub(first_of_the_spare),
        )?;
        Ok(pieces)
    }

    fn block_holding(&self, offset: u64) -> Checked<u32> {
        u32::try_from(self.volume.block_holding(offset)).map_err(|_| Stopped::Contradicted)
    }

    fn placed_at(&mut self, first_block: u32, blocks: u32) -> Checked<()> {
        if blocks == 0 {
            return Ok(());
        }
        self.object
            .work()
            .charge_within_the_budget(UNITS_FOR_A_PIECE)?;
        agreed(
            first_block
                .checked_add(blocks)
                .is_some_and(|end| end <= self.volume.blocks),
        )?;
        held(self.placed.pushed(Extent {
            first_block,
            blocks,
        }))
    }

    pub fn record_followed(&mut self, extents: &ExtentRecord, before: u32) -> Checked<Followed> {
        let mut followed = Followed {
            blocks: before,
            goes_on: true,
        };
        for extent in extents {
            if extent.blocks == 0 {
                agreed(extent.first_block == 0)?;
                followed.goes_on = false;
                continue;
            }
            agreed(followed.goes_on)?;
            self.placed_at(extent.first_block, extent.blocks)?;
            followed.blocks = followed
                .blocks
                .checked_add(extent.blocks)
                .ok_or(Stopped::Contradicted)?;
        }
        Ok(followed)
    }

    pub fn fits(&self, fork: &Fork) -> bool {
        fork.length <= u64::from(fork.blocks).saturating_mul(u64::from(self.volume.block_size))
    }

    pub fn fork(&mut self, fork: &Fork, number: u32, kind: KindOfFork) -> Checked<()> {
        agreed(self.fits(fork))?;
        let mut followed = self.record_followed(&fork.extents, 0)?;
        while followed.blocks < fork.blocks {
            agreed(followed.goes_on)?;
            let place = Place {
                number,
                is_a_resource_fork: kind == KindOfFork::Resource,
                first_block: followed.blocks,
            };
            followed = self
                .further_followed_at(place)?
                .ok_or(Stopped::Contradicted)?;
        }
        agreed(followed.blocks == fork.blocks)
    }

    pub fn bad_blocks(&mut self) -> Checked<()> {
        let mut first_block = 0;
        while let Some(followed) = self.further_followed_at(Place {
            number: FILE_OF_BAD_BLOCKS,
            is_a_resource_fork: false,
            first_block,
        })? {
            first_block = followed.blocks;
        }
        Ok(())
    }

    fn further_followed_at(&mut self, place: Place) -> Checked<Option<Followed>> {
        self.object
            .work()
            .charge_within_the_budget(UNITS_FOR_A_RECORD_LOOKED_UP)?;
        let further = self.further.as_slice();
        let at = further.partition_point(|(further, _)| *further < place);
        let found = further
            .get(at)
            .copied()
            .filter(|(further, _)| *further == place);
        let Some((_, extents)) = found else {
            return Ok(None);
        };
        self.further_followed = self.further_followed.saturating_add(1);
        let followed = self.record_followed(&extents, place.first_block)?;
        agreed(followed.blocks > place.first_block)?;
        Ok(Some(followed))
    }

    pub fn further_extents_read(
        &mut self,
        file: &Object<'_>,
        memory: &BoundedMemory,
    ) -> Checked<()> {
        each_record_in_order(
            file,
            memory,
            &mut FurtherExtents {
                found: &mut self.further,
            },
        )
    }

    pub fn every_piece(mut self) -> Checked<ChargedList<Extent>> {
        agreed(self.further_followed == self.further.len())?;
        let pieces = u64::try_from(self.placed.len()).unwrap_or(u64::MAX);
        self.object
            .work()
            .charge_within_the_budget(pieces.saturating_mul(UNITS_FOR_A_PIECE_SORTED))?;
        self.placed.sort_by_key(|extent| extent.first_block);
        Ok(self.placed)
    }
}

struct FurtherExtents<'f> {
    found: &'f mut ChargedList<(Place, ExtentRecord)>,
}

fn place_in(key: &[u8]) -> Place {
    Place {
        number: big_endian_u32(key, NUMBER_AT),
        is_a_resource_fork: key.first() != Some(&0),
        first_block: big_endian_u32(key, FIRST_BLOCK_AT),
    }
}

impl RecordsOfATree for FurtherExtents<'_> {
    fn takes_keys_up_to(&mut self, longest: u16, _compared_as: u8) -> bool {
        longest == KEY_BYTES
    }

    fn is_a_key(&self, key: &[u8]) -> bool {
        key.len() == usize::from(KEY_BYTES) && matches!(key.first(), Some(0 | 0xff))
    }

    fn compared(&self, one: &[u8], other: &[u8]) -> Ordering {
        place_in(one).cmp(&place_in(other))
    }

    fn next(&mut self, record: Record<'_>) -> Checked<()> {
        agreed(record.body.len() == RECORD_BYTES)?;
        held(
            self.found
                .pushed((place_in(record.key), extents_at(record.body, 0))),
        )
    }
}
