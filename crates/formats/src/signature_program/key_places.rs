use super::stored_blocks::{Block, BlockSize, StoredBlocks};
use super::{ByteWork, Run, RunStop, malformed};

pub const FIRST_PLACES: u32 = 64;
const PLACE_BYTES: u64 = 8;
const PLACES_READ_TOGETHER: u32 = 64;
const BYTES_READ_TOGETHER: usize = 512;
pub const PLACE_READ_WORK: u64 = 2;
const PLACE_WRITE_WORK: u64 = 2;

pub const EMPTY: u64 = 0;

pub fn mixed(word: u32) -> u32 {
    let word = (!word).wrapping_add(word << 15);
    let word = (word ^ (word >> 12)).wrapping_mul(5);
    let word = (word ^ (word >> 4)).wrapping_mul(2057);
    word ^ (word >> 16)
}

pub struct Walk {
    pub at: u32,
    step: u32,
    last_place: u32,
}

impl Walk {
    pub fn step_on(&mut self) {
        self.at = self.at.wrapping_add(self.step) & self.last_place;
        self.step = self.step.wrapping_add(1);
    }
}

pub struct KeyPlaces {
    block: Block,
    count: u32,
}

impl KeyPlaces {
    pub fn of(run: &mut Run<'_>, blocks: &mut StoredBlocks, count: u32) -> Result<Self, RunStop> {
        let bytes = u64::from(count).saturating_mul(PLACE_BYTES);
        let block = blocks.take(run, BlockSize::holding(bytes)?)?;
        block.zero(run, bytes)?;
        Ok(Self { block, count })
    }

    pub fn doubled(&self, run: &mut Run<'_>, blocks: &mut StoredBlocks) -> Result<Self, RunStop> {
        let count = self.count.checked_mul(2).ok_or_else(malformed)?;
        Self::of(run, blocks, count)
    }

    pub fn give_back(self, run: &mut Run<'_>, blocks: &mut StoredBlocks) -> Result<(), RunStop> {
        let bytes = u64::from(self.count).saturating_mul(PLACE_BYTES);
        blocks.give_back(run, self.block, BlockSize::holding(bytes)?)
    }

    pub fn count(&self) -> u32 {
        self.count
    }

    pub fn walk_from(&self, start: u32) -> Walk {
        let last_place = self.count.saturating_sub(1);
        Walk {
            at: start & last_place,
            step: 1,
            last_place,
        }
    }

    fn place(&self, at: u32) -> Result<Block, RunStop> {
        self.block.moved(u64::from(at).saturating_mul(PLACE_BYTES))
    }

    pub fn read(&self, run: &mut Run<'_>, at: u32) -> Result<u64, RunStop> {
        run.charge_work(PLACE_READ_WORK)?;
        let mut held = [0u8; 8];
        self.place(at)?.read(run, &mut held)?;
        Ok(u64::from_le_bytes(held))
    }

    pub fn write(&self, run: &mut Run<'_>, at: u32, held: u64) -> Result<(), RunStop> {
        run.charge_work(PLACE_WRITE_WORK)?;
        self.place(at)?.write(run, &held.to_le_bytes())
    }

    pub fn for_each_held(
        &self,
        run: &mut Run<'_>,
        mut moved: impl FnMut(&mut Run<'_>, u64) -> Result<(), RunStop>,
    ) -> Result<(), RunStop> {
        let mut first = 0u32;
        while first < self.count {
            run.charge_bytes(ByteWork::PlacesLookedThrough, 512)?;
            let mut held = [0u8; BYTES_READ_TOGETHER];
            self.place(first)?.read(run, &mut held)?;
            for place in held.as_chunks::<8>().0 {
                let place = u64::from_le_bytes(*place);
                if place != EMPTY {
                    moved(run, place)?;
                }
            }
            first = first.saturating_add(PLACES_READ_TOGETHER);
        }
        Ok(())
    }
}
