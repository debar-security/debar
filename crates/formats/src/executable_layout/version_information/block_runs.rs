use std::collections::BTreeMap;

use debar_matching::ResourceWork;

use crate::executable_layout::program_resources::Resources;
use crate::executable_layout::version_information::version_blocks::SHORTEST_BLOCK_REMAINDER;
use crate::executable_layout::walk_room::WalkCutShort;

const BLOCKS_BETWEEN_PLACES: usize = 24;
const FEWEST_BLOCKS_IN_A_RUN: usize = 32;
const FEWEST_BLOCKS_WORTH_A_PLACE: usize = 4;
const PLACE_HELD_BYTES: u64 = 40;
const RUN_HELD_BYTES: u64 = 192;
const PART_OF_A_LIST_IT_GROWS_BY: usize = 8;

const _: () = assert!(3 * size_of::<Run>() + 24 <= 192);
const _: () = assert!(size_of::<(u64, Place)>() <= 16);

#[derive(Default)]
pub struct BlockRuns {
    places: BTreeMap<u64, Place>,
    runs: Vec<Run>,
}

#[derive(Clone, Copy)]
struct Place {
    run: u32,
    blocks_before: u16,
}

struct Run {
    first: u64,
    ends: Vec<u16>,
    nothing_follows: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Walked {
    Finished,
    Stopped,
}

pub enum BlockRead {
    Whole { length: u64 },
    LongerThanWhatIsLeft,
    NoBlock,
}

impl BlockRuns {
    pub fn walk(
        &mut self,
        first: u64,
        end: u64,
        resources: &mut Resources<'_, '_>,
        read: &mut dyn FnMut(u64, u64, &mut Resources<'_, '_>) -> Result<BlockRead, WalkCutShort>,
    ) -> Result<Walked, WalkCutShort> {
        let mut block = first;
        let mut followed_to_its_end = None;
        let mut not_remembered = Vec::new();
        loop {
            if end.saturating_sub(block) <= SHORTEST_BLOCK_REMAINDER {
                return Ok(Walked::Finished);
            }
            resources.pages.charge(ResourceWork::PlaceLookedUp)?;
            if let Some(&place) = self.places.get(&block) {
                resources.pages.charge(ResourceWork::RunFollowed)?;
                self.joined(place, &not_remembered, resources)?;
                let Some(run) = self.run(place) else {
                    return Ok(Walked::Stopped);
                };
                let (reached, whole) = run.followed(usize::from(place.blocks_before), end);
                block = reached;
                if end.saturating_sub(block) <= SHORTEST_BLOCK_REMAINDER {
                    return Ok(Walked::Finished);
                }
                if !whole || run.nothing_follows {
                    return Ok(Walked::Stopped);
                }
                followed_to_its_end = Some(place.run);
                not_remembered.clear();
                if self.places.contains_key(&block) {
                    continue;
                }
            }
            let length = match read(block, end.saturating_sub(block), resources)? {
                BlockRead::Whole { length } => length,
                BlockRead::LongerThanWhatIsLeft => return Ok(Walked::Stopped),
                BlockRead::NoBlock => {
                    if let Some(run) = followed_to_its_end
                        .and_then(|run| usize::try_from(run).ok())
                        .and_then(|run| self.runs.get_mut(run))
                    {
                        run.nothing_follows = true;
                    }
                    return Ok(Walked::Stopped);
                }
            };
            let block_end = block.saturating_add(length);
            let kept = match followed_to_its_end {
                Some(run) => self.appended(run, block, block_end, resources)?,
                None => false,
            };
            if !kept {
                followed_to_its_end = None;
                not_remembered.push(block);
                if not_remembered.len() >= FEWEST_BLOCKS_IN_A_RUN {
                    followed_to_its_end = self.begun(&not_remembered, block_end, resources)?;
                    not_remembered.clear();
                }
            }
            block = block_end;
        }
    }

    fn run(&self, place: Place) -> Option<&Run> {
        self.runs.get(usize::try_from(place.run).ok()?)
    }

    fn joined(
        &mut self,
        at: Place,
        walked: &[u64],
        resources: &mut Resources<'_, '_>,
    ) -> Result<(), WalkCutShort> {
        let Some(run) = self.run(at) else {
            return Ok(());
        };
        let joined = walked
            .iter()
            .rev()
            .zip((0..at.blocks_before).rev())
            .take_while(|&(&block, blocks_before)| run.start_of(blocks_before.into()) == block)
            .last();
        let Some((&block, blocks_before)) = joined else {
            return Ok(());
        };
        if usize::from(at.blocks_before.saturating_sub(blocks_before)) < FEWEST_BLOCKS_WORTH_A_PLACE
        {
            return Ok(());
        }
        self.remembers(
            block,
            Place {
                run: at.run,
                blocks_before,
            },
            resources,
        )
    }

    fn remembers(
        &mut self,
        block: u64,
        place: Place,
        resources: &mut Resources<'_, '_>,
    ) -> Result<(), WalkCutShort> {
        resources.pages.charge(ResourceWork::PlaceMarked)?;
        resources.room.grown_by(PLACE_HELD_BYTES)?;
        self.places.insert(block, place);
        Ok(())
    }

    fn begun(
        &mut self,
        blocks: &[u64],
        last_end: u64,
        resources: &mut Resources<'_, '_>,
    ) -> Result<Option<u32>, WalkCutShort> {
        let (Some(&first), Ok(number)) = (blocks.first(), u32::try_from(self.runs.len())) else {
            return Ok(None);
        };
        resources.pages.charge(ResourceWork::RunBegun)?;
        resources.room.grown_by(RUN_HELD_BYTES)?;
        self.runs.push(Run {
            first,
            ends: Vec::new(),
            nothing_follows: false,
        });
        let ends = blocks.iter().skip(1).chain([&last_end]);
        for (&block, &block_end) in blocks.iter().zip(ends) {
            if !self.appended(number, block, block_end, resources)? {
                return Ok(None);
            }
        }
        Ok(Some(number))
    }

    fn appended(
        &mut self,
        number: u32,
        block: u64,
        block_end: u64,
        resources: &mut Resources<'_, '_>,
    ) -> Result<bool, WalkCutShort> {
        let Some(run) = usize::try_from(number)
            .ok()
            .and_then(|number| self.runs.get_mut(number))
        else {
            return Ok(false);
        };
        let Ok(end) = u16::try_from(block_end.saturating_sub(run.first)) else {
            return Ok(false);
        };
        let blocks_before = run.ends.len();
        resources.pages.charge(ResourceWork::BlockRemembered)?;
        if blocks_before == run.ends.capacity() {
            let added = FEWEST_BLOCKS_IN_A_RUN.max(blocks_before / PART_OF_A_LIST_IT_GROWS_BY);
            let held = ends_held_bytes(blocks_before);
            let held_grown = ends_held_bytes(blocks_before.saturating_add(added));
            resources.room.grown_by(held_grown)?;
            run.ends.reserve_exact(added);
            resources.room.shrunk_by(held);
        }
        run.ends.push(end);
        if blocks_before.is_multiple_of(BLOCKS_BETWEEN_PLACES)
            && let Ok(blocks_before) = u16::try_from(blocks_before)
        {
            self.remembers(
                block,
                Place {
                    run: number,
                    blocks_before,
                },
                resources,
            )?;
        }
        Ok(true)
    }
}

impl Run {
    fn followed(&self, blocks_before: usize, end: u64) -> (u64, bool) {
        let ahead = self.ends.get(blocks_before..).unwrap_or_default();
        let passed = ahead
            .partition_point(|&block_end| self.first.saturating_add(u64::from(block_end)) <= end);
        let reached = self.start_of(blocks_before.saturating_add(passed));
        (reached, passed == ahead.len())
    }

    fn start_of(&self, blocks_before: usize) -> u64 {
        blocks_before
            .checked_sub(1)
            .and_then(|last| self.ends.get(last))
            .map_or(self.first, |&block_end| {
                self.first.saturating_add(u64::from(block_end))
            })
    }
}

fn ends_held_bytes(ends: usize) -> u64 {
    u64::try_from(ends.saturating_mul(size_of::<u16>())).unwrap_or(u64::MAX)
}
