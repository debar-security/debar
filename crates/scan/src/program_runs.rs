use std::cell::RefCell;

use debar_formats::{Limit, Object, TriggerFacts};
use debar_matching::SubsignatureFacts;
use debar_platform::input::{InputError, ObjectBytes};

use crate::scan_time::SCAN_TIME_FOR_A_UNIT_OF_PROGRAM_WORK;

const WINDOW_LENGTH: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RunAllowance {
    pub work: u64,
    pub ends_with: Limit,
}

pub(crate) fn run_allowance(
    most_program_work: Option<u64>,
    scan_time_left: Option<u64>,
) -> RunAllowance {
    let scan_time_left_for_it = scan_time_left.map(|left| {
        left.checked_div(SCAN_TIME_FOR_A_UNIT_OF_PROGRAM_WORK)
            .unwrap_or(0)
    });
    let own = most_program_work.unwrap_or(u64::MAX);
    match scan_time_left_for_it {
        Some(left) if left <= own => RunAllowance {
            work: left,
            ends_with: Limit::ScanTime,
        },
        _ => RunAllowance {
            work: own,
            ends_with: Limit::ProgramWork,
        },
    }
}

pub(crate) struct TriggerFactsHeld {
    counts: Vec<u32>,
    first_offsets: Vec<Option<u32>>,
}

impl TriggerFactsHeld {
    pub(crate) fn of(subsignatures: &[SubsignatureFacts]) -> Self {
        Self {
            counts: subsignatures.iter().map(|facts| facts.count).collect(),
            first_offsets: subsignatures
                .iter()
                .map(|facts| facts.first_start.map(low_word))
                .collect(),
        }
    }

    pub(crate) fn facts(&self) -> TriggerFacts<'_> {
        TriggerFacts {
            counts: &self.counts,
            first_offsets: &self.first_offsets,
        }
    }
}

fn low_word(offset: u64) -> u32 {
    u32::try_from(offset & u64::from(u32::MAX)).unwrap_or(u32::MAX)
}

#[derive(Debug, Default)]
pub(crate) struct BlocksRead(RefCell<Vec<u64>>);

const BLOCK_BYTES: u64 = 4096;
const BLOCKS_IN_A_WORD: u64 = 64;
const BLOCKS_HELD: usize = 4;

impl BlocksRead {
    fn holds(&self, block: u64) -> bool {
        usize::try_from(block / BLOCKS_IN_A_WORD)
            .ok()
            .and_then(|word| self.0.borrow().get(word).copied())
            .is_some_and(|word| word & (1 << (block % BLOCKS_IN_A_WORD)) != 0)
    }

    fn mark(&self, block: u64) {
        let Ok(word) = usize::try_from(block / BLOCKS_IN_A_WORD) else {
            return;
        };
        let mut words = self.0.borrow_mut();
        if words.len() <= word {
            words.resize(word.saturating_add(1), 0);
        }
        if let Some(bits) = words.get_mut(word) {
            *bits |= 1 << (block % BLOCKS_IN_A_WORD);
        }
    }
}

pub(crate) struct ReadByBlocks<'w, 'o> {
    object: &'w Object<'o>,
    read: &'w BlocksRead,
    held: RefCell<[HeldBlock; BLOCKS_HELD]>,
}

#[derive(Default)]
struct HeldBlock {
    number: Option<u64>,
    bytes: Vec<u8>,
}

impl<'w, 'o> ReadByBlocks<'w, 'o> {
    pub(crate) fn over(object: &'w Object<'o>, read: &'w BlocksRead) -> Self {
        Self {
            object,
            read,
            held: RefCell::default(),
        }
    }

    fn block_ends_at(&self, block: u64) -> u64 {
        block
            .saturating_add(1)
            .saturating_mul(BLOCK_BYTES)
            .min(self.object.length())
    }

    fn read_whole(&self, first: u64, into: &mut [u8]) -> Result<(), InputError> {
        let at = first.saturating_mul(BLOCK_BYTES);
        if self.read.holds(first) {
            return self.object.read_again_at(at, into);
        }
        self.object.read_at(at, into)?;
        for block in (first..).take(into.len().div_ceil(WINDOW_LENGTH)) {
            self.read.mark(block);
        }
        Ok(())
    }

    fn whole_blocks_alike(&self, first: u64, wanted: u64) -> u64 {
        let read_before = self.read.holds(first);
        let from = first.saturating_mul(BLOCK_BYTES);
        let mut covered = 0u64;
        for block in first.. {
            let end = self.block_ends_at(block).saturating_sub(from);
            if end <= covered || end > wanted || self.read.holds(block) != read_before {
                break;
            }
            covered = end;
        }
        covered
    }

    fn copied_from_a_held_block(
        &self,
        block: u64,
        within: u64,
        into: &mut [u8],
    ) -> Result<usize, InputError> {
        let mut held = self.held.borrow_mut();
        let slot = usize::try_from(block).unwrap_or(0) % BLOCKS_HELD;
        let Some(held) = held.get_mut(slot) else {
            return Ok(0);
        };
        if held.number != Some(block) {
            let start = block.saturating_mul(BLOCK_BYTES);
            let length = self.block_ends_at(block).saturating_sub(start);
            held.number = None;
            held.bytes
                .resize(usize::try_from(length).unwrap_or(WINDOW_LENGTH), 0);
            self.read_whole(block, &mut held.bytes)?;
            held.number = Some(block);
        }
        let bytes = usize::try_from(within)
            .ok()
            .and_then(|within| held.bytes.get(within..))
            .unwrap_or_default();
        let count = bytes.len().min(into.len());
        if let (Some(into), Some(bytes)) = (into.get_mut(..count), bytes.get(..count)) {
            into.copy_from_slice(bytes);
        }
        Ok(count)
    }
}

impl ObjectBytes for ReadByBlocks<'_, '_> {
    fn length(&self) -> u64 {
        self.object.length()
    }

    fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        let wanted = u64::try_from(into.len()).unwrap_or(u64::MAX);
        if wanted == 0
            || offset
                .checked_add(wanted)
                .is_none_or(|end| end > self.length())
        {
            return self.object.read_at(offset, into);
        }
        let mut filled = 0usize;
        while let Some(rest) = into.get_mut(filled..).filter(|rest| !rest.is_empty()) {
            let at = offset.saturating_add(u64::try_from(filled).unwrap_or(u64::MAX));
            let block = at / BLOCK_BYTES;
            let within = at % BLOCK_BYTES;
            let left = u64::try_from(rest.len()).unwrap_or(u64::MAX);
            let whole = if within == 0 && left > BLOCK_BYTES {
                usize::try_from(self.whole_blocks_alike(block, left)).unwrap_or(0)
            } else {
                0
            };
            let moved = match rest.get_mut(..whole).filter(|whole| !whole.is_empty()) {
                Some(whole) => {
                    self.read_whole(block, whole)?;
                    whole.len()
                }
                None => self.copied_from_a_held_block(block, within, rest)?,
            };
            if moved == 0 {
                return self.object.read_at(offset, into);
            }
            filled = filled.saturating_add(moved);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects
    )]

    use std::cell::RefCell;

    use debar_formats::Object;
    use debar_matching::WorkMeter;
    use debar_platform::input::{InputError, ObjectBytes};

    use super::{BlocksRead, ReadByBlocks};

    struct FirstReads {
        bytes: Vec<u8>,
        read: RefCell<Vec<u32>>,
    }

    impl ObjectBytes for FirstReads {
        fn length(&self) -> u64 {
            self.bytes.as_slice().length()
        }

        fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
            let from = usize::try_from(offset).unwrap();
            for count in &mut self.read.borrow_mut()[from..from + into.len()] {
                *count += 1;
            }
            self.bytes.as_slice().read_at(offset, into)
        }

        fn read_again_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
            self.bytes.as_slice().read_at(offset, into)
        }
    }

    #[test]
    fn reads_of_every_length_and_place_give_the_objects_bytes_and_read_each_block_first_once() {
        const LENGTH: usize = 50_001;
        let file = FirstReads {
            bytes: (0..LENGTH)
                .map(|at| u8::try_from(at * 31 % 251).unwrap())
                .collect(),
            read: RefCell::new(vec![0; LENGTH]),
        };
        let object = Object::borrowed(&file, WorkMeter::unlimited());
        let blocks = BlocksRead::default();
        let mut pick = 1usize;
        for _ in 0..4 {
            let reading = ReadByBlocks::over(&object, &blocks);
            for _ in 0..500 {
                pick = pick * 1_103_515_245 % 2_147_483_647;
                let from = pick % LENGTH;
                let length = [1, 16, 4_096, 9_000, 30_000][pick % 5].min(LENGTH - from);
                let from = if pick.is_multiple_of(3) {
                    from / 4096 * 4096
                } else {
                    from
                };
                let mut into = vec![0; length];
                reading
                    .read_at(u64::try_from(from).unwrap(), &mut into)
                    .unwrap();
                assert_eq!(into, file.bytes[from..from + length]);
            }
            assert!(reading.read_at(50_000, &mut [0; 2]).is_err());
        }
        assert!(file.read.borrow().iter().all(|count| *count == 1));
    }
}
