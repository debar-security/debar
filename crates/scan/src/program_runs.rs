use std::cell::Cell;

use debar_formats::{Limit, Object, TriggerFacts};
use debar_matching::SubsignatureFacts;
use debar_platform::input::{InputError, ObjectBytes};

use crate::scan_time::PROGRAM_WORK_IN_A_UNIT_OF_SCAN_TIME;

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
    let share_of_the_scan_time =
        scan_time_left.map(|left| left.saturating_mul(PROGRAM_WORK_IN_A_UNIT_OF_SCAN_TIME));
    match (most_program_work, share_of_the_scan_time) {
        (Some(own), Some(share)) if share <= own => RunAllowance {
            work: share,
            ends_with: Limit::ScanTime,
        },
        (None, Some(share)) => RunAllowance {
            work: share,
            ends_with: Limit::ScanTime,
        },
        (Some(own), Some(_) | None) => RunAllowance {
            work: own,
            ends_with: Limit::ProgramWork,
        },
        (None, None) => RunAllowance {
            work: u64::MAX,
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

pub(crate) struct ReadThroughAWindow<'w, 'o> {
    object: &'w Object<'o>,
    window: Cell<Window>,
    blocks_read: Cell<Vec<u64>>,
}

#[derive(Default)]
struct Window {
    start: u64,
    bytes: Vec<u8>,
}

impl Window {
    fn holding(&self, offset: u64, wanted: usize) -> Option<&[u8]> {
        let from = usize::try_from(offset.checked_sub(self.start)?).ok()?;
        self.bytes.get(from..from.checked_add(wanted)?)
    }
}

const BLOCK_BYTES: u64 = 4096;
const BLOCKS_IN_A_WORD: u64 = 64;

impl<'w, 'o> ReadThroughAWindow<'w, 'o> {
    pub(crate) fn over(object: &'w Object<'o>) -> Self {
        Self {
            object,
            window: Cell::new(Window::default()),
            blocks_read: Cell::new(Vec::new()),
        }
    }

    fn read_through(
        &self,
        window: &mut Window,
        offset: u64,
        into: &mut [u8],
    ) -> Result<(), InputError> {
        if window.holding(offset, into.len()).is_none() {
            self.load_the_block_holding(window, offset)?;
        }
        match window.holding(offset, into.len()) {
            Some(held) => {
                into.copy_from_slice(held);
                Ok(())
            }
            None => self.object.read_at(offset, into),
        }
    }

    fn load_the_block_holding(&self, window: &mut Window, offset: u64) -> Result<(), InputError> {
        let block = offset / BLOCK_BYTES;
        let start = block.saturating_mul(BLOCK_BYTES);
        let left = self.object.length().saturating_sub(start);
        let length = usize::try_from(left.min(BLOCK_BYTES)).unwrap_or(WINDOW_LENGTH);
        window.bytes.resize(length, 0);
        window.start = start;
        let loaded = if self.read_before(block) {
            self.object.read_again_at(start, &mut window.bytes)
        } else {
            self.object.read_at(start, &mut window.bytes)
        };
        if let Err(error) = loaded {
            window.bytes.clear();
            return Err(error);
        }
        self.mark_read(block);
        Ok(())
    }

    fn read_before(&self, block: u64) -> bool {
        let blocks = self.blocks_read.take();
        let read = usize::try_from(block / BLOCKS_IN_A_WORD)
            .ok()
            .and_then(|word| blocks.get(word))
            .is_some_and(|word| word & (1 << (block % BLOCKS_IN_A_WORD)) != 0);
        self.blocks_read.set(blocks);
        read
    }

    fn mark_read(&self, block: u64) {
        let mut blocks = self.blocks_read.take();
        if let Ok(word) = usize::try_from(block / BLOCKS_IN_A_WORD) {
            if blocks.len() <= word {
                blocks.resize(word.saturating_add(1), 0);
            }
            if let Some(bits) = blocks.get_mut(word) {
                *bits |= 1 << (block % BLOCKS_IN_A_WORD);
            }
        }
        self.blocks_read.set(blocks);
    }
}

impl ObjectBytes for ReadThroughAWindow<'_, '_> {
    fn length(&self) -> u64 {
        self.object.length()
    }

    fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        if into.len() > WINDOW_LENGTH {
            return self.object.read_at(offset, into);
        }
        let mut window = self.window.take();
        let read = self.read_through(&mut window, offset, into);
        self.window.set(window);
        read
    }
}
