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

pub(crate) const fn scan_time_for(program_work: u64) -> u64 {
    program_work.div_ceil(PROGRAM_WORK_IN_A_UNIT_OF_SCAN_TIME)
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

impl<'w, 'o> ReadThroughAWindow<'w, 'o> {
    pub(crate) fn over(object: &'w Object<'o>) -> Self {
        Self {
            object,
            window: Cell::new(Window::default()),
        }
    }

    fn read_into_the_window(
        &self,
        window: &mut Window,
        offset: u64,
        into: &mut [u8],
    ) -> Result<(), InputError> {
        if let Some(held) = window.holding(offset, into.len()) {
            into.copy_from_slice(held);
            return Ok(());
        }
        let left = self.object.length().saturating_sub(offset);
        let length = usize::try_from(left).map_or(WINDOW_LENGTH, |left| left.min(WINDOW_LENGTH));
        window.bytes.resize(length, 0);
        window.start = offset;
        if let Err(error) = self.object.read_at(offset, &mut window.bytes) {
            window.bytes.clear();
            return Err(error);
        }
        match window.holding(offset, into.len()) {
            Some(held) => {
                into.copy_from_slice(held);
                Ok(())
            }
            None => self.object.read_at(offset, into),
        }
    }
}

impl ObjectBytes for ReadThroughAWindow<'_, '_> {
    fn length(&self) -> u64 {
        self.object.length()
    }

    fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        if let Some(in_memory) = self.object.bytes_in_memory() {
            return in_memory.read_at(offset, into);
        }
        if into.len() > WINDOW_LENGTH {
            return self.object.read_at(offset, into);
        }
        let mut window = self.window.take();
        let read = self.read_into_the_window(&mut window, offset, into);
        self.window.set(window);
        read
    }

    fn bytes_in_memory(&self) -> Option<&[u8]> {
        self.object.bytes_in_memory()
    }
}
