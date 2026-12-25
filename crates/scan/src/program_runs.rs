use std::cell::RefCell;
use std::collections::BTreeMap;
use std::rc::Rc;

use debar_formats::{Limit, Object, TriggerFacts};
use debar_image::SignatureProgramId;
use debar_matching::{SubsignatureFacts, WorkMeter};
use debar_platform::input::{InputError, ObjectBytes};

use crate::scan_time::SCAN_TIME_FOR_A_UNIT_OF_PROGRAM_WORK;

const WINDOW_LENGTH: usize = 4096;

const PARTS_OF_WHICH_A_PROGRAM_LEAVES_ONE_TO_THE_OTHERS: u64 = 8;
const PARTS_OF_WHICH_A_RUN_LEAVES_ONE_TO_ITS_PROGRAMS_LATER_RUNS: u64 = 4;

#[derive(Debug, Clone)]
pub(crate) struct ProgramWork {
    meter: WorkMeter,
    done: Rc<RefCell<WorkDone>>,
}

#[derive(Debug, Default)]
struct WorkDone {
    by_each_program: BTreeMap<SignatureProgramId, u64>,
    by_all: u64,
}

impl ProgramWork {
    pub(crate) fn on(meter: WorkMeter) -> Self {
        Self {
            meter,
            done: Rc::default(),
        }
    }

    pub(crate) const fn meter(&self) -> &WorkMeter {
        &self.meter
    }

    pub(crate) fn share_of_a_run_of(&self, program: SignatureProgramId) -> Option<u64> {
        let left = self.meter.left()?;
        let done = self.done.borrow();
        let its_own = done.by_each_program.get(&program).copied().unwrap_or(0);
        let left_by_others = left.saturating_add(its_own);
        let most_together = all_but_one_part_of(
            left_by_others,
            PARTS_OF_WHICH_A_PROGRAM_LEAVES_ONE_TO_THE_OTHERS,
        );
        let still_its_own = most_together.saturating_sub(its_own);
        Some(all_but_one_part_of(
            still_its_own,
            PARTS_OF_WHICH_A_RUN_LEAVES_ONE_TO_ITS_PROGRAMS_LATER_RUNS,
        ))
    }

    pub(crate) fn has_none_left_for(&self, program: SignatureProgramId) -> bool {
        let spent = self.meter.ran_out()
            || self
                .share_of_a_run_of(program)
                .is_some_and(|share| share < SCAN_TIME_FOR_A_UNIT_OF_PROGRAM_WORK);
        spent && self.meter.stopped_for().is_none()
    }

    pub(crate) fn within_the_share_of<T>(
        &self,
        program: SignatureProgramId,
        run: impl FnOnce() -> T,
    ) -> T {
        let kept_for_later_runs = self
            .share_of_a_run_of(program)
            .zip(self.meter.left())
            .and_then(|(share, left)| self.meter.set_aside(left.saturating_sub(share)));
        let spent_before = self.meter.spent();
        let done_before = self.done.borrow().by_all;
        let ended = run();
        let spent = self.meter.spent().saturating_sub(spent_before);
        let mut done = self.done.borrow_mut();
        let by_runs_inside = done.by_all.saturating_sub(done_before);
        let its_own = spent.saturating_sub(by_runs_inside);
        let of_the_program = done.by_each_program.entry(program).or_default();
        *of_the_program = of_the_program.saturating_add(its_own);
        done.by_all = done.by_all.saturating_add(its_own);
        drop(kept_for_later_runs);
        ended
    }
}

const fn all_but_one_part_of(work: u64, parts: u64) -> u64 {
    work.saturating_sub(work.div_ceil(parts))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RunAllowance {
    pub work: u64,
    pub ends_with: Limit,
}

pub(crate) fn run_allowance(
    most_program_work: Option<u64>,
    share_of_the_run: Option<u64>,
) -> RunAllowance {
    let units_left = share_of_the_run.map(|left| {
        left.checked_div(SCAN_TIME_FOR_A_UNIT_OF_PROGRAM_WORK)
            .unwrap_or(0)
    });
    let own = most_program_work.unwrap_or(u64::MAX);
    match units_left {
        Some(left) if left <= own => RunAllowance {
            work: left,
            ends_with: Limit::ProgramTime,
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

    use debar_image::SignatureProgramId;

    use super::{BlocksRead, ProgramWork, ReadByBlocks};

    const WORK_FOR_ALL: u64 = 1_000_000;
    const GREEDY: SignatureProgramId = SignatureProgramId(0);
    const OTHER: SignatureProgramId = SignatureProgramId(1);

    fn doing_all_it_may(work: &ProgramWork) {
        while work.meter().charge_within_the_budget(1).is_ok() {}
    }

    #[test]
    fn a_program_that_does_all_the_work_it_may_leaves_room_for_the_runs_after_it() {
        let work = ProgramWork::on(WorkMeter::allowing(WORK_FOR_ALL));
        for _ in 0..6 {
            assert!(!work.has_none_left_for(GREEDY));
            work.within_the_share_of(GREEDY, || doing_all_it_may(&work));
        }
        assert!(work.meter().spent() > WORK_FOR_ALL * 3 / 4);
        assert!(work.meter().left().unwrap() >= WORK_FOR_ALL / 8);
        assert!(work.share_of_a_run_of(OTHER).unwrap() > WORK_FOR_ALL / 16);
        assert!(!work.has_none_left_for(OTHER));
        for program in (1..200).map(SignatureProgramId) {
            work.within_the_share_of(program, || doing_all_it_may(&work));
        }
        assert!(work.meter().spent() <= WORK_FOR_ALL);
        assert!(work.has_none_left_for(SignatureProgramId(500)));
    }

    #[test]
    fn a_run_inside_another_counts_for_its_own_program_alone() {
        let work = ProgramWork::on(WorkMeter::allowing(WORK_FOR_ALL));
        work.within_the_share_of(OTHER, || {
            work.meter().charge(10);
            work.within_the_share_of(GREEDY, || doing_all_it_may(&work));
            assert!(!work.meter().ran_out());
            work.meter().charge(20);
        });
        let done = work.done.borrow();
        assert_eq!(done.by_each_program[&OTHER], 30);
        assert_eq!(done.by_each_program[&GREEDY] + 30, work.meter().spent());
        assert!(done.by_each_program[&GREEDY] < WORK_FOR_ALL * 3 / 4);
    }

    #[test]
    fn work_without_a_bound_is_shared_out_without_one() {
        let work = ProgramWork::on(WorkMeter::unlimited());
        assert_eq!(work.share_of_a_run_of(GREEDY), None);
        work.within_the_share_of(GREEDY, || work.meter().charge(WORK_FOR_ALL));
        assert!(!work.has_none_left_for(GREEDY));
    }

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
