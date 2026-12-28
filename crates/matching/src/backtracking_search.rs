mod frames;
mod line_breaks;

use std::ops::Range;

use frames::{Frame, FrameKind, NO_FRAME};

use crate::wanted_bytes::WantedBytes;
use crate::work_meter::{PARTS_OF_A_UNIT, WorkMeter};
use debar_image::{
    Assertion, BacktrackingInstruction, BacktrackingProgram, BacktrackingProgramMalformed, ByteSet,
    CaseFolding, Greed, NeededByte, RepeatedByte,
};

pub const DEFAULT_STEPS_PER_START: u64 = 100_000;
pub const DEFAULT_LIVE_CHOICES: u64 = 2_000;
pub const DEFAULT_STACK_ENTRIES: u64 = 65_536;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BacktrackingBounds {
    pub steps_per_start: Option<u64>,
    pub live_choices: Option<u64>,
    pub stack_entries: u64,
}

impl BacktrackingBounds {
    pub const DEFAULT: Self = Self {
        steps_per_start: Some(DEFAULT_STEPS_PER_START),
        live_choices: Some(DEFAULT_LIVE_CHOICES),
        stack_entries: DEFAULT_STACK_ENTRIES,
    };
}

impl Default for BacktrackingBounds {
    fn default() -> Self {
        Self::DEFAULT
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum BacktrackingBound {
    Steps,
    Choices,
    Stack,
}
const UNSET: usize = usize::MAX;
const FIRST_STACK_ENTRIES_HELD: usize = 4;
const FUEL_TAKEN_AT_A_TIME: u64 = 4_096;
const BYTES_LOOKED_THROUGH_AT_A_TIME: usize = 16 * 1024;
const PARTS_OF_A_UNIT_IN_BYTES: usize = 1024;
const SLOTS_PASSED_OVER_FOR_A_UNIT: usize = 32;
const SLOTS_IN_AN_ENTRY: usize = 3;
const START_SLOT: usize = 0;
const UNITS_FOR_A_START: u64 = 3;
const BYTES_TRIED_BEFORE_LOOKING_THROUGH: usize = 8;
const PARTS_FOR_THE_BYTES_TRIED_BEFORE_LOOKING_THROUGH: u64 = 5 * PARTS_OF_A_UNIT;
const PARTS_FOR_MORE_THAN_A_BYTE_TEST: u64 = 2 * PARTS_OF_A_UNIT;
const PARTS_FOR_ANOTHER_TRY: u64 = 9 * PARTS_OF_A_UNIT;
const PARTS_FOR_LOOKING_THROUGH: u64 = PARTS_OF_A_UNIT;
const PARTS_FOR_THE_LENGTHS_NOT_TRIED: u64 = PARTS_OF_A_UNIT;
const MOST_RUNS_REMEMBERED: usize = 1024;
const RUNS_MADE_FOR_A_UNIT: usize = 8;
const UNITS_PAST_THE_BOUNDS_FOR_A_BYTE: u64 = 32;
const UNITS_PAST_THE_BOUNDS_FOR_AN_OBJECT: u64 = 16_384;
const NEWLINE: u8 = b'\n';
const CARRIAGE_RETURN: u8 = b'\r';
const ENTRIES_BEFORE_REPEATED_RESTORES_ARE_DROPPED: usize = 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BacktrackingSearch {
    Found { start: usize, end: usize },
    NotFound,
    GaveUp(BacktrackingBound),
    OutOfWork,
}

pub(crate) trait SubjectBytes {
    fn length(&self) -> usize;

    fn byte(&mut self, at: usize) -> Option<u8>;

    fn first_between(&mut self, from: usize, to: usize, wanted: WantedBytes) -> Option<usize>;

    fn last_between(&mut self, from: usize, to: usize, wanted: WantedBytes) -> Option<usize>;
}

impl SubjectBytes for &[u8] {
    fn length(&self) -> usize {
        self.len()
    }

    fn byte(&mut self, at: usize) -> Option<u8> {
        self.get(at).copied()
    }

    fn first_between(&mut self, from: usize, to: usize, wanted: WantedBytes) -> Option<usize> {
        wanted
            .first_in(self.get(from..to.min(self.len()))?)
            .map(|found| from.saturating_add(found))
    }

    fn last_between(&mut self, from: usize, to: usize, wanted: WantedBytes) -> Option<usize> {
        wanted
            .last_in(self.get(from..to.min(self.len()))?)
            .map(|found| from.saturating_add(found))
    }
}

pub fn backtracking_search(
    program: &BacktrackingProgram<'_>,
    subject: &[u8],
    from: usize,
    anchored: bool,
    bounds: BacktrackingBounds,
) -> Result<BacktrackingSearch, BacktrackingProgramMalformed> {
    search_subject(
        program,
        &mut &*subject,
        from,
        anchored,
        bounds,
        &mut WorkMeter::unlimited(),
    )
}

pub(crate) fn search_subject<S: SubjectBytes>(
    program: &BacktrackingProgram<'_>,
    subject: &mut S,
    from: usize,
    anchored: bool,
    bounds: BacktrackingBounds,
    work: &mut WorkMeter,
) -> Result<BacktrackingSearch, BacktrackingProgramMalformed> {
    Machine::new(program, subject, bounds)?.search(from, anchored, work)
}

#[derive(Debug, Clone, Copy)]
enum Exhaustion {
    Bound(BacktrackingBound),
    ScanWork,
}

enum Halt {
    Reached(Exhaustion),
    Malformed,
}

impl From<BacktrackingProgramMalformed> for Halt {
    fn from(_: BacktrackingProgramMalformed) -> Self {
        Self::Malformed
    }
}

const fn reached(bound: BacktrackingBound) -> Halt {
    Halt::Reached(Exhaustion::Bound(bound))
}

#[derive(Debug, Clone, Copy)]
enum Entry {
    Entered(FrameKind, Frame),
    Kept {
        first_slot: u32,
        count: u8,
        values: [usize; SLOTS_IN_AN_ENTRY],
    },
    Left {
        frame: u32,
    },
    Resume {
        pc: u32,
        at: usize,
    },
    AnotherBranch {
        pc: u32,
        at: usize,
    },
    Greedy {
        pc: u32,
        lowest: usize,
        at: usize,
    },
    Lazy {
        pc: u32,
        at: usize,
        remaining: Option<u32>,
        set: u32,
    },
    GreedyLineBreaks {
        pc: u32,
        lowest: usize,
        at: usize,
    },
    LazyLineBreaks {
        pc: u32,
        at: usize,
        remaining: Option<u32>,
        set: u32,
    },
    StepForward {
        pc: u32,
        at: usize,
        last: usize,
    },
    Restore {
        slot: usize,
        value: usize,
    },
    LengthsNotTried {
        steps: u64,
    },
}

#[derive(Debug, Clone, Copy)]
struct KnownRun {
    set: u32,
    from: usize,
    to: usize,
    ended: bool,
}

impl KnownRun {
    const NONE: Self = Self {
        set: 0,
        from: 1,
        to: 0,
        ended: false,
    };

    const fn holds(self, set: u32, at: usize) -> bool {
        self.set == set && self.from <= at && at <= self.to
    }
}

#[derive(Debug, Clone, Copy)]
struct PastTheBounds {
    bound: BacktrackingBound,
    counted_from: u64,
    spent_before: u64,
}

pub(crate) struct Machine<'p, 'm, 's, S> {
    known_runs: Vec<KnownRun>,
    may_start: Option<(ByteSet, WantedBytes)>,
    last_looked_back_for: Option<(u32, WantedBytes)>,
    program: &'p BacktrackingProgram<'m>,
    subject: &'s mut S,
    slots: Vec<usize>,
    capture_slots: usize,
    stack: Vec<Entry>,
    steps: u64,
    choices: u64,
    steps_spared: u64,
    choices_spared: u64,
    past_the_bounds: Option<PastTheBounds>,
    fuel: u64,
    most_fuel: u64,
    most_steps: u64,
    most_choices: u64,
    most_stack_entries: usize,
    searched_from: usize,
    frame: u32,
    restores_kept_for: Vec<u64>,
    cuts: u64,
    drop_repeated_restores_at: usize,
}

enum Backtrack {
    Resume(u32, usize),
    Failed,
}

enum Flow {
    Next(u32, usize),
    Fail,
    Finished(usize),
}

impl PastTheBounds {
    fn spent(&self, work: &WorkMeter) -> u64 {
        self.spent_before
            .saturating_add(work.spent().saturating_sub(self.counted_from))
    }
}

impl<'p, 'm, 's, S: SubjectBytes> Machine<'p, 'm, 's, S> {
    pub(crate) fn new(
        program: &'p BacktrackingProgram<'m>,
        subject: &'s mut S,
        bounds: BacktrackingBounds,
    ) -> Result<Self, BacktrackingProgramMalformed> {
        let slot_count = usize::try_from(program.capture_groups())
            .ok()
            .and_then(|groups| groups.checked_mul(2))
            .and_then(|slots| slots.checked_add(usize::try_from(program.register_count()).ok()?))
            .ok_or(BacktrackingProgramMalformed)?;
        let instruction_count = u64::try_from(program.instruction_count()).unwrap_or(u64::MAX);
        let instructions_per_step = instruction_count.saturating_add(1);
        Ok(Self {
            known_runs: Vec::new(),
            may_start: program
                .start_bytes()
                .map(|bytes| (bytes, WantedBytes::in_the_set(&bytes))),
            last_looked_back_for: None,
            program,
            subject,
            slots: vec![UNSET; slot_count],
            capture_slots: slot_count
                .saturating_sub(usize::try_from(program.register_count()).unwrap_or(0)),
            stack: Vec::new(),
            steps: 0,
            choices: 0,
            steps_spared: 0,
            choices_spared: 0,
            past_the_bounds: None,
            fuel: 0,
            most_fuel: bounds.steps_per_start.map_or(u64::MAX, |steps| {
                steps
                    .saturating_add(1)
                    .saturating_mul(instructions_per_step)
            }),
            most_steps: bounds.steps_per_start.unwrap_or(u64::MAX),
            most_choices: bounds.live_choices.unwrap_or(u64::MAX),
            most_stack_entries: usize::try_from(bounds.stack_entries).unwrap_or(usize::MAX),
            searched_from: 0,
            frame: NO_FRAME,
            restores_kept_for: Vec::new(),
            cuts: 0,
            drop_repeated_restores_at: 0,
        })
    }

    pub(crate) const fn subject(&mut self) -> &mut S {
        self.subject
    }

    pub(crate) fn search(
        &mut self,
        from: usize,
        anchored: bool,
        work: &mut WorkMeter,
    ) -> Result<BacktrackingSearch, BacktrackingProgramMalformed> {
        if let Some(past) = &mut self.past_the_bounds {
            past.counted_from = work.spent();
        }
        let searched = self.search_from_each_start(from, anchored, work);
        work.release_reservation();
        if let Some(past) = &mut self.past_the_bounds {
            past.spent_before = past.spent(work);
        }
        if work.ran_out() {
            return Ok(BacktrackingSearch::OutOfWork);
        }
        match searched {
            Ok(Some((start, end))) => Ok(BacktrackingSearch::Found { start, end }),
            Ok(None) => Ok(BacktrackingSearch::NotFound),
            Err(Halt::Reached(Exhaustion::Bound(bound))) => Ok(BacktrackingSearch::GaveUp(bound)),
            Err(Halt::Reached(Exhaustion::ScanWork)) => Ok(BacktrackingSearch::OutOfWork),
            Err(Halt::Malformed) => Err(BacktrackingProgramMalformed),
        }
    }

    fn search_from_each_start(
        &mut self,
        from: usize,
        anchored: bool,
        work: &WorkMeter,
    ) -> Result<Option<(usize, usize)>, Halt> {
        let shortest = usize::try_from(self.program.shortest_match()).unwrap_or(usize::MAX);
        let Some(last_with_room) = self.subject.length().checked_sub(shortest) else {
            return Ok(None);
        };
        let last = if anchored {
            from.min(last_with_room)
        } else {
            last_with_room
        };
        self.searched_from = from;
        let mut start = from;
        while start <= last {
            let starts_here = self.may_start.is_some_and(|(bytes, _)| {
                self.subject
                    .byte(start)
                    .is_some_and(|byte| bytes.contains(byte))
            });
            if !starts_here {
                let Some(next) = self.next_start(work, start, last)? else {
                    break;
                };
                start = next;
            }
            self.restart(work, start)?;
            match self.run(work, start) {
                Ok(Some(end)) => return Ok(Some((self.start_of_the_match()?, end))),
                Err(Halt::Reached(Exhaustion::Bound(_)))
                    if self.lacks_a_needed_byte(work, start)? =>
                {
                    return Ok(None);
                }
                ran => ran?,
            };
            start = start.saturating_add(1);
        }
        Ok(None)
    }

    fn lacks_a_needed_byte(&mut self, work: &WorkMeter, start: usize) -> Result<bool, Halt> {
        let Some(NeededByte { set, least_before }) = self.program.needed_byte()? else {
            return Ok(false);
        };
        let from = start.saturating_add(usize::try_from(least_before).unwrap_or(usize::MAX));
        let wanted = WantedBytes::in_the_set(&set);
        Ok(self
            .first_between(work, from, usize::MAX, wanted)?
            .is_none())
    }

    fn next_start(
        &mut self,
        work: &WorkMeter,
        from: usize,
        last: usize,
    ) -> Result<Option<usize>, Halt> {
        let Some((_, wanted)) = self.may_start else {
            return Ok(Some(from));
        };
        self.first_between(work, from, last.saturating_add(1), wanted)
    }
}

impl<S: SubjectBytes> Machine<'_, '_, '_, S> {
    fn restart(&mut self, work: &WorkMeter, start: usize) -> Result<(), Halt> {
        Self::charge(work, UNITS_FOR_A_START.saturating_mul(PARTS_OF_A_UNIT))?;
        self.charge_passes_over_the_slots(work, 1)?;
        self.give_up_if_written_so(work)?;
        self.slots.fill(UNSET);
        *self.start_slot()? = start;
        self.stack.clear();
        self.frame = NO_FRAME;
        self.steps = 0;
        self.choices = 0;
        self.steps_spared = 0;
        self.choices_spared = 0;
        self.fuel = 0;
        self.wait_to_drop_repeated_restores(0);
        Ok(())
    }

    fn charge_passes_over_the_slots(&self, work: &WorkMeter, passes: usize) -> Result<(), Halt> {
        let copied = self.slots.len().saturating_mul(passes);
        if copied < SLOTS_PASSED_OVER_FOR_A_UNIT {
            return Ok(());
        }
        let units = copied.div_euclid(SLOTS_PASSED_OVER_FOR_A_UNIT);
        Self::charge(
            work,
            u64::try_from(units)
                .unwrap_or(u64::MAX)
                .saturating_mul(PARTS_OF_A_UNIT),
        )
    }

    fn start_slot(&mut self) -> Result<&mut usize, BacktrackingProgramMalformed> {
        self.slots
            .get_mut(START_SLOT)
            .ok_or(BacktrackingProgramMalformed)
    }

    fn start_of_the_match(&self) -> Result<usize, BacktrackingProgramMalformed> {
        self.slots
            .get(START_SLOT)
            .copied()
            .ok_or(BacktrackingProgramMalformed)
    }

    fn step(&mut self, work: &WorkMeter) -> Result<(), Halt> {
        self.steps = self.steps.saturating_add(1);
        if self.steps > self.most_steps {
            return Err(reached(BacktrackingBound::Steps));
        }
        self.give_up_if_written_so(work)
    }

    fn bound_passed_as_written(&self) -> Option<BacktrackingBound> {
        if self.steps.saturating_add(self.steps_spared) > self.most_steps
            || self.fuel.saturating_add(self.steps_spared) > self.most_fuel
        {
            return Some(BacktrackingBound::Steps);
        }
        (self.choices.saturating_add(self.choices_spared) > self.most_choices)
            .then_some(BacktrackingBound::Choices)
    }

    fn give_up_if_written_so(&mut self, work: &WorkMeter) -> Result<(), Halt> {
        let Some(past) = &self.past_the_bounds else {
            self.past_the_bounds = self.bound_passed_as_written().map(|bound| PastTheBounds {
                bound,
                counted_from: work.spent(),
                spent_before: 0,
            });
            return Ok(());
        };
        let allowed = u64::try_from(self.subject.length())
            .unwrap_or(u64::MAX)
            .saturating_mul(UNITS_PAST_THE_BOUNDS_FOR_A_BYTE)
            .saturating_add(UNITS_PAST_THE_BOUNDS_FOR_AN_OBJECT);
        if past.spent(work) > allowed {
            return Err(reached(past.bound));
        }
        Ok(())
    }

    fn push_the_lengths_not_tried(
        &mut self,
        work: &WorkMeter,
        written: Greed,
        lengths: usize,
        may_take_more: bool,
    ) -> Result<(), Halt> {
        let lengths = u64::try_from(lengths).unwrap_or(u64::MAX);
        let steps = match written {
            Greed::Possessive => return Ok(()),
            Greed::Greedy if lengths == 0 => return Ok(()),
            Greed::Greedy => {
                self.steps_spared = self.steps_spared.saturating_add(1);
                lengths.saturating_sub(1)
            }
            Greed::Lazy => {
                self.steps_spared = self.steps_spared.saturating_add(lengths);
                if !may_take_more {
                    return self.give_up_if_written_so(work);
                }
                self.steps_spared = self.steps_spared.saturating_add(1);
                0
            }
        };
        Self::charge(work, PARTS_FOR_THE_LENGTHS_NOT_TRIED)?;
        self.choices_spared = self.choices_spared.saturating_add(1);
        self.give_up_if_written_so(work)?;
        self.push_within_the_stack_bound(Entry::LengthsNotTried { steps })
    }

    fn push_unless_spent(&mut self, choice: Entry, is_spent: bool) -> Result<(), Halt> {
        if is_spent {
            self.choices = self.choices.saturating_sub(1);
            return Ok(());
        }
        self.push_within_the_stack_bound(choice)
    }

    fn push_choice(&mut self, work: &WorkMeter, entry: Entry) -> Result<(), Halt> {
        self.choices = self.choices.saturating_add(1);
        self.step(work)?;
        if self.choices > self.most_choices {
            return Err(reached(BacktrackingBound::Choices));
        }
        self.push_within_the_stack_bound(entry)
    }

    #[expect(clippy::inline_always)]
    #[inline(always)]
    fn push_within_the_stack_bound(&mut self, entry: Entry) -> Result<(), Halt> {
        if self.stack.len() == self.stack.capacity() || self.stack.len() >= self.most_stack_entries
        {
            self.make_room_for_an_entry()?;
        }
        self.stack.push(entry);
        Ok(())
    }

    #[cold]
    #[inline(never)]
    fn make_room_for_an_entry(&mut self) -> Result<(), Halt> {
        let held = self.stack.len();
        if held >= self.most_stack_entries {
            return Err(reached(BacktrackingBound::Stack));
        }
        let grown = held
            .saturating_mul(2)
            .max(FIRST_STACK_ENTRIES_HELD)
            .min(self.most_stack_entries);
        self.stack.reserve_exact(grown.saturating_sub(held));
        Ok(())
    }

    fn set_slot(&mut self, slot: usize, value: usize) -> Result<(), Halt> {
        let old = self
            .slots
            .get_mut(slot)
            .ok_or(BacktrackingProgramMalformed)?;
        let previous = std::mem::replace(old, value);
        if !self.stack.is_empty() {
            self.push_within_the_stack_bound(Entry::Restore {
                slot,
                value: previous,
            })?;
        }
        Ok(())
    }

    fn restore(&mut self, slot: usize, value: usize) {
        if let Some(target) = self.slots.get_mut(slot) {
            *target = value;
        }
    }

    const fn is_no_choice_any_more(&mut self, entry: &Entry) {
        match entry {
            Entry::Entered(FrameKind::Call, _)
            | Entry::Resume { .. }
            | Entry::Greedy { .. }
            | Entry::Lazy { .. }
            | Entry::GreedyLineBreaks { .. }
            | Entry::LazyLineBreaks { .. }
            | Entry::StepForward { .. } => {
                self.choices = self.choices.saturating_sub(1);
            }
            Entry::Entered(..)
            | Entry::AnotherBranch { .. }
            | Entry::Kept { .. }
            | Entry::Left { .. }
            | Entry::Restore { .. } => {}
            Entry::LengthsNotTried { .. } => {
                self.choices_spared = self.choices_spared.saturating_sub(1);
            }
        }
    }

    #[inline]
    fn charge(work: &WorkMeter, parts: u64) -> Result<(), Halt> {
        if work.reserved().burn(parts) {
            Ok(())
        } else {
            Self::charge_past_the_reserve(work, parts)
        }
    }

    #[cold]
    #[inline(never)]
    fn charge_past_the_reserve(work: &WorkMeter, parts: u64) -> Result<(), Halt> {
        let units = parts.div_ceil(PARTS_OF_A_UNIT).max(FUEL_TAKEN_AT_A_TIME);
        if work.reserve(units) > 0 && work.reserved().burn(parts) {
            return Ok(());
        }
        work.refuse_further_work();
        Err(Halt::Reached(Exhaustion::ScanWork))
    }

    fn charge_bytes_passed_over(
        work: &WorkMeter,
        bytes: usize,
        wanted: WantedBytes,
    ) -> Result<(), Halt> {
        let parts = bytes
            .saturating_mul(PARTS_OF_A_UNIT_IN_BYTES)
            .div_ceil(wanted.bytes_passed_over_for_a_unit());
        Self::charge(work, u64::try_from(parts).unwrap_or(u64::MAX))
    }

    fn first_between(
        &mut self,
        work: &WorkMeter,
        from: usize,
        to: usize,
        wanted: WantedBytes,
    ) -> Result<Option<usize>, Halt> {
        let to = to.min(self.subject.length());
        if wanted == WantedBytes::None {
            return Ok(None);
        }
        Self::charge(work, PARTS_FOR_LOOKING_THROUGH)?;
        let mut at = from;
        while at < to {
            let end = at.saturating_add(BYTES_LOOKED_THROUGH_AT_A_TIME).min(to);
            let found = self.subject.first_between(at, end, wanted);
            let passed_to = found.unwrap_or(end);
            Self::charge_bytes_passed_over(work, passed_to.saturating_sub(at), wanted)?;
            if found.is_some() {
                return Ok(found);
            }
            at = end;
        }
        Ok(None)
    }

    fn last_between(
        &mut self,
        work: &WorkMeter,
        from: usize,
        to: usize,
        wanted: WantedBytes,
    ) -> Result<Option<usize>, Halt> {
        if wanted == WantedBytes::None {
            return Ok(None);
        }
        Self::charge(work, PARTS_FOR_LOOKING_THROUGH)?;
        let mut end = to;
        while end > from {
            let start = end.saturating_sub(BYTES_LOOKED_THROUGH_AT_A_TIME).max(from);
            let found = self.subject.last_between(start, end, wanted);
            let passed_from = found.map_or(start, |found| found.saturating_add(1));
            Self::charge_bytes_passed_over(work, end.saturating_sub(passed_from), wanted)?;
            if found.is_some() {
                return Ok(found);
            }
            end = start;
        }
        Ok(None)
    }

    fn end_of_a_run(
        &mut self,
        work: &WorkMeter,
        from: usize,
        longest: usize,
        set: u32,
    ) -> Result<usize, Halt> {
        let repeated = self.program.set(set)?;
        let tried = from
            .saturating_add(BYTES_TRIED_BEFORE_LOOKING_THROUGH)
            .min(longest);
        for at in from..tried {
            if !self
                .subject
                .byte(at)
                .is_some_and(|byte| repeated.contains(byte))
            {
                return Ok(at);
            }
        }
        if tried == longest {
            return Ok(longest);
        }
        Self::charge(work, PARTS_FOR_THE_BYTES_TRIED_BEFORE_LOOKING_THROUGH)?;
        self.make_room_for_the_runs(work)?;
        let known = *self.known_run(set)?;
        let run = if !known.holds(set, tried) {
            self.look_for_the_end_of_a_run(work, set, tried..tried, longest)?
        } else if known.ended || known.to >= longest {
            Self::charge(work, PARTS_FOR_LOOKING_THROUGH)?;
            known
        } else {
            self.look_for_the_end_of_a_run(work, set, known.from..known.to, longest)?
        };
        *self.known_run(set)? = run;
        Ok(run.to.min(longest))
    }

    fn make_room_for_the_runs(&mut self, work: &WorkMeter) -> Result<(), Halt> {
        if self.known_runs.is_empty() {
            let runs = self.program.set_count().min(MOST_RUNS_REMEMBERED);
            let units = u64::try_from(runs.div_ceil(RUNS_MADE_FOR_A_UNIT)).unwrap_or(u64::MAX);
            Self::charge(work, units.saturating_mul(PARTS_OF_A_UNIT))?;
            self.known_runs = vec![KnownRun::NONE; runs];
        }
        Ok(())
    }

    fn known_run(&mut self, set: u32) -> Result<&mut KnownRun, BacktrackingProgramMalformed> {
        usize::try_from(set)
            .ok()
            .and_then(|set| self.known_runs.get_mut(set % MOST_RUNS_REMEMBERED))
            .ok_or(BacktrackingProgramMalformed)
    }

    fn look_for_the_end_of_a_run(
        &mut self,
        work: &WorkMeter,
        set: u32,
        held: Range<usize>,
        longest: usize,
    ) -> Result<KnownRun, Halt> {
        let outside = WantedBytes::outside_the_set(&self.program.set(set)?);
        let end = self.first_between(work, held.end, longest, outside)?;
        Ok(KnownRun {
            set,
            from: held.start,
            to: end.unwrap_or(longest),
            ended: end.is_some(),
        })
    }

    fn bytes_that_let_it_go_on(&self, pc: u32) -> Result<Option<ByteSet>, Halt> {
        if let Some(set) = self.program.set_of_a_byte_instruction(pc) {
            return Ok(Some(ByteSet(*set)));
        }
        Ok(match self.program.instruction(pc)? {
            BacktrackingInstruction::RepeatByte(RepeatedByte { set, min: 1.., .. }) => {
                Some(self.program.set(set)?)
            }
            _ => None,
        })
    }

    fn tries_left(&self) -> usize {
        let steps = self.most_steps.saturating_sub(self.steps);
        let instructions = self.most_fuel.saturating_sub(self.fuel);
        usize::try_from(steps.min(instructions)).unwrap_or(usize::MAX)
    }

    fn count_failed_tries(&mut self, work: &WorkMeter, tries: usize) -> Result<(), Halt> {
        let tries = u64::try_from(tries).unwrap_or(u64::MAX);
        let steps_left = self.most_steps.saturating_sub(self.steps);
        let instructions_left = self.most_fuel.saturating_sub(self.fuel);
        if tries > steps_left.min(instructions_left) {
            return Err(reached(BacktrackingBound::Steps));
        }
        self.steps = self.steps.saturating_add(tries);
        self.fuel = self.fuel.saturating_add(tries);
        self.give_up_if_written_so(work)
    }

    fn shorter_that_goes_on(
        &mut self,
        work: &WorkMeter,
        pc: u32,
        lowest: usize,
        at: usize,
    ) -> Result<Option<usize>, Halt> {
        let Some(goes_on) = self.bytes_that_let_it_go_on(pc)? else {
            return Ok(at.checked_sub(1).filter(|shorter| *shorter >= lowest));
        };
        let next_shorter = at.saturating_sub(1);
        if self
            .subject
            .byte(next_shorter)
            .is_some_and(|byte| goes_on.contains(byte))
        {
            return Ok(Some(next_shorter));
        }
        let wanted = match self.last_looked_back_for {
            Some((looked_from, wanted)) if looked_from == pc => wanted,
            _ => WantedBytes::in_the_set(&goes_on),
        };
        self.last_looked_back_for = Some((pc, wanted));
        let from = at
            .saturating_sub(self.tries_left().saturating_add(1))
            .max(lowest);
        let found = self.last_between(work, from, at, wanted)?;
        let tried_from = found.map_or(from, |found| found.saturating_add(1));
        let reached_the_lowest = found.is_none() && tried_from == lowest;
        self.count_failed_tries(
            work,
            at.saturating_sub(tried_from)
                .saturating_sub(usize::from(reached_the_lowest)),
        )?;
        Ok(found)
    }

    fn longer_that_goes_on(
        &mut self,
        work: &WorkMeter,
        pc: u32,
        at: usize,
        remaining: Option<u32>,
        set: u32,
    ) -> Result<Option<usize>, Halt> {
        let repeated = self.program.set(set)?;
        let extends = remaining != Some(0)
            && self
                .subject
                .byte(at)
                .is_some_and(|byte| repeated.contains(byte));
        if !extends {
            return Ok(None);
        }
        let shortest = at.saturating_add(1);
        let Some(goes_on) = self.bytes_that_let_it_go_on(pc)? else {
            return Ok(Some(shortest));
        };
        if self
            .subject
            .byte(shortest)
            .is_some_and(|byte| goes_on.contains(byte))
        {
            return Ok(Some(shortest));
        }
        let most = remaining
            .and_then(|remaining| usize::try_from(remaining).ok())
            .unwrap_or(usize::MAX)
            .min(self.tries_left().saturating_add(1));
        let longest = at.saturating_add(most).min(self.subject.length());
        let ended = self.first_between(
            work,
            shortest,
            longest.saturating_add(1),
            WantedBytes::in_one_set_or_outside_another(&goes_on, &repeated),
        )?;
        let found = match ended {
            Some(ended) => self
                .subject
                .byte(ended)
                .is_some_and(|byte| goes_on.contains(byte))
                .then_some(ended),
            None => None,
        };
        let tried_to =
            found.map_or_else(|| ended.unwrap_or(longest), |found| found.saturating_sub(1));
        self.count_failed_tries(work, tried_to.saturating_sub(at))?;
        Ok(found)
    }

    fn run(&mut self, work: &WorkMeter, start: usize) -> Result<Option<usize>, Halt> {
        let reserved = work.reserved();
        let mut pc = 0;
        let mut at = start;
        loop {
            self.fuel = self.fuel.saturating_add(1);
            if self.fuel > self.most_fuel {
                return Err(reached(BacktrackingBound::Steps));
            }
            if !reserved.burn(PARTS_OF_A_UNIT) {
                Self::charge(work, PARTS_OF_A_UNIT)?;
            }
            let flow = if let Some(set) = self.program.set_of_a_byte_instruction(pc) {
                if self
                    .subject
                    .byte(at)
                    .is_some_and(|byte| is_in_the_set(set, byte))
                {
                    pc = pc.checked_add(1).ok_or(BacktrackingProgramMalformed)?;
                    at = at.saturating_add(1);
                    continue;
                }
                Flow::Fail
            } else {
                match self.program.instruction(pc)? {
                    BacktrackingInstruction::Match => self.matched(work, at)?,
                    instruction => {
                        Self::charge(work, PARTS_FOR_MORE_THAN_A_BYTE_TEST)?;
                        self.execute(work, instruction, pc, at)?
                    }
                }
            };
            match flow {
                Flow::Next(next_pc, next_at) => {
                    pc = next_pc;
                    at = next_at;
                }
                Flow::Finished(end) => return Ok(Some(end)),
                Flow::Fail => match self.backtrack(work)? {
                    Backtrack::Resume(next_pc, next_at) => {
                        pc = next_pc;
                        at = next_at;
                    }
                    Backtrack::Failed => return Ok(None),
                },
            }
        }
    }

    #[inline]
    fn execute(
        &mut self,
        work: &WorkMeter,
        instruction: BacktrackingInstruction,
        pc: u32,
        at: usize,
    ) -> Result<Flow, Halt> {
        let next = pc.checked_add(1).ok_or(BacktrackingProgramMalformed)?;
        Ok(match instruction {
            BacktrackingInstruction::Match => Flow::Fail,
            BacktrackingInstruction::Frame(instruction) => {
                self.execute_in_a_frame(work, instruction, next, at)?
            }
            BacktrackingInstruction::Byte { set } => match self.subject.byte(at) {
                Some(byte) if self.program.set_contains(set, byte)? => {
                    Flow::Next(next, at.saturating_add(1))
                }
                _ => Flow::Fail,
            },
            BacktrackingInstruction::LineBreakOr { set } => {
                match self.past_a_line_break(set, at)? {
                    Some(past) => Flow::Next(next, past),
                    None => Flow::Fail,
                }
            }
            BacktrackingInstruction::Split {
                first,
                second,
                counted_with_the_call,
            } => {
                if counted_with_the_call {
                    self.push_within_the_stack_bound(Entry::AnotherBranch { pc: second, at })?;
                } else {
                    self.push_choice(work, Entry::Resume { pc: second, at })?;
                }
                Flow::Next(first, at)
            }
            BacktrackingInstruction::Jump { to } => Flow::Next(to, at),
            BacktrackingInstruction::Save { slot } => {
                let slot = usize::try_from(slot).map_err(|_| BacktrackingProgramMalformed)?;
                if slot >= self.capture_slots {
                    return Err(Halt::Malformed);
                }
                self.set_slot(slot, at)?;
                Flow::Next(next, at)
            }
            BacktrackingInstruction::Assert(assertion) => {
                if self.holds(assertion, at) {
                    Flow::Next(next, at)
                } else {
                    Flow::Fail
                }
            }
            BacktrackingInstruction::Backreference { group, folding } => {
                match self.backreference_end(work, group, folding, at)? {
                    Some(end) => Flow::Next(next, end),
                    None => Flow::Fail,
                }
            }
            BacktrackingInstruction::RepeatByte(repeated) => {
                self.repeat_byte(work, next, at, repeated)?
            }
            BacktrackingInstruction::RepeatLineBreak(repeated) => {
                self.repeat_line_break(work, next, at, repeated)?
            }
            BacktrackingInstruction::Mark { register } => {
                let slot = self.register_slot(register)?;
                self.set_slot(slot, at)?;
                Flow::Next(next, at)
            }
            BacktrackingInstruction::CheckProgress {
                register,
                loop_head,
            } => {
                let slot = self.register_slot(register)?;
                if self.slots.get(slot).copied() == Some(at) {
                    Flow::Next(next, at)
                } else {
                    Flow::Next(loop_head, at)
                }
            }
            BacktrackingInstruction::StepBack { shortest, longest } => {
                self.step_back(work, next, at, shortest, longest)?
            }
            BacktrackingInstruction::CaptureFrom { group, register } => {
                let started = *self
                    .slots
                    .get(self.register_slot(register)?)
                    .ok_or(BacktrackingProgramMalformed)?;
                let (start_slot, end_slot) = self.slots_of(group)?;
                self.set_slot(start_slot, started)?;
                self.set_slot(end_slot, at)?;
                Flow::Next(next, at)
            }
            BacktrackingInstruction::JumpIfCapturedEmpty { group, to } => {
                let is_empty = self
                    .captured(group)?
                    .is_some_and(|(start, end)| start == end);
                Flow::Next(if is_empty { to } else { next }, at)
            }
            BacktrackingInstruction::JumpUnlessCaptured { group, to } => {
                let captured = self.captured(group)?.is_some();
                Flow::Next(if captured { next } else { to }, at)
            }
        })
    }

    fn step_back(
        &mut self,
        work: &WorkMeter,
        pc: u32,
        at: usize,
        shortest: u32,
        longest: u32,
    ) -> Result<Flow, Halt> {
        let shortest = usize::try_from(shortest).map_err(|_| BacktrackingProgramMalformed)?;
        let longest = usize::try_from(longest).map_err(|_| BacktrackingProgramMalformed)?;
        let Some(last) = at.checked_sub(shortest) else {
            return Ok(Flow::Fail);
        };
        let first = at.saturating_sub(longest);
        if first < last {
            self.push_choice(
                work,
                Entry::StepForward {
                    pc,
                    at: first,
                    last,
                },
            )?;
        }
        Ok(Flow::Next(pc, first))
    }

    fn slots_of(&self, group: u32) -> Result<(usize, usize), BacktrackingProgramMalformed> {
        let start = usize::try_from(group)
            .ok()
            .and_then(|group| group.checked_mul(2))
            .ok_or(BacktrackingProgramMalformed)?;
        let end = start.saturating_add(1);
        if end >= self.capture_slots {
            return Err(BacktrackingProgramMalformed);
        }
        Ok((start, end))
    }

    fn captured(&self, group: u32) -> Result<Option<(usize, usize)>, BacktrackingProgramMalformed> {
        let (start_slot, end_slot) = self.slots_of(group)?;
        let start = *self
            .slots
            .get(start_slot)
            .ok_or(BacktrackingProgramMalformed)?;
        let end = *self
            .slots
            .get(end_slot)
            .ok_or(BacktrackingProgramMalformed)?;
        Ok((end != UNSET && start <= end).then_some((start, end)))
    }

    fn register_slot(&self, register: u32) -> Result<usize, BacktrackingProgramMalformed> {
        usize::try_from(register)
            .ok()
            .and_then(|register| self.capture_slots.checked_add(register))
            .filter(|slot| *slot < self.slots.len())
            .ok_or(BacktrackingProgramMalformed)
    }

    fn repeat_byte(
        &mut self,
        work: &WorkMeter,
        next: u32,
        at: usize,
        repeated: RepeatedByte,
    ) -> Result<Flow, Halt> {
        let RepeatedByte {
            set,
            min,
            max,
            greed,
            written,
        } = repeated;
        let min = usize::try_from(min).map_err(|_| BacktrackingProgramMalformed)?;
        let wanted = match (greed, max) {
            (Greed::Lazy, _) => min,
            (_, Some(max)) => usize::try_from(max).unwrap_or(usize::MAX),
            (_, None) => usize::MAX,
        };
        Self::charge(work, PARTS_OF_A_UNIT)?;
        let longest = at.saturating_add(wanted).min(self.subject.length());
        let reached = self.end_of_a_run(work, at, longest, set)?;
        let taken = reached.saturating_sub(at);
        if taken < min {
            return Ok(Flow::Fail);
        }
        match greed {
            Greed::Possessive => {
                let may_take_more =
                    max.is_none_or(|max| usize::try_from(max).is_ok_and(|max| taken < max));
                let lengths = taken.saturating_sub(min);
                self.push_the_lengths_not_tried(work, written, lengths, may_take_more)?;
            }
            Greed::Greedy => {
                if taken != min {
                    self.push_choice(
                        work,
                        Entry::Greedy {
                            pc: next,
                            lowest: at.saturating_add(min),
                            at: reached,
                        },
                    )?;
                }
            }
            Greed::Lazy => {
                let remaining = max.map(|max| max.saturating_sub(u32::try_from(min).unwrap_or(0)));
                if remaining != Some(0) {
                    self.push_choice(
                        work,
                        Entry::Lazy {
                            pc: next,
                            at: reached,
                            remaining,
                            set,
                        },
                    )?;
                }
            }
        }
        Ok(Flow::Next(next, reached))
    }

    #[inline]
    fn backtrack(&mut self, work: &WorkMeter) -> Result<Backtrack, Halt> {
        while let Some(entry) = self.stack.pop() {
            match entry {
                Entry::Restore { slot, value } => self.restore(slot, value),
                Entry::Entered(kind, frame) => {
                    self.frame = frame.outer;
                    match kind {
                        FrameKind::Atomic | FrameKind::Look | FrameKind::TurnThatMustMatch => {}
                        FrameKind::Call => self.choices = self.choices.saturating_sub(1),
                        FrameKind::Turn | FrameKind::NegatedLook | FrameKind::Condition => {
                            return Ok(Backtrack::Resume(frame.otherwise, frame.entered_at));
                        }
                    }
                }
                Entry::Kept { .. } => {}
                Entry::Left { frame } => self.frame = frame,
                Entry::LengthsNotTried { steps } => {
                    self.choices_spared = self.choices_spared.saturating_sub(1);
                    self.steps_spared = self.steps_spared.saturating_add(steps);
                    self.give_up_if_written_so(work)?;
                }
                Entry::AnotherBranch { pc, at } => return Ok(Backtrack::Resume(pc, at)),
                Entry::Resume { pc, at } => {
                    self.choices = self.choices.saturating_sub(1);
                    return Ok(Backtrack::Resume(pc, at));
                }
                Entry::StepForward { pc, at, last } => {
                    Self::charge(work, PARTS_FOR_ANOTHER_TRY)?;
                    self.step(work)?;
                    let nearer = at.saturating_add(1);
                    if nearer < last {
                        self.push_within_the_stack_bound(Entry::StepForward {
                            pc,
                            at: nearer,
                            last,
                        })?;
                    } else {
                        self.choices = self.choices.saturating_sub(1);
                    }
                    return Ok(Backtrack::Resume(pc, nearer));
                }
                Entry::Greedy { pc, lowest, at } => {
                    Self::charge(work, PARTS_FOR_ANOTHER_TRY)?;
                    let Some(shorter) = self.shorter_that_goes_on(work, pc, lowest, at)? else {
                        self.choices = self.choices.saturating_sub(1);
                        continue;
                    };
                    if shorter > lowest {
                        self.step(work)?;
                        self.push_within_the_stack_bound(Entry::Greedy {
                            pc,
                            lowest,
                            at: shorter,
                        })?;
                    } else {
                        self.choices = self.choices.saturating_sub(1);
                    }
                    return Ok(Backtrack::Resume(pc, shorter));
                }
                Entry::GreedyLineBreaks { pc, lowest, at } => {
                    let shorter = self.one_line_break_less(work, pc, lowest, at)?;
                    return Ok(Backtrack::Resume(pc, shorter));
                }
                Entry::LazyLineBreaks {
                    pc,
                    at,
                    remaining,
                    set,
                } => {
                    if let Some(longer) = self.one_line_break_more(work, pc, at, remaining, set)? {
                        return Ok(Backtrack::Resume(pc, longer));
                    }
                }
                Entry::Lazy {
                    pc,
                    at,
                    remaining,
                    set,
                } => {
                    Self::charge(work, PARTS_FOR_ANOTHER_TRY)?;
                    let Some(longer) = self.longer_that_goes_on(work, pc, at, remaining, set)?
                    else {
                        self.choices = self.choices.saturating_sub(1);
                        continue;
                    };
                    self.step(work)?;
                    let added = u32::try_from(longer.saturating_sub(at)).unwrap_or(u32::MAX);
                    let remaining = remaining.map(|remaining| remaining.saturating_sub(added));
                    let longer_yet = Entry::Lazy {
                        pc,
                        at: longer,
                        remaining,
                        set,
                    };
                    self.push_unless_spent(longer_yet, remaining == Some(0))?;
                    return Ok(Backtrack::Resume(pc, longer));
                }
            }
        }
        Ok(Backtrack::Failed)
    }

    fn holds(&mut self, assertion: Assertion, at: usize) -> bool {
        let length = self.subject.length();
        let before = at
            .checked_sub(1)
            .and_then(|before| self.subject.byte(before));
        let after = self.subject.byte(at);
        match assertion {
            Assertion::SubjectStart => at == 0,
            Assertion::SubjectEnd => at == length,
            Assertion::SubjectEndOrBeforeFinalNewline => {
                at == length || (at.saturating_add(1) == length && after == Some(NEWLINE))
            }
            Assertion::LineStartNotAtSubjectEnd => {
                at == 0 || (before == Some(NEWLINE) && at < length)
            }
            Assertion::LineEnd => at == length || after == Some(NEWLINE),
            Assertion::WordBoundary => is_word(before) != is_word(after),
            Assertion::NotWordBoundary => is_word(before) == is_word(after),
            Assertion::NotWhereTheMatchStarted => {
                self.start_of_the_match().is_ok_and(|start| start != at)
            }
            Assertion::NotWhereTheSearchStarted => at != self.searched_from,
            Assertion::WhereTheSearchStarted => at == self.searched_from,
        }
    }

    fn backreference_end(
        &mut self,
        work: &WorkMeter,
        group: u32,
        folding: CaseFolding,
        at: usize,
    ) -> Result<Option<usize>, Halt> {
        let Some((start, end)) = self.captured(group)? else {
            return Ok(None);
        };
        let captured_length = end.saturating_sub(start);
        if at.saturating_add(captured_length) > self.subject.length() {
            return Ok(None);
        }
        for offset in 0..captured_length {
            Self::charge(work, PARTS_OF_A_UNIT)?;
            let captured = self.subject.byte(start.saturating_add(offset));
            let candidate = self.subject.byte(at.saturating_add(offset));
            let same = match (captured, candidate) {
                (Some(captured), Some(candidate)) => {
                    captured == candidate || folding.other_case(captured) == Some(candidate)
                }
                _ => false,
            };
            if !same {
                return Ok(None);
            }
        }
        Ok(Some(at.saturating_add(captured_length)))
    }
}

fn is_in_the_set(set: &[u8; 32], byte: u8) -> bool {
    set.get(usize::from(byte >> 3))
        .is_some_and(|bits| bits & (1 << (byte & 7)) != 0)
}

fn is_word(byte: Option<u8>) -> bool {
    byte.is_some_and(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use debar_image::{
        BacktrackingProgram, ByteSet, CaseFolding, ExpressionTree, Greed, LookDirection,
        TreeRepetition, WrittenForm, compile_backtracking,
    };

    use super::{
        BacktrackingBound, BacktrackingBounds, BacktrackingSearch, DEFAULT_STACK_ENTRIES, Entry,
        MOST_RUNS_REMEMBERED, Machine, search_subject,
    };
    use crate::work_meter::{ByteWork, WorkMeter};

    const SUBJECT_LENGTH: u64 = 64 * 1024;
    const ALLOWED_WORK: u64 = 1_000;

    fn giving_back(tree: ExpressionTree) -> ExpressionTree {
        tree.written_as(WrittenForm::RunsThatGiveBack)
    }

    fn search_for_ab_in_as(work: &mut WorkMeter) -> BacktrackingSearch {
        let compiled = compile_backtracking(&ExpressionTree::literal(b"ab")).unwrap();
        let program = BacktrackingProgram::read(&compiled).unwrap();
        let subject = vec![b'a'; usize::try_from(SUBJECT_LENGTH).unwrap()];
        search_subject(
            &program,
            &mut subject.as_slice(),
            0,
            false,
            BacktrackingBounds::default(),
            work,
        )
        .unwrap()
    }

    #[test]
    fn an_entry_a_search_holds_takes_at_most_32_bytes() {
        assert!(std::mem::size_of::<Entry>() <= 32);
    }

    #[test]
    fn a_search_never_allocates_more_stack_than_its_bound_allows() {
        let captured_a = ExpressionTree::Repetition(Box::new(TreeRepetition {
            min: 0,
            max: None,
            greed: Greed::Greedy,
            item: ExpressionTree::Capture {
                group: 1,
                item: Box::new(ExpressionTree::literal(b"a")),
            },
        }));
        let compiled = compile_backtracking(&ExpressionTree::Concat(vec![
            captured_a,
            ExpressionTree::literal(b"b"),
        ]))
        .unwrap();
        let program = BacktrackingProgram::read(&compiled).unwrap();
        for most_entries in [1, 3, 4, 5, 1_000, 1_024, 1_025, DEFAULT_STACK_ENTRIES] {
            let entries = usize::try_from(most_entries).unwrap();
            let subject = [vec![b'a'; entries.saturating_mul(2)], b"-b".to_vec()].concat();
            let mut subject = subject.as_slice();
            let bounds = BacktrackingBounds {
                steps_per_start: None,
                live_choices: None,
                stack_entries: most_entries,
            };
            let mut machine = Machine::new(&program, &mut subject, bounds).unwrap();
            assert_eq!(
                machine
                    .search(0, true, &mut WorkMeter::unlimited())
                    .unwrap(),
                BacktrackingSearch::GaveUp(BacktrackingBound::Stack),
                "{most_entries} entries"
            );
            let allocated = machine.stack.capacity() * std::mem::size_of::<Entry>();
            assert!(
                machine.stack.capacity() <= entries && allocated <= entries * 32,
                "{most_entries} entries allowed, {} held room for, {allocated} bytes",
                machine.stack.capacity()
            );
        }
    }

    #[test]
    fn every_start_is_charged_to_the_work_meter() {
        let mut work = WorkMeter::unlimited();

        assert_eq!(search_for_ab_in_as(&mut work), BacktrackingSearch::NotFound);
        assert!(work.spent() >= SUBJECT_LENGTH);
    }

    #[test]
    fn a_run_is_looked_through_once_however_many_starts_lie_in_it() {
        let work_for = |length: usize, max: Option<u32>| {
            let spaces = ExpressionTree::Repetition(Box::new(TreeRepetition {
                min: 0,
                max,
                greed: Greed::Greedy,
                item: ExpressionTree::Byte(ByteSet::of(*b" ")),
            }));
            let tree = ExpressionTree::Concat(vec![spaces, ExpressionTree::literal(b"{")]);
            let compiled = compile_backtracking(&tree).unwrap();
            let program = BacktrackingProgram::read(&compiled).unwrap();
            let subject = vec![b' '; length];
            let mut work = WorkMeter::unlimited();
            let searched = search_subject(
                &program,
                &mut subject.as_slice(),
                0,
                false,
                BacktrackingBounds::default(),
                &mut work,
            )
            .unwrap();
            assert_eq!(searched, BacktrackingSearch::NotFound);
            work.spent()
        };
        for max in [None, Some(50_000)] {
            let short = work_for(1 << 18, max);
            let long = work_for(1 << 20, max);
            assert!(
                long <= short.saturating_mul(5),
                "{short} units, then {long}"
            );
        }
    }

    #[test]
    fn runs_of_two_sets_are_each_looked_through_once_however_many_sets_lie_between() {
        let run = |set: ByteSet| {
            ExpressionTree::Repetition(Box::new(TreeRepetition {
                min: 1,
                max: None,
                greed: Greed::Greedy,
                item: ExpressionTree::Byte(set),
            }))
        };
        let work_for = |between: &[u8], length: usize| {
            let tree = ExpressionTree::Concat(vec![
                run(ByteSet::of(b'a'..=b'z')),
                ExpressionTree::literal(between),
                run(ByteSet::of((0..=u8::MAX).filter(|byte| *byte != b')'))),
                ExpressionTree::literal(b")"),
            ]);
            let compiled = compile_backtracking(&tree).unwrap();
            let program = BacktrackingProgram::read(&compiled).unwrap();
            let subject = [vec![b'a'; length], between.to_vec(), vec![b';'; length]].concat();
            let mut work = WorkMeter::unlimited();
            let searched = search_subject(
                &program,
                &mut subject.as_slice(),
                0,
                false,
                BacktrackingBounds::default(),
                &mut work,
            )
            .unwrap();
            assert_eq!(searched, BacktrackingSearch::NotFound);
            work.spent()
        };
        let every_length: Vec<u8> = (b'A'..=b'Z').chain(b'0'..=b'9').collect();
        for sets_between in 1..=every_length.len() {
            let between = every_length.get(..sets_between).unwrap();
            let short = work_for(between, 1 << 12);
            let long = work_for(between, 1 << 14);
            assert!(
                long <= short.saturating_mul(5),
                "{sets_between} sets between: {short} units, then {long}"
            );
        }
    }

    fn one_or_more(set: ByteSet, greed: Greed) -> ExpressionTree {
        ExpressionTree::Repetition(Box::new(TreeRepetition {
            min: 1,
            max: None,
            greed,
            item: ExpressionTree::Byte(set),
        }))
    }

    fn a_name_an_equals_sign_and_a_quote(greed: Greed) -> ExpressionTree {
        ExpressionTree::Concat(vec![
            one_or_more(ByteSet::of(b'a'..=b'z'), greed),
            one_or_more(ByteSet::of(*b" "), greed),
            ExpressionTree::literal(b"="),
            one_or_more(ByteSet::of(*b" "), greed),
            ExpressionTree::literal(b"\""),
        ])
    }

    #[test]
    fn a_search_past_its_bounds_as_written_goes_on_for_little_work_and_names_the_bound() {
        let two_runs_of_one_letter = ExpressionTree::Concat(vec![
            ExpressionTree::Repetition(Box::new(TreeRepetition {
                min: 0,
                max: None,
                greed: Greed::Greedy,
                item: ExpressionTree::Byte(ByteSet::of(*b"ab")),
            })),
            one_or_more(ByteSet::of(*b"a"), Greed::Greedy),
            ExpressionTree::literal(b"c"),
        ]);
        let assigned = |run: usize| {
            let spaces = vec![b' '; run];
            [&vec![b'a'; run][..], &spaces, b"=", &spaces, b";\""].concat()
        };
        let lookaheads = ExpressionTree::Concat(vec![
            ExpressionTree::Lookaround {
                direction: LookDirection::Ahead,
                negated: false,
                item: Box::new(one_or_more(ByteSet::of(b'a'..=b'z'), Greed::Greedy)),
            },
            a_name_an_equals_sign_and_a_quote(Greed::Greedy),
        ]);
        let steps = usize::try_from(super::DEFAULT_STEPS_PER_START).unwrap();
        let one_choice = BacktrackingBounds {
            live_choices: Some(1),
            ..BacktrackingBounds::default()
        };
        for (tree, subject, bounds, bound) in [
            (
                a_name_an_equals_sign_and_a_quote(Greed::Greedy),
                assigned(steps + 1),
                BacktrackingBounds::default(),
                BacktrackingBound::Steps,
            ),
            (
                a_name_an_equals_sign_and_a_quote(Greed::Lazy),
                assigned(steps + 1),
                BacktrackingBounds::default(),
                BacktrackingBound::Steps,
            ),
            (
                lookaheads,
                assigned(steps / 2),
                BacktrackingBounds::default(),
                BacktrackingBound::Steps,
            ),
            (
                two_runs_of_one_letter,
                [&vec![b'a'; steps + 1][..], b";c"].concat(),
                BacktrackingBounds::default(),
                BacktrackingBound::Steps,
            ),
            (
                a_name_an_equals_sign_and_a_quote(Greed::Greedy),
                assigned(steps / 4),
                one_choice,
                BacktrackingBound::Choices,
            ),
        ] {
            let compiled = compile_backtracking(&giving_back(tree)).unwrap();
            let program = BacktrackingProgram::read(&compiled).unwrap();
            let mut work = WorkMeter::unlimited();
            let searched = search_subject(
                &program,
                &mut subject.as_slice(),
                0,
                false,
                bounds,
                &mut work,
            )
            .unwrap();
            assert_eq!(searched, BacktrackingSearch::GaveUp(bound));
            let most = u64::try_from(subject.len()).unwrap().saturating_mul(36);
            assert!(work.spent() <= most, "{} units", work.spent());
        }
    }

    #[test]
    fn the_steps_a_repeat_kept_whole_spares_are_those_of_the_lengths_it_was_written_to_try() {
        let kept_whole = |greed, end: &[u8]| {
            ExpressionTree::Concat(vec![
                one_or_more(ByteSet::of(*b"a"), greed),
                ExpressionTree::literal(end),
            ])
        };
        for (greed, subject, spared) in [
            (Greed::Greedy, b"aaaaab".as_slice(), 1),
            (Greed::Lazy, b"aaaaab", 5),
            (Greed::Possessive, b"aaaaab", 0),
            (Greed::Greedy, b"aaaaac", 4),
            (Greed::Lazy, b"aaaaac", 5),
            (Greed::Possessive, b"aaaaac", 0),
            (Greed::Greedy, b"ab", 0),
        ] {
            let compiled = compile_backtracking(&giving_back(kept_whole(greed, b"b"))).unwrap();
            let program = BacktrackingProgram::read(&compiled).unwrap();
            let mut searched = subject;
            let mut machine =
                Machine::new(&program, &mut searched, BacktrackingBounds::default()).unwrap();
            machine
                .search(0, true, &mut WorkMeter::unlimited())
                .unwrap();
            assert_eq!(
                (machine.steps, machine.steps_spared),
                (0, spared),
                "{greed:?} {subject:?}"
            );
        }
    }

    #[test]
    fn a_start_whose_short_run_is_kept_whole_is_charged_at_least_nine_units() {
        let starts = 4_096;
        let tree = ExpressionTree::Concat(vec![
            ExpressionTree::Repetition(Box::new(TreeRepetition {
                min: 1,
                max: Some(8),
                greed: Greed::Greedy,
                item: ExpressionTree::Byte(ByteSet::of(*b"\n")),
            })),
            ExpressionTree::literal(b" "),
        ]);
        let compiled = compile_backtracking(&giving_back(tree)).unwrap();
        let program = BacktrackingProgram::read(&compiled).unwrap();
        let subject = vec![b'\n'; starts + 8];
        let mut work = WorkMeter::unlimited();
        let searched = search_subject(
            &program,
            &mut subject.as_slice(),
            0,
            false,
            BacktrackingBounds::default(),
            &mut work,
        )
        .unwrap();
        assert_eq!(searched, BacktrackingSearch::NotFound);
        let least = u64::try_from(starts).unwrap() * 9;
        assert!(work.spent() >= least, "{} units", work.spent());
    }

    #[test]
    fn a_run_looked_through_for_the_first_time_takes_no_step() {
        let run = usize::try_from(super::DEFAULT_STEPS_PER_START).unwrap() * 2;
        let subject = [&vec![b' '; run][..], b"x \""].concat();
        let tree = ExpressionTree::Concat(vec![
            one_or_more(ByteSet::of(*b" "), Greed::Greedy),
            ExpressionTree::literal(b"\""),
        ]);
        let compiled = compile_backtracking(&tree).unwrap();
        let program = BacktrackingProgram::read(&compiled).unwrap();
        let mut subject = subject.as_slice();
        let mut machine =
            Machine::new(&program, &mut subject, BacktrackingBounds::default()).unwrap();
        assert_eq!(found_by(&mut machine, 0), Some((run + 1, run + 3)));
    }

    #[test]
    fn a_lookahead_through_runs_looked_through_before_leaves_the_choices_waiting_outside_it() {
        let two_runs = ExpressionTree::Concat(vec![
            one_or_more(ByteSet::of(*b" "), Greed::Greedy),
            ExpressionTree::literal(b"="),
            one_or_more(ByteSet::of(*b" "), Greed::Greedy),
            ExpressionTree::literal(b";"),
        ]);
        let tree = ExpressionTree::Alternation(vec![
            ExpressionTree::Concat(vec![
                ExpressionTree::Lookaround {
                    direction: LookDirection::Ahead,
                    negated: false,
                    item: Box::new(two_runs),
                },
                ExpressionTree::Capture {
                    group: 1,
                    item: Box::new(ExpressionTree::literal(b" ")),
                },
                ExpressionTree::literal(b"="),
            ]),
            ExpressionTree::Backreference {
                group: 1,
                folding: CaseFolding::None,
            },
        ]);
        let compiled = compile_backtracking(&tree).unwrap();
        let program = BacktrackingProgram::read(&compiled).unwrap();
        let subject = [&[b' '; 40][..], b"=", &[b' '; 40], b";"].concat();
        let mut subject = subject.as_slice();
        let mut machine =
            Machine::new(&program, &mut subject, BacktrackingBounds::default()).unwrap();
        for _ in 0..2 {
            assert_eq!(
                machine
                    .search(0, true, &mut WorkMeter::unlimited())
                    .unwrap(),
                BacktrackingSearch::NotFound
            );
        }
    }

    #[test]
    fn a_lookbehind_length_that_fails_leaves_the_groups_as_they_were() {
        let behind_a_then_three_letters = ExpressionTree::Concat(vec![
            ExpressionTree::Lookaround {
                direction: LookDirection::Behind,
                negated: false,
                item: Box::new(ExpressionTree::Alternation(vec![
                    ExpressionTree::literal(b"qqc"),
                    ExpressionTree::Concat(vec![
                        ExpressionTree::Capture {
                            group: 1,
                            item: Box::new(ExpressionTree::literal(b"a")),
                        },
                        ExpressionTree::literal(b"-"),
                    ]),
                ])),
            },
            ExpressionTree::Byte(ByteSet::of(b'a'..=b'z')),
            ExpressionTree::Byte(ByteSet::of(b'a'..=b'z')),
            ExpressionTree::Byte(ByteSet::of(b'a'..=b'z')),
        ]);
        let tree = ExpressionTree::Concat(vec![
            ExpressionTree::literal(b"a-"),
            behind_a_then_three_letters.clone(),
            behind_a_then_three_letters,
            ExpressionTree::Backreference {
                group: 1,
                folding: CaseFolding::None,
            },
        ]);
        let compiled = compile_backtracking(&tree).unwrap();
        let program = BacktrackingProgram::read(&compiled).unwrap();
        let mut subject = b"a-qqczzza".as_slice();
        let mut machine =
            Machine::new(&program, &mut subject, BacktrackingBounds::default()).unwrap();
        assert_eq!(found_by(&mut machine, 0), Some((0, 9)));
    }

    #[test]
    fn a_run_is_never_taken_for_one_of_another_set_that_shares_its_place() {
        let run = |members: &[u8]| {
            ExpressionTree::Repetition(Box::new(TreeRepetition {
                min: 0,
                max: None,
                greed: Greed::Greedy,
                item: ExpressionTree::Byte(ByteSet::of(members.iter().copied())),
            }))
        };
        let others = (0x80..=u8::MAX)
            .flat_map(|byte| (0x80..byte).map(move |other| ByteSet::of([byte, other])))
            .take(MOST_RUNS_REMEMBERED - 2)
            .map(ExpressionTree::Byte);
        let mut branches = vec![ExpressionTree::Concat(vec![
            run(b"ax"),
            ExpressionTree::literal(b"1"),
        ])];
        branches.extend(others);
        branches.push(ExpressionTree::Concat(vec![
            run(b"ay"),
            ExpressionTree::literal(b"Z"),
        ]));
        let compiled = compile_backtracking(&ExpressionTree::Alternation(branches)).unwrap();
        let program = BacktrackingProgram::read(&compiled).unwrap();
        let mut subject = b"aaaaaaaaaaaaxxxxxZ".as_slice();
        let mut machine =
            Machine::new(&program, &mut subject, BacktrackingBounds::default()).unwrap();

        assert_eq!(found_by(&mut machine, 0), Some((17, 18)));
    }

    #[test]
    fn a_search_gives_up_once_the_work_allowed_is_spent() {
        let mut work = WorkMeter::allowing(ALLOWED_WORK);

        assert_eq!(
            search_for_ab_in_as(&mut work),
            BacktrackingSearch::OutOfWork
        );
        assert!(work.ran_out());
        assert_eq!(work.spent(), ALLOWED_WORK);
    }

    fn search_with(
        pattern: &ExpressionTree,
        subject: &[u8],
        from: usize,
        bounds: BacktrackingBounds,
        work: &mut WorkMeter,
    ) -> BacktrackingSearch {
        let compiled = compile_backtracking(pattern).unwrap();
        let program = BacktrackingProgram::read(&compiled).unwrap();
        search_subject(&program, &mut &subject[..], from, true, bounds, work).unwrap()
    }

    #[test]
    fn a_search_runs_no_instruction_on_less_than_a_whole_unit_of_work() {
        let mut work = WorkMeter::allowing(1);
        work.charge_bytes(ByteWork::Decoded, 128);

        let searched = search_with(
            &ExpressionTree::literal(b"a"),
            b"a",
            0,
            BacktrackingBounds::default(),
            &mut work,
        );

        assert_eq!(searched, BacktrackingSearch::OutOfWork);
        assert_eq!(work.spent(), 0);
        assert_eq!(work.left(), Some(1));
    }

    fn after_no_a_run_then_b() -> ExpressionTree {
        let a_run_then_b = ExpressionTree::Concat(vec![
            ExpressionTree::Repetition(Box::new(TreeRepetition {
                min: 0,
                max: Some(200),
                greed: Greed::Possessive,
                item: ExpressionTree::Byte(ByteSet::of(*b"a")),
            })),
            ExpressionTree::literal(b"b"),
        ]);
        ExpressionTree::Concat(vec![
            ExpressionTree::Lookaround {
                direction: LookDirection::Behind,
                negated: true,
                item: Box::new(a_run_then_b),
            },
            ExpressionTree::literal(b"c"),
        ])
    }

    const ONE_STEP: BacktrackingBounds = BacktrackingBounds {
        steps_per_start: Some(1),
        live_choices: None,
        stack_entries: DEFAULT_STACK_ENTRIES,
    };

    #[test]
    fn trials_that_take_no_step_stop_at_the_instructions_the_steps_allow_and_keep_the_work_not_run()
    {
        let mut subject = [b'a'; 250];
        subject[220] = b'c';
        let pattern = after_no_a_run_then_b();
        let needed = {
            let mut work = WorkMeter::unlimited();
            search_with(&pattern, &subject, 220, ONE_STEP, &mut work);
            work.spent()
        };
        for allowed in [needed, needed + 1] {
            let mut work = WorkMeter::allowing(allowed);

            let searched = search_with(&pattern, &subject, 220, ONE_STEP, &mut work);

            assert_eq!(
                searched,
                BacktrackingSearch::GaveUp(BacktrackingBound::Steps),
                "{allowed} units allowed"
            );
            assert_eq!(work.spent(), needed, "{allowed} units allowed");
            assert!(!work.ran_out(), "{allowed} units allowed");
        }
    }

    #[test]
    fn a_search_that_overruns_its_steps_names_the_steps() {
        let a_run_then_b = ExpressionTree::Concat(vec![
            ExpressionTree::Repetition(Box::new(TreeRepetition {
                min: 0,
                max: None,
                greed: Greed::Greedy,
                item: ExpressionTree::literal(b"a"),
            })),
            ExpressionTree::literal(b"b"),
        ]);

        assert_eq!(
            search_with(
                &a_run_then_b,
                b"aaaa-b",
                0,
                ONE_STEP,
                &mut WorkMeter::unlimited()
            ),
            BacktrackingSearch::GaveUp(BacktrackingBound::Steps)
        );
    }

    fn found_by(machine: &mut Machine<'_, '_, '_, &[u8]>, from: usize) -> Option<(usize, usize)> {
        match machine
            .search(from, false, &mut WorkMeter::unlimited())
            .unwrap()
        {
            BacktrackingSearch::Found { start, end } => Some((start, end)),
            other => {
                assert_eq!(other, BacktrackingSearch::NotFound);
                None
            }
        }
    }

    fn letters_up_to(last: &[u8]) -> ExpressionTree {
        ExpressionTree::Concat(vec![
            ExpressionTree::Repetition(Box::new(TreeRepetition {
                min: 0,
                max: None,
                greed: Greed::Greedy,
                item: ExpressionTree::Byte(ByteSet::of(b'a'..=b'z')),
            })),
            ExpressionTree::literal(last),
        ])
    }

    #[test]
    fn a_machine_that_searches_again_remembers_nothing_of_the_match_before() {
        let a_group_or_another = ExpressionTree::Concat(vec![
            ExpressionTree::Alternation(vec![
                ExpressionTree::Capture {
                    group: 1,
                    item: Box::new(ExpressionTree::literal(b"a")),
                },
                ExpressionTree::literal(b"b"),
            ]),
            ExpressionTree::Backreference {
                group: 1,
                folding: CaseFolding::None,
            },
        ]);
        let compiled = compile_backtracking(&a_group_or_another).unwrap();
        let program = BacktrackingProgram::read(&compiled).unwrap();
        let mut subject = b"aabaaa".as_slice();
        let mut machine =
            Machine::new(&program, &mut subject, BacktrackingBounds::default()).unwrap();
        assert_eq!(found_by(&mut machine, 0), Some((0, 2)));
        assert_eq!(found_by(&mut machine, 2), Some((3, 5)));
        assert_eq!(found_by(&mut machine, 5), None);
    }

    #[test]
    fn a_machine_looks_back_for_what_each_repeat_must_be_followed_by() {
        let two_repeats = ExpressionTree::Concat(vec![letters_up_to(b"q"), letters_up_to(b"z")]);
        let compiled = compile_backtracking(&two_repeats).unwrap();
        let program = BacktrackingProgram::read(&compiled).unwrap();
        let mut subject = b"aaqaazaaa.bbzbbqbbb.ccqcczccc".as_slice();
        let mut machine =
            Machine::new(&program, &mut subject, BacktrackingBounds::default()).unwrap();
        assert_eq!(found_by(&mut machine, 0), Some((0, 6)));
        assert_eq!(found_by(&mut machine, 6), Some((20, 26)));
        assert_eq!(found_by(&mut machine, 0), Some((0, 6)));
    }

    #[test]
    fn every_match_has_all_that_one_start_may_take() {
        let compiled = compile_backtracking(&letters_up_to(b"1")).unwrap();
        let program = BacktrackingProgram::read(&compiled).unwrap();
        let object = b"abcdefgh1".repeat(1_000);
        let mut subject = object.as_slice();
        let bounds = BacktrackingBounds {
            steps_per_start: Some(20),
            live_choices: Some(4),
            stack_entries: 8,
        };
        let mut machine = Machine::new(&program, &mut subject, bounds).unwrap();
        for matched in 0..1_000 {
            let start = matched * 9;
            assert_eq!(found_by(&mut machine, start), Some((start, start + 9)));
        }
    }

    fn work_for_each_turn(item: ExpressionTree, length: usize) -> u64 {
        let turns = 50;
        let tree = ExpressionTree::Concat(vec![
            ExpressionTree::Repetition(Box::new(TreeRepetition {
                min: 0,
                max: None,
                greed: Greed::Greedy,
                item,
            })),
            ExpressionTree::literal(b"b"),
        ]);
        let compiled = compile_backtracking(&tree).unwrap();
        let program = BacktrackingProgram::read(&compiled).unwrap();
        let subject = [vec![b'a'; length].repeat(turns).as_slice(), b"b"].concat();
        let mut work = WorkMeter::unlimited();
        let searched = search_subject(
            &program,
            &mut subject.as_slice(),
            0,
            true,
            BacktrackingBounds::default(),
            &mut work,
        )
        .unwrap();
        assert!(matches!(searched, BacktrackingSearch::Found { .. }));
        work.spent().div_euclid(u64::try_from(turns).unwrap())
    }

    fn captured(group: u32, item: ExpressionTree) -> ExpressionTree {
        ExpressionTree::Capture {
            group,
            item: Box::new(item),
        }
    }

    #[test]
    fn frames_what_they_leave_and_what_calls_keep_are_charged() {
        let one = || ExpressionTree::literal(b"a");
        let atomic = |item| ExpressionTree::Atomic(Box::new(item));
        let captures =
            || ExpressionTree::Concat((1..=100).map(|group| captured(group, one())).collect());
        let plain = work_for_each_turn(captured(1, one()), 1);
        let framed = work_for_each_turn(atomic(captured(1, one())), 1);
        assert!(framed >= plain + 9, "{framed} after {plain} units");
        let with_captures = work_for_each_turn(captures(), 100);
        let framed_with_captures = work_for_each_turn(atomic(captures()), 100);
        let many = captured(101, captures());
        let called = ExpressionTree::Concat(vec![many, ExpressionTree::Call { group: 101 }]);
        let called = work_for_each_turn(called, 200);
        assert!(
            framed_with_captures >= with_captures + 200,
            "{framed_with_captures} after {with_captures} units"
        );
        assert!(
            called >= 2 * with_captures + 622,
            "{called} after {with_captures} units"
        );
    }
}
