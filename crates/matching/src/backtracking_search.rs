use crate::work_meter::WorkMeter;
use debar_image::{
    Assertion, BacktrackingInstruction, BacktrackingProgram, BacktrackingProgramMalformed, Greed,
    LookDirection, LookInstruction, RepeatedByte,
};

pub const DEFAULT_STEPS_PER_START: u64 = 100_000;
pub const DEFAULT_LIVE_CHOICES: u64 = 2_000;
pub const DEFAULT_STACK_ENTRIES: u64 = 65_536;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BacktrackingBounds {
    pub steps_per_start: Option<u64>,
    pub live_choices: Option<u64>,
    pub stack_entries: u64,
    pub instructions_per_step: Option<u64>,
}

impl BacktrackingBounds {
    pub const DEFAULT: Self = Self {
        steps_per_start: Some(DEFAULT_STEPS_PER_START),
        live_choices: Some(DEFAULT_LIVE_CHOICES),
        stack_entries: DEFAULT_STACK_ENTRIES,
        instructions_per_step: None,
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
    InstructionsPerStep,
}
const UNSET: usize = usize::MAX;
const FIRST_STACK_ENTRIES_HELD: usize = 4;
const FUEL_TAKEN_AT_A_TIME: u64 = 4_096;
const NEWLINE: u8 = b'\n';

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

    fn first_from(&mut self, from: usize, wanted: impl Fn(u8) -> bool) -> Option<usize>;
}

impl SubjectBytes for &[u8] {
    fn length(&self) -> usize {
        self.len()
    }

    fn byte(&mut self, at: usize) -> Option<u8> {
        self.get(at).copied()
    }

    fn first_from(&mut self, from: usize, wanted: impl Fn(u8) -> bool) -> Option<usize> {
        self.get(from..)?
            .iter()
            .position(|byte| wanted(*byte))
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

enum Run {
    Matched(usize),
    Failed,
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

enum Entry {
    Resume {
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
    Restore {
        slot: usize,
        value: usize,
    },
}

struct Machine<'p, 'm, 's, S> {
    program: &'p BacktrackingProgram<'m>,
    subject: &'s mut S,
    slots: Vec<usize>,
    capture_slots: usize,
    stack: Vec<Entry>,
    steps: u64,
    choices: u64,
    fuel: u64,
    most_fuel: u64,
    fuel_bound: BacktrackingBound,
    most_steps: u64,
    most_choices: u64,
    most_stack_entries: usize,
}

enum Backtrack {
    Resume(u32, usize),
    Failed,
}

enum Flow {
    Next(u32, usize),
    Fail,
    Finished(Run),
}

impl<'p, 'm, 's, S: SubjectBytes> Machine<'p, 'm, 's, S> {
    fn new(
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
        let (instructions_per_step, instructions_bound) = match bounds.instructions_per_step {
            Some(allowed) if allowed <= instruction_count => {
                (allowed, BacktrackingBound::InstructionsPerStep)
            }
            Some(_) | None => (
                instruction_count.saturating_add(1),
                BacktrackingBound::Steps,
            ),
        };
        Ok(Self {
            program,
            subject,
            slots: vec![UNSET; slot_count],
            capture_slots: slot_count
                .saturating_sub(usize::try_from(program.register_count()).unwrap_or(0)),
            stack: Vec::new(),
            steps: 0,
            choices: 0,
            fuel: 0,
            most_fuel: bounds.steps_per_start.map_or(u64::MAX, |steps| {
                steps
                    .saturating_add(1)
                    .saturating_mul(instructions_per_step)
            }),
            fuel_bound: instructions_bound,
            most_steps: bounds.steps_per_start.unwrap_or(u64::MAX),
            most_choices: bounds.live_choices.unwrap_or(u64::MAX),
            most_stack_entries: usize::try_from(bounds.stack_entries).unwrap_or(usize::MAX),
        })
    }

    fn search(
        &mut self,
        from: usize,
        anchored: bool,
        work: &mut WorkMeter,
    ) -> Result<BacktrackingSearch, BacktrackingProgramMalformed> {
        let last = if anchored {
            from
        } else {
            self.subject.length()
        };
        let program = self.program;
        let may_start: [bool; 256] = std::array::from_fn(|byte| {
            u8::try_from(byte).is_ok_and(|byte| program.may_start_with(byte))
        });
        let mut start = from;
        while start <= last {
            if program.filters_start_bytes() {
                match self.subject.first_from(start, |byte| {
                    may_start.get(usize::from(byte)).copied().unwrap_or(false)
                }) {
                    Some(possible) if possible <= last => start = possible,
                    Some(_) | None => break,
                }
            }
            self.restart();
            let run = self.run(work, 0, start, None);
            work.release_reservation();
            if work.ran_out() {
                return Ok(BacktrackingSearch::OutOfWork);
            }
            match run {
                Ok(Run::Matched(end)) => return Ok(BacktrackingSearch::Found { start, end }),
                Ok(Run::Failed) => {}
                Err(Halt::Reached(Exhaustion::Bound(bound))) => {
                    return Ok(BacktrackingSearch::GaveUp(bound));
                }
                Err(Halt::Reached(Exhaustion::ScanWork)) => {
                    return Ok(BacktrackingSearch::OutOfWork);
                }
                Err(Halt::Malformed) => return Err(BacktrackingProgramMalformed),
            }
            start = start.saturating_add(1);
        }
        Ok(BacktrackingSearch::NotFound)
    }
}

impl<S: SubjectBytes> Machine<'_, '_, '_, S> {
    fn restart(&mut self) {
        self.slots.fill(UNSET);
        self.stack.clear();
        self.steps = 0;
        self.choices = 0;
        self.fuel = 0;
    }

    fn step(&mut self) -> Result<(), Halt> {
        self.steps = self.steps.saturating_add(1);
        if self.steps > self.most_steps {
            return Err(reached(BacktrackingBound::Steps));
        }
        Ok(())
    }

    fn push_choice(&mut self, entry: Entry) -> Result<(), Halt> {
        self.choices = self.choices.saturating_add(1);
        self.step()?;
        if self.choices > self.most_choices {
            return Err(reached(BacktrackingBound::Choices));
        }
        self.push_within_the_stack_bound(entry)
    }

    fn push_within_the_stack_bound(&mut self, entry: Entry) -> Result<(), Halt> {
        let held = self.stack.len();
        if held >= self.most_stack_entries {
            return Err(reached(BacktrackingBound::Stack));
        }
        if held == self.stack.capacity() {
            let grown = held
                .saturating_mul(2)
                .max(FIRST_STACK_ENTRIES_HELD)
                .min(self.most_stack_entries);
            self.stack.reserve_exact(grown.saturating_sub(held));
        }
        self.stack.push(entry);
        Ok(())
    }

    fn set_slot(&mut self, slot: usize, value: usize) -> Result<(), Halt> {
        let old = self
            .slots
            .get_mut(slot)
            .ok_or(BacktrackingProgramMalformed)?;
        let previous = std::mem::replace(old, value);
        if self.choices > 0 {
            self.push_within_the_stack_bound(Entry::Restore {
                slot,
                value: previous,
            })?;
        }
        Ok(())
    }

    fn truncate(&mut self, base: usize) {
        while self.stack.len() > base {
            if let Some(entry) = self.stack.pop()
                && !matches!(entry, Entry::Restore { .. })
            {
                self.choices = self.choices.saturating_sub(1);
            }
        }
    }

    fn take_fuel(work: &WorkMeter) -> Result<(), Halt> {
        if work.reserve(FUEL_TAKEN_AT_A_TIME) > 0 && work.reserved().burn_a_unit() {
            return Ok(());
        }
        work.refuse_further_work();
        Err(Halt::Reached(Exhaustion::ScanWork))
    }

    fn run(
        &mut self,
        work: &WorkMeter,
        pc: u32,
        at: usize,
        required_end: Option<usize>,
    ) -> Result<Run, Halt> {
        let base = self.stack.len();
        let reserved = work.reserved();
        let mut pc = pc;
        let mut at = at;
        loop {
            self.fuel = self.fuel.saturating_add(1);
            if self.fuel > self.most_fuel {
                return Err(reached(self.fuel_bound));
            }
            if !reserved.burn_a_unit() {
                Self::take_fuel(work)?;
            }
            let flow = match self.program.instruction(pc)? {
                BacktrackingInstruction::Match => {
                    if required_end.is_none_or(|end| end == at) {
                        Flow::Finished(Run::Matched(at))
                    } else {
                        Flow::Fail
                    }
                }
                instruction => self.execute(work, instruction, pc, at)?,
            };
            match flow {
                Flow::Next(next_pc, next_at) => {
                    pc = next_pc;
                    at = next_at;
                }
                Flow::Finished(Run::Matched(end)) => return Ok(Run::Matched(end)),
                Flow::Finished(Run::Failed) => {
                    self.truncate(base);
                    return Ok(Run::Failed);
                }
                Flow::Fail => match self.backtrack(base)? {
                    Backtrack::Resume(next_pc, next_at) => {
                        pc = next_pc;
                        at = next_at;
                    }
                    Backtrack::Failed => return Ok(Run::Failed),
                },
            }
        }
    }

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
            BacktrackingInstruction::Byte { set } => match self.subject.byte(at) {
                Some(byte) if self.program.set_contains(set, byte)? => {
                    Flow::Next(next, at.saturating_add(1))
                }
                _ => Flow::Fail,
            },
            BacktrackingInstruction::Split { first, second } => {
                self.push_choice(Entry::Resume { pc: second, at })?;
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
            BacktrackingInstruction::Backreference { group, caseless } => {
                match self.backreference_end(group, caseless, at)? {
                    Some(end) => Flow::Next(next, end),
                    None => Flow::Fail,
                }
            }
            BacktrackingInstruction::RepeatByte(repeated) => {
                self.repeat_byte(next, at, repeated)?
            }
            BacktrackingInstruction::Look(look) => self.look(work, next, at, look)?,
            BacktrackingInstruction::Atomic { continuation } => {
                let before = self.slots.clone();
                let base = self.stack.len();
                match self.run(work, next, at, None)? {
                    Run::Matched(end) => {
                        self.keep_captures(&before, base)?;
                        Flow::Next(continuation, end)
                    }
                    Run::Failed => Flow::Fail,
                }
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
        })
    }

    fn register_slot(&self, register: u32) -> Result<usize, BacktrackingProgramMalformed> {
        usize::try_from(register)
            .ok()
            .and_then(|register| self.capture_slots.checked_add(register))
            .filter(|slot| *slot < self.slots.len())
            .ok_or(BacktrackingProgramMalformed)
    }

    fn keep_captures(&mut self, before: &[usize], sub_run_base: usize) -> Result<(), Halt> {
        let after = self.slots.clone();
        self.truncate(sub_run_base);
        self.slots.copy_from_slice(before);
        for (slot, value) in after.iter().enumerate() {
            if before.get(slot) != Some(value) {
                self.set_slot(slot, *value)?;
            }
        }
        Ok(())
    }

    fn look(
        &mut self,
        work: &WorkMeter,
        body: u32,
        at: usize,
        look: LookInstruction,
    ) -> Result<Flow, Halt> {
        let LookInstruction {
            direction,
            negated,
            shortest,
            longest,
            continuation,
        } = look;
        let before = self.slots.clone();
        let base = self.stack.len();
        let run = match direction {
            LookDirection::Ahead => self.run(work, body, at, None)?,
            LookDirection::Behind => {
                let mut outcome = Run::Failed;
                for length in shortest..=longest {
                    let Some(start) = usize::try_from(length)
                        .ok()
                        .and_then(|length| at.checked_sub(length))
                    else {
                        break;
                    };
                    outcome = self.run(work, body, start, Some(at))?;
                    if !matches!(outcome, Run::Failed) {
                        break;
                    }
                }
                outcome
            }
        };
        let matched = match run {
            Run::Matched(_) => true,
            Run::Failed => false,
        };
        if matched && !negated {
            self.keep_captures(&before, base)?;
            return Ok(Flow::Next(continuation, at));
        }
        self.truncate(base);
        self.slots.copy_from_slice(&before);
        Ok(if matched == negated {
            Flow::Fail
        } else {
            Flow::Next(continuation, at)
        })
    }

    fn repeat_byte(&mut self, next: u32, at: usize, repeated: RepeatedByte) -> Result<Flow, Halt> {
        let RepeatedByte {
            set,
            min,
            max,
            greed,
        } = repeated;
        let min = usize::try_from(min).map_err(|_| BacktrackingProgramMalformed)?;
        let wanted = match (greed, max) {
            (Greed::Lazy, _) => min,
            (_, Some(max)) => usize::try_from(max).unwrap_or(usize::MAX),
            (_, None) => usize::MAX,
        };
        let mut taken = 0usize;
        while taken < wanted {
            match self.subject.byte(at.saturating_add(taken)) {
                Some(byte) if self.program.set_contains(set, byte)? => {
                    taken = taken.saturating_add(1);
                }
                _ => break,
            }
        }
        if taken < min {
            return Ok(Flow::Fail);
        }
        let reached = at.saturating_add(taken);
        match greed {
            Greed::Possessive => {}
            Greed::Greedy => {
                if taken != min {
                    self.push_choice(Entry::Greedy {
                        pc: next,
                        lowest: at.saturating_add(min),
                        at: reached,
                    })?;
                }
            }
            Greed::Lazy => {
                let remaining = max.map(|max| max.saturating_sub(u32::try_from(min).unwrap_or(0)));
                if remaining != Some(0) {
                    self.push_choice(Entry::Lazy {
                        pc: next,
                        at: reached,
                        remaining,
                        set,
                    })?;
                }
            }
        }
        Ok(Flow::Next(next, reached))
    }

    fn backtrack(&mut self, base: usize) -> Result<Backtrack, Halt> {
        while self.stack.len() > base {
            let Some(entry) = self.stack.pop() else {
                break;
            };
            match entry {
                Entry::Restore { slot, value } => {
                    if let Some(target) = self.slots.get_mut(slot) {
                        *target = value;
                    }
                }
                Entry::Resume { pc, at } => {
                    self.choices = self.choices.saturating_sub(1);
                    return Ok(Backtrack::Resume(pc, at));
                }
                Entry::Greedy { pc, lowest, at } => {
                    self.step()?;
                    let shorter = at.saturating_sub(1);
                    if shorter > lowest {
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
                Entry::Lazy {
                    pc,
                    at,
                    remaining,
                    set,
                } => {
                    let extends = remaining != Some(0)
                        && match self.subject.byte(at) {
                            Some(byte) => self.program.set_contains(set, byte)?,
                            None => false,
                        };
                    if !extends {
                        self.choices = self.choices.saturating_sub(1);
                        continue;
                    }
                    self.step()?;
                    let longer = at.saturating_add(1);
                    let remaining = remaining.map(|remaining| remaining.saturating_sub(1));
                    if remaining == Some(0) {
                        self.choices = self.choices.saturating_sub(1);
                    } else {
                        self.push_within_the_stack_bound(Entry::Lazy {
                            pc,
                            at: longer,
                            remaining,
                            set,
                        })?;
                    }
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
        }
    }

    fn backreference_end(
        &mut self,
        group: u32,
        caseless: bool,
        at: usize,
    ) -> Result<Option<usize>, BacktrackingProgramMalformed> {
        let start_slot = usize::try_from(group)
            .ok()
            .and_then(|group| group.checked_mul(2))
            .ok_or(BacktrackingProgramMalformed)?;
        let start = *self
            .slots
            .get(start_slot)
            .ok_or(BacktrackingProgramMalformed)?;
        let end = *self
            .slots
            .get(start_slot.saturating_add(1))
            .ok_or(BacktrackingProgramMalformed)?;
        if start == UNSET || end == UNSET || end < start {
            return Ok(None);
        }
        let captured_length = end.saturating_sub(start);
        if at.saturating_add(captured_length) > self.subject.length() {
            return Ok(None);
        }
        for offset in 0..captured_length {
            let captured = self.subject.byte(start.saturating_add(offset));
            let candidate = self.subject.byte(at.saturating_add(offset));
            let same = match (captured, candidate) {
                (Some(captured), Some(candidate)) if caseless => {
                    captured.eq_ignore_ascii_case(&candidate)
                }
                (Some(captured), Some(candidate)) => captured == candidate,
                _ => false,
            };
            if !same {
                return Ok(None);
            }
        }
        Ok(Some(at.saturating_add(captured_length)))
    }
}

fn is_word(byte: Option<u8>) -> bool {
    byte.is_some_and(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use debar_image::{
        BacktrackingProgram, ByteSet, ExpressionTree, Greed, LookDirection, TreeRepetition,
        compile_backtracking,
    };

    use super::{
        BacktrackingBound, BacktrackingBounds, BacktrackingSearch, DEFAULT_STACK_ENTRIES, Entry,
        Machine, search_subject,
    };
    use crate::work_meter::{ByteWork, WorkMeter};

    const SUBJECT_LENGTH: u64 = 64 * 1024;
    const ALLOWED_WORK: u64 = 1_000;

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
            let subject = vec![b'a'; entries.saturating_mul(2)];
            let mut subject = subject.as_slice();
            let bounds = BacktrackingBounds {
                steps_per_start: None,
                live_choices: None,
                stack_entries: most_entries,
                instructions_per_step: None,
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

    fn captured_abc() -> ExpressionTree {
        ExpressionTree::Concat(
            (1..=3)
                .zip(*b"abc")
                .map(|(group, byte)| ExpressionTree::Capture {
                    group,
                    item: Box::new(ExpressionTree::literal(&[byte])),
                })
                .collect(),
        )
    }

    const TWO_INSTRUCTIONS: BacktrackingBounds = BacktrackingBounds {
        steps_per_start: Some(1),
        live_choices: None,
        stack_entries: DEFAULT_STACK_ENTRIES,
        instructions_per_step: Some(1),
    };

    #[test]
    fn a_search_stopped_by_its_instruction_ceiling_names_it_and_keeps_the_work_it_did_not_run() {
        for allowed in [2, 3] {
            let mut work = WorkMeter::allowing(allowed);

            let searched = search_with(&captured_abc(), b"abc", 0, TWO_INSTRUCTIONS, &mut work);

            assert_eq!(
                searched,
                BacktrackingSearch::GaveUp(BacktrackingBound::InstructionsPerStep),
                "{allowed} units allowed"
            );
            assert_eq!(work.spent(), 2, "{allowed} units allowed");
            assert!(!work.ran_out(), "{allowed} units allowed");
        }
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

    #[test]
    fn the_instruction_ceiling_reached_by_lookbehind_trials_is_named_for_instructions_per_step_only_where_it_binds()
     {
        let mut subject = [b'a'; 250];
        subject[220] = b'c';
        let pattern = after_no_a_run_then_b();
        let instruction_count = {
            let compiled = compile_backtracking(&pattern).unwrap();
            u64::try_from(
                BacktrackingProgram::read(&compiled)
                    .unwrap()
                    .instruction_count(),
            )
            .unwrap()
        };
        let searched = |instructions_per_step| {
            search_with(
                &pattern,
                &subject,
                220,
                BacktrackingBounds {
                    steps_per_start: Some(1),
                    live_choices: None,
                    stack_entries: DEFAULT_STACK_ENTRIES,
                    instructions_per_step,
                },
                &mut WorkMeter::unlimited(),
            )
        };

        for binding in [2, instruction_count] {
            assert_eq!(
                searched(Some(binding)),
                BacktrackingSearch::GaveUp(BacktrackingBound::InstructionsPerStep),
                "{binding} of {instruction_count} instructions"
            );
        }
        for not_binding in [Some(instruction_count + 1), Some(1_000_000_000), None] {
            assert_eq!(
                searched(not_binding),
                BacktrackingSearch::GaveUp(BacktrackingBound::Steps),
                "{not_binding:?} of {instruction_count} instructions"
            );
        }
    }

    #[test]
    fn a_search_that_overruns_its_steps_names_the_steps_whatever_its_instructions_per_step() {
        let a_run_then_b = ExpressionTree::Concat(vec![
            ExpressionTree::Repetition(Box::new(TreeRepetition {
                min: 0,
                max: None,
                greed: Greed::Greedy,
                item: ExpressionTree::literal(b"a"),
            })),
            ExpressionTree::literal(b"b"),
        ]);
        let bounds = BacktrackingBounds {
            steps_per_start: Some(1),
            live_choices: None,
            stack_entries: DEFAULT_STACK_ENTRIES,
            instructions_per_step: Some(100),
        };

        assert_eq!(
            search_with(
                &a_run_then_b,
                b"aaaa",
                0,
                bounds,
                &mut WorkMeter::unlimited()
            ),
            BacktrackingSearch::GaveUp(BacktrackingBound::Steps)
        );
    }
}
