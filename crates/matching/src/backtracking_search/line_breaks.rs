use debar_image::{Greed, RepeatedByte};

use super::{
    CARRIAGE_RETURN, Entry, Flow, Halt, Machine, NEWLINE, PARTS_FOR_ANOTHER_TRY, PARTS_OF_A_UNIT,
    SubjectBytes,
};
use crate::work_meter::WorkMeter;

const LINE_BREAK_LENGTH: usize = 2;
const PARTS_FOR_A_LINE_BREAK: u64 = PARTS_OF_A_UNIT;

impl<S: SubjectBytes> Machine<'_, '_, '_, S> {
    pub(super) fn past_a_line_break(&mut self, set: u32, at: usize) -> Result<Option<usize>, Halt> {
        let next = at.saturating_add(1);
        Ok(match self.subject.byte(at) {
            Some(CARRIAGE_RETURN) if self.subject.byte(next) == Some(NEWLINE) => {
                Some(at.saturating_add(LINE_BREAK_LENGTH))
            }
            Some(byte) if self.program.set_contains(set, byte)? => Some(next),
            _ => None,
        })
    }

    fn past_line_breaks(
        &mut self,
        work: &WorkMeter,
        set: u32,
        at: usize,
        most: u32,
    ) -> Result<(u32, usize), Halt> {
        let mut reached = at;
        for taken in 0..most {
            Self::charge(work, PARTS_FOR_A_LINE_BREAK)?;
            let Some(past) = self.past_a_line_break(set, reached)? else {
                return Ok((taken, reached));
            };
            reached = past;
        }
        Ok((most, reached))
    }

    pub(super) fn repeat_line_break(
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
            ..
        } = repeated;
        Self::charge(work, PARTS_OF_A_UNIT)?;
        let (taken, lowest) = self.past_line_breaks(work, set, at, min)?;
        if taken < min {
            return Ok(Flow::Fail);
        }
        let remaining = max.map(|max| max.saturating_sub(min));
        if greed == Greed::Lazy {
            if remaining != Some(0) {
                self.push_choice(
                    work,
                    Entry::LazyLineBreaks {
                        pc: next,
                        at: lowest,
                        remaining,
                        set,
                    },
                )?;
            }
            return Ok(Flow::Next(next, lowest));
        }
        let reached = match remaining {
            Some(most) => self.past_line_breaks(work, set, lowest, most)?.1,
            None => self.end_of_a_run(work, lowest, self.subject.length(), set)?,
        };
        if greed == Greed::Greedy && reached > lowest {
            self.push_choice(
                work,
                Entry::GreedyLineBreaks {
                    pc: next,
                    lowest,
                    at: reached,
                },
            )?;
        }
        Ok(Flow::Next(next, reached))
    }

    pub(super) fn one_line_break_less(
        &mut self,
        work: &WorkMeter,
        pc: u32,
        lowest: usize,
        at: usize,
    ) -> Result<usize, Halt> {
        Self::charge(work, PARTS_FOR_ANOTHER_TRY)?;
        let nearer = at.saturating_sub(1);
        let before = nearer.saturating_sub(1);
        let ends_with_a_pair = nearer > lowest
            && self.subject.byte(nearer) == Some(NEWLINE)
            && self.subject.byte(before) == Some(CARRIAGE_RETURN);
        let shorter = if ends_with_a_pair { before } else { nearer };
        if shorter > lowest {
            self.step(work)?;
            self.push_within_the_stack_bound(Entry::GreedyLineBreaks {
                pc,
                lowest,
                at: shorter,
            })?;
        } else {
            self.choices = self.choices.saturating_sub(1);
        }
        Ok(shorter)
    }

    pub(super) fn one_line_break_more(
        &mut self,
        work: &WorkMeter,
        pc: u32,
        at: usize,
        remaining: Option<u32>,
        set: u32,
    ) -> Result<Option<usize>, Halt> {
        Self::charge(work, PARTS_FOR_ANOTHER_TRY)?;
        let Some(longer) = self.past_a_line_break(set, at)? else {
            self.choices = self.choices.saturating_sub(1);
            return Ok(None);
        };
        self.step(work)?;
        let remaining = remaining.map(|remaining| remaining.saturating_sub(1));
        let longer_yet = Entry::LazyLineBreaks {
            pc,
            at: longer,
            remaining,
            set,
        };
        self.push_unless_spent(longer_yet, remaining == Some(0))?;
        Ok(Some(longer))
    }
}
