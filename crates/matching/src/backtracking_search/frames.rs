use debar_image::{BacktrackingProgramMalformed, FrameInstruction};

use super::{
    BacktrackingBound, ENTRIES_BEFORE_REPEATED_RESTORES_ARE_DROPPED, Entry, Flow, Halt, Machine,
    SLOTS_IN_AN_ENTRY, START_SLOT, SubjectBytes, UNSET, reached,
};
use crate::work_meter::{PARTS_OF_A_UNIT, WorkMeter};

const PARTS_FOR_A_FRAME: u64 = 3 * PARTS_OF_A_UNIT;
const PARTS_FOR_AN_ENTRY_LOOKED_AT: u64 = PARTS_OF_A_UNIT / 2;
const PARTS_FOR_AN_ENTRY_LEFT_IN_PLACE: u64 = PARTS_OF_A_UNIT / 2;
const PARTS_FOR_A_SLOT_KEPT: u64 = PARTS_OF_A_UNIT * 3 / 4;
const PARTS_FOR_A_SLOT_PUT_BACK: u64 = PARTS_OF_A_UNIT / 2;
const PARTS_FOR_A_CALL: u64 = 2 * PARTS_OF_A_UNIT;
pub(super) const NO_FRAME: u32 = u32::MAX;
pub(super) const NO_GROUP: u32 = u32::MAX;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum FrameKind {
    Atomic,
    Look,
    NegatedLook,
    Condition,
    Call,
    Turn,
    TurnThatMustMatch,
}

#[derive(Debug, Clone, Copy)]
pub(super) struct Frame {
    pub(super) outer: u32,
    pub(super) called: u32,
    pub(super) continuation: u32,
    pub(super) otherwise: u32,
    pub(super) entered_at: usize,
}

impl<S: SubjectBytes> Machine<'_, '_, '_, S> {
    #[inline]
    pub(super) fn execute_in_a_frame(
        &mut self,
        work: &WorkMeter,
        instruction: FrameInstruction,
        next: u32,
        at: usize,
    ) -> Result<Flow, Halt> {
        Ok(match instruction {
            FrameInstruction::Look {
                negated,
                continuation,
            } => {
                let kind = if negated {
                    FrameKind::NegatedLook
                } else {
                    FrameKind::Look
                };
                self.enter(work, kind, (continuation, continuation), at)?;
                Flow::Next(next, at)
            }
            FrameInstruction::EndsWhereItLooksFrom => match self.frame_entered_last()? {
                Some((_, _, frame)) if frame.entered_at == at => Flow::Next(next, at),
                Some(_) => Flow::Fail,
                None => return Err(Halt::Malformed),
            },
            FrameInstruction::Atomic { continuation } => {
                self.enter(work, FrameKind::Atomic, (continuation, continuation), at)?;
                Flow::Next(next, at)
            }
            FrameInstruction::Call { body, group } => {
                self.call(work, group, next, at)?;
                Flow::Next(body, at)
            }
            FrameInstruction::Keep { first_slot, count } => {
                self.keep_slots(work, first_slot, count)?;
                Flow::Next(next, at)
            }
            FrameInstruction::EndOfTheCalled { group } => {
                Flow::Next(self.return_from_a_call_of(work, group)?.unwrap_or(next), at)
            }
            FrameInstruction::JumpUnlessCalled { group, to } => {
                let is_called = self.group_called()? == group;
                Flow::Next(if is_called { next } else { to }, at)
            }
            FrameInstruction::JumpUnlessInACall { to } => {
                let in_a_call = self.group_called()? != NO_GROUP;
                Flow::Next(if in_a_call { next } else { to }, at)
            }
            FrameInstruction::Turn {
                must_match,
                counted_by_its_branches,
                another,
                past_the_last,
            } => {
                if !counted_by_its_branches {
                    self.step(work)?;
                }
                let kind = if must_match {
                    FrameKind::TurnThatMustMatch
                } else {
                    FrameKind::Turn
                };
                self.enter(work, kind, (another, past_the_last), at)?;
                Flow::Next(next, at)
            }
            FrameInstruction::Condition { matched, failed } => {
                self.enter(work, FrameKind::Condition, (matched, failed), at)?;
                Flow::Next(next, at)
            }
        })
    }

    fn enter(
        &mut self,
        work: &WorkMeter,
        kind: FrameKind,
        (continuation, otherwise): (u32, u32),
        at: usize,
    ) -> Result<(), Halt> {
        let called = self.group_called()?;
        self.enter_calling(work, kind, called, (continuation, otherwise), at)
    }

    fn enter_calling(
        &mut self,
        work: &WorkMeter,
        kind: FrameKind,
        called: u32,
        (continuation, otherwise): (u32, u32),
        at: usize,
    ) -> Result<(), Halt> {
        Self::charge(work, PARTS_FOR_A_FRAME)?;
        let place = u32::try_from(self.stack.len()).unwrap_or(NO_FRAME);
        if place == NO_FRAME {
            return Err(reached(BacktrackingBound::Stack));
        }
        self.push_within_the_stack_bound(Entry::Entered(
            kind,
            Frame {
                outer: self.frame,
                called,
                continuation,
                otherwise,
                entered_at: at,
            },
        ))?;
        self.frame = place;
        Ok(())
    }

    fn group_called(&self) -> Result<u32, BacktrackingProgramMalformed> {
        Ok(self
            .frame_entered_last()?
            .map_or(NO_GROUP, |(_, _, frame)| frame.called))
    }

    fn call(
        &mut self,
        work: &WorkMeter,
        group: u32,
        continuation: u32,
        at: usize,
    ) -> Result<(), Halt> {
        self.choices = self.choices.saturating_add(1);
        self.step(work)?;
        if self.choices > self.most_choices {
            return Err(reached(BacktrackingBound::Choices));
        }
        self.enter_calling(
            work,
            FrameKind::Call,
            group,
            (continuation, continuation),
            at,
        )
    }

    fn keep_slots(&mut self, work: &WorkMeter, first: u32, count: u32) -> Result<(), Halt> {
        Self::charge(work, u64::from(count).saturating_mul(PARTS_FOR_A_SLOT_KEPT))?;
        let first = usize::try_from(first).map_err(|_| BacktrackingProgramMalformed)?;
        let end = first.saturating_add(usize::try_from(count).unwrap_or(usize::MAX));
        for from in (first..end).step_by(SLOTS_IN_AN_ENTRY) {
            let to = from.saturating_add(SLOTS_IN_AN_ENTRY).min(end);
            let kept = self
                .slots
                .get(from..to)
                .ok_or(BacktrackingProgramMalformed)?;
            let mut values = [UNSET; SLOTS_IN_AN_ENTRY];
            for (value, slot) in values.iter_mut().zip(kept) {
                *value = *slot;
            }
            let entry = Entry::Kept {
                first_slot: u32::try_from(from).map_err(|_| BacktrackingProgramMalformed)?,
                count: u8::try_from(kept.len()).map_err(|_| BacktrackingProgramMalformed)?,
                values,
            };
            self.push_within_the_stack_bound(entry)?;
        }
        Ok(())
    }

    fn return_from_a_call_of(&mut self, work: &WorkMeter, group: u32) -> Result<Option<u32>, Halt> {
        let Some((place, kind, frame)) = self.frame_entered_last()? else {
            return Ok(None);
        };
        if kind != FrameKind::Call || frame.called != group {
            return Ok(None);
        }
        Self::charge(work, PARTS_FOR_A_CALL)?;
        self.push_within_the_stack_bound(Entry::Left { frame: self.frame })?;
        self.frame = frame.outer;
        let mut next = place.saturating_add(1);
        while let Some(Entry::Kept {
            first_slot,
            count,
            values,
        }) = self.stack.get(next).copied()
        {
            Self::charge(work, u64::from(count).saturating_mul(PARTS_FOR_A_SLOT_KEPT))?;
            let first = usize::try_from(first_slot).map_err(|_| BacktrackingProgramMalformed)?;
            for (offset, value) in values.into_iter().take(usize::from(count)).enumerate() {
                let slot = first.saturating_add(offset);
                if self.slots.get(slot) != Some(&value) {
                    Self::charge(work, PARTS_FOR_A_SLOT_PUT_BACK)?;
                    self.set_slot(slot, value)?;
                }
            }
            next = next.saturating_add(1);
        }
        Ok(Some(frame.continuation))
    }

    fn frame_entered_last(
        &self,
    ) -> Result<Option<(usize, FrameKind, Frame)>, BacktrackingProgramMalformed> {
        if self.frame == NO_FRAME {
            return Ok(None);
        }
        let place = usize::try_from(self.frame).map_err(|_| BacktrackingProgramMalformed)?;
        match self.stack.get(place) {
            Some(Entry::Entered(kind, frame)) => Ok(Some((place, *kind, *frame))),
            _ => Err(BacktrackingProgramMalformed),
        }
    }

    pub(super) fn matched(&mut self, work: &WorkMeter, at: usize) -> Result<Flow, Halt> {
        let Some((place, kind, frame)) = self.frame_entered_last()? else {
            return Ok(Flow::Finished(at));
        };
        self.frame = frame.outer;
        Ok(match kind {
            FrameKind::Call => return Err(Halt::Malformed),
            FrameKind::Atomic => {
                self.keep_what_it_captured(work, kind, place)?;
                Flow::Next(frame.continuation, at)
            }
            FrameKind::Look | FrameKind::Condition => {
                self.keep_what_it_captured(work, kind, place)?;
                Flow::Next(frame.continuation, frame.entered_at)
            }
            FrameKind::Turn | FrameKind::TurnThatMustMatch => {
                self.keep_what_it_captured(work, kind, place)?;
                self.drop_repeated_restores(work)?;
                let matched_nothing = at == frame.entered_at;
                Flow::Next(
                    if matched_nothing {
                        frame.otherwise
                    } else {
                        frame.continuation
                    },
                    at,
                )
            }
            FrameKind::NegatedLook => {
                self.undo_what_it_captured(work, place)?;
                Flow::Fail
            }
        })
    }

    fn charge_entries(work: &WorkMeter, entries: usize, parts: u64) -> Result<(), Halt> {
        Self::charge(
            work,
            u64::try_from(entries)
                .unwrap_or(u64::MAX)
                .saturating_mul(parts),
        )
    }

    fn keep_what_it_captured(
        &mut self,
        work: &WorkMeter,
        kind: FrameKind,
        frame: usize,
    ) -> Result<(), Halt> {
        let above = frame.saturating_add(1);
        let entries = self.stack.len().saturating_sub(above);
        if entries == 0 {
            self.stack.truncate(frame);
            return Ok(());
        }
        Self::charge_entries(work, entries, PARTS_FOR_AN_ENTRY_LOOKED_AT)?;
        self.make_room_to_note_the_slots_restored(work)?;
        self.cuts = self.cuts.saturating_add(1);
        let mut kept = frame;
        for place in above..self.stack.len() {
            let Some(entry) = self.stack.get(place).copied() else {
                break;
            };
            self.is_no_choice_any_more(&entry);
            if let Entry::Restore { slot, value } = entry
                && let Some(kept_for) = self.restores_kept_for.get_mut(slot)
                && *kept_for != self.cuts
            {
                *kept_for = self.cuts;
                if kind == FrameKind::Condition && slot == START_SLOT {
                    self.restore(slot, value);
                } else if frame > 0 {
                    if let Some(room) = self.stack.get_mut(kept) {
                        *room = entry;
                    }
                    kept = kept.saturating_add(1);
                }
            }
        }
        self.stack.truncate(kept);
        Self::charge_entries(
            work,
            kept.saturating_sub(frame),
            PARTS_FOR_AN_ENTRY_LEFT_IN_PLACE,
        )
    }

    fn drop_repeated_restores(&mut self, work: &WorkMeter) -> Result<(), Halt> {
        if self.stack.len() < self.drop_repeated_restores_at {
            return Ok(());
        }
        let restores = self
            .stack
            .iter()
            .rev()
            .take_while(|entry| matches!(entry, Entry::Restore { .. }))
            .count();
        Self::charge_entries(work, restores, PARTS_FOR_AN_ENTRY_LOOKED_AT)?;
        self.make_room_to_note_the_slots_restored(work)?;
        self.cuts = self.cuts.saturating_add(1);
        let first = self.stack.len().saturating_sub(restores);
        let mut kept = first;
        for place in first..self.stack.len() {
            if let Some(entry @ Entry::Restore { slot, .. }) = self.stack.get(place).copied()
                && let Some(kept_for) = self.restores_kept_for.get_mut(slot)
                && *kept_for != self.cuts
            {
                *kept_for = self.cuts;
                if let Some(room) = self.stack.get_mut(kept) {
                    *room = entry;
                }
                kept = kept.saturating_add(1);
            }
        }
        self.stack.truncate(kept);
        Self::charge_entries(
            work,
            kept.saturating_sub(first),
            PARTS_FOR_AN_ENTRY_LEFT_IN_PLACE,
        )?;
        self.wait_to_drop_repeated_restores(kept);
        Ok(())
    }

    pub(super) fn wait_to_drop_repeated_restores(&mut self, held: usize) {
        self.drop_repeated_restores_at = held
            .saturating_mul(2)
            .max(ENTRIES_BEFORE_REPEATED_RESTORES_ARE_DROPPED)
            .min(self.most_stack_entries.div_euclid(2))
            .max(held.saturating_add(held.div_euclid(2)));
    }

    fn make_room_to_note_the_slots_restored(&mut self, work: &WorkMeter) -> Result<(), Halt> {
        if self.restores_kept_for.is_empty() {
            self.charge_passes_over_the_slots(work, 1)?;
            self.restores_kept_for = vec![0; self.slots.len()];
        }
        Ok(())
    }

    fn undo_what_it_captured(&mut self, work: &WorkMeter, frame: usize) -> Result<(), Halt> {
        Self::charge_entries(
            work,
            self.stack.len().saturating_sub(frame),
            PARTS_FOR_AN_ENTRY_LOOKED_AT,
        )?;
        while self.stack.len() > frame
            && let Some(entry) = self.stack.pop()
        {
            self.is_no_choice_any_more(&entry);
            if let Entry::Restore { slot, value } = entry {
                self.restore(slot, value);
            }
        }
        Ok(())
    }
}
