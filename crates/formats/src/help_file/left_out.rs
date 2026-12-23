use debar_platform::input::{InputError, ObjectBytes};

use debar_matching::{ByteWork, WorkMeter};

use crate::charged_list::ChargedList;
use crate::held_bytes::BoundedMemory;
use crate::module::ObjectWindow;

const UNITS_FOR_A_STRETCH: u64 = 4;
const BYTES_LOOKED_AT_ONCE: u64 = 4096;

pub struct HandedOn {
    stretches: ChargedList<ObjectWindow>,
    noted: Noted,
    looked_up_to: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Noted {
    EveryOne,
    NotEveryOne,
}

impl HandedOn {
    pub fn none_yet(memory: &BoundedMemory) -> Self {
        Self {
            stretches: ChargedList::within(memory),
            noted: Noted::EveryOne,
            looked_up_to: 0,
        }
    }

    pub fn note(&mut self, stretch: ObjectWindow, work: &WorkMeter) {
        if stretch.length == 0 || self.noted == Noted::NotEveryOne {
            return;
        }
        if work.charge_within_the_budget(UNITS_FOR_A_STRETCH).is_err()
            || !self.stretches.pushed(stretch)
        {
            self.noted = Noted::NotEveryOne;
        }
    }

    pub fn every_one_was_noted(&self) -> bool {
        self.noted == Noted::EveryOne
    }

    pub fn put_in_order(&mut self, work: &WorkMeter) -> Result<Overlapping, InputError> {
        let stretches = u64::try_from(self.stretches.len()).unwrap_or(u64::MAX);
        let halvings = u64::from(stretches.checked_ilog2().unwrap_or(0)).saturating_add(1);
        work.charge_within_the_budget(stretches.saturating_mul(halvings))?;
        self.stretches
            .sort_by_key(|stretch| (stretch.offset, stretch.length));
        self.looked_up_to = 0;
        let some_overlap = self
            .stretches
            .as_slice()
            .array_windows()
            .any(|[before, next]| before != next && next.offset < before.end());
        Ok(if some_overlap {
            Overlapping::Some
        } else {
            Overlapping::None
        })
    }

    pub fn next_gap(
        &mut self,
        from: u64,
        end: u64,
        work: &WorkMeter,
    ) -> Result<Option<Gap>, InputError> {
        let mut at = from;
        let mut before = None;
        while at < end {
            work.charge_within_the_budget(UNITS_FOR_A_STRETCH)?;
            let next = self.stretches.as_slice().get(self.looked_up_to).copied();
            let Some(next) = next else {
                break;
            };
            if next.offset <= at {
                self.looked_up_to = self.looked_up_to.saturating_add(1);
                if next.end() >= at {
                    before = Some(next);
                    at = next.end();
                }
            } else {
                return Ok(Some(Gap {
                    window: ObjectWindow {
                        offset: at,
                        length: next.offset.min(end).saturating_sub(at),
                    },
                    before,
                    after: (next.offset < end).then_some(next),
                }));
            }
        }
        Ok((at < end).then(|| Gap {
            window: ObjectWindow {
                offset: at,
                length: end.saturating_sub(at),
            },
            before,
            after: None,
        }))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Overlapping {
    Some,
    None,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Gap {
    pub window: ObjectWindow,
    pub before: Option<ObjectWindow>,
    pub after: Option<ObjectWindow>,
}

impl Gap {
    pub fn with_the_entry_before(&self) -> Option<ObjectWindow> {
        let before = self.before?;
        Some(ObjectWindow {
            offset: before.offset,
            length: self.window.end().saturating_sub(before.offset),
        })
    }

    pub fn across_the_start_of_the_entry_after(&self) -> Option<ObjectWindow> {
        let after = self.after?;
        let offset = self
            .window
            .offset
            .max(after.offset.saturating_sub(after.length));
        Some(ObjectWindow {
            offset,
            length: after.end().saturating_sub(offset),
        })
    }
}

pub fn is_one_byte_repeated(
    bytes: &dyn ObjectBytes,
    within: ObjectWindow,
    work: &WorkMeter,
) -> Result<bool, InputError> {
    let mut at = within.offset;
    let mut piece = Vec::new();
    let mut repeated = None;
    while at < within.end() {
        let length = within.end().saturating_sub(at).min(BYTES_LOOKED_AT_ONCE);
        work.charge_bytes_within_the_budget(ByteWork::Read, length)?;
        piece.resize(usize::try_from(length).unwrap_or(0), 0);
        bytes.read_again_at(at, &mut piece)?;
        let first = *repeated.get_or_insert(piece.first().copied().unwrap_or(0));
        if piece.iter().any(|byte| *byte != first) {
            return Ok(false);
        }
        at = at.saturating_add(length);
    }
    Ok(true)
}

pub fn are_alike(
    one: &dyn ObjectBytes,
    other: &dyn ObjectBytes,
    work: &WorkMeter,
) -> Result<bool, InputError> {
    if one.length() != other.length() {
        return Ok(false);
    }
    let (mut left, mut right) = (Vec::new(), Vec::new());
    let mut at = 0;
    while at < one.length() {
        let length = one.length().saturating_sub(at).min(BYTES_LOOKED_AT_ONCE);
        work.charge_bytes_within_the_budget(ByteWork::Read, length.saturating_mul(2))?;
        let held = usize::try_from(length).unwrap_or(0);
        left.resize(held, 0);
        right.resize(held, 0);
        one.read_at(at, &mut left)?;
        other.read_at(at, &mut right)?;
        if left != right {
            return Ok(false);
        }
        at = at.saturating_add(length);
    }
    Ok(true)
}
