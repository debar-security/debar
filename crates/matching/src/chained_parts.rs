use std::collections::BTreeMap;

use debar_image::{HeldStarts, PartMemory, ProgramHeader};

use crate::ends_in_reach::{EndsAdded, EndsInReach, PartGap};
use crate::first_part_starts::FirstPartStarts;
use crate::part_ends::{PartEnds, RememberedEnds};
use crate::verification::PositionSet;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct PartOfSignature {
    signature: u32,
    segment: u32,
}

impl PartOfSignature {
    fn of(part: &ProgramHeader) -> Self {
        Self {
            signature: part.signature.get(),
            segment: part.segment.get(),
        }
    }
}

#[derive(Default)]
pub struct ChainedParts {
    ends: BTreeMap<PartOfSignature, PartEnds>,
    ends_held_in_reach: u64,
    first_part_starts: BTreeMap<u32, FirstPartStarts>,
    first_part_ends_a_program_is_given: BTreeMap<u32, RememberedEnds>,
}

#[derive(Debug, Clone, Copy)]
pub struct BeforeASuccessor {
    pub gap: PartGap,
    pub no_successor_starts_before: u64,
}

impl ChainedParts {
    pub fn forget(&mut self, signature: u32) {
        let mut part = PartOfSignature {
            signature,
            segment: 0,
        };
        while let Some(ends) = self.ends.remove(&part) {
            self.ends_held_in_reach = self.ends_held_in_reach.saturating_sub(ends.held_in_reach());
            part.segment = part.segment.saturating_add(1);
        }
        self.first_part_starts.remove(&signature);
        self.first_part_ends_a_program_is_given.remove(&signature);
    }

    pub fn ends_of_part(&self, signature: u32, segment: u32) -> Option<&PartEnds> {
        self.ends.get(&PartOfSignature { signature, segment })
    }

    pub const fn ends_held_in_reach(&self) -> u64 {
        self.ends_held_in_reach
    }

    pub fn remember_ends(
        &mut self,
        part: &ProgramHeader,
        ends: &PositionSet,
        before: BeforeASuccessor,
    ) -> EndsAdded {
        let held = self
            .ends
            .entry(PartOfSignature::of(part))
            .or_insert_with(|| {
                if before.gap.most.is_some() {
                    PartEnds::InReach(EndsInReach::default())
                } else {
                    PartEnds::Earliest(u64::MAX)
                }
            });
        match held {
            PartEnds::InReach(held) => {
                let held_before = held.held();
                held.forget_what_a_later_end_replaces(
                    before.gap,
                    before.no_successor_starts_before,
                );
                let added = held.add(ends);
                let held_after = held.held();
                self.ends_held_in_reach = self
                    .ends_held_in_reach
                    .saturating_sub(held_before)
                    .saturating_add(held_after);
                added
            }
            PartEnds::Earliest(earliest) => {
                let mut new = PositionSet::default();
                if let Some(end) = ends.first()
                    && end < *earliest
                {
                    *earliest = end;
                    new = PositionSet::holding(end);
                }
                EndsAdded {
                    new,
                    places_moved: 0,
                }
            }
            PartEnds::FirstAndLatest(_) => EndsAdded::default(),
        }
    }

    pub fn remember_first_and_latest_ends(
        &mut self,
        part: &ProgramHeader,
        memory: PartMemory,
        end: u64,
    ) -> Option<usize> {
        match self
            .ends
            .entry(PartOfSignature::of(part))
            .or_insert_with(|| PartEnds::FirstAndLatest(RememberedEnds::new(memory)))
        {
            PartEnds::FirstAndLatest(held) => held.remember(end),
            PartEnds::Earliest(_) | PartEnds::InReach(_) => None,
        }
    }

    pub fn note_first_part_start(&mut self, signature: u32, slot: usize, start: u64) {
        self.first_part_starts
            .entry(signature)
            .or_default()
            .record(slot, start);
    }

    pub fn note_first_part_a_program_is_given(
        &mut self,
        signature: u32,
        memory: PartMemory,
        end: u64,
        start: u64,
    ) {
        let slot = self
            .first_part_ends_a_program_is_given
            .entry(signature)
            .or_insert_with(|| RememberedEnds::new(memory))
            .remember(end);
        if let Some(slot) = slot {
            self.note_first_part_start(signature, slot, start);
        }
    }

    pub fn complete_with_a_first_part_held(
        &mut self,
        signature: u32,
        held_starts: HeldStarts,
        gap: PartGap,
        second_part_start: u64,
    ) -> bool {
        let chained_through = self.ends.get_mut(&PartOfSignature {
            signature,
            segment: 0,
        });
        let ends = match chained_through {
            Some(PartEnds::FirstAndLatest(ends)) => Some(ends),
            Some(PartEnds::Earliest(_) | PartEnds::InReach(_)) | None => {
                self.first_part_ends_a_program_is_given.get_mut(&signature)
            }
        };
        let Some((ends, slot)) = ends.and_then(|ends| {
            let slot = ends
                .iter()
                .position(|end| gap.admits(end, second_part_start))?;
            Some((ends, slot))
        }) else {
            return false;
        };
        ends.put_first(slot);
        if let Some(starts) = self.first_part_starts.get_mut(&signature) {
            starts.completes_with(None);
            if held_starts == HeldStarts::CompletingStartFirst {
                starts.put_first(slot);
            }
        }
        true
    }

    pub fn complete_with(&mut self, signature: u32, start: Option<u64>) {
        if let Some(starts) = self.first_part_starts.get_mut(&signature) {
            starts.completes_with(start);
        }
    }

    pub fn first_part_start(&self, signature: u32) -> Option<u64> {
        self.first_part_starts.get(&signature)?.first()
    }

    pub fn first_part_starts(&self, signature: u32) -> Option<Vec<u64>> {
        self.first_part_starts
            .get(&signature)
            .map(FirstPartStarts::held)
    }
}
