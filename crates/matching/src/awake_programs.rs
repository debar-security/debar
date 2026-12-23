use std::cell::Cell;
use std::collections::BTreeMap;

use debar_image::{AnchorCase, AnchoredProgram, SHORT_ANCHOR_LENGTH, ShortAnchorEntries};

pub(crate) const LEAST_PASSED_OVER_AT_REST: usize = 16;
const MOST_ANCHORED_PROGRAMS_LISTED: usize = 4_096;
const TIMES_AS_MANY_PASSED_OVER_TO_TRY_AGAIN: usize = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum SharedAnchor {
    Long(AnchorCase, u32),
    Short([u8; SHORT_ANCHOR_LENGTH]),
}

#[derive(Default)]
pub(crate) struct AwakePrograms {
    long: BTreeMap<(AnchorCase, u32), Vec<AnchoredProgram>>,
    short: BTreeMap<[u8; SHORT_ANCHOR_LENGTH], ShortAnchorEntries>,
    passed_over_when_refused: BTreeMap<SharedAnchor, usize>,
    room_taken: usize,
}

pub(crate) struct EvictionsLeft(Cell<bool>);

impl EvictionsLeft {
    pub(crate) const fn one() -> Self {
        Self(Cell::new(true))
    }
}

#[inline]
pub(crate) fn worth_listing(visited: u64, at_rest: usize) -> bool {
    at_rest >= LEAST_PASSED_OVER_AT_REST
        && u64::try_from(at_rest).unwrap_or(u64::MAX).saturating_mul(2) >= visited
}

const fn room_for(programs: usize) -> usize {
    programs.saturating_add(1)
}

impl AwakePrograms {
    #[inline]
    pub(crate) fn lists_none(&self) -> bool {
        self.long.is_empty() && self.short.is_empty()
    }

    pub(crate) fn long(&self, case: AnchorCase, anchor: u32) -> Option<&[AnchoredProgram]> {
        self.long.get(&(case, anchor)).map(Vec::as_slice)
    }

    pub(crate) fn short(&self, anchor: [u8; SHORT_ANCHOR_LENGTH]) -> Option<&ShortAnchorEntries> {
        self.short.get(&anchor)
    }

    pub(crate) fn may_list(
        &self,
        anchor: SharedAnchor,
        passed_over: usize,
        evictions: &EvictionsLeft,
    ) -> bool {
        let enough_more_at_rest =
            self.passed_over_when_refused
                .get(&anchor)
                .is_none_or(|when_refused| {
                    passed_over
                        >= when_refused.saturating_mul(TIMES_AS_MANY_PASSED_OVER_TO_TRY_AGAIN)
                });
        enough_more_at_rest
            && (evictions.0.get() || self.room_taken < MOST_ANCHORED_PROGRAMS_LISTED)
    }

    pub(crate) fn list_long(
        &mut self,
        (case, anchor): (AnchorCase, u32),
        awake: Vec<AnchoredProgram>,
        passed_over: usize,
        evictions: &EvictionsLeft,
    ) -> bool {
        let shared = SharedAnchor::Long(case, anchor);
        let listed = self.makes_room(shared, awake.len(), passed_over, evictions);
        if listed {
            self.long.insert((case, anchor), awake);
        }
        listed
    }

    pub(crate) fn list_short(
        &mut self,
        anchor: [u8; SHORT_ANCHOR_LENGTH],
        awake: ShortAnchorEntries,
        passed_over: usize,
        evictions: &EvictionsLeft,
    ) -> bool {
        let shared = SharedAnchor::Short(anchor);
        let listed = self.makes_room(shared, awake.count(), passed_over, evictions);
        if listed {
            self.short.insert(anchor, awake);
        }
        listed
    }

    fn makes_room(
        &mut self,
        anchor: SharedAnchor,
        programs: usize,
        passed_over: usize,
        evictions: &EvictionsLeft,
    ) -> bool {
        self.forget(anchor);
        let wanted = room_for(programs);
        if wanted > MOST_ANCHORED_PROGRAMS_LISTED {
            self.refuse(anchor, passed_over);
            return false;
        }
        if !self.has_room(wanted) {
            if !evictions.0.replace(false) {
                self.refuse(anchor, passed_over);
                return false;
            }
            self.clear();
        }
        self.room_taken = self.room_taken.saturating_add(wanted);
        true
    }

    fn has_room(&self, wanted: usize) -> bool {
        self.room_taken.saturating_add(wanted) <= MOST_ANCHORED_PROGRAMS_LISTED
    }

    fn refuse(&mut self, anchor: SharedAnchor, passed_over: usize) {
        if self.has_room(room_for(0)) {
            self.room_taken = self.room_taken.saturating_add(room_for(0));
            self.passed_over_when_refused.insert(anchor, passed_over);
        }
    }

    fn forget(&mut self, anchor: SharedAnchor) {
        let listed = match anchor {
            SharedAnchor::Long(case, long) => {
                self.long.remove(&(case, long)).map(|awake| awake.len())
            }
            SharedAnchor::Short(short) => self.short.remove(&short).map(|awake| awake.count()),
        };
        let refused = self.passed_over_when_refused.remove(&anchor).map(|_| 0);
        for programs in listed.into_iter().chain(refused) {
            self.room_taken = self.room_taken.saturating_sub(room_for(programs));
        }
    }

    pub(crate) fn clear(&mut self) {
        *self = Self::default();
    }
}

#[cfg(test)]
mod tests {
    use debar_image::{Displacement, ProgramId};

    use super::*;

    const FULL: usize = MOST_ANCHORED_PROGRAMS_LISTED - 1;

    fn programs(count: usize) -> Vec<AnchoredProgram> {
        vec![
            AnchoredProgram {
                program: ProgramId(0),
                displacement: Displacement {
                    nearest: 0,
                    farthest: 0,
                },
            };
            count
        ]
    }

    fn listed(
        awake: &mut AwakePrograms,
        anchor: u32,
        count: usize,
        passed_over: usize,
        evictions: &EvictionsLeft,
    ) -> bool {
        let shared = SharedAnchor::Long(AnchorCase::Exact, anchor);
        awake.may_list(shared, passed_over, evictions)
            && awake.list_long(
                (AnchorCase::Exact, anchor),
                programs(count),
                passed_over,
                evictions,
            )
    }

    #[test]
    fn a_list_too_long_to_keep_is_tried_again_only_when_twice_as_many_are_passed_over() {
        let mut awake = AwakePrograms::default();
        let evictions = EvictionsLeft::one();
        let anchor = SharedAnchor::Long(AnchorCase::Exact, 1);

        assert!(!listed(&mut awake, 1, FULL + 1, 20, &evictions));

        assert!(awake.lists_none());
        assert!(!awake.may_list(anchor, 39, &evictions));
        assert!(awake.may_list(anchor, 40, &evictions));
        assert!(listed(&mut awake, 1, FULL, 40, &evictions));
        assert!(evictions.0.get());
    }

    #[test]
    fn lists_make_way_for_each_other_once_and_the_last_then_waits_for_room() {
        let mut awake = AwakePrograms::default();
        let evictions = EvictionsLeft::one();

        assert!(listed(&mut awake, 1, FULL, 16, &evictions));
        assert!(listed(&mut awake, 2, FULL, 16, &evictions));
        assert!(awake.long(AnchorCase::Exact, 1).is_none());

        let first = SharedAnchor::Long(AnchorCase::Exact, 1);
        assert!(!awake.may_list(first, 1_000, &evictions));
        assert!(awake.may_list(first, 16, &EvictionsLeft::one()));
    }

    #[test]
    fn a_list_made_again_takes_the_room_of_the_one_it_replaces() {
        let mut awake = AwakePrograms::default();
        let evictions = EvictionsLeft::one();

        for count in [FULL, FULL - 16, FULL - 32] {
            assert!(listed(&mut awake, 1, count, 16, &evictions));
        }

        assert!(evictions.0.get());
        assert_eq!(awake.room_taken, room_for(FULL - 32));
    }
}
