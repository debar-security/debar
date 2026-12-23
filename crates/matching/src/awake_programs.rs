use std::collections::BTreeMap;

use debar_image::{AnchorCase, AnchoredProgram, SHORT_ANCHOR_LENGTH, ShortAnchorEntries};

pub(crate) const LEAST_PASSED_OVER_AT_REST: usize = 16;
pub(crate) const PASSED_OVER_FOR_AN_ENTRY_READ: usize = 4;
const MOST_ANCHORED_PROGRAMS_LISTED: usize = 4_096;
const MOST_ANCHORS_IN_CREDIT: usize = 1_024;
const MOST_DOUBLINGS: u32 = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum SharedAnchor {
    Long(AnchorCase, u32),
    Short([u8; SHORT_ANCHOR_LENGTH]),
}

#[derive(Default)]
pub(crate) struct AwakePrograms(Option<Box<ListsAndCredits>>);

#[derive(Default)]
struct ListsAndCredits {
    long: BTreeMap<(AnchorCase, u32), Vec<AnchoredProgram>>,
    short: BTreeMap<[u8; SHORT_ANCHOR_LENGTH], ShortAnchorEntries>,
    room_taken: usize,
    credits: BTreeMap<SharedAnchor, Credit>,
}

#[derive(Default)]
struct Credit {
    passed_over: usize,
    lists_too_long: u32,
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
        self.0.as_ref().is_none_or(|kept| kept.lists_none())
    }

    pub(crate) fn long(&self, case: AnchorCase, anchor: u32) -> Option<&[AnchoredProgram]> {
        self.0.as_ref()?.long(case, anchor)
    }

    pub(crate) fn short(&self, anchor: [u8; SHORT_ANCHOR_LENGTH]) -> Option<&ShortAnchorEntries> {
        self.0.as_ref()?.short(anchor)
    }

    pub(crate) fn pays_for_reading(
        &mut self,
        entries: usize,
        anchor: SharedAnchor,
        passed_over: usize,
    ) -> bool {
        self.0
            .get_or_insert_default()
            .pays_for_reading(entries, anchor, passed_over)
    }

    pub(crate) fn list_long(&mut self, list: (AnchorCase, u32), awake: Vec<AnchoredProgram>) {
        self.0.get_or_insert_default().list_long(list, awake);
    }

    pub(crate) fn shorten_long(
        &mut self,
        list: (AnchorCase, u32),
        is_awake: impl Fn(&AnchoredProgram) -> bool,
    ) {
        if let Some(kept) = &mut self.0 {
            kept.shorten_long(list, is_awake);
        }
    }

    pub(crate) fn list_short(
        &mut self,
        anchor: [u8; SHORT_ANCHOR_LENGTH],
        awake: ShortAnchorEntries,
    ) {
        self.0.get_or_insert_default().list_short(anchor, awake);
    }

    pub(crate) fn forget(&mut self, anchor: SharedAnchor) {
        if let Some(kept) = &mut self.0 {
            kept.forget(anchor);
        }
    }

    pub(crate) fn clear(&mut self) {
        self.0 = None;
    }
}

impl ListsAndCredits {
    fn lists_none(&self) -> bool {
        self.long.is_empty() && self.short.is_empty()
    }

    fn long(&self, case: AnchorCase, anchor: u32) -> Option<&[AnchoredProgram]> {
        self.long.get(&(case, anchor)).map(Vec::as_slice)
    }

    fn short(&self, anchor: [u8; SHORT_ANCHOR_LENGTH]) -> Option<&ShortAnchorEntries> {
        self.short.get(&anchor)
    }

    fn pays_for_reading(
        &mut self,
        entries: usize,
        anchor: SharedAnchor,
        passed_over: usize,
    ) -> bool {
        if self.credits.len() >= MOST_ANCHORS_IN_CREDIT && !self.credits.contains_key(&anchor) {
            self.credits.clear();
        }
        let credit = self.credits.entry(anchor).or_default();
        credit.passed_over = credit.passed_over.saturating_add(passed_over);
        let doublings = 1usize
            .checked_shl(credit.lists_too_long)
            .unwrap_or(usize::MAX);
        let price = entries
            .max(1)
            .saturating_mul(PASSED_OVER_FOR_AN_ENTRY_READ)
            .saturating_mul(doublings);
        let paid = credit.passed_over >= price;
        if paid {
            credit.passed_over = 0;
        }
        paid
    }

    fn list_long(&mut self, (case, anchor): (AnchorCase, u32), awake: Vec<AnchoredProgram>) {
        if self.makes_room(SharedAnchor::Long(case, anchor), awake.len()) {
            self.long.insert((case, anchor), awake);
        }
    }

    fn shorten_long(
        &mut self,
        list: (AnchorCase, u32),
        is_awake: impl Fn(&AnchoredProgram) -> bool,
    ) {
        if let Some(listed) = self.long.get(&list) {
            let awake = listed.iter().filter(|hit| is_awake(hit)).copied().collect();
            self.list_long(list, awake);
        }
    }

    fn list_short(&mut self, anchor: [u8; SHORT_ANCHOR_LENGTH], awake: ShortAnchorEntries) {
        if self.makes_room(SharedAnchor::Short(anchor), awake.count()) {
            self.short.insert(anchor, awake);
        }
    }

    fn makes_room(&mut self, anchor: SharedAnchor, programs: usize) -> bool {
        self.forget(anchor);
        let wanted = room_for(programs);
        let too_long = wanted > MOST_ANCHORED_PROGRAMS_LISTED;
        if let Some(credit) = self.credits.get_mut(&anchor) {
            credit.lists_too_long = if too_long {
                credit.lists_too_long.saturating_add(1).min(MOST_DOUBLINGS)
            } else {
                0
            };
        }
        if too_long {
            return false;
        }
        if self.room_taken.saturating_add(wanted) > MOST_ANCHORED_PROGRAMS_LISTED {
            self.long.clear();
            self.short.clear();
            self.room_taken = 0;
        }
        self.room_taken = self.room_taken.saturating_add(wanted);
        true
    }

    fn forget(&mut self, anchor: SharedAnchor) {
        let listed = match anchor {
            SharedAnchor::Long(case, long) => {
                self.long.remove(&(case, long)).map(|awake| awake.len())
            }
            SharedAnchor::Short(short) => self.short.remove(&short).map(|awake| awake.count()),
        };
        if let Some(programs) = listed {
            self.room_taken = self.room_taken.saturating_sub(room_for(programs));
        }
    }
}

#[cfg(test)]
mod tests {
    use debar_image::{Displacement, ProgramId};

    use super::*;

    const ROUNDS: u64 = 200;
    const EVENTS: usize = 4_000;

    struct Random(u64);

    impl Random {
        fn below(&mut self, bound: usize) -> usize {
            self.0 = self
                .0
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            usize::try_from(self.0 >> 33)
                .unwrap_or(0)
                .checked_rem(bound)
                .unwrap_or(0)
        }
    }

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

    fn room_of(awake: &ListsAndCredits) -> usize {
        awake
            .long
            .values()
            .map(|listed| room_for(listed.len()))
            .sum()
    }

    #[test]
    fn reading_entries_never_outruns_the_programs_passed_over_whatever_the_order_of_events() {
        for round in 0..ROUNDS {
            let mut random = Random(round);
            let mut awake = ListsAndCredits::default();
            let anchors = [1, 2, 3, 40, 2_000][random.below(5)];
            let sharing: Vec<usize> = (0..anchors)
                .map(|_| [20, 300, 2_047, 2_048, 4_095, 4_096, 9_000][random.below(7)])
                .collect();
            let (mut read, mut passed_over_in_all, mut lists_made) = (0usize, 0usize, 0usize);
            for _ in 0..EVENTS {
                let anchor = random.below(anchors);
                let key = (AnchorCase::Exact, u32::try_from(anchor).unwrap_or(0));
                let shared = SharedAnchor::Long(key.0, key.1);
                match random.below(12) {
                    0 => awake.forget(shared),
                    1 if random.below(100) == 0 => awake = ListsAndCredits::default(),
                    _ => {
                        let entries = awake.long(key.0, key.1).map_or(sharing[anchor], <[_]>::len);
                        let passed_over = random.below(entries.saturating_add(1));
                        passed_over_in_all = passed_over_in_all.saturating_add(passed_over);
                        if awake.pays_for_reading(entries, shared, passed_over) {
                            read = read.saturating_add(entries);
                            lists_made = lists_made.saturating_add(1);
                            awake.list_long(key, programs(entries.saturating_sub(passed_over)));
                        }
                    }
                }
                assert!(
                    read.saturating_mul(PASSED_OVER_FOR_AN_ENTRY_READ) <= passed_over_in_all,
                    "round {round}: {read} entries read for {passed_over_in_all} passed over"
                );
                assert_eq!(awake.room_taken, room_of(&awake), "round {round}");
                assert!(awake.room_taken <= MOST_ANCHORED_PROGRAMS_LISTED);
                assert!(awake.credits.len() <= MOST_ANCHORS_IN_CREDIT);
            }
            assert!(lists_made > 0 || anchors > 40, "round {round}");
        }
    }

    #[test]
    fn a_list_forgotten_is_never_made_again_by_shortening_it() {
        let mut awake = ListsAndCredits::default();
        let list = (AnchorCase::Exact, 7);
        awake.list_long(list, programs(40));
        awake.shorten_long(list, |_| true);
        assert_eq!(awake.long(list.0, list.1).map(<[_]>::len), Some(40));

        awake.forget(SharedAnchor::Long(list.0, list.1));
        awake.shorten_long(list, |_| true);

        assert!(awake.long(list.0, list.1).is_none());
        assert_eq!(awake.room_taken, 0);
    }

    #[test]
    fn a_list_too_long_to_keep_costs_twice_as_much_to_try_again() {
        let mut awake = ListsAndCredits::default();
        let anchor = SharedAnchor::Long(AnchorCase::Exact, 7);
        let entries = MOST_ANCHORED_PROGRAMS_LISTED;
        let price = entries.saturating_mul(PASSED_OVER_FOR_AN_ENTRY_READ);

        assert!(!awake.pays_for_reading(entries, anchor, price - 1));
        assert!(awake.pays_for_reading(entries, anchor, 1));
        awake.list_long((AnchorCase::Exact, 7), programs(entries));

        assert!(awake.lists_none());
        assert!(!awake.pays_for_reading(entries, anchor, price * 2 - 1));
        assert!(awake.pays_for_reading(entries, anchor, 1));
        awake.list_long((AnchorCase::Exact, 7), programs(entries - 1));
        assert!(!awake.lists_none());
        assert!(awake.pays_for_reading(entries, anchor, price));
    }
}
