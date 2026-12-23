use std::collections::BTreeMap;

use debar_image::{AnchorCase, AnchoredProgram, SHORT_ANCHOR_LENGTH, ShortAnchorEntries};

const LEAST_PASSED_OVER_AT_REST: usize = 16;
const MOST_ANCHORED_PROGRAMS_LISTED: usize = 4_096;

#[derive(Default)]
pub(crate) struct AwakePrograms {
    long: BTreeMap<(AnchorCase, u32), Vec<AnchoredProgram>>,
    short: BTreeMap<[u8; SHORT_ANCHOR_LENGTH], ShortAnchorEntries>,
    listed: usize,
}

#[inline]
pub(crate) fn worth_listing(visited: u64, at_rest: usize) -> bool {
    at_rest >= LEAST_PASSED_OVER_AT_REST
        && u64::try_from(at_rest).unwrap_or(u64::MAX).saturating_mul(2) >= visited
}

impl AwakePrograms {
    #[inline]
    pub(crate) fn lists_none(&self) -> bool {
        self.listed == 0
    }

    pub(crate) fn long(&self, case: AnchorCase, anchor: u32) -> Option<&[AnchoredProgram]> {
        self.long.get(&(case, anchor)).map(Vec::as_slice)
    }

    pub(crate) fn short(&self, anchor: [u8; SHORT_ANCHOR_LENGTH]) -> Option<&ShortAnchorEntries> {
        self.short.get(&anchor)
    }

    pub(crate) fn list_long(&mut self, case: AnchorCase, anchor: u32, awake: Vec<AnchoredProgram>) {
        if self.makes_room_for(awake.len()) {
            self.long.insert((case, anchor), awake);
        }
    }

    pub(crate) fn list_short(
        &mut self,
        anchor: [u8; SHORT_ANCHOR_LENGTH],
        awake: ShortAnchorEntries,
    ) {
        if self.makes_room_for(awake.count()) {
            self.short.insert(anchor, awake);
        }
    }

    fn makes_room_for(&mut self, programs: usize) -> bool {
        let one_list = programs.saturating_add(1);
        if one_list > MOST_ANCHORED_PROGRAMS_LISTED {
            return false;
        }
        if self.listed.saturating_add(one_list) > MOST_ANCHORED_PROGRAMS_LISTED {
            self.clear();
        }
        self.listed = self.listed.saturating_add(one_list);
        true
    }

    pub(crate) fn clear(&mut self) {
        *self = Self::default();
    }
}
