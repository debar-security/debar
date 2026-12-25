use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};

use debar_image::{
    LogicalSignatureId, MacroGroup, MacroSubsignature, MacroSubsignatures, PatternSignatureId,
    ReportWindows,
};

use crate::report_windows::{next_window_exists, report_window, window_start};

const NOWHERE: u32 = u32::MAX;
const MATCHES_BEFORE_A_MACRO_IS_TESTED: u32 = 1;

type SubsignaturePlace = (LogicalSignatureId, u16);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum MetBy {
    Macros(MacroGroup),
    Subsignature {
        signature: LogicalSignatureId,
        index: u16,
        parts: PartsMatched,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum PartsMatched {
    One,
    Many,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct Meeting {
    pub pattern: PatternSignatureId,
    pub met_by: MetBy,
    pub start: u64,
    pub part_start: u64,
    pub part_end: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Turn {
    window: u64,
    met_at: u64,
    run_length: Reverse<u32>,
    part: u32,
    pattern: u32,
    start: u32,
    met_by: MetBy,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Tally {
    count: u32,
    last_start: u32,
}

impl Default for Tally {
    fn default() -> Self {
        Self {
            count: 0,
            last_start: NOWHERE,
        }
    }
}

pub(crate) struct MacroTurns<'m> {
    macros: MacroSubsignatures<'m>,
    windows: Option<ReportWindows>,
    object_length: u64,
    last_met: BTreeMap<MacroGroup, u32>,
    tallies: BTreeMap<SubsignaturePlace, Tally>,
    waiting: BTreeSet<Turn>,
}

impl<'m> MacroTurns<'m> {
    pub(crate) fn new(
        macros: MacroSubsignatures<'m>,
        windows: Option<ReportWindows>,
        object_length: u64,
    ) -> Self {
        Self {
            macros,
            windows,
            object_length,
            last_met: BTreeMap::new(),
            tallies: BTreeMap::new(),
            waiting: BTreeSet::new(),
        }
    }

    pub(crate) fn state_bytes(&self) -> usize {
        let tally = size_of::<SubsignaturePlace>().saturating_add(size_of::<Tally>());
        self.tallies
            .len()
            .saturating_mul(tally)
            .saturating_add(self.waiting.len().saturating_mul(size_of::<Turn>()))
    }

    fn macro_after(&self, (signature, index): SubsignaturePlace) -> Option<MacroSubsignature> {
        self.macros.macro_at(signature, index.checked_add(1)?)
    }

    pub(crate) fn follow(&self, signature: LogicalSignatureId, index: u16) -> bool {
        self.macro_after((signature, index)).is_some()
    }

    pub(crate) fn count_of(&self, signature: LogicalSignatureId, index: u16) -> Option<u32> {
        let counted_here =
            self.follow(signature, index) || self.macros.macro_at(signature, index).is_some();
        counted_here.then(|| {
            self.tallies
                .get(&(signature, index))
                .map_or(0, |tally| tally.count)
        })
    }

    pub(crate) fn meet(&mut self, meeting: &Meeting) -> usize {
        let Some(run) = self.macros.meeting_run_of(meeting.pattern) else {
            return 0;
        };
        let met_at = meeting
            .part_start
            .saturating_add(u64::from(run.offset))
            .saturating_add(u64::from(run.length));
        let mut turn = Turn {
            window: report_window(self.windows, meeting.part_end),
            met_at,
            run_length: Reverse(run.length),
            part: run.part,
            pattern: meeting.pattern.0,
            start: position_kept(meeting.start),
            met_by: meeting.met_by,
        };
        let mut turns: usize = 0;
        loop {
            self.waiting.insert(turn);
            turns = turns.saturating_add(1);
            let next = turn.window.saturating_add(1);
            let seen_again = next_window_exists(self.windows, turn.window, self.object_length)
                && window_start(self.windows, next) <= meeting.part_start;
            if !seen_again {
                break;
            }
            turn.window = next;
        }
        while as_u64(self.waiting.len()) > self.macros.matches_held_at_most() {
            self.take_the_first_turn();
        }
        turns
    }

    pub(crate) fn take_turns_before(&mut self, anchor: u64) {
        let reached = anchor.saturating_sub(u64::from(self.macros.longest_part()));
        let window = report_window(self.windows, reached);
        while self
            .waiting
            .first()
            .is_some_and(|turn| (turn.window, turn.met_at) < (window, reached))
        {
            self.take_the_first_turn();
        }
    }

    pub(crate) fn take_every_turn(&mut self) {
        while !self.waiting.is_empty() {
            self.take_the_first_turn();
        }
    }

    fn take_the_first_turn(&mut self) {
        let Some(turn) = self.waiting.pop_first() else {
            return;
        };
        match turn.met_by {
            MetBy::Macros(group) => {
                self.last_met.insert(group, turn.start);
            }
            MetBy::Subsignature {
                signature,
                index,
                parts,
            } => self.matched((signature, index), turn.start, parts),
        }
    }

    pub(crate) fn matched_after_the_walk(
        &mut self,
        signature: LogicalSignatureId,
        index: u16,
        start: u64,
    ) {
        if self.follow(signature, index) {
            self.matched((signature, index), position_kept(start), PartsMatched::One);
        }
    }

    pub(crate) fn counted_without_a_place(&mut self, signature: LogicalSignatureId, index: u16) {
        if self.follow(signature, index) {
            let tally = self.tallies.entry((signature, index)).or_default();
            tally.count = tally.count.saturating_add(1);
        }
    }

    fn matched(&mut self, place: SubsignaturePlace, start: u32, parts: PartsMatched) {
        let tally = self.tallies.entry(place).or_default();
        let already_passed = tally.last_start != NOWHERE
            && match parts {
                PartsMatched::One => start <= tally.last_start,
                PartsMatched::Many => start < tally.last_start,
            };
        if already_passed {
            return;
        }
        tally.count = tally.count.saturating_add(1);
        if tally.count <= MATCHES_BEFORE_A_MACRO_IS_TESTED {
            tally.last_start = start;
        }
        self.test_the_macro_after(place, start);
    }

    fn test_the_macro_after(&mut self, place: SubsignaturePlace, start: u32) {
        let Some(tested) = self.macro_after(place) else {
            return;
        };
        let (signature, index) = place;
        let Some(tally) = self
            .tallies
            .get_mut(&place)
            .filter(|tally| tally.count > MATCHES_BEFORE_A_MACRO_IS_TESTED)
        else {
            return;
        };
        let met = self.last_met.get(&tested.group).copied().unwrap_or(NOWHERE);
        let holds = met != NOWHERE
            && tally.last_start.wrapping_add(u32::from(tested.minimum)) <= met
            && tally.last_start.wrapping_add(u32::from(tested.maximum)) >= met;
        if holds {
            let of_the_macro = self
                .tallies
                .entry((signature, index.saturating_add(1)))
                .or_default();
            of_the_macro.count = of_the_macro.count.saturating_add(1);
            of_the_macro.last_start = met;
        } else {
            tally.count = tally.count.saturating_sub(1);
            tally.last_start = start;
        }
    }

    pub(crate) fn test_every_macro_once_more(&mut self) {
        let counted: Vec<SubsignaturePlace> = self.tallies.keys().copied().collect();
        for place in counted {
            self.test_the_macro_after(place, NOWHERE);
        }
    }
}

fn position_kept(position: u64) -> u32 {
    u32::try_from(position).unwrap_or(NOWHERE)
}

fn as_u64(count: usize) -> u64 {
    u64::try_from(count).unwrap_or(u64::MAX)
}
