use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;

use debar_image::{
    ChainId, LogicalSignatureId, MacroBodyId, MacroGroup, MacroSubsignature, MacroSubsignatures,
    MacrosMalformed, MeetingRun, PartMemory, PatternSignatureId, ReportWindows, RunEnd, SeenFor,
    SignatureGroup,
};

use crate::ends_in_reach::PartGap;
use crate::first_part_starts::FirstPartStarts;
use crate::part_ends::RememberedEnds;
use crate::pattern_scan::STARTS_SEEN_BY_MACROS_PER_BLOCK;
use crate::report_windows::{next_window_exists, report_window, window_start};

const NOWHERE: u32 = u32::MAX;
const MATCHES_BEFORE_A_MACRO_IS_TESTED: u32 = 1;
const THE_ONLY_PART: u32 = 0;
const FIRST_OF_SEVERAL_PARTS: u32 = 1;
const REACHES_BEHIND_AND_AHEAD: u64 = 2;

type SubsignaturePlace = (LogicalSignatureId, u16);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PartsMatched {
    One,
    Many,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct CompletedBody {
    pub signature: LogicalSignatureId,
    pub index: u16,
    pub start: u64,
    pub parts: PartsMatched,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct TurnsSeen {
    pub turns: u64,
    pub by_groups: u64,
    pub by_chains: u64,
    pub completing_a_body: u64,
}

impl TurnsSeen {
    pub(crate) const fn and(self, other: Self) -> Self {
        Self {
            turns: self.turns.saturating_add(other.turns),
            by_groups: self.by_groups.saturating_add(other.by_groups),
            by_chains: self.by_chains.saturating_add(other.by_chains),
            completing_a_body: self
                .completing_a_body
                .saturating_add(other.completing_a_body),
        }
    }
}

#[derive(Debug, Default)]
pub(crate) struct TurnsTaken {
    pub completed: Vec<CompletedBody>,
    pub seen: TurnsSeen,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TurnsToTake {
    PastTheMostWaiting,
    Before(u64),
    Every,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Turn {
    window: u64,
    met_at: u64,
    body: MacroBodyId,
    start: u64,
    end: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct PartMet {
    window: u64,
    met_at: u64,
    run_length: Reverse<u32>,
    part: u32,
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

#[derive(Default)]
struct ChainMemory {
    ends_of_parts: Vec<RememberedEnds>,
    first_part_starts: FirstPartStarts,
}

pub(crate) struct MacroTurns<'m> {
    macros: MacroSubsignatures<'m>,
    part_memory: PartMemory,
    windows: Option<ReportWindows>,
    object_length: u64,
    last_met: BTreeMap<MacroGroup, u32>,
    first_met_before_part: BTreeMap<u32, PartMet>,
    chains: BTreeMap<ChainId, ChainMemory>,
    tallies: BTreeMap<SubsignaturePlace, Tally>,
    waiting: BTreeSet<Turn>,
}

const fn latest_verified_after(match_reach: u64) -> u64 {
    match_reach.saturating_add(STARTS_SEEN_BY_MACROS_PER_BLOCK)
}

pub(crate) fn matches_waiting_at_most(
    matches_at_one_start: u64,
    match_reach: u64,
    window_overlap: u64,
) -> u64 {
    latest_verified_after(match_reach)
        .saturating_mul(REACHES_BEHIND_AND_AHEAD)
        .saturating_add(window_overlap)
        .saturating_mul(matches_at_one_start)
}

impl<'m> MacroTurns<'m> {
    pub(crate) fn new(
        macros: MacroSubsignatures<'m>,
        part_memory: PartMemory,
        windows: Option<ReportWindows>,
        object_length: u64,
    ) -> Self {
        Self {
            macros,
            part_memory,
            windows,
            object_length,
            last_met: BTreeMap::new(),
            first_met_before_part: BTreeMap::new(),
            chains: BTreeMap::new(),
            tallies: BTreeMap::new(),
            waiting: BTreeSet::new(),
        }
    }

    pub(crate) fn state_bytes(&self) -> usize {
        let tally = size_of::<SubsignaturePlace>().saturating_add(size_of::<Tally>());
        let ends = self.chains.values().fold(0usize, |held, chain| {
            held.saturating_add(
                chain
                    .ends_of_parts
                    .iter()
                    .map(RememberedEnds::count)
                    .fold(0, usize::saturating_add),
            )
        });
        self.tallies
            .len()
            .saturating_mul(tally)
            .saturating_add(self.waiting.len().saturating_mul(size_of::<Turn>()))
            .saturating_add(ends.saturating_mul(size_of::<u64>()))
    }

    fn macro_after(&self, (signature, index): SubsignaturePlace) -> Option<MacroSubsignature> {
        self.macros.macro_at(signature, index.checked_add(1)?)
    }

    pub(crate) fn follow(&self, signature: LogicalSignatureId, index: u16) -> bool {
        self.macro_after((signature, index)).is_some()
    }

    #[cold]
    pub(crate) fn count_of(&self, signature: LogicalSignatureId, index: u16) -> Option<u32> {
        let counted_here =
            self.follow(signature, index) || self.macros.macro_at(signature, index).is_some();
        counted_here.then(|| {
            self.tallies
                .get(&(signature, index))
                .map_or(0, |tally| tally.count)
        })
    }

    pub(crate) fn follow_a_body(&self, signature: LogicalSignatureId, index: u16) -> bool {
        self.macros.holds_a_body_before(signature, index)
    }

    pub(crate) fn signatures_waiting_for(
        &self,
        body: MacroBodyId,
    ) -> Result<BTreeSet<LogicalSignatureId>, MacrosMalformed> {
        let mut signatures = BTreeSet::new();
        for observer in self.macros.observers_of(body)? {
            match observer?.seen_for {
                SeenFor::Group(group) => {
                    signatures.extend(self.macros.signatures_with_a_macro_of(group));
                }
                SeenFor::Chain(chain) => {
                    signatures.insert(self.macros.chain(chain)?.signature);
                }
            }
        }
        Ok(signatures)
    }

    pub(crate) fn meet(
        &mut self,
        body: MacroBodyId,
        matched: &Range<u64>,
    ) -> Result<(), MacrosMalformed> {
        self.waiting.insert(Turn {
            window: report_window(self.windows, matched.end),
            met_at: place_met(self.macros.run_of(body)?, matched),
            body,
            start: matched.start,
            end: matched.end,
        });
        Ok(())
    }

    fn waiting_at_most(&self) -> u64 {
        matches_waiting_at_most(
            u64::from(self.macros.matches_at_one_start()),
            u64::from(self.macros.match_reach()),
            self.windows.map_or(0, |windows| u64::from(windows.overlap)),
        )
    }

    pub(crate) const fn see_parts_beside(&self) -> bool {
        self.macros.sees_parts_beside()
    }

    pub(crate) fn wait_for_the_part_after(
        &self,
        (group, pattern, segment): (SignatureGroup, PatternSignatureId, u32),
        matched_from: u64,
    ) -> Result<Option<MeetingRun>, MacrosMalformed> {
        let met_before = self
            .first_met_before_part
            .get(&part_of_several(segment).saturating_add(1))
            .is_some_and(|met| {
                (met.window, met.met_at) < (report_window(self.windows, matched_from), matched_from)
            });
        if met_before {
            return Ok(None);
        }
        self.macros.part_beside(group, pattern, segment)
    }

    pub(crate) fn meet_a_part_beside(
        &mut self,
        run: MeetingRun,
        segment: u32,
        matched: &Range<u64>,
    ) {
        self.part_met(PartMet {
            window: report_window(self.windows, matched.end),
            met_at: place_met(run, matched),
            run_length: Reverse(run.length),
            part: part_of_several(segment),
        });
    }

    fn part_met(&mut self, met: PartMet) {
        self.first_met_before_part
            .entry(met.part.saturating_add(1))
            .and_modify(|first| *first = met.min(*first))
            .or_insert(met);
    }

    pub(crate) fn take_one_of(
        &mut self,
        turns: TurnsToTake,
    ) -> Result<Option<TurnsTaken>, MacrosMalformed> {
        let Some(first) = self.waiting.first() else {
            return Ok(None);
        };
        let is_to_be_taken = match turns {
            TurnsToTake::PastTheMostWaiting => as_u64(self.waiting.len()) > self.waiting_at_most(),
            TurnsToTake::Before(anchor) => {
                let reach = latest_verified_after(u64::from(self.macros.match_reach()));
                let reached = anchor.saturating_sub(reach);
                (first.window, first.met_at) < (report_window(self.windows, reached), reached)
            }
            TurnsToTake::Every => true,
        };
        if !is_to_be_taken {
            return Ok(None);
        }
        let mut taken = TurnsTaken::default();
        self.take_the_first_turn(&mut taken)?;
        Ok(Some(taken))
    }

    fn take_the_first_turn(&mut self, taken: &mut TurnsTaken) -> Result<(), MacrosMalformed> {
        let Some(turn) = self.waiting.pop_first() else {
            return Ok(());
        };
        taken.seen.turns = taken.seen.turns.saturating_add(1);
        let next = turn.window.saturating_add(1);
        if next_window_exists(self.windows, turn.window, self.object_length)
            && window_start(self.windows, next) <= turn.start
        {
            self.waiting.insert(Turn {
                window: next,
                ..turn
            });
        }
        let run_length = Reverse(self.macros.run_of(turn.body)?.length);
        for observer in self.macros.observers_of(turn.body)? {
            let observer = observer?;
            let met = PartMet {
                window: turn.window,
                met_at: turn.met_at,
                run_length,
                part: observer.part,
            };
            match observer.seen_for {
                SeenFor::Group(group) => {
                    taken.seen.by_groups = taken.seen.by_groups.saturating_add(1);
                    if self.part_is_reached(&met) {
                        self.last_met.insert(group, position_kept(turn.start));
                    }
                }
                SeenFor::Chain(chain) => {
                    taken.seen.by_chains = taken.seen.by_chains.saturating_add(1);
                    if let Some(completed) = self.part_of_a_chain(chain, met, &turn)? {
                        self.matched(
                            (completed.signature, completed.index),
                            position_kept(completed.start),
                            completed.parts,
                        );
                        taken.seen.completing_a_body =
                            taken.seen.completing_a_body.saturating_add(1);
                        taken.completed.push(completed);
                    }
                }
            }
        }
        Ok(())
    }

    fn part_is_reached(&self, met: &PartMet) -> bool {
        met.part <= FIRST_OF_SEVERAL_PARTS
            || self
                .first_met_before_part
                .range(met.part..)
                .any(|(_, before)| before < met)
    }

    fn part_of_a_chain(
        &mut self,
        id: ChainId,
        met: PartMet,
        turn: &Turn,
    ) -> Result<Option<CompletedBody>, MacrosMalformed> {
        let chain = self.macros.chain(id)?;
        let completed = |start, parts| CompletedBody {
            signature: chain.signature,
            index: chain.index,
            start,
            parts,
        };
        if met.part == THE_ONLY_PART {
            return Ok(Some(completed(turn.start, PartsMatched::One)));
        }
        let segment = usize::try_from(met.part.saturating_sub(FIRST_OF_SEVERAL_PARTS))
            .map_err(|_| MacrosMalformed::Layout)?;
        let distance = chain
            .distance_before(segment)
            .ok_or(MacrosMalformed::Layout)?;
        let part_memory = self.part_memory;
        let memory = self.chains.entry(id).or_insert_with(|| ChainMemory {
            ends_of_parts: (1..chain.parts())
                .map(|_| RememberedEnds::new(part_memory))
                .collect(),
            first_part_starts: FirstPartStarts::default(),
        });
        let Some(before) = segment.checked_sub(1) else {
            if let Some(slot) = memory
                .ends_of_parts
                .first_mut()
                .and_then(|ends| ends.remember(turn.end))
            {
                memory.first_part_starts.record(slot, turn.start);
            }
            self.part_met(met);
            return Ok(None);
        };
        let ends_before = memory
            .ends_of_parts
            .get_mut(before)
            .ok_or(MacrosMalformed::Layout)?;
        if ends_before.count() == 0 {
            return Ok(None);
        }
        let gap = PartGap {
            least: u64::from(distance.least),
            most: distance.most.map(u64::from),
        };
        let within_reach = ends_before
            .iter()
            .position(|end| gap.admits(end, turn.start));
        let mut completed_from = None;
        if let Some(slot) = within_reach {
            if before == 0 {
                ends_before.put_first(slot);
                memory.first_part_starts.put_first(slot);
            }
            match memory.ends_of_parts.get_mut(segment) {
                Some(ends) => {
                    ends.remember(turn.end);
                }
                None => completed_from = memory.first_part_starts.first(),
            }
        }
        self.part_met(met);
        Ok(completed_from.map(|start| completed(start, PartsMatched::Many)))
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

fn place_met(run: MeetingRun, matched: &Range<u64>) -> u64 {
    match run.end {
        RunEnd::AfterTheStart(distance) => matched.start.saturating_add(u64::from(distance)),
        RunEnd::BeforeTheEnd(distance) => matched.end.saturating_sub(u64::from(distance)),
    }
}

const fn part_of_several(segment: u32) -> u32 {
    segment.saturating_add(FIRST_OF_SEVERAL_PARTS)
}

fn position_kept(position: u64) -> u32 {
    u32::try_from(position).unwrap_or(NOWHERE)
}

fn as_u64(count: usize) -> u64 {
    u64::try_from(count).unwrap_or(u64::MAX)
}
