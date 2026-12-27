use std::collections::BTreeMap;
use std::collections::btree_map::Entry;
use std::ops::Range;

use debar_image::{
    Category, ConditionsRecord, IconGroupNames, Image, ImageError, Indicator, KindCondition,
    LogicalGroup, LogicalGroupMalformed, LogicalOutcome, LogicalSignatureId,
    LogicalSignatureRecord, MacroBodyId, MacrosMalformed, MatchingPass, NameId, ObjectKind,
    SignatureGroup, UnwantedCategory,
};

use crate::executable_layout::LayoutState;
use crate::macro_turns::{MacroTurns, PartsMatched, TurnsSeen, TurnsTaken};
use crate::pattern_scan::{PatternDetection, PatternScanError, PatternSettings};
use crate::work_meter::{CandidateWork, WorkMeter};

const BITS_PER_WORD: u32 = u64::BITS;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ObjectContext<'r> {
    pub ancestors: &'r [ObjectKind],
    pub depth: u32,
    pub retyped: bool,
}

impl ObjectContext<'static> {
    pub const TOP_LEVEL: Self = Self {
        ancestors: &[],
        depth: 0,
        retyped: false,
    };
}

impl ObjectContext<'_> {
    fn lies_within(&self, intermediates: &[KindCondition]) -> bool {
        let deep_enough =
            u32::try_from(intermediates.len()).is_ok_and(|levels| levels <= self.depth);
        let mut from_the_parent_up = self.ancestors.iter();
        deep_enough
            && intermediates
                .iter()
                .rev()
                .all(|intermediate| match intermediate {
                    KindCondition::AnyKind => true,
                    KindCondition::Kind(wanted) => from_the_parent_up.next() == Some(wanted),
                })
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum UnwantedCategories<'s> {
    #[default]
    Every,
    Containing(&'s str),
    NotContaining(&'s str),
}

impl UnwantedCategories<'_> {
    pub(crate) fn admit(self, image: &Image<'_>, name: NameId) -> Result<bool, ImageError> {
        if self == Self::Every {
            return Ok(true);
        }
        let Some(UnwantedCategory::Named(category)) = image.unwanted_category(name)? else {
            return Ok(false);
        };
        Ok(match self {
            Self::Every => true,
            Self::Containing(text) => category.contains(text),
            Self::NotContaining(text) => !category.contains(text),
        })
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SubsignatureFacts {
    pub count: u32,
    pub first_start: Option<u64>,
}

impl SubsignatureFacts {
    fn with_the_count_of(self, macros: Option<u32>) -> Self {
        Self {
            count: macros.unwrap_or(self.count),
            ..self
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProgramTrigger {
    pub outcome: LogicalOutcome,
    pub subsignatures: Vec<SubsignatureFacts>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LogicalEvent {
    Detection(PatternDetection),
    Rescan(ObjectKind),
    ProgramTrigger(ProgramTrigger),
    IfIconsMatch {
        icon_groups: IconGroupNames<Vec<u8>>,
        then: SignatureOutcome,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignatureOutcome {
    Detection(PatternDetection),
    ProgramTrigger(ProgramTrigger),
}

impl SignatureOutcome {
    fn is_strong_detection(&self) -> bool {
        match self {
            Self::Detection(detection) => detection.indicator == Indicator::Strong,
            Self::ProgramTrigger(_) => false,
        }
    }

    #[must_use]
    pub fn into_event(self) -> LogicalEvent {
        match self {
            Self::Detection(detection) => LogicalEvent::Detection(detection),
            Self::ProgramTrigger(trigger) => LogicalEvent::ProgramTrigger(trigger),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LogicalFindings {
    pub events: Vec<LogicalEvent>,
    pub do_not_cache: bool,
}

impl LogicalFindings {
    pub fn detections(&self) -> impl Iterator<Item = &PatternDetection> {
        self.events.iter().filter_map(|event| match event {
            LogicalEvent::Detection(detection) => Some(detection),
            LogicalEvent::Rescan(_)
            | LogicalEvent::ProgramTrigger(_)
            | LogicalEvent::IfIconsMatch { .. } => None,
        })
    }

    pub fn rescans(&self) -> impl Iterator<Item = ObjectKind> {
        self.events.iter().filter_map(|event| match event {
            LogicalEvent::Rescan(kind) => Some(*kind),
            LogicalEvent::Detection(_)
            | LogicalEvent::ProgramTrigger(_)
            | LogicalEvent::IfIconsMatch { .. } => None,
        })
    }

    pub fn program_triggers(&self) -> impl Iterator<Item = &ProgramTrigger> {
        self.events.iter().filter_map(|event| match event {
            LogicalEvent::ProgramTrigger(trigger) => Some(trigger),
            LogicalEvent::Detection(_)
            | LogicalEvent::Rescan(_)
            | LogicalEvent::IfIconsMatch { .. } => None,
        })
    }

    pub(crate) fn ends_the_scan(&self, every_match: bool) -> bool {
        !every_match
            && self
                .detections()
                .any(|detection| detection.indicator == Indicator::Strong)
    }
}

pub(crate) struct StartsLeftToCount<'s> {
    pub(crate) left: usize,
    recorded: &'s [u64],
    completed_at: &'s [u64],
}

impl StartsLeftToCount<'_> {
    pub(crate) fn already_recorded(&self, start: u64) -> bool {
        self.recorded.binary_search(&start).is_ok()
    }

    pub(crate) fn already_completed_at(&self, place: u64) -> bool {
        self.completed_at.binary_search(&place).is_ok()
    }
}

pub(crate) enum CountedMatches {
    Once,
    EachStart(Vec<u64>),
    Completion {
        first_part_start: Option<u64>,
    },
    CompletionsAt {
        places: Vec<u64>,
        first_part_start: Option<u64>,
    },
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct SubsignatureCount {
    completions: u32,
    completed_at: Vec<u64>,
    starts: Vec<u64>,
}

impl SubsignatureCount {
    fn matches(&self) -> u32 {
        self.completions
            .saturating_add(u32::try_from(self.starts.len()).unwrap_or(u32::MAX))
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct ProgramCount {
    counted: u32,
    last_counted: Option<u64>,
    last_completed_at: Option<u64>,
    first_start: Option<u64>,
}

impl ProgramCount {
    fn add(&mut self, matches: &CountedMatches) {
        match matches {
            CountedMatches::Once
            | CountedMatches::Completion {
                first_part_start: None,
            } => self.counted = self.counted.saturating_add(1),
            CountedMatches::EachStart(starts) => {
                for start in starts.iter().copied() {
                    self.add_start(start, self.last_counted.is_none_or(|last| start > last));
                }
            }
            CountedMatches::Completion {
                first_part_start: Some(start),
            } => self.add_completion(*start),
            CountedMatches::CompletionsAt {
                places,
                first_part_start,
            } => {
                for place in places.iter().copied() {
                    if self.last_completed_at.is_some_and(|last| place <= last) {
                        continue;
                    }
                    self.last_completed_at = Some(place);
                    match first_part_start {
                        Some(start) => self.add_completion(*start),
                        None => self.counted = self.counted.saturating_add(1),
                    }
                }
            }
        }
    }

    fn add_completion(&mut self, first_part_start: u64) {
        let counted = self
            .last_counted
            .is_none_or(|last| first_part_start >= last);
        self.add_start(first_part_start, counted);
    }

    fn add_start(&mut self, start: u64, counted: bool) {
        self.first_start.get_or_insert(start);
        if counted {
            self.counted = self.counted.saturating_add(1);
            self.last_counted = Some(start);
        }
    }

    const fn facts(&self) -> SubsignatureFacts {
        SubsignatureFacts {
            count: self.counted,
            first_start: self.first_start,
        }
    }
}

fn runs_a_program(record: &LogicalSignatureRecord<'_>) -> bool {
    match record.outcome {
        LogicalOutcome::RunProgram(_) => true,
        LogicalOutcome::Detection | LogicalOutcome::HookTriggered(_) => false,
    }
}

pub(crate) struct Counted {
    pub saturated: bool,
}

pub(crate) struct LogicalState<'m> {
    view: LogicalGroup<'m>,
    macros: Option<Box<MacroTurns<'m>>>,
    group: SignatureGroup,
    matched: Vec<u64>,
    counts: BTreeMap<u32, SubsignatureCount>,
    program_counts: BTreeMap<u32, ProgramCount>,
    armed: Vec<u64>,
    armed_in_order: Vec<u32>,
    left_incomplete: Box<[u64]>,
    counted_starts_held: u32,
    second_pass_wanted: bool,
}

fn bit_is_set(bits: &[u64], index: u32) -> bool {
    usize::try_from(index / BITS_PER_WORD)
        .ok()
        .and_then(|word| bits.get(word))
        .is_some_and(|word| word & (1u64 << (index % BITS_PER_WORD)) != 0)
}

fn set_bit(bits: &mut Vec<u64>, index: u32, size: usize) -> bool {
    if bits.is_empty() {
        bits.resize(size.div_ceil(64), 0);
    }
    set_bit_in(bits, index)
}

fn set_bit_in(bits: &mut [u64], index: u32) -> bool {
    let Some(word) = usize::try_from(index / BITS_PER_WORD)
        .ok()
        .and_then(|word| bits.get_mut(word))
    else {
        return false;
    };
    let mask = 1u64 << (index % BITS_PER_WORD);
    let was_set = *word & mask != 0;
    *word |= mask;
    !was_set
}

impl<'m> LogicalState<'m> {
    pub(crate) fn new(
        view: LogicalGroup<'m>,
        macros: Option<MacroTurns<'m>>,
        group: SignatureGroup,
    ) -> Self {
        Self {
            view,
            macros: macros.map(Box::new),
            group,
            matched: Vec::new(),
            counts: BTreeMap::new(),
            program_counts: BTreeMap::new(),
            armed: Vec::new(),
            armed_in_order: Vec::new(),
            left_incomplete: Box::default(),
            counted_starts_held: 0,
            second_pass_wanted: false,
        }
    }

    fn malformed(&self, reason: LogicalGroupMalformed) -> PatternScanError {
        PatternScanError::Image(ImageError::LogicalGroupMalformed {
            group: self.group,
            reason,
        })
    }

    pub(crate) fn leave_incomplete(&mut self, id: LogicalSignatureId) {
        if self.left_incomplete.is_empty() {
            self.left_incomplete =
                vec![0; self.view.signature_count().div_ceil(64)].into_boxed_slice();
        }
        set_bit_in(&mut self.left_incomplete, id.0);
    }

    fn macros_malformed(&self, reason: MacrosMalformed) -> PatternScanError {
        PatternScanError::Image(ImageError::MacrosMalformed {
            group: self.group,
            reason,
        })
    }

    pub(crate) fn macros(&mut self) -> Option<&mut MacroTurns<'m>> {
        self.macros.as_deref_mut()
    }

    pub(crate) fn macros_see_parts_beside(&self) -> bool {
        self.macros
            .as_ref()
            .is_some_and(|macros| macros.see_parts_beside())
    }

    pub(crate) fn leave_incomplete_without(
        &mut self,
        body: MacroBodyId,
    ) -> Result<(), PatternScanError> {
        let waiting = self
            .macros
            .as_ref()
            .map(|macros| macros.signatures_waiting_for(body))
            .transpose()
            .map_err(|reason| self.macros_malformed(reason))?;
        for signature in waiting.into_iter().flatten() {
            self.leave_incomplete(signature);
        }
        Ok(())
    }

    pub(crate) fn meet_for_macros(
        &mut self,
        anchor: u64,
        body: MacroBodyId,
        matches: &[Range<u64>],
        work: &WorkMeter,
    ) -> Result<TurnsSeen, PatternScanError> {
        let mut seen =
            self.take_turns_of_macros(|macros| macros.take_turns_before(anchor), work)?;
        for matched in matches {
            seen = seen.and(self.take_turns_of_macros(|macros| macros.meet(body, matched), work)?);
        }
        Ok(seen)
    }

    pub(crate) fn end_the_walk_of_macros(
        &mut self,
        work: &WorkMeter,
    ) -> Result<TurnsSeen, PatternScanError> {
        self.take_turns_of_macros(MacroTurns::take_every_turn, work)
    }

    fn take_turns_of_macros(
        &mut self,
        take: impl FnOnce(&mut MacroTurns<'m>) -> Result<TurnsTaken, MacrosMalformed>,
        work: &WorkMeter,
    ) -> Result<TurnsSeen, PatternScanError> {
        let Some(macros) = self.macros.as_deref_mut() else {
            return Ok(TurnsSeen::default());
        };
        let taken = take(macros).map_err(|reason| self.macros_malformed(reason))?;
        for body in taken.completed {
            let matches = match body.parts {
                PartsMatched::One => CountedMatches::EachStart(vec![body.start]),
                PartsMatched::Many => CountedMatches::Completion {
                    first_part_start: Some(body.start),
                },
            };
            self.count(
                body.signature,
                body.index,
                &matches,
                MatchingPass::Main,
                work,
            )?;
        }
        Ok(taken.seen)
    }

    pub(crate) fn a_macro_follows(&self, id: LogicalSignatureId, index: u16) -> bool {
        self.macros
            .as_ref()
            .is_some_and(|macros| macros.follow(id, index))
    }

    pub(crate) fn runs_a_program(&self, id: LogicalSignatureId) -> Result<bool, PatternScanError> {
        let record = self
            .view
            .signature(id)
            .map_err(|reason| self.malformed(reason))?;
        Ok(runs_a_program(&record))
    }

    pub(crate) fn is_armed(&self, id: LogicalSignatureId) -> bool {
        bit_is_set(&self.armed, id.0)
    }

    pub(crate) fn view(&self) -> &LogicalGroup<'m> {
        &self.view
    }

    pub(crate) fn armed_signatures(&self) -> &[u32] {
        &self.armed_in_order
    }

    pub(crate) fn needs_second_pass(&self) -> bool {
        self.second_pass_wanted
    }

    pub(crate) fn state_bytes(&self) -> usize {
        let words = self
            .matched
            .capacity()
            .saturating_add(self.armed.capacity());
        words
            .saturating_mul(std::mem::size_of::<u64>())
            .saturating_add(
                self.armed_in_order
                    .capacity()
                    .saturating_mul(std::mem::size_of::<u32>()),
            )
            .saturating_add(self.counts.values().fold(0usize, |bytes, count| {
                bytes
                    .saturating_add(std::mem::size_of::<u32>())
                    .saturating_add(std::mem::size_of::<SubsignatureCount>())
                    .saturating_add(
                        count
                            .starts
                            .capacity()
                            .saturating_add(count.completed_at.capacity())
                            .saturating_mul(std::mem::size_of::<u64>()),
                    )
            }))
            .saturating_add(self.program_counts.len().saturating_mul(
                std::mem::size_of::<u32>().saturating_add(std::mem::size_of::<ProgramCount>()),
            ))
            .saturating_add(
                self.macros
                    .as_ref()
                    .map_or(0, |macros| macros.state_bytes()),
            )
    }

    pub(crate) fn starts_left_to_count(
        &self,
        id: LogicalSignatureId,
        index: u16,
    ) -> Result<Option<StartsLeftToCount<'_>>, PatternScanError> {
        let record = self
            .view
            .signature(id)
            .map_err(|reason| self.malformed(reason))?;
        let subsignature = self
            .view
            .subsignature(&record, index)
            .map_err(|reason| self.malformed(reason))?;
        if runs_a_program(&record) {
            return Ok(Some(StartsLeftToCount {
                left: usize::MAX,
                recorded: &[],
                completed_at: &[],
            }));
        }
        if subsignature.ceiling <= 1 {
            return Ok(None);
        }
        let global = record
            .first_subsignature
            .checked_add(u32::from(index))
            .ok_or_else(|| self.malformed(LogicalGroupMalformed::Layout))?;
        let count = self.counts.get(&global);
        let matches = count.map_or(0, SubsignatureCount::matches);
        Ok(Some(StartsLeftToCount {
            left: usize::try_from(subsignature.ceiling.saturating_sub(matches))
                .unwrap_or(usize::MAX),
            recorded: count.map_or(&[][..], |count| count.starts.as_slice()),
            completed_at: count.map_or(&[][..], |count| count.completed_at.as_slice()),
        }))
    }

    pub(crate) fn count_after_the_walk(
        &mut self,
        id: LogicalSignatureId,
        index: u16,
        matches: &CountedMatches,
        work: &WorkMeter,
    ) -> Result<Counted, PatternScanError> {
        if let Some(macros) = self.macros() {
            match matches {
                CountedMatches::Once
                | CountedMatches::Completion { .. }
                | CountedMatches::CompletionsAt { .. } => {
                    macros.counted_without_a_place(id, index);
                }
                CountedMatches::EachStart(starts) => {
                    for start in starts {
                        macros.matched_after_the_walk(id, index, *start);
                    }
                }
            }
        }
        self.count(id, index, matches, MatchingPass::Main, work)
    }

    pub(crate) fn count(
        &mut self,
        id: LogicalSignatureId,
        index: u16,
        matches: &CountedMatches,
        pass: MatchingPass,
        work: &WorkMeter,
    ) -> Result<Counted, PatternScanError> {
        work.charge_candidates_within_the_budget(CandidateWork::Counted)
            .map_err(PatternScanError::Input)?;
        let record = self
            .view
            .signature(id)
            .map_err(|reason| self.malformed(reason))?;
        let subsignature = self
            .view
            .subsignature(&record, index)
            .map_err(|reason| self.malformed(reason))?;
        let global = record
            .first_subsignature
            .checked_add(u32::from(index))
            .ok_or_else(|| self.malformed(LogicalGroupMalformed::Layout))?;
        set_bit(&mut self.matched, global, self.view.subsignature_count());
        let reaches_a_program = runs_a_program(&record);
        if reaches_a_program {
            self.count_for_its_program(global, matches)
                .map_err(|reason| self.malformed(reason))?;
        }
        let reached_the_ceiling = self
            .count_up_to_the_ceiling(global, subsignature.ceiling, matches)
            .map_err(|reason| self.malformed(reason))?;
        let saturated =
            reached_the_ceiling && !reaches_a_program && !self.a_macro_follows(id, index);
        let newly_armed = pass == MatchingPass::Main
            && set_bit(&mut self.armed, id.0, self.view.signature_count());
        if newly_armed {
            self.armed_in_order.push(id.0);
            work.charge_candidates_within_the_budget(CandidateWork::Armed {
                subsignatures: record.subsignature_count,
                steps: LogicalGroup::expression_steps(&record),
            })
            .map_err(PatternScanError::Input)?;
            if !self.second_pass_wanted {
                for other in 0..record.subsignature_count {
                    let other = u16::try_from(other).unwrap_or(u16::MAX);
                    let other = self
                        .view
                        .subsignature(&record, other)
                        .map_err(|reason| self.malformed(reason))?;
                    if other.pass == MatchingPass::Second {
                        self.second_pass_wanted = true;
                        break;
                    }
                }
            }
        }
        Ok(Counted { saturated })
    }

    fn count_up_to_the_ceiling(
        &mut self,
        global: u32,
        ceiling: u32,
        matches: &CountedMatches,
    ) -> Result<bool, LogicalGroupMalformed> {
        if ceiling <= 1 {
            return Ok(true);
        }
        let past_the_header = LogicalGroupMalformed::StatePastItsHeader;
        let most_held = self.view.counted_matches_at_most();
        let one_more = |held: u32| {
            held.checked_add(1)
                .filter(|held| u64::from(*held) <= most_held)
                .ok_or(past_the_header)
        };
        let held = u64::try_from(self.counts.len()).unwrap_or(u64::MAX);
        let count = match self.counts.entry(global) {
            Entry::Occupied(count) => count.into_mut(),
            Entry::Vacant(_) if held >= u64::from(self.view.counted_subsignature_count()) => {
                return Err(past_the_header);
            }
            Entry::Vacant(count) => count.insert(SubsignatureCount::default()),
        };
        match matches {
            CountedMatches::Once | CountedMatches::Completion { .. } => {
                count.completions = count.completions.saturating_add(1);
            }
            CountedMatches::EachStart(starts) => {
                for start in starts {
                    if count.matches() >= ceiling {
                        break;
                    }
                    if let Err(at) = count.starts.binary_search(start) {
                        self.counted_starts_held = one_more(self.counted_starts_held)?;
                        count.starts.insert(at, *start);
                    }
                }
            }
            CountedMatches::CompletionsAt { places, .. } => {
                for place in places {
                    if count.matches() >= ceiling {
                        break;
                    }
                    if let Err(at) = count.completed_at.binary_search(place) {
                        self.counted_starts_held = one_more(self.counted_starts_held)?;
                        count.completed_at.insert(at, *place);
                        count.completions = count.completions.saturating_add(1);
                    }
                }
            }
        }
        Ok(count.matches() >= ceiling)
    }

    fn count_for_its_program(
        &mut self,
        global: u32,
        matches: &CountedMatches,
    ) -> Result<(), LogicalGroupMalformed> {
        let held = u64::try_from(self.program_counts.len()).unwrap_or(u64::MAX);
        match self.program_counts.entry(global) {
            Entry::Occupied(count) => count.into_mut().add(matches),
            Entry::Vacant(_) if held >= self.view.program_trigger_subsignature_count() => {
                return Err(LogicalGroupMalformed::StatePastItsHeader);
            }
            Entry::Vacant(count) => count.insert(ProgramCount::default()).add(matches),
        }
        Ok(())
    }

    pub(crate) fn current_matches(
        &self,
        id: LogicalSignatureId,
        index: u16,
    ) -> Result<u64, PatternScanError> {
        let record = self
            .view
            .signature(id)
            .map_err(|reason| self.malformed(reason))?;
        Ok(self.matches_of(id, &record, index))
    }

    pub(crate) fn recorded_starts(
        &self,
        id: LogicalSignatureId,
        index: u16,
    ) -> Result<&[u64], PatternScanError> {
        let record = self
            .view
            .signature(id)
            .map_err(|reason| self.malformed(reason))?;
        if u32::from(index) >= record.subsignature_count {
            return Ok(&[]);
        }
        let Some(global) = record.first_subsignature.checked_add(u32::from(index)) else {
            return Ok(&[]);
        };
        Ok(self
            .counts
            .get(&global)
            .map_or(&[][..], |count| count.starts.as_slice()))
    }

    pub(crate) fn has_pattern(
        &self,
        id: LogicalSignatureId,
        index: u16,
    ) -> Result<bool, PatternScanError> {
        let record = self
            .view
            .signature(id)
            .map_err(|reason| self.malformed(reason))?;
        if u32::from(index) >= record.subsignature_count {
            return Ok(false);
        }
        let found_by_its_own_pattern = self
            .view
            .subsignature(&record, index)
            .map_err(|reason| self.malformed(reason))?
            .pattern
            .is_some();
        let found_for_a_macro = self
            .macros
            .as_ref()
            .is_some_and(|macros| macros.follow_a_body(id, index));
        Ok(found_by_its_own_pattern || found_for_a_macro)
    }

    fn matches_of(
        &self,
        id: LogicalSignatureId,
        record: &LogicalSignatureRecord<'_>,
        index: u16,
    ) -> u64 {
        if let Some(count) = self
            .macros
            .as_ref()
            .and_then(|macros| macros.count_of(id, index))
        {
            return u64::from(count);
        }
        let Some(global) = record.first_subsignature.checked_add(u32::from(index)) else {
            return 0;
        };
        if !bit_is_set(&self.matched, global) {
            return 0;
        }
        if runs_a_program(record) {
            return self
                .program_counts
                .get(&global)
                .map_or(0, |count| u64::from(count.counted));
        }
        self.counts
            .get(&global)
            .map_or(1, |count| u64::from(count.matches()))
    }

    pub(crate) fn may_report_here(
        &self,
        id: LogicalSignatureId,
        image: &Image<'_>,
        settings: &PatternSettings<'_>,
        context: &ObjectContext<'_>,
        object_length: u64,
        layout: LayoutState<'_>,
    ) -> Result<bool, PatternScanError> {
        let record = self
            .view
            .signature(id)
            .map_err(|reason| self.malformed(reason))?;
        if !reported_under_the_settings(image, settings, &record)? {
            return Ok(false);
        }
        let conditions = self
            .view
            .conditions(&record)
            .map_err(|reason| self.malformed(reason))?;
        let Some(conditions) = &conditions else {
            return Ok(true);
        };
        Ok(
            match conditions_before_the_outcome(conditions, context, object_length, layout) {
                ConditionsOutcome::Hold => true,
                ConditionsOutcome::FailOnAncestors | ConditionsOutcome::Fail => false,
            },
        )
    }

    pub(crate) fn evaluate(
        &self,
        image: &Image<'_>,
        settings: &PatternSettings<'_>,
        context: &ObjectContext<'_>,
        object_length: u64,
        layout: LayoutState<'_>,
        work: &WorkMeter,
    ) -> Result<LogicalFindings, PatternScanError> {
        let mut findings = LogicalFindings::default();
        let mut candidates: Vec<u32> = self.armed_in_order.clone();
        candidates.extend(self.view.holding_with_no_matches().map(|id| id.0));
        candidates.sort_unstable();
        candidates.dedup();
        for id in candidates
            .into_iter()
            .filter(|id| !bit_is_set(&self.left_incomplete, *id))
            .map(LogicalSignatureId)
        {
            let record = self
                .view
                .signature(id)
                .map_err(|reason| self.malformed(reason))?;
            if !self.is_armed(id) {
                work.charge_candidates(CandidateWork::JudgedUnmatched {
                    steps: LogicalGroup::expression_steps(&record),
                });
            }
            if !reported_under_the_settings(image, settings, &record)? {
                continue;
            }
            let holds = self
                .view
                .expression_holds(id, &record, |index| self.matches_of(id, &record, index))
                .map_err(|reason| self.malformed(reason))?;
            if !holds {
                continue;
            }
            let conditions = self
                .view
                .conditions(&record)
                .map_err(|reason| self.malformed(reason))?;
            if let Some(conditions) = &conditions {
                match conditions_before_the_outcome(conditions, context, object_length, layout) {
                    ConditionsOutcome::Hold => {}
                    ConditionsOutcome::FailOnAncestors => {
                        findings.do_not_cache = true;
                        continue;
                    }
                    ConditionsOutcome::Fail => continue,
                }
            }
            if let Some(kind) = conditions
                .as_ref()
                .and_then(|conditions| conditions.handler_type)
                && !context.retyped
            {
                findings.events.push(LogicalEvent::Rescan(kind));
                continue;
            }
            let outcome = if record.outcome == LogicalOutcome::Detection {
                let name = image.signature_name(record.name)?;
                SignatureOutcome::Detection(PatternDetection {
                    name: name.text,
                    indicator: name.indicator,
                })
            } else {
                SignatureOutcome::ProgramTrigger(ProgramTrigger {
                    outcome: record.outcome,
                    subsignatures: self.facts_of(id, &record),
                })
            };
            if let Some(icon_groups) = conditions
                .as_ref()
                .map(|conditions| conditions.icon_groups)
                .filter(IconGroupNames::names_any)
            {
                if let LayoutState::Known(_) = layout {
                    findings.events.push(LogicalEvent::IfIconsMatch {
                        icon_groups: icon_groups.map(<[u8]>::to_vec),
                        then: outcome,
                    });
                }
                continue;
            }
            let strong = outcome.is_strong_detection();
            findings.events.push(outcome.into_event());
            if strong && !settings.every_match {
                return Ok(findings);
            }
        }
        Ok(findings)
    }

    fn facts_of(
        &self,
        id: LogicalSignatureId,
        record: &LogicalSignatureRecord<'_>,
    ) -> Vec<SubsignatureFacts> {
        if !runs_a_program(record) {
            return Vec::new();
        }
        (0..record.subsignature_count)
            .map(|index| {
                record
                    .first_subsignature
                    .checked_add(index)
                    .and_then(|global| self.program_counts.get(&global))
                    .map_or_else(SubsignatureFacts::default, ProgramCount::facts)
                    .with_the_count_of(self.macros.as_ref().and_then(|macros| {
                        macros.count_of(id, u16::try_from(index).unwrap_or(u16::MAX))
                    }))
            })
            .collect()
    }
}

fn reported_under_the_settings(
    image: &Image<'_>,
    settings: &PatternSettings<'_>,
    record: &LogicalSignatureRecord<'_>,
) -> Result<bool, PatternScanError> {
    Ok(match record.category {
        Category::PotentiallyUnwanted => {
            settings.potentially_unwanted
                && settings.unwanted_categories.admit(image, record.name)?
        }
        Category::Malware => true,
    })
}

enum ConditionsOutcome {
    Hold,
    FailOnAncestors,
    Fail,
}

fn conditions_before_the_outcome(
    conditions: &ConditionsRecord<'_>,
    context: &ObjectContext<'_>,
    object_length: u64,
    layout: LayoutState<'_>,
) -> ConditionsOutcome {
    let parent = context
        .ancestors
        .first()
        .copied()
        .unwrap_or(ObjectKind::Untyped);
    if let Some(container) = conditions.container {
        let holds = match container {
            KindCondition::AnyKind => parent == ObjectKind::Untyped,
            KindCondition::Kind(kind) => kind == parent,
        };
        if !holds {
            return ConditionsOutcome::FailOnAncestors;
        }
    }
    if !context.lies_within(&conditions.intermediates) {
        return ConditionsOutcome::FailOnAncestors;
    }
    if conditions
        .file_size
        .is_some_and(|range| !range.holds(object_length))
    {
        return ConditionsOutcome::Fail;
    }
    let executable = match layout {
        LayoutState::Known(layout) => Some(layout),
        LayoutState::Missing | LayoutState::NotExecutable => None,
    };
    if let Some(range) = conditions.entry_point
        && !executable.is_some_and(|layout| range.holds(u64::from(layout.entry_point)))
    {
        return ConditionsOutcome::Fail;
    }
    if let Some(range) = conditions.number_of_sections
        && !executable.is_some_and(|layout| {
            range.holds(u64::try_from(layout.sections.len()).unwrap_or(u64::MAX))
        })
    {
        return ConditionsOutcome::Fail;
    }
    ConditionsOutcome::Hold
}
