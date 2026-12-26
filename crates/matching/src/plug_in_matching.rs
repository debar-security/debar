use std::cell::OnceCell;

use debar_image::{
    AutomatonMalformed, BacktrackingProgram, ComparisonRecord, ExecutableAnchor,
    ExpressionAnchoring, ExpressionMatches, ExpressionRecord, ExpressionTrigger, Image, ImageError,
    InPlaceAutomaton, MatchingPass, Placement, PlugInSubsignatures, PlugInsMalformed, RecordedForm,
    ReportWindows, SignatureGroup, automaton_in_place, compile_text_lazily, texts_of,
};
use debar_platform::input::InputError;
use regex_automata::Anchored;

use crate::backtracking_search::{BacktrackingBound, BacktrackingSearch, Machine, SubjectBytes};
use zerocopy::IntoBytes;

use crate::byte_values::comparisons_hold;
use crate::compiled_text_search::CompiledTextSearch;
use crate::executable_layout::{LayoutState, placed_starts};
use crate::expression_search::{
    ExpressionSearchFailure, FirstMatchEnd, HeldSubject, SearchedBytes, SharedSearch,
    first_end_in_place, first_match_ends_sharing_one_read, matches_in_place,
    start_of_the_match_ending_at, starts_where_it_is_searched_from,
};
use crate::logical_state::ObjectContext;
use crate::logical_state::{CountedMatches, LogicalState};
use crate::pattern_scan::{PatternScanError, PatternSettings};
use crate::searched_work::{SearchedWork, units_searching};
use crate::text_present::{TextPresent, first_piece_of_one_of};
use crate::whole_object::{ObjectPages, PagedSubject, WholeObject};
use crate::work_meter::{CandidateWork, ExpressionWork, WorkMeter};

const START_WRAPPED_TO_ANYWHERE: u32 = u32::MAX;
const START_WRAPPED_TO_NOWHERE: u32 = u32::MAX - 1;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct RegularExpressions {
    pub skipped_for_size: bool,
    pub bounds_reached: Vec<BacktrackingBound>,
}

impl RegularExpressions {
    fn skipped_for_size() -> Self {
        Self {
            skipped_for_size: true,
            bounds_reached: Vec::new(),
        }
    }

    fn bound_reached(&mut self, bound: BacktrackingBound) {
        if !self.bounds_reached.contains(&bound) {
            self.bounds_reached.push(bound);
            self.bounds_reached.sort_unstable();
        }
    }

    pub(crate) fn join(&mut self, other: Self) {
        self.skipped_for_size |= other.skipped_for_size;
        for bound in other.bounds_reached {
            self.bound_reached(bound);
        }
    }
}

pub(crate) struct PlugInRequest<'l, 'm> {
    pub image: &'l Image<'m>,
    pub windows: Option<ReportWindows>,
    pub image_fuzzy_hash: Option<u64>,
    pub settings: PatternSettings<'l>,
    pub context: ObjectContext<'l>,
    pub layout: LayoutState<'l>,
}

fn malformed(group: SignatureGroup, reason: PlugInsMalformed) -> PatternScanError {
    PatternScanError::Image(ImageError::PlugInsMalformed { group, reason })
}

#[inline(never)]
pub(crate) fn match_plug_ins<'m>(
    group: SignatureGroup,
    plug_ins: &PlugInSubsignatures<'m>,
    state: &mut LogicalState<'_>,
    request: &PlugInRequest<'_, 'm>,
    object: &mut WholeObject<'_>,
    work: &mut WorkMeter,
) -> Result<RegularExpressions, PatternScanError> {
    let mut searched = RegularExpressions::default();
    match match_each_plug_in(group, plug_ins, state, request, object, work, &mut searched) {
        Ok(()) | Err(PatternScanError::Input(InputError::WorkSpent)) => Ok(searched),
        Err(error) => Err(error),
    }
}

fn match_each_plug_in<'m>(
    group: SignatureGroup,
    plug_ins: &PlugInSubsignatures<'m>,
    state: &mut LogicalState<'_>,
    request: &PlugInRequest<'_, 'm>,
    object: &mut WholeObject<'_>,
    work: &mut WorkMeter,
    searched: &mut RegularExpressions,
) -> Result<(), PatternScanError> {
    let object_length = object.length();
    let windows = Windows::of(
        request.windows,
        usize::try_from(object_length).unwrap_or(usize::MAX),
    );
    for record in plug_ins.comparisons() {
        let record = record.map_err(|reason| malformed(group, reason))?;
        compare_bytes(&record, state, object, &windows, work)?;
    }
    if let Some(hash) = request.image_fuzzy_hash {
        for (signature, subsignature) in plug_ins.image_hash_subsignatures(hash) {
            for _ in 0..windows.count() {
                let counted = state.count(
                    signature,
                    subsignature,
                    &CountedMatches::Once,
                    MatchingPass::Main,
                    work,
                )?;
                if counted.saturated {
                    break;
                }
            }
        }
    }
    if request
        .settings
        .largest_object_for_regular_expressions
        .is_some_and(|largest| object_length > largest)
    {
        *searched = any_would_be_searched(group, plug_ins, state, request, object_length, work)?;
        return Ok(());
    }
    search_expressions(group, plug_ins, state, request, object, work, searched)
}

fn search_expressions<'m>(
    group: SignatureGroup,
    plug_ins: &PlugInSubsignatures<'m>,
    state: &mut LogicalState<'_>,
    request: &PlugInRequest<'_, 'm>,
    object: &mut WholeObject<'_>,
    work: &mut WorkMeter,
    searched: &mut RegularExpressions,
) -> Result<(), PatternScanError> {
    let object_length = object.length();
    let known_first_ends = match object {
        WholeObject::Paged(pages) => {
            first_ends_read_once(group, plug_ins, state, request, pages, work)?
        }
        WholeObject::Held(_) => Vec::new(),
    };
    let mut ruling_out = RulingOut::default();
    let mut next_index = 0;
    while let Some((index, trigger)) = next_armed_trigger(plug_ins, state, next_index) {
        next_index = index.saturating_add(1);
        if work.ran_out() {
            return Ok(());
        }
        let Some(record) = expression_to_search(
            group,
            plug_ins,
            (index, trigger),
            state,
            request,
            object_length,
            work,
        )?
        else {
            continue;
        };
        work.charge_expression_within_the_budget(ExpressionWork::Considered {
            alternatives: record.required_text.len(),
        })
        .map_err(PatternScanError::Input)?;
        let MayMatch::From(first_start) = ruling_out.where_it_may_match(&record, object, work)?
        else {
            continue;
        };
        let spent_before = work.spent();
        let known_first_end = known_first_ends
            .get(index)
            .copied()
            .unwrap_or(FirstMatchEnd::Unknown);
        let (starts, gave_up) = expression_starts(
            (&record, first_start),
            request,
            object,
            known_first_end,
            work,
        )
        .map_err(|failure| match failure {
            ExpressionFailure::Malformed => malformed(group, PlugInsMalformed::Expression),
            ExpressionFailure::Input(error) => PatternScanError::Input(error),
        })?;
        ruling_out.searched_alone(&record, work.spent().saturating_sub(spent_before));
        if let Some(bound) = gave_up {
            searched.bound_reached(bound);
        }
        if !starts.is_empty() && !work.ran_out() {
            state.count(
                record.signature,
                record.subsignature,
                &CountedMatches::EachStart(starts),
                MatchingPass::Main,
                work,
            )?;
        }
    }
    Ok(())
}

enum MayMatch {
    Nowhere,
    From(usize),
}

#[derive(Default)]
struct RulingOut {
    units_searching_alone: u64,
    present: Option<TextPresent>,
}

impl RulingOut {
    fn searched_alone(&mut self, record: &ExpressionRecord<'_>, units: u64) {
        if !record.required_text.is_empty() {
            self.units_searching_alone = self.units_searching_alone.saturating_add(units);
        }
    }

    fn where_it_may_match(
        &mut self,
        record: &ExpressionRecord<'_>,
        object: &WholeObject<'_>,
        work: &WorkMeter,
    ) -> Result<MayMatch, PatternScanError> {
        if object.length() < u64::from(record.shortest_match) {
            return Ok(MayMatch::Nowhere);
        }
        let WholeObject::Held(held) = object else {
            return Ok(MayMatch::From(0));
        };
        let longest_match = usize::try_from(record.longest_match).unwrap_or(usize::MAX);
        let mut first_start = 0;
        if record.required_run.is_required() {
            let looked_for = record.required_run.looked_for_in(held);
            work.charge_expression_within_the_budget(ExpressionWork::RunLookedFor {
                examined: looked_for.examined,
                places_tried: looked_for.places_tried,
            })
            .map_err(PatternScanError::Input)?;
            let Some(ends_at) = looked_for.first_ends_at else {
                return Ok(MayMatch::Nowhere);
            };
            first_start = ends_at.saturating_sub(longest_match);
        }
        if record.required_text.is_empty() {
            return Ok(MayMatch::From(first_start));
        }
        if self.is_worth_noting_what(held) {
            let present = match &self.present {
                Some(present) => present,
                None => self
                    .present
                    .insert(TextPresent::in_object(held, work).map_err(PatternScanError::Input)?),
            };
            if !present.may_hold_one_of(record.required_text) {
                return Ok(MayMatch::Nowhere);
            }
        }
        if !matches!(record.form, RecordedForm::Text { .. }) || longest_match >= held.len() {
            return Ok(MayMatch::From(first_start));
        }
        let looked_for = first_piece_of_one_of(record.required_text, held);
        work.charge_expression_within_the_budget(ExpressionWork::PieceLookedFor {
            bytes: looked_for.bytes,
            alternatives: record.required_text.len(),
        })
        .map_err(PatternScanError::Input)?;
        Ok(looked_for
            .first_ends_at
            .map_or(MayMatch::Nowhere, |ends_at| {
                MayMatch::From(first_start.max(ends_at.saturating_sub(longest_match)))
            }))
    }

    fn is_worth_noting_what(&self, held: &[u8]) -> bool {
        self.present.is_some()
            || self.units_searching_alone >= TextPresent::units_to_note(held.len())
    }
}

fn any_would_be_searched<'m>(
    group: SignatureGroup,
    plug_ins: &PlugInSubsignatures<'m>,
    state: &LogicalState<'_>,
    request: &PlugInRequest<'_, 'm>,
    object_length: u64,
    work: &WorkMeter,
) -> Result<RegularExpressions, PatternScanError> {
    for (index, trigger) in plug_ins.expression_triggers().enumerate() {
        if armed_to_run(trigger, state)
            && expression_to_search(
                group,
                plug_ins,
                (index, trigger),
                state,
                request,
                object_length,
                work,
            )?
            .is_some_and(|record| {
                subject_of(
                    &record,
                    request,
                    usize::try_from(object_length).unwrap_or(usize::MAX),
                )
                .is_some()
            })
        {
            return Ok(RegularExpressions::skipped_for_size());
        }
    }
    Ok(RegularExpressions::default())
}

#[inline(never)]
fn next_armed_trigger(
    plug_ins: &PlugInSubsignatures<'_>,
    state: &LogicalState<'_>,
    first_index: usize,
) -> Option<(usize, ExpressionTrigger)> {
    plug_ins
        .expression_triggers_from(first_index)
        .zip(first_index..)
        .find(|&(trigger, _)| armed_to_run(trigger, state))
        .map(|(trigger, index)| (index, trigger))
}

fn armed_to_run(trigger: ExpressionTrigger, state: &LogicalState<'_>) -> bool {
    trigger.runs_unarmed || state.is_armed(trigger.signature)
}

fn expression_to_search<'m>(
    group: SignatureGroup,
    plug_ins: &PlugInSubsignatures<'m>,
    (index, trigger): (usize, ExpressionTrigger),
    state: &LogicalState<'_>,
    request: &PlugInRequest<'_, 'm>,
    object_length: u64,
    work: &WorkMeter,
) -> Result<Option<ExpressionRecord<'m>>, PatternScanError> {
    work.charge_expression_within_the_budget(ExpressionWork::TriggerWeighed)
        .map_err(PatternScanError::Input)?;
    if !state.may_report_here(
        trigger.signature,
        request.image,
        &request.settings,
        &request.context,
        object_length,
        request.layout,
    )? {
        return Ok(None);
    }
    let record = plug_ins
        .expression(index)
        .map_err(|reason| malformed(group, reason))?;
    work.charge_expression_within_the_budget(ExpressionWork::TriggerSteps {
        steps: PlugInSubsignatures::trigger_steps(&record),
    })
    .map_err(PatternScanError::Input)?;
    let holds = plug_ins
        .trigger_holds(&record, |index| {
            state.current_matches(record.signature, index).unwrap_or(0)
        })
        .map_err(|reason| malformed(group, reason))?;
    Ok(holds.then_some(record))
}

fn first_ends_read_once<'m>(
    group: SignatureGroup,
    plug_ins: &PlugInSubsignatures<'m>,
    state: &LogicalState<'_>,
    request: &PlugInRequest<'_, 'm>,
    pages: &mut ObjectPages<'_>,
    work: &WorkMeter,
) -> Result<Vec<FirstMatchEnd>, PatternScanError> {
    let object_length = pages.length();
    let haystack_length = usize::try_from(object_length).unwrap_or(usize::MAX);
    let mut work_left = work.left();
    let mut planned = Vec::new();
    for (index, trigger) in plug_ins.expression_triggers().enumerate() {
        if !armed_to_run(trigger, state) {
            continue;
        }
        let Some(record) = work.uncharged_while(|| {
            expression_to_search(
                group,
                plug_ins,
                (index, trigger),
                state,
                request,
                object_length,
                work,
            )
        })?
        else {
            continue;
        };
        let RecordedForm::Automata { forward, .. } = record.form else {
            continue;
        };
        let (Some(subject), Ok(forward)) = (
            subject_of(&record, request, haystack_length),
            request.image.validated_automaton(forward),
        ) else {
            continue;
        };
        if let Some(left) = work_left.as_mut() {
            let units = units_searching(subject.start, subject.end);
            let Some(remaining) = left.checked_sub(units) else {
                break;
            };
            *left = remaining;
        }
        planned.push((index, forward, subject));
    }
    let mut known = vec![FirstMatchEnd::Unknown; plug_ins.expression_triggers().count()];
    if planned.len() < 2 {
        return Ok(known);
    }
    let searches: Vec<SharedSearch<'_, '_>> = planned
        .iter()
        .map(|(_, forward, subject)| SharedSearch {
            forward,
            subject_start: subject.start,
            subject_end: subject.end,
            anchored: if subject.anchored {
                Anchored::Yes
            } else {
                Anchored::No
            },
        })
        .collect();
    let ends = first_match_ends_sharing_one_read(pages, &searches, work)
        .map_err(PatternScanError::Input)?;
    for ((index, _, _), end) in planned.iter().zip(ends) {
        if let Some(slot) = known.get_mut(*index) {
            *slot = end;
        }
    }
    Ok(known)
}

struct Windows {
    length: usize,
    step: usize,
    object_length: usize,
}

impl Windows {
    fn of(windows: Option<ReportWindows>, object_length: usize) -> Self {
        let (length, overlap) = windows.map_or((object_length.max(1), 0), |windows| {
            (
                usize::try_from(windows.length).unwrap_or(usize::MAX).max(1),
                usize::try_from(windows.overlap).unwrap_or(0),
            )
        });
        Self {
            length,
            step: length.saturating_sub(overlap).max(1),
            object_length,
        }
    }

    fn count(&self) -> usize {
        if self.object_length <= self.length {
            return 1;
        }
        self.object_length
            .saturating_sub(self.length)
            .div_ceil(self.step)
            .saturating_add(1)
    }

    fn span(&self, window: usize) -> (usize, usize) {
        let start = window.saturating_mul(self.step);
        let end = start.saturating_add(self.length).min(self.object_length);
        (start, end)
    }
}

fn compare_bytes(
    record: &ComparisonRecord,
    state: &mut LogicalState<'_>,
    object: &mut WholeObject<'_>,
    windows: &Windows,
    work: &WorkMeter,
) -> Result<(), PatternScanError> {
    work.charge_candidates_within_the_budget(CandidateWork::BytesCompared)
        .map_err(PatternScanError::Input)?;
    let comparison = &record.comparison;
    if !state.has_pattern(record.signature, comparison.subsignature)? {
        return Ok(());
    }
    let length = usize::try_from(comparison.length).unwrap_or(usize::MAX);
    object.start_a_pass();
    for window in 0..windows.count() {
        let (start, end) = windows.span(window);
        let starts = state.recorded_starts(record.signature, comparison.subsignature)?;
        let end_position = u64::try_from(end).unwrap_or(u64::MAX);
        let before_the_end = starts.partition_point(|found| *found < end_position);
        let Some(last) = before_the_end.checked_sub(1).and_then(|at| starts.get(at)) else {
            continue;
        };
        work.charge_candidates_within_the_budget(CandidateWork::BytesCompared)
            .map_err(PatternScanError::Input)?;
        let Some(position) = i64::try_from(*last)
            .ok()
            .and_then(|last| last.checked_add(comparison.displacement))
            .filter(|position| *position > 0)
            .and_then(|position| usize::try_from(position).ok())
        else {
            continue;
        };
        let window_length = end.saturating_sub(start);
        if position.saturating_add(length) > window_length {
            continue;
        }
        let read_from = start.saturating_add(position);
        let Some(bytes) = object.bytes_at(read_from, length)? else {
            continue;
        };
        if comparisons_hold(
            &bytes,
            comparison.encoding,
            comparison.exact,
            &comparison.comparisons,
        ) {
            let counted = state.count(
                record.signature,
                record.subsignature,
                &CountedMatches::Once,
                MatchingPass::Main,
                work,
            )?;
            if counted.saturated {
                break;
            }
        }
    }
    Ok(())
}

struct Subject {
    start: usize,
    end: usize,
    shift: usize,
    anchored: bool,
    searched_from: usize,
}

fn subject_of(
    record: &ExpressionRecord<'_>,
    request: &PlugInRequest<'_, '_>,
    object_length: usize,
) -> Option<Subject> {
    let length = u32::try_from(object_length).unwrap_or(u32::MAX);
    let (start, shift, anywhere) = match record.placement {
        Placement::Anywhere => (0, 0, true),
        Placement::FromStart { distance, shift } => (distance, shift, false),
        Placement::BeforeEnd { distance, shift } => match length.wrapping_sub(distance) {
            START_WRAPPED_TO_ANYWHERE => (0, 0, true),
            START_WRAPPED_TO_NOWHERE => return None,
            start => (start, shift, false),
        },
        Placement::InExecutable {
            anchor: ExecutableAnchor::VersionInformation,
            ..
        } => match request.layout {
            LayoutState::Known(_) => (0, 0, true),
            LayoutState::Missing | LayoutState::NotExecutable => return None,
        },
        Placement::InExecutable { .. } => {
            let mut ranges = Vec::new();
            placed_starts(
                record.placement,
                u64::try_from(object_length).unwrap_or(u64::MAX),
                request.layout,
                &mut ranges,
            );
            let (first, last) = ranges.first().copied()?;
            let first = u32::try_from(first).ok()?;
            let shift = u32::try_from(last.saturating_sub(u64::from(first))).ok()?;
            (first, shift, false)
        }
    };
    let start = usize::try_from(start).ok()?;
    let shift = usize::try_from(shift).ok()?;
    if start >= object_length {
        return None;
    }
    let end = if record.bounded_by_shift && shift > 0 {
        start.saturating_add(shift).min(object_length)
    } else {
        object_length
    };
    Some(Subject {
        start,
        end,
        shift,
        searched_from: 0,
        anchored: match record.anchoring {
            ExpressionAnchoring::AtTheSubjectStart => true,
            ExpressionAnchoring::NeverAtThePlacement => false,
            ExpressionAnchoring::AtAnUnshiftedPlacement => shift == 0 && !anywhere,
        },
    })
}

pub(crate) fn aligned_copy(bytes: &[u8]) -> Vec<u32> {
    let mut words = vec![0u32; bytes.len().div_ceil(4)];
    if let Some(target) = words.as_mut_bytes().get_mut(..bytes.len()) {
        target.copy_from_slice(bytes);
    }
    words
}

enum ExpressionFailure {
    Malformed,
    Input(InputError),
}

impl From<AutomatonMalformed> for ExpressionFailure {
    fn from(_: AutomatonMalformed) -> Self {
        Self::Malformed
    }
}

impl From<ExpressionSearchFailure> for ExpressionFailure {
    fn from(failure: ExpressionSearchFailure) -> Self {
        match failure {
            ExpressionSearchFailure::Unsearchable => Self::Malformed,
            ExpressionSearchFailure::Input(error) => Self::Input(error),
        }
    }
}

fn expression_starts<'m>(
    (record, first_start): (&ExpressionRecord<'m>, usize),
    request: &PlugInRequest<'_, 'm>,
    object: &mut WholeObject<'_>,
    known_first_end: FirstMatchEnd,
    work: &mut WorkMeter,
) -> Result<(Vec<u64>, Option<BacktrackingBound>), ExpressionFailure> {
    let object_length = usize::try_from(object.length()).unwrap_or(usize::MAX);
    let Some(mut subject) = subject_of(record, request, object_length) else {
        return Ok((Vec::new(), None));
    };
    if first_start > subject.end {
        return Ok((Vec::new(), None));
    }
    if !subject.anchored {
        subject.searched_from = first_start.saturating_sub(subject.start);
    }
    let anchored = if subject.anchored {
        Anchored::Yes
    } else {
        Anchored::No
    };
    let relative_starts = match object {
        WholeObject::Held(held) => held_starts(request, record, &subject, held, anchored, work)?,
        WholeObject::Paged(pages) => paged_starts(
            request,
            record,
            &subject,
            pages,
            anchored,
            known_first_end,
            work,
        )?,
    };
    let base = u64::try_from(subject.start).unwrap_or(u64::MAX);
    let starts = relative_starts
        .found
        .into_iter()
        .map(|start| base.saturating_add(u64::try_from(start).unwrap_or(u64::MAX)))
        .collect();
    Ok((starts, relative_starts.gave_up))
}

#[derive(Default)]
struct Starts {
    found: Vec<usize>,
    gave_up: Option<BacktrackingBound>,
}

impl Starts {
    const fn without_giving_up(found: Vec<usize>) -> Self {
        Self {
            found,
            gave_up: None,
        }
    }
}

fn found_unless_given_up(
    searched: BacktrackingSearch,
    gave_up: &mut Option<BacktrackingBound>,
) -> Option<(usize, usize)> {
    match searched {
        BacktrackingSearch::Found { start, end } => Some((start, end)),
        BacktrackingSearch::GaveUp(bound) => {
            *gave_up = Some(bound);
            None
        }
        BacktrackingSearch::NotFound | BacktrackingSearch::OutOfWork => None,
    }
}

fn in_place<'a, 'm: 'a>(
    image: &Image<'m>,
    bytes: &'m [u8],
    copy: &'a OnceCell<Vec<u32>>,
    work: &WorkMeter,
) -> Result<InPlaceAutomaton<'a>, ExpressionFailure> {
    if let Ok(automaton) = image.validated_automaton(bytes) {
        return Ok(automaton);
    }
    work.charge_expression_within_the_budget(ExpressionWork::AutomatonCopied {
        bytes: bytes.len(),
    })
    .map_err(ExpressionFailure::Input)?;
    Ok(automaton_in_place(
        copy.get_or_init(|| aligned_copy(bytes)).as_bytes(),
    )?)
}

fn held_starts<'m>(
    request: &PlugInRequest<'_, 'm>,
    record: &ExpressionRecord<'m>,
    subject: &Subject,
    held: &[u8],
    anchored: Anchored,
    work: &mut WorkMeter,
) -> Result<Starts, ExpressionFailure> {
    let haystack = held.get(subject.start..subject.end).unwrap_or_default();
    Ok(match record.form {
        RecordedForm::Automata { forward, reverse } => Starts::without_giving_up(automata_starts(
            (request.image, record, subject),
            (forward, reverse),
            &mut HeldSubject(haystack),
            anchored,
            FirstMatchEnd::Unknown,
            work,
        )?),
        RecordedForm::Text { wider } => Starts::without_giving_up(compiled_text_starts(
            (request.image, record, subject),
            wider,
            (&mut HeldSubject(haystack), Some(haystack)),
            anchored,
            work,
        )?),
        RecordedForm::Backtracking(bytes) => {
            let program = opened_for_backtracking(bytes, work)?;
            let mut gave_up = None;
            let mut held = haystack;
            let mut machine =
                Machine::new(&program, &mut held, request.settings.bounds.backtracking)
                    .map_err(|_| AutomatonMalformed)?;
            let found = matched_starts(record, subject, haystack.len(), work, |from, work| {
                let searched = machine
                    .search(from, subject.anchored, work)
                    .map_err(|_| AutomatonMalformed)?;
                Ok(found_unless_given_up(searched, &mut gave_up))
            })?;
            Starts { found, gave_up }
        }
    })
}

fn opened_for_backtracking<'m>(
    bytes: &'m [u8],
    work: &WorkMeter,
) -> Result<BacktrackingProgram<'m>, ExpressionFailure> {
    work.charge_expression_within_the_budget(ExpressionWork::BacktrackingProgramOpened)
        .map_err(ExpressionFailure::Input)?;
    Ok(BacktrackingProgram::read(bytes).map_err(|_| AutomatonMalformed)?)
}

fn automata_starts<'m>(
    (image, record, subject): (&Image<'m>, &ExpressionRecord<'m>, &Subject),
    (forward_bytes, reverse_bytes): (&'m [u8], &'m [u8]),
    searched_bytes: &mut impl SearchedBytes,
    anchored: Anchored,
    mut known_first_end: FirstMatchEnd,
    work: &mut WorkMeter,
) -> Result<Vec<usize>, ExpressionFailure> {
    let length = searched_bytes.length();
    let (forward_copy, reverse_copy) = (OnceCell::new(), OnceCell::new());
    automaton_opened(work)?;
    let forward = in_place(image, forward_bytes, &forward_copy, work)?;
    let mut reverse = None;
    matched_starts(record, subject, length, work, |from, work| {
        work.charge_expression_within_the_budget(ExpressionWork::SearchStarted)
            .map_err(ExpressionFailure::Input)?;
        let (end, searched) = match std::mem::replace(&mut known_first_end, FirstMatchEnd::Unknown)
        {
            FirstMatchEnd::Known {
                end,
                searched_bytes,
            } => (end, SearchedWork::already_charged(work, searched_bytes)),
            FirstMatchEnd::Unknown => {
                let searched = SearchedWork::charging(work);
                let end = first_end_in_place(&forward, searched_bytes, from, anchored, &searched)?;
                (end, searched)
            }
        };
        let found = match end {
            None => None,
            Some(end) if starts_where_it_is_searched_from(&forward, anchored, from, end) => {
                Some((from, end))
            }
            Some(end) => {
                let reverse = if let Some(reverse) = &reverse {
                    reverse
                } else {
                    automaton_opened(work)?;
                    reverse.insert(in_place(image, reverse_bytes, &reverse_copy, work)?)
                };
                let start =
                    start_of_the_match_ending_at(reverse, searched_bytes, from, end, &searched)?;
                Some((start, end))
            }
        };
        settled(searched, from, found, length)?;
        Ok(found)
    })
}

fn automaton_opened(work: &WorkMeter) -> Result<(), ExpressionFailure> {
    work.charge_expression_within_the_budget(ExpressionWork::AutomatonOpened)
        .map_err(ExpressionFailure::Input)
}

fn compiled_text_starts<'m>(
    (image, record, subject): (&Image<'m>, &ExpressionRecord<'m>, &Subject),
    wider: Option<&'m [u8]>,
    (searched_bytes, held): (&mut impl SearchedBytes, Option<&[u8]>),
    anchored: Anchored,
    work: &mut WorkMeter,
) -> Result<Vec<usize>, ExpressionFailure> {
    let length = searched_bytes.length();
    if let Some(wider) = wider {
        automaton_opened(work)?;
        let copy = OnceCell::new();
        let wider = in_place(image, wider, &copy, work)?;
        let searched = SearchedWork::charging(work);
        if !matches_in_place(
            &wider,
            searched_bytes,
            subject.searched_from,
            anchored,
            &searched,
        )? {
            return Ok(Vec::new());
        }
    }
    work.charge_expression_within_the_budget(ExpressionWork::TextCompiled {
        states: record.states,
    })
    .map_err(ExpressionFailure::Input)?;
    let text = record.text().map_err(|_| AutomatonMalformed)?;
    let parsed = ExpressionWork::TextParsed { bytes: text.len() };
    work.charge_expression_within_the_budget(parsed)
        .map_err(ExpressionFailure::Input)?;
    let expression = compile_text_lazily(text)?;
    let texts = if anchored == Anchored::No && held.is_some() {
        work.charge_expression_within_the_budget(parsed)
            .map_err(ExpressionFailure::Input)?;
        Some(texts_of(text)?)
    } else {
        None
    };
    let mut search = CompiledTextSearch::of(&expression, anchored);
    if let (Some(held), Some(texts)) = (held, &texts) {
        search = search.in_a_held_object(held, texts);
    }
    matched_starts(record, subject, length, work, |from, work| {
        work.charge_expression_within_the_budget(ExpressionWork::SearchStarted)
            .map_err(ExpressionFailure::Input)?;
        let searched = SearchedWork::charging(work);
        let found = search.first_match_from(searched_bytes, from, &searched)?;
        settled(searched, from, found, length)?;
        Ok(found)
    })
}

fn paged_starts<'m>(
    request: &PlugInRequest<'_, 'm>,
    record: &ExpressionRecord<'m>,
    subject: &Subject,
    pages: &mut ObjectPages<'_>,
    anchored: Anchored,
    known_first_end: FirstMatchEnd,
    work: &mut WorkMeter,
) -> Result<Starts, ExpressionFailure> {
    let mut searched_bytes: PagedSubject<'_, '_> = pages.subject(
        u64::try_from(subject.start).unwrap_or(u64::MAX),
        u64::try_from(subject.end).unwrap_or(u64::MAX),
    );
    Ok(match record.form {
        RecordedForm::Automata { forward, reverse } => Starts::without_giving_up(automata_starts(
            (request.image, record, subject),
            (forward, reverse),
            &mut searched_bytes,
            anchored,
            known_first_end,
            work,
        )?),
        RecordedForm::Text { wider } => Starts::without_giving_up(compiled_text_starts(
            (request.image, record, subject),
            wider,
            (&mut searched_bytes, None),
            anchored,
            work,
        )?),
        RecordedForm::Backtracking(bytes) => {
            let program = opened_for_backtracking(bytes, work)?;
            let mut gave_up = None;
            let length = SubjectBytes::length(&searched_bytes);
            let mut machine = Machine::new(
                &program,
                &mut searched_bytes,
                request.settings.bounds.backtracking,
            )
            .map_err(|_| AutomatonMalformed)?;
            let found = matched_starts(record, subject, length, work, |from, work| {
                let searched = machine
                    .search(from, subject.anchored, work)
                    .map_err(|_| AutomatonMalformed)?;
                machine
                    .subject()
                    .take_failure()
                    .map_err(ExpressionFailure::Input)?;
                Ok(found_unless_given_up(searched, &mut gave_up))
            })?;
            Starts { found, gave_up }
        }
    })
}

fn settled(
    searched: SearchedWork<'_>,
    from: usize,
    found: Option<(usize, usize)>,
    haystack_length: usize,
) -> Result<(), ExpressionFailure> {
    searched
        .settled(from, found.map_or(haystack_length, |(_, end)| end))
        .map_err(ExpressionFailure::Input)
}

fn matched_starts(
    record: &ExpressionRecord<'_>,
    subject: &Subject,
    haystack_length: usize,
    work: &mut WorkMeter,
    mut search: impl FnMut(usize, &mut WorkMeter) -> Result<Option<(usize, usize)>, ExpressionFailure>,
) -> Result<Vec<usize>, ExpressionFailure> {
    let mut starts = Vec::new();
    let mut from = subject.searched_from;
    while !work.ran_out() {
        let Some((start, end)) = search(from, work)? else {
            break;
        };
        if !record.bounded_by_shift && subject.shift > 0 && start > subject.shift {
            break;
        }
        if starts.last() != Some(&start) {
            starts.push(start);
        }
        if record.matches == ExpressionMatches::First || end == from && start == end {
            break;
        }
        from = end;
        if from >= haystack_length {
            break;
        }
    }
    Ok(starts)
}
