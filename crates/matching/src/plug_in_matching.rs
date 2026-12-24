use debar_image::{
    AutomatonMalformed, BacktrackingProgram, ComparisonRecord, ExecutableAnchor,
    ExpressionAnchoring, ExpressionMatches, ExpressionRecord, ExpressionTrigger, Image, ImageError,
    InPlaceAutomaton, LazyExpression, MatchingPass, Placement, PlugInSubsignatures,
    PlugInsMalformed, RecordedForm, ReportWindows, SignatureGroup, automaton_in_place,
    compile_text, compile_text_lazily,
};
use debar_platform::input::InputError;
use regex_automata::dfa::Automaton as _;
use regex_automata::{Anchored, HalfMatch, Input};

use crate::backtracking_search::{
    BacktrackingBound, BacktrackingSearch, SubjectBytes, search_subject,
};
use zerocopy::IntoBytes;

use crate::byte_values::comparisons_hold;
use crate::executable_layout::{LayoutState, placed_starts};
use crate::expression_search::{
    ExpressionSearchFailure, FirstMatchEnd, LazyExpressionCache, SharedSearch,
    first_match_ends_sharing_one_read, search_in_place, search_in_place_from_its_end,
    search_lazily,
};
use crate::logical_state::ObjectContext;
use crate::logical_state::{CountedMatches, LogicalState};
use crate::pattern_scan::{PatternScanError, PatternSettings};
use crate::searched_work::{SearchedWork, searched_whole_within_one_step, units_searching};
use crate::whole_object::{ObjectPages, PagedSubject, WholeObject};
use crate::work_meter::{SetupWork, WorkMeter};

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
    let object_length = object.length();
    let windows = Windows::of(
        request.windows,
        usize::try_from(object_length).unwrap_or(usize::MAX),
    );
    for record in plug_ins.comparisons() {
        let record = record.map_err(|reason| malformed(group, reason))?;
        compare_bytes(&record, state, object, &windows)?;
    }
    if let Some(hash) = request.image_fuzzy_hash {
        for (signature, subsignature) in plug_ins.image_hash_subsignatures(hash) {
            for _ in 0..windows.count() {
                let counted = state.count(
                    signature,
                    subsignature,
                    &CountedMatches::Once,
                    MatchingPass::Main,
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
        return any_would_be_searched(group, plug_ins, state, request, object_length);
    }
    let mut searched = RegularExpressions::default();
    match search_expressions(group, plug_ins, state, request, object, work, &mut searched) {
        Ok(()) | Err(PatternScanError::Input(InputError::WorkSpent)) => Ok(searched),
        Err(error) => Err(error),
    }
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
    let mut next_index = 0;
    while let Some((index, trigger)) = next_armed_trigger(plug_ins, state, next_index) {
        next_index = index.saturating_add(1);
        if work.ran_out() {
            return Ok(());
        }
        let Some(record) = expression_to_search(
            group,
            plug_ins,
            index,
            trigger,
            state,
            request,
            object_length,
        )?
        else {
            continue;
        };
        let known_first_end = known_first_ends
            .get(index)
            .copied()
            .unwrap_or(FirstMatchEnd::Unknown);
        let (starts, gave_up) = expression_starts(&record, request, object, known_first_end, work)
            .map_err(|failure| match failure {
                ExpressionFailure::Malformed => malformed(group, PlugInsMalformed::Expression),
                ExpressionFailure::Input(error) => PatternScanError::Input(error),
            })?;
        if let Some(bound) = gave_up {
            searched.bound_reached(bound);
        }
        if !starts.is_empty() && !work.ran_out() {
            state.count(
                record.signature,
                record.subsignature,
                &CountedMatches::EachStart(starts),
                MatchingPass::Main,
            )?;
        }
    }
    Ok(())
}

fn any_would_be_searched<'m>(
    group: SignatureGroup,
    plug_ins: &PlugInSubsignatures<'m>,
    state: &LogicalState<'_>,
    request: &PlugInRequest<'_, 'm>,
    object_length: u64,
) -> Result<RegularExpressions, PatternScanError> {
    for (index, trigger) in plug_ins.expression_triggers().enumerate() {
        if armed_to_run(trigger, state)
            && expression_to_search(
                group,
                plug_ins,
                index,
                trigger,
                state,
                request,
                object_length,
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
    index: usize,
    trigger: ExpressionTrigger,
    state: &LogicalState<'_>,
    request: &PlugInRequest<'_, 'm>,
    object_length: u64,
) -> Result<Option<ExpressionRecord<'m>>, PatternScanError> {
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
        let Some(record) = expression_to_search(
            group,
            plug_ins,
            index,
            trigger,
            state,
            request,
            object_length,
        )?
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
) -> Result<(), PatternScanError> {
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
        let Some(last) = starts.iter().rev().find(|found| **found < end_position) else {
            continue;
        };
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
    record: &ExpressionRecord<'m>,
    request: &PlugInRequest<'_, 'm>,
    object: &mut WholeObject<'_>,
    known_first_end: FirstMatchEnd,
    work: &mut WorkMeter,
) -> Result<(Vec<u64>, Option<BacktrackingBound>), ExpressionFailure> {
    let object_length = usize::try_from(object.length()).unwrap_or(usize::MAX);
    let Some(subject) = subject_of(record, request, object_length) else {
        return Ok((Vec::new(), None));
    };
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
    copy: &'a mut Vec<u32>,
) -> Result<InPlaceAutomaton<'a>, AutomatonMalformed> {
    if let Ok(automaton) = image.validated_automaton(bytes) {
        return Ok(automaton);
    }
    *copy = aligned_copy(bytes);
    automaton_in_place(copy.as_bytes())
}

fn compiled_whole(
    record: &ExpressionRecord<'_>,
    work: &WorkMeter,
) -> Result<regex_automata::meta::Regex, AutomatonMalformed> {
    let text = record.text().map_err(|_| AutomatonMalformed)?;
    let regex = compile_text(text)?;
    work.charge_setup(SetupWork::ExpressionCompiled {
        text: text.len(),
        compiled_bytes: regex.memory_usage(),
    });
    Ok(regex)
}

fn compiled_lazily(
    record: &ExpressionRecord<'_>,
    work: &WorkMeter,
) -> Result<LazyExpression, AutomatonMalformed> {
    let text = record.text().map_err(|_| AutomatonMalformed)?;
    let expression = compile_text_lazily(text)?;
    work.charge_setup(SetupWork::ExpressionCompiled {
        text: text.len(),
        compiled_bytes: [expression.forward(), expression.reverse()]
            .map(|direction| direction.get_nfa().memory_usage())
            .into_iter()
            .fold(0, usize::saturating_add),
    });
    Ok(expression)
}

fn held_match_end(
    forward: &InPlaceAutomaton<'_>,
    haystack: &[u8],
    from: usize,
    anchored: Anchored,
    searched: &mut SearchedWork<'_>,
) -> Result<Option<HalfMatch>, ExpressionFailure> {
    let end = forward
        .try_search_fwd(&Input::new(haystack).range(from..).anchored(anchored))
        .map_err(|_| ExpressionFailure::Malformed)?;
    let searched_to = end.map_or(haystack.len(), |end| end.offset());
    searched
        .searched(searched_to.saturating_sub(from))
        .map_err(ExpressionFailure::Input)?;
    Ok(end)
}

fn held_match_from_its_end(
    forward: &InPlaceAutomaton<'_>,
    reverse: &InPlaceAutomaton<'_>,
    haystack: &[u8],
    from: usize,
    anchored: Anchored,
    end: HalfMatch,
    searched: &mut SearchedWork<'_>,
) -> Result<(usize, usize), ExpressionFailure> {
    let anchored_at_the_start = match anchored {
        Anchored::No => forward.is_always_start_anchored(),
        Anchored::Yes | Anchored::Pattern(_) => true,
    };
    if from == end.offset() || anchored_at_the_start {
        return Ok((from, end.offset()));
    }
    let back_to_the_start = Input::new(haystack)
        .span(from..end.offset())
        .anchored(Anchored::Yes)
        .earliest(false);
    let start = reverse
        .try_search_rev(&back_to_the_start)
        .map_err(|_| ExpressionFailure::Malformed)?
        .ok_or(ExpressionFailure::Malformed)?;
    searched
        .searched(end.offset().saturating_sub(start.offset()))
        .map_err(ExpressionFailure::Input)?;
    if start.pattern() != end.pattern() || start.offset() > end.offset() {
        return Err(ExpressionFailure::Malformed);
    }
    Ok((start.offset(), end.offset()))
}

#[cold]
#[inline(never)]
fn held_starts_a_page_at_a_time<'m>(
    request: &PlugInRequest<'_, 'm>,
    record: &ExpressionRecord<'m>,
    subject: &Subject,
    held: &[u8],
    anchored: Anchored,
    work: &mut WorkMeter,
) -> Result<Starts, ExpressionFailure> {
    paged_starts(
        request,
        record,
        subject,
        &mut ObjectPages::searching_held_bytes(&held),
        anchored,
        FirstMatchEnd::Unknown,
        work,
    )
}

fn held_automata_starts<'m>(
    image: &Image<'m>,
    record: &ExpressionRecord<'m>,
    subject: &Subject,
    haystack: &[u8],
    anchored: Anchored,
    (forward_bytes, reverse_bytes): (&'m [u8], &'m [u8]),
    work: &mut WorkMeter,
) -> Result<Starts, ExpressionFailure> {
    let (mut forward_copy, mut reverse_copy) = (Vec::new(), Vec::new());
    let forward = in_place(image, forward_bytes, &mut forward_copy)?;
    let mut first_searched = SearchedWork::charging(work);
    let Some(first_end) = held_match_end(&forward, haystack, 0, anchored, &mut first_searched)?
    else {
        first_searched
            .settled(0, haystack.len())
            .map_err(ExpressionFailure::Input)?;
        return Ok(Starts::default());
    };
    let mut known_first_end = Some((first_end, first_searched.charged_bytes()));
    let reverse = in_place(image, reverse_bytes, &mut reverse_copy)?;
    Ok(Starts::without_giving_up(matched_starts(
        record,
        subject,
        haystack.len(),
        work,
        |from, work| {
            let (end, mut searched) = if let Some((end, charged)) = known_first_end.take() {
                (Some(end), SearchedWork::already_charged(work, charged))
            } else {
                let mut searched = SearchedWork::charging(work);
                let end = held_match_end(&forward, haystack, from, anchored, &mut searched)?;
                (end, searched)
            };
            let found = match end {
                Some(end) => Some(held_match_from_its_end(
                    &forward,
                    &reverse,
                    haystack,
                    from,
                    anchored,
                    end,
                    &mut searched,
                )?),
                None => None,
            };
            settled(searched, from, found, haystack.len())?;
            Ok(found)
        },
    )?))
}

fn held_starts<'m>(
    request: &PlugInRequest<'_, 'm>,
    record: &ExpressionRecord<'m>,
    subject: &Subject,
    held: &[u8],
    anchored: Anchored,
    work: &mut WorkMeter,
) -> Result<Starts, ExpressionFailure> {
    let image = request.image;
    let haystack = held.get(subject.start..subject.end).unwrap_or_default();
    Ok(match record.form {
        RecordedForm::Automata {
            forward: forward_bytes,
            reverse: reverse_bytes,
        } => {
            if work.ran_out() {
                return Ok(Starts::default());
            }
            if !searched_whole_within_one_step(haystack.len()) {
                return held_starts_a_page_at_a_time(
                    request, record, subject, held, anchored, work,
                );
            }
            held_automata_starts(
                image,
                record,
                subject,
                haystack,
                anchored,
                (forward_bytes, reverse_bytes),
                work,
            )?
        }
        RecordedForm::Text => {
            if !searched_whole_within_one_step(haystack.len()) {
                return held_starts_a_page_at_a_time(
                    request, record, subject, held, anchored, work,
                );
            }
            let regex = compiled_whole(record, work)?;
            Starts::without_giving_up(matched_starts(
                record,
                subject,
                haystack.len(),
                work,
                |from, work| {
                    let input = Input::new(haystack).range(from..).anchored(anchored);
                    let found = regex
                        .search(&input)
                        .map(|found| (found.start(), found.end()));
                    let searched_to = found.map_or(haystack.len(), |(_, end)| end);
                    let mut searched = SearchedWork::charging(work);
                    let forward_and_back = searched_to
                        .saturating_sub(from)
                        .saturating_add(found.map_or(0, |(start, end)| end.saturating_sub(start)));
                    searched
                        .searched(forward_and_back)
                        .map_err(ExpressionFailure::Input)?;
                    settled(searched, from, found, haystack.len())?;
                    Ok(found)
                },
            )?)
        }
        RecordedForm::Backtracking(bytes) => {
            let program = BacktrackingProgram::read(bytes).map_err(|_| AutomatonMalformed)?;
            let mut gave_up = None;
            let found = matched_starts(record, subject, haystack.len(), work, |from, work| {
                let searched = search_subject(
                    &program,
                    &mut &*haystack,
                    from,
                    subject.anchored,
                    request.settings.bounds.backtracking,
                    work,
                )
                .map_err(|_| AutomatonMalformed)?;
                Ok(found_unless_given_up(searched, &mut gave_up))
            })?;
            Starts { found, gave_up }
        }
    })
}

fn paged_starts<'m>(
    request: &PlugInRequest<'_, 'm>,
    record: &ExpressionRecord<'m>,
    subject: &Subject,
    pages: &mut ObjectPages<'_>,
    anchored: Anchored,
    mut known_first_end: FirstMatchEnd,
    work: &mut WorkMeter,
) -> Result<Starts, ExpressionFailure> {
    let image = request.image;
    let mut searched_bytes: PagedSubject<'_, '_> = pages.subject(
        u64::try_from(subject.start).unwrap_or(u64::MAX),
        u64::try_from(subject.end).unwrap_or(u64::MAX),
    );
    let length = searched_bytes.length();
    Ok(match record.form {
        RecordedForm::Automata {
            forward: forward_bytes,
            reverse: reverse_bytes,
        } => {
            let (mut forward_copy, mut reverse_copy) = (Vec::new(), Vec::new());
            let forward = in_place(image, forward_bytes, &mut forward_copy)?;
            let reverse = in_place(image, reverse_bytes, &mut reverse_copy)?;
            Starts::without_giving_up(matched_starts(
                record,
                subject,
                length,
                work,
                |from, work| {
                    let (found, searched) =
                        match std::mem::replace(&mut known_first_end, FirstMatchEnd::Unknown) {
                            FirstMatchEnd::Known {
                                end,
                                searched_bytes: charged,
                            } => {
                                let mut searched = SearchedWork::already_charged(work, charged);
                                let found = search_in_place_from_its_end(
                                    &forward,
                                    &reverse,
                                    &mut searched_bytes,
                                    from,
                                    anchored,
                                    end,
                                    &mut searched,
                                )?;
                                (found, searched)
                            }
                            FirstMatchEnd::Unknown => {
                                let mut searched = SearchedWork::charging(work);
                                let found = search_in_place(
                                    &forward,
                                    &reverse,
                                    &mut searched_bytes,
                                    from,
                                    anchored,
                                    &mut searched,
                                )?;
                                (found, searched)
                            }
                        };
                    settled(searched, from, found, length)?;
                    Ok(found)
                },
            )?)
        }
        RecordedForm::Text => {
            let expression = compiled_lazily(record, work)?;
            let mut cache = LazyExpressionCache::of(&expression);
            Starts::without_giving_up(matched_starts(
                record,
                subject,
                length,
                work,
                |from, work| {
                    let mut searched = SearchedWork::charging(work);
                    let found = search_lazily(
                        &expression,
                        &mut cache,
                        &mut searched_bytes,
                        from,
                        anchored,
                        &mut searched,
                    )?;
                    settled(searched, from, found, length)?;
                    Ok(found)
                },
            )?)
        }
        RecordedForm::Backtracking(bytes) => {
            let program = BacktrackingProgram::read(bytes).map_err(|_| AutomatonMalformed)?;
            let mut gave_up = None;
            let found = matched_starts(record, subject, length, work, |from, work| {
                let searched = search_subject(
                    &program,
                    &mut searched_bytes,
                    from,
                    subject.anchored,
                    request.settings.bounds.backtracking,
                    work,
                )
                .map_err(|_| AutomatonMalformed)?;
                searched_bytes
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
    let mut from = 0usize;
    while !work.ran_out()
        && let Some((start, end)) = search(from, work)?
    {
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

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use regex_automata::dfa::{StartKind, dense};
    use regex_automata::nfa::thompson;
    use regex_automata::util::syntax;
    use regex_automata::{Anchored, MatchKind};

    use super::{ExpressionFailure, held_match_end, held_match_from_its_end};
    use crate::searched_work::SearchedWork;
    use crate::work_meter::WorkMeter;

    fn found_by_both(
        forward: &dense::DFA<Vec<u32>>,
        reverse: &dense::DFA<Vec<u32>>,
        haystack: &[u8],
    ) -> Result<Option<(usize, usize)>, ExpressionFailure> {
        let work = WorkMeter::unlimited();
        let mut searched = SearchedWork::charging(&work);
        let (forward, reverse) = (forward.as_ref(), reverse.as_ref());
        match held_match_end(&forward, haystack, 0, Anchored::No, &mut searched)? {
            Some(end) => held_match_from_its_end(
                &forward,
                &reverse,
                haystack,
                0,
                Anchored::No,
                end,
                &mut searched,
            )
            .map(Some),
            None => Ok(None),
        }
    }

    fn automaton(pattern: &str, reverse: bool) -> dense::DFA<Vec<u32>> {
        let config = if reverse {
            dense::Config::new()
                .start_kind(StartKind::Anchored)
                .match_kind(MatchKind::All)
        } else {
            dense::Config::new()
                .start_kind(StartKind::Both)
                .match_kind(MatchKind::LeftmostFirst)
        };
        dense::Builder::new()
            .configure(config)
            .syntax(syntax::Config::new().unicode(false).utf8(false))
            .thompson(thompson::Config::new().utf8(false).reverse(reverse))
            .build(pattern)
            .unwrap()
    }

    #[test]
    fn a_reverse_automaton_that_does_not_confirm_the_forward_match_is_malformed() {
        let forward = automaton("ab", false);
        let reverse = automaton("zz", true);
        let found = found_by_both(&forward, &reverse, b"xxab");

        assert!(matches!(found, Err(ExpressionFailure::Malformed)));
    }

    #[test]
    fn automata_that_agree_find_the_whole_match() {
        let forward = automaton("ab", false);
        let reverse = automaton("ab", true);
        let found = found_by_both(&forward, &reverse, b"xxab");

        assert!(matches!(found, Ok(Some((2, 4)))));
    }
}
