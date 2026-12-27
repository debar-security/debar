use std::cell::{Cell, OnceCell};
use std::ops::{ControlFlow, Range};

use debar_platform::input::InputError;

use debar_image::{
    AnchorBytes, AnchorCase, ByteBeside, ContextView, MaskedRun, ProgramHeader, ProgramMalformed,
    ProgramView, Side, StepView, Steps, set_in_sequence_contains,
};

use crate::work_meter::{CandidateWork, WorkMeter};

const BYTES_EXAMINED_BETWEEN_CHARGES: usize = 65_536;
const CANDIDATES_VERIFIED_BETWEEN_CHARGES: u64 = 256;
const STARTS_WORTH_WEIGHING_THE_RAREST_BYTE: usize = 128;

#[derive(Debug)]
pub struct ExaminedBytes {
    work: WorkMeter,
    unpaid: Cell<Examined>,
    unpaid_verified: Cell<u64>,
    unpaid_kept: UnpaidKept,
    refused: Cell<bool>,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Kept {
    pub parts_chained: u64,
    pub part_ends_weighed: u64,
    pub ranges_of_part_ends: u64,
    pub places_moved: u64,
    pub waits: u64,
}

#[derive(Debug, Default)]
struct UnpaidKept {
    parts_chained: Cell<u64>,
    part_ends_weighed: Cell<u64>,
    ranges_of_part_ends: Cell<u64>,
    places_moved: Cell<u64>,
    waits: Cell<u64>,
}

impl UnpaidKept {
    fn take(&self) -> Kept {
        Kept {
            parts_chained: self.parts_chained.take(),
            part_ends_weighed: self.part_ends_weighed.take(),
            ranges_of_part_ends: self.ranges_of_part_ends.take(),
            places_moved: self.places_moved.take(),
            waits: self.waits.take(),
        }
    }
}

#[inline]
fn add(count: &Cell<u64>, more: u64) {
    count.set(count.get().wrapping_add(more));
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Examined {
    pub searched: u64,
    pub compared: u64,
    pub verified: u64,
}

impl ExaminedBytes {
    pub fn charged_to(work: WorkMeter) -> Self {
        Self {
            work,
            unpaid: Cell::new(Examined::default()),
            unpaid_verified: Cell::new(0),
            unpaid_kept: UnpaidKept::default(),
            refused: Cell::new(false),
        }
    }

    #[inline]
    fn searched(&self, bytes: usize) -> bool {
        self.examined(Examined {
            searched: as_count(bytes),
            ..Examined::default()
        })
    }

    #[inline]
    fn compared(&self, bytes: usize) -> bool {
        self.examined(Examined {
            compared: as_count(bytes),
            ..Examined::default()
        })
    }

    #[inline]
    pub fn verified(&self) -> bool {
        let verified = self.unpaid_verified.get().wrapping_add(1);
        self.unpaid_verified.set(verified);
        if verified < CANDIDATES_VERIFIED_BETWEEN_CHARGES {
            return true;
        }
        self.pay_at_a_check()
    }

    #[inline]
    pub fn part_chained(&self) {
        add(&self.unpaid_kept.parts_chained, 1);
    }

    #[inline]
    pub fn part_ends_weighed(&self, ends: usize) {
        add(&self.unpaid_kept.part_ends_weighed, as_count(ends));
    }

    #[inline]
    pub fn ranges_of_part_ends(&self, ranges: usize) {
        add(&self.unpaid_kept.ranges_of_part_ends, as_count(ranges));
    }

    #[inline]
    pub fn kept_out_of_order(&self, places_moved: u32) {
        add(&self.unpaid_kept.places_moved, u64::from(places_moved));
    }

    #[inline]
    pub fn kept_waiting(&self) {
        add(&self.unpaid_kept.waits, 1);
    }

    #[inline]
    fn examined(&self, more: Examined) -> bool {
        let unpaid = self.unpaid.get();
        let unpaid = Examined {
            searched: unpaid.searched.saturating_add(more.searched),
            compared: unpaid.compared.saturating_add(more.compared),
            verified: unpaid.verified.saturating_add(more.verified),
        };
        self.unpaid.set(unpaid);
        if unpaid.searched.saturating_add(unpaid.compared)
            < as_count(BYTES_EXAMINED_BETWEEN_CHARGES)
        {
            return !self.refused.get();
        }
        self.pay_at_a_check()
    }

    #[cold]
    #[inline(never)]
    fn pay_at_a_check(&self) -> bool {
        self.pay().is_ok()
    }

    pub fn pay(&self) -> Result<(), InputError> {
        if self.refused.get() {
            return Err(InputError::WorkSpent);
        }
        let kept = self.unpaid_kept.take();
        let mut examined = self.unpaid.take();
        examined.verified = examined
            .verified
            .saturating_add(self.unpaid_verified.take());
        if kept == Kept::default() && examined == Examined::default() {
            return Ok(());
        }
        self.work
            .charge_candidates_within_the_budget(CandidateWork::Verified { examined, kept })
            .inspect_err(|_| self.refused.set(true))
    }

    pub fn refused(&self) -> bool {
        self.refused.get()
    }
}

fn as_count(bytes: usize) -> u64 {
    u64::try_from(bytes).unwrap_or(u64::MAX)
}

pub struct RetainedBytes<'b> {
    pub bytes: &'b [u8],
    pub first_position: u64,
    pub object_length: u64,
    pub examined: &'b ExaminedBytes,
}

impl RetainedBytes<'_> {
    fn slice(&self, position: u64, length: usize) -> Option<&[u8]> {
        let start = usize::try_from(position.checked_sub(self.first_position)?).ok()?;
        self.bytes.get(start..start.checked_add(length)?)
    }

    fn byte(&self, position: u64) -> Option<u8> {
        self.slice(position, 1)
            .and_then(|bytes| bytes.first().copied())
    }
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct PositionSet {
    first: Option<Range<u64>>,
    later: Vec<Range<u64>>,
}

impl PositionSet {
    pub(crate) fn holding_any(position: Option<u64>) -> Self {
        position.map_or_else(Self::default, Self::holding)
    }

    pub(crate) const fn holding(position: u64) -> Self {
        Self {
            first: Some(position..position.saturating_add(1)),
            later: Vec::new(),
        }
    }

    #[must_use]
    pub fn between(first: u64, last: u64) -> Self {
        let mut set = Self::default();
        if let Some(end) = last.checked_add(1) {
            set.add(first..end);
        }
        set
    }

    #[must_use]
    pub fn of_ranges(ranges: impl IntoIterator<Item = (u64, u64)>) -> Self {
        Self::of_unordered(
            ranges
                .into_iter()
                .filter(|(first, last)| first <= last)
                .filter_map(|(first, last)| Some(first..last.checked_add(1)?))
                .collect(),
        )
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.first.is_none()
    }

    #[must_use]
    pub fn first(&self) -> Option<u64> {
        self.first.as_ref().map(|range| range.start)
    }

    pub(crate) fn last(&self) -> Option<u64> {
        self.ranges()
            .last()
            .and_then(|range| range.end.checked_sub(1))
    }

    pub(crate) fn within(&self, bounds: &Range<u64>) -> Self {
        let mut within = Self::default();
        for range in self.ranges() {
            within.add(range.start.max(bounds.start)..range.end.min(bounds.end));
        }
        within
    }

    pub(crate) fn positions(&self) -> impl Iterator<Item = u64> + '_ {
        self.ranges().flat_map(Clone::clone)
    }

    fn is_one_position(&self) -> bool {
        self.later.is_empty()
            && self
                .first
                .as_ref()
                .is_some_and(|range| range.end.saturating_sub(range.start) == 1)
    }

    pub(crate) fn contains(&self, position: u64) -> bool {
        self.ranges().any(|range| range.contains(&position))
    }

    pub(crate) fn ranges(&self) -> impl Iterator<Item = &Range<u64>> {
        self.first.iter().chain(&self.later)
    }

    pub(crate) fn add(&mut self, range: Range<u64>) {
        if range.is_empty() {
            return;
        }
        match self.later.last_mut().or(self.first.as_mut()) {
            Some(last) if last.end >= range.start && last.start <= range.start => {
                last.end = last.end.max(range.end);
            }
            Some(_) => self.later.push(range),
            None => self.first = Some(range),
        }
    }

    fn add_position(&mut self, position: u64) {
        if let Some(end) = position.checked_add(1) {
            self.add(position..end);
        }
    }

    pub(crate) fn of_unordered(mut ranges: Vec<Range<u64>>) -> Self {
        ranges.sort_by_key(|range| range.start);
        let mut merged = Self::default();
        for range in ranges {
            merged.add(range);
        }
        merged
    }
}

pub fn anchor_rules_out(
    program: &ProgramHeader,
    first_start: u64,
    last_start: u64,
    bytes: &RetainedBytes<'_>,
) -> bool {
    let anchor = program.anchor();
    let displacement = anchor.displacement;
    if first_start != last_start
        || displacement.nearest != displacement.farthest
        || first_start < bytes.first_position
    {
        return false;
    }
    let Some(at) = first_start.checked_add(u64::from(displacement.nearest)) else {
        return false;
    };
    let expected: &[u8] = match &anchor.bytes {
        AnchorBytes::Long(expected) => expected,
        AnchorBytes::Short(expected) => expected,
        AnchorBytes::None => return false,
    };
    bytes.slice(at, expected.len()).is_some_and(|found| {
        found.iter().zip(expected).any(|(byte, anchored)| {
            let seen = match anchor.case {
                AnchorCase::Exact => *byte,
                AnchorCase::Folded => byte.to_ascii_lowercase(),
            };
            seen != *anchored
        })
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unverified {
    ProgramMalformed,
    WorkSpent,
}

impl From<ProgramMalformed> for Unverified {
    fn from(_: ProgramMalformed) -> Self {
        Self::ProgramMalformed
    }
}

#[inline]
pub fn earliest_end(
    program: &ProgramView<'_>,
    bytes: &RetainedBytes<'_>,
    starts: &PositionSet,
) -> Result<Option<u64>, Unverified> {
    let earliest = match program.only_run() {
        Some(run) => earliest_run_end(run, bytes, starts)?,
        None => match_ends(program, bytes, starts)?.first(),
    };
    if bytes.examined.refused() {
        return Err(Unverified::WorkSpent);
    }
    Ok(earliest)
}

#[inline]
pub fn every_end(
    program: &ProgramView<'_>,
    bytes: &RetainedBytes<'_>,
    starts: &PositionSet,
) -> Result<PositionSet, Unverified> {
    let ends = match program.only_run() {
        Some(run) if starts.is_one_position() => {
            PositionSet::holding_any(earliest_run_end(run, bytes, starts)?)
        }
        _ => match_ends(program, bytes, starts)?,
    };
    if bytes.examined.refused() {
        return Err(Unverified::WorkSpent);
    }
    Ok(ends)
}

pub enum StartsFound {
    Searched,
    NotOneRun,
    WorkSpent,
}

pub fn each_run_start(
    program: &ProgramView<'_>,
    bytes: &RetainedBytes<'_>,
    starts: &PositionSet,
    mut found: impl FnMut(u64) -> ControlFlow<()>,
) -> StartsFound {
    let Some(run) = program.only_run() else {
        return StartsFound::NotOneRun;
    };
    let run = SoughtRun::of(run);
    for range in starts.ranges() {
        let searched = find_run_starts(&run, bytes, range, |start| match found(start) {
            ControlFlow::Continue(()) => Search::Continue,
            ControlFlow::Break(()) => Search::Stop,
        });
        if searched == Search::Stop {
            break;
        }
    }
    if bytes.examined.refused() {
        return StartsFound::WorkSpent;
    }
    StartsFound::Searched
}

fn earliest_run_end(
    run: MaskedRun<'_>,
    bytes: &RetainedBytes<'_>,
    starts: &PositionSet,
) -> Result<Option<u64>, ProgramMalformed> {
    let length = u64::try_from(run.len()).map_err(|_| ProgramMalformed)?;
    let mut earliest = None;
    let run = SoughtRun::of(run);
    for range in starts.ranges() {
        let found = find_run_starts(&run, bytes, range, |start| {
            earliest = Some(start);
            Search::Stop
        });
        if found == Search::Stop {
            break;
        }
    }
    Ok(earliest.and_then(|start| start.checked_add(length)))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Search {
    Continue,
    Stop,
}

struct SoughtRun<'m> {
    run: MaskedRun<'m>,
    first_exact_byte: Option<usize>,
    rarest_exact_byte: OnceCell<Option<usize>>,
}

impl<'m> SoughtRun<'m> {
    fn of(run: MaskedRun<'m>) -> Self {
        Self {
            run,
            first_exact_byte: run.masks.iter().position(|mask| *mask == u8::MAX),
            rarest_exact_byte: OnceCell::new(),
        }
    }

    fn exact_byte_to_search_for(&self, starts: usize) -> Option<usize> {
        if starts < STARTS_WORTH_WEIGHING_THE_RAREST_BYTE {
            return self.first_exact_byte;
        }
        *self
            .rarest_exact_byte
            .get_or_init(|| self.run.rarest_exact_byte())
    }
}

fn find_run_starts(
    sought: &SoughtRun<'_>,
    bytes: &RetainedBytes<'_>,
    starts: &Range<u64>,
    mut found: impl FnMut(u64) -> Search,
) -> Search {
    let run = sought.run;
    let first = starts.start.max(bytes.first_position);
    let Some(retained) = first
        .checked_sub(bytes.first_position)
        .and_then(|offset| usize::try_from(offset).ok())
        .and_then(|offset| bytes.bytes.get(offset..))
    else {
        return Search::Continue;
    };
    let Some(fitting) = retained.len().checked_sub(run.len()) else {
        return Search::Continue;
    };
    let count = usize::try_from(starts.end.saturating_sub(first)).unwrap_or(usize::MAX);
    let fitting = fitting.saturating_add(1).min(count);
    let examined = bytes.examined;
    let compared = Cell::new(0usize);
    let mut report = |offset: usize| {
        let matched = run_matches_at(run, retained, offset, &compared);
        match u64::try_from(offset)
            .ok()
            .and_then(|offset| first.checked_add(offset))
        {
            Some(start) if matched => found(start),
            _ => Search::Continue,
        }
    };
    if fitting == 1 {
        let exact_byte_differs = sought
            .first_exact_byte
            .is_some_and(|at| retained.get(at) != run.values.get(at));
        if exact_byte_differs {
            return Search::Continue;
        }
        let comparison = compare_run(run, retained);
        if !examined.compared(comparison.bytes_compared) {
            return Search::Stop;
        }
        if !comparison.matched {
            return Search::Continue;
        }
        return found(first);
    }
    let starts_per_block = BYTES_EXAMINED_BETWEEN_CHARGES
        .checked_div(run.len())
        .unwrap_or(BYTES_EXAMINED_BETWEEN_CHARGES)
        .max(1);
    let mut block_start = 0;
    while block_start < fitting {
        let block = fitting.saturating_sub(block_start).min(starts_per_block);
        let visited = each_possible_start(
            run,
            sought.exact_byte_to_search_for(block),
            retained.get(block_start..).unwrap_or_default(),
            block,
            |offset| report(block_start.saturating_add(offset)),
        );
        let paid = examined.searched(visited.starts) && examined.compared(compared.take());
        if visited.stopped || !paid {
            return Search::Stop;
        }
        block_start = block_start.saturating_add(block);
    }
    Search::Continue
}

struct RunComparison {
    matched: bool,
    bytes_compared: usize,
}

impl RunComparison {
    const NOTHING_COMPARED: Self = Self {
        matched: false,
        bytes_compared: 0,
    };
}

#[inline(never)]
fn run_matches_at(
    run: MaskedRun<'_>,
    retained: &[u8],
    offset: usize,
    compared: &Cell<usize>,
) -> bool {
    let comparison = retained
        .get(offset..)
        .map_or(RunComparison::NOTHING_COMPARED, |rest| {
            compare_run(run, rest)
        });
    compared.set(
        compared
            .get()
            .wrapping_add(comparison.bytes_compared)
            .wrapping_add(BYTES_A_COMPARISON_STARTS_FOR),
    );
    comparison.matched
}

#[inline]
fn compare_run(run: MaskedRun<'_>, bytes: &[u8]) -> RunComparison {
    let length = run.len();
    let (Some(window), Some(masks)) = (bytes.get(..length), run.masks.get(..length)) else {
        return RunComparison::NOTHING_COMPARED;
    };
    for (at, ((byte, value), mask)) in window.iter().zip(run.values).zip(masks).enumerate() {
        if byte & mask != *value {
            return RunComparison {
                matched: false,
                bytes_compared: at.wrapping_add(1),
            };
        }
    }
    RunComparison {
        matched: true,
        bytes_compared: length,
    }
}

struct Visited {
    starts: usize,
    stopped: bool,
}

impl Visited {
    const fn to_the_end(starts: usize) -> Self {
        Self {
            starts,
            stopped: false,
        }
    }

    const fn stopped_at(offset: usize) -> Self {
        Self {
            starts: offset.saturating_add(1),
            stopped: true,
        }
    }
}

fn each_possible_start(
    run: MaskedRun<'_>,
    exact_byte: Option<usize>,
    retained: &[u8],
    fitting: usize,
    mut report: impl FnMut(usize) -> Search,
) -> Visited {
    match (exact_byte, run.values.first(), run.masks.first()) {
        (Some(at), _, _) => {
            let (Some(value), Some(searched)) = (
                run.values.get(at),
                retained.get(at..at.saturating_add(fitting)),
            ) else {
                return Visited::to_the_end(0);
            };
            each_offset_of(*value, searched, report)
        }
        (None, Some(&value), Some(&mask)) => {
            let searched = retained.get(..fitting).unwrap_or_default();
            for (offset, byte) in searched.iter().enumerate() {
                if byte & mask == value && report(offset) == Search::Stop {
                    return Visited::stopped_at(offset);
                }
            }
            Visited::to_the_end(searched.len())
        }
        (None, _, _) => {
            for offset in 0..fitting {
                if report(offset) == Search::Stop {
                    return Visited::stopped_at(offset);
                }
            }
            Visited::to_the_end(fitting)
        }
    }
}

const BYTES_A_COMPARISON_STARTS_FOR: usize = 5;
const BYTES_A_STEP_STARTS_FOR: usize = 18;
const BYTES_AN_ALTERNATIVE_STARTS_FOR: usize = 9;
const BYTES_PER_WORD: usize = 8;
const BYTES_WORTH_SEARCHING_BY_WORD: usize = 32;
const EVERY_BYTE_LOW_BIT: u64 = 0x0101_0101_0101_0101;
const EVERY_BYTE_HIGH_BIT: u64 = 0x8080_8080_8080_8080;

fn each_offset_of(value: u8, haystack: &[u8], mut found: impl FnMut(usize) -> Search) -> Visited {
    if haystack.len() < BYTES_WORTH_SEARCHING_BY_WORD {
        for (offset, byte) in haystack.iter().enumerate() {
            if *byte == value && found(offset) == Search::Stop {
                return Visited::stopped_at(offset);
            }
        }
        return Visited::to_the_end(haystack.len());
    }
    let repeated = EVERY_BYTE_LOW_BIT.wrapping_mul(u64::from(value));
    let (words, rest) = haystack.as_chunks::<BYTES_PER_WORD>();
    let mut next_word = 0usize;
    while let Some(word_index) = words
        .get(next_word..)
        .and_then(|unsearched| first_word_that_may_hold(unsearched, repeated))
        .map(|found_at| found_at.saturating_add(next_word))
    {
        let word_start = word_index.saturating_mul(BYTES_PER_WORD);
        let word = words.get(word_index).map_or(&[][..], |word| &word[..]);
        for (index, byte) in word.iter().enumerate() {
            if *byte == value && found(word_start.saturating_add(index)) == Search::Stop {
                return Visited::stopped_at(word_start.saturating_add(index));
            }
        }
        next_word = word_index.saturating_add(1);
    }
    let rest_start = words.len().saturating_mul(BYTES_PER_WORD);
    for (index, byte) in rest.iter().enumerate() {
        if *byte == value && found(rest_start.saturating_add(index)) == Search::Stop {
            return Visited::stopped_at(rest_start.saturating_add(index));
        }
    }
    Visited::to_the_end(haystack.len())
}

#[inline(never)]
fn first_word_that_may_hold(words: &[[u8; BYTES_PER_WORD]], repeated: u64) -> Option<usize> {
    words.iter().position(|word| {
        let differences = u64::from_le_bytes(*word) ^ repeated;
        differences.wrapping_sub(EVERY_BYTE_LOW_BIT) & !differences & EVERY_BYTE_HIGH_BIT != 0
    })
}

pub fn match_ends(
    program: &ProgramView<'_>,
    bytes: &RetainedBytes<'_>,
    starts: &PositionSet,
) -> Result<PositionSet, ProgramMalformed> {
    if let Some(run) = program.only_run() {
        return run_ends(run, bytes, starts);
    }
    let reached = through(
        &mut program.steps(),
        bytes,
        starts_beside_what_stands_before(program, bytes, starts)?,
    )?;
    ends_beside_what_stands_after(program, bytes, reached)
}

pub fn each_place_matching(
    program: &ProgramView<'_>,
    placing_step: u32,
    bytes: &RetainedBytes<'_>,
    starts: &PositionSet,
    already_counted: impl Fn(u64) -> bool,
    mut matching: impl FnMut(u64) -> ControlFlow<()>,
) -> Result<ControlFlow<()>, Unverified> {
    let mut steps = program.steps().stopping_before(placing_step)?;
    let places = through(
        &mut steps,
        bytes,
        starts_beside_what_stands_before(program, bytes, starts)?,
    )?;
    let from_the_place = steps.from_the_stop();
    for place in places.positions().filter(|place| !already_counted(*place)) {
        if !bytes.examined.verified() {
            break;
        }
        let reached = through(
            &mut from_the_place.clone(),
            bytes,
            PositionSet::holding(place),
        )?;
        let ends = ends_beside_what_stands_after(program, bytes, reached)?;
        if !bytes.examined.refused() && !ends.is_empty() && matching(place).is_break() {
            return Ok(ControlFlow::Break(()));
        }
    }
    if bytes.examined.refused() {
        return Err(Unverified::WorkSpent);
    }
    Ok(ControlFlow::Continue(()))
}

#[inline]
fn starts_beside_what_stands_before(
    program: &ProgramView<'_>,
    bytes: &RetainedBytes<'_>,
    starts: &PositionSet,
) -> Result<PositionSet, ProgramMalformed> {
    match program.before {
        Some(test) => positions_where_it_holds(test, bytes, starts, Side::Before),
        None => Ok(starts.clone()),
    }
}

#[inline]
fn ends_beside_what_stands_after(
    program: &ProgramView<'_>,
    bytes: &RetainedBytes<'_>,
    ends: PositionSet,
) -> Result<PositionSet, ProgramMalformed> {
    match program.after {
        Some(test) => positions_where_it_holds(test, bytes, &ends, Side::After),
        None => Ok(ends),
    }
}

fn through(
    steps: &mut Steps<'_>,
    bytes: &RetainedBytes<'_>,
    mut positions: PositionSet,
) -> Result<PositionSet, ProgramMalformed> {
    for step in steps {
        if positions.is_empty() {
            return Ok(positions);
        }
        let ranges = positions.ranges().count();
        if !bytes
            .examined
            .compared(ranges.saturating_mul(BYTES_A_STEP_STARTS_FOR))
        {
            return Ok(PositionSet::default());
        }
        positions = apply_step(step?, bytes, &positions)?;
    }
    Ok(positions)
}

fn positions_where_it_holds(
    test: ContextView<'_>,
    bytes: &RetainedBytes<'_>,
    positions: &PositionSet,
    side: Side,
) -> Result<PositionSet, ProgramMalformed> {
    let mut held = PositionSet::default();
    for position in positions.positions() {
        if context_holds(test, bytes, position, side)? {
            held.add_position(position);
        }
    }
    Ok(held)
}

fn run_ends(
    run: MaskedRun<'_>,
    bytes: &RetainedBytes<'_>,
    starts: &PositionSet,
) -> Result<PositionSet, ProgramMalformed> {
    let length = u64::try_from(run.len()).map_err(|_| ProgramMalformed)?;
    let mut ends = PositionSet::default();
    let run = SoughtRun::of(run);
    for range in starts.ranges() {
        find_run_starts(&run, bytes, range, |start| {
            if let Some(end) = start.checked_add(length) {
                ends.add_position(end);
            }
            Search::Continue
        });
    }
    Ok(ends)
}

fn apply_step(
    step: StepView<'_>,
    bytes: &RetainedBytes<'_>,
    positions: &PositionSet,
) -> Result<PositionSet, ProgramMalformed> {
    match step {
        StepView::Bytes(run) => run_ends(run, bytes, positions),
        StepView::OneOf(set) => {
            let mut next = PositionSet::default();
            for position in positions.positions() {
                if !bytes.examined.compared(1) {
                    break;
                }
                let accepted = bytes
                    .byte(position)
                    .is_some_and(|byte| set_in_sequence_contains(set, 0, byte));
                if accepted && let Some(after) = position.checked_add(1) {
                    next.add_position(after);
                }
            }
            Ok(next)
        }
        StepView::Gap { minimum, maximum } => {
            let mut next = PositionSet::default();
            if maximum < minimum {
                return Ok(next);
            }
            for range in positions.ranges() {
                let start = range.start.saturating_add(u64::from(minimum));
                let end = range
                    .end
                    .saturating_add(u64::from(maximum))
                    .min(bytes.object_length.saturating_add(1));
                next.add(start..end);
            }
            Ok(next)
        }
        StepView::Choice(alternatives) => {
            let mut next = Vec::new();
            let more_ranges = positions.ranges().skip(1).count();
            for alternative in alternatives.iter() {
                if !bytes.examined.verified()
                    || more_ranges > 0
                        && !bytes
                            .examined
                            .compared(more_ranges.saturating_mul(BYTES_AN_ALTERNATIVE_STARTS_FOR))
                {
                    break;
                }
                next.extend(run_ends(alternative?, bytes, positions)?.ranges().cloned());
            }
            Ok(PositionSet::of_unordered(next))
        }
        StepView::NoneOf { width, excluded } => {
            let width_in_bytes = usize::try_from(width).map_err(|_| ProgramMalformed)?;
            let mut next = PositionSet::default();
            for position in positions.positions() {
                let Some(window) = bytes.slice(position, width_in_bytes) else {
                    continue;
                };
                let mut is_excluded = false;
                for alternative in excluded.iter() {
                    if !bytes.examined.compared(width_in_bytes) {
                        return Ok(next);
                    }
                    if alternative?.matches(window) {
                        is_excluded = true;
                    }
                }
                if !is_excluded && let Some(after) = position.checked_add(u64::from(width)) {
                    next.add_position(after);
                }
            }
            Ok(next)
        }
        StepView::PrecededBy(test) => {
            positions_where_it_holds(test, bytes, positions, Side::Before)
        }
        StepView::FollowedBy(test) => positions_where_it_holds(test, bytes, positions, Side::After),
        StepView::ByteBeside(beside) => {
            let mut held = PositionSet::default();
            for position in positions.positions() {
                let Some(stands_beside) = holds_beside(beside, bytes, position) else {
                    break;
                };
                if stands_beside {
                    held.add_position(position);
                }
            }
            Ok(held)
        }
    }
}

fn holds_beside(beside: ByteBeside, bytes: &RetainedBytes<'_>, position: u64) -> Option<bool> {
    let nearest = u64::from(beside.nearest);
    let after_the_farthest = u64::from(beside.farthest).saturating_add(1);
    let searched = match beside.side {
        Side::Before => {
            position.saturating_sub(after_the_farthest)..position.saturating_sub(nearest)
        }
        Side::After => {
            position.saturating_add(nearest)
                ..position
                    .saturating_add(after_the_farthest)
                    .min(bytes.object_length)
        }
    };
    let length = usize::try_from(searched.end.saturating_sub(searched.start)).ok()?;
    if !bytes
        .examined
        .compared(length.saturating_add(BYTES_A_COMPARISON_STARTS_FOR))
    {
        return None;
    }
    Some(
        bytes
            .slice(searched.start, length)
            .is_some_and(|window| window.iter().any(|byte| beside.byte.accepts(*byte))),
    )
}

fn context_holds(
    test: ContextView<'_>,
    bytes: &RetainedBytes<'_>,
    position: u64,
    side: Side,
) -> Result<bool, ProgramMalformed> {
    let at_edge = match side {
        Side::Before => position == 0,
        Side::After => position >= bytes.object_length,
    };
    if at_edge {
        return Ok(test.satisfied_at_object_edge());
    }
    let mut seen = false;
    for sets in test.sequences() {
        let sets = sets?;
        let length = sets.len() / 32;
        let first = match side {
            Side::Before => {
                position.checked_sub(u64::try_from(length).map_err(|_| ProgramMalformed)?)
            }
            Side::After => Some(position),
        };
        let window = first.and_then(|first| {
            bytes.slice(first, length).or_else(|| {
                let left = bytes.object_length.checked_sub(first)?;
                let left = usize::try_from(left).ok().filter(|left| *left < length)?;
                test.seen_where_the_object_ends_inside_it()
                    .then(|| bytes.slice(first, left))?
            })
        });
        let Some(window) = window else {
            continue;
        };
        if !bytes
            .examined
            .compared(length.saturating_add(BYTES_A_COMPARISON_STARTS_FOR))
        {
            return Ok(false);
        }
        if window
            .iter()
            .enumerate()
            .all(|(index, byte)| set_in_sequence_contains(sets, index, *byte))
        {
            seen = true;
        }
    }
    Ok(seen != test.negated())
}
