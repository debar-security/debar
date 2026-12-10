use std::cell::Cell;
use std::ops::Range;

use debar_image::{FactRegion, GlobalsView, PointerNumbering, Width};

use super::{ProgramFault, ProgramLimit, RunStop, malformed};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Pointer(pub u64);

impl Pointer {
    pub fn composed(region: i32, offset: u32) -> Self {
        Self((u64::from(region.cast_unsigned()) << 32) | u64::from(offset))
    }

    pub fn region(self) -> i32 {
        u32::try_from(self.0 >> 32).unwrap_or(0).cast_signed()
    }

    pub fn offset(self) -> u32 {
        u32::try_from(self.0 & u64::from(u32::MAX)).unwrap_or(0)
    }

    pub fn moved_within_region(self, by: i32) -> Self {
        Self::composed(self.region(), self.offset().wrapping_add_signed(by))
    }

    pub fn moved(self, by: i32) -> Self {
        let offset = self.offset().cast_signed().wrapping_add(by);
        let high = self.0 & !u64::from(u32::MAX);
        Self(high.wrapping_add(i64::from(offset).cast_unsigned()))
    }
}

const NUMBER_RUN_BYTES: u64 = 24;
const WIDEST_VALUE_BYTES: usize = 8;

#[derive(Clone, Copy)]
struct IssueRun {
    first: u64,
    step: u64,
    count: u64,
}

impl IssueRun {
    fn starting_at(issue: u64) -> Self {
        Self {
            first: issue,
            step: 0,
            count: 1,
        }
    }

    fn last(self) -> u64 {
        self.first
            .saturating_add(self.step.saturating_mul(self.count.saturating_sub(1)))
    }

    fn holds(self, issue: u64) -> bool {
        let Some(distance) = issue.checked_sub(self.first) else {
            return false;
        };
        if self.step == 0 {
            return distance == 0;
        }
        distance.is_multiple_of(self.step)
            && distance
                .checked_div(self.step)
                .is_some_and(|index| index < self.count)
    }

    fn extended_by(&mut self, issue: u64) -> bool {
        let step = issue.saturating_sub(self.last());
        if self.count == 1 || self.step == step {
            self.step = step;
            self.count = self.count.saturating_add(1);
            true
        } else {
            false
        }
    }
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
struct Span {
    start: usize,
    length: usize,
}

impl Span {
    const NO_FRAME: Self = Self {
        start: usize::MAX,
        length: 0,
    };

    fn end(self) -> usize {
        self.start.saturating_add(self.length)
    }

    fn within(self, offset: u32, length: u32) -> Option<Range<usize>> {
        let offset = usize::try_from(offset).ok()?;
        let end = offset.checked_add(usize::try_from(length).ok()?)?;
        (end <= self.length)
            .then(|| self.start.saturating_add(offset)..self.start.saturating_add(end))
    }

    fn after(self, offset: u32) -> Option<Range<usize>> {
        let offset = usize::try_from(offset).ok()?;
        (offset <= self.length).then(|| self.start.saturating_add(offset)..self.end())
    }
}

pub struct Frame {
    first_issues: IssueRun,
    later_issues: Vec<IssueRun>,
    region: i32,
    span: Span,
    pub function: u32,
    pub resume_at: u32,
    pub result_slot: u32,
}

impl Frame {
    fn issue_runs(&self) -> usize {
        self.later_issues.len().saturating_add(1)
    }

    fn issue_run(&self, index: usize) -> Option<IssueRun> {
        match index.checked_sub(1) {
            None => Some(self.first_issues),
            Some(later) => self.later_issues.get(later).copied(),
        }
    }

    fn first_issue(&self) -> u64 {
        self.first_issues.first
    }

    fn last_issue(&self) -> u64 {
        self.later_issues
            .last()
            .unwrap_or(&self.first_issues)
            .last()
    }

    fn holds(&self, issue: u64, visited: &mut u32) -> bool {
        let run = first_not_before(
            self.issue_runs(),
            |index| self.issue_run(index).is_some_and(|run| run.last() < issue),
            visited,
        );
        self.issue_run(run).is_some_and(|run| run.holds(issue))
    }

    fn renumber(&mut self, issue: u64, region: i32) -> bool {
        self.region = region;
        let last = self
            .later_issues
            .last_mut()
            .unwrap_or(&mut self.first_issues);
        if last.extended_by(issue) {
            return false;
        }
        self.later_issues.push(IssueRun::starting_at(issue));
        true
    }
}

fn first_not_before(count: usize, before: impl Fn(usize) -> bool, visited: &mut u32) -> usize {
    let (mut low, mut high) = (0usize, count);
    while low < high {
        let middle = low.saturating_add(high.saturating_sub(low).checked_div(2).unwrap_or(0));
        *visited = visited.saturating_add(1);
        if before(middle) {
            low = middle.saturating_add(1);
        } else {
            high = middle;
        }
    }
    low
}

pub struct Memory {
    most_visited_per_lookup: Cell<u32>,
    numbering: PointerNumbering,
    held_regions: Vec<u8>,
    globals: Span,
    facts: Vec<(i32, Span)>,
    pub frames: Vec<Frame>,
    current: Span,
    issued: u64,
    held: u64,
    state_budget: u64,
}

fn bytes_of(length: usize) -> u64 {
    u64::try_from(length).unwrap_or(u64::MAX)
}

fn outside() -> RunStop {
    RunStop::Fault(ProgramFault::OutsideRegion)
}

impl Memory {
    pub fn unheld(numbering: PointerNumbering) -> Self {
        Self {
            most_visited_per_lookup: Cell::new(0),
            numbering,
            held_regions: Vec::new(),
            globals: Span::default(),
            facts: Vec::new(),
            frames: Vec::new(),
            current: Span::NO_FRAME,
            issued: 0,
            held: 0,
            state_budget: 0,
        }
    }

    pub fn new(
        numbering: PointerNumbering,
        globals: GlobalsView<'_>,
        facts: &[FactRegion],
        state_budget: u64,
    ) -> Result<Self, RunStop> {
        let held = facts
            .iter()
            .fold(u64::from(globals.length), |held, region| {
                held.saturating_add(u64::from(region.bytes))
            });
        if held > state_budget {
            return Err(RunStop::Limit(ProgramLimit::State));
        }
        let mut memory = Self {
            held,
            state_budget,
            ..Self::unheld(numbering)
        };
        memory.globals = memory.zeroed_span(globals.length)?;
        for region in facts {
            let span = memory.zeroed_span(region.bytes)?;
            memory.facts.push((region.number, span));
        }
        memory.write_starting_globals(globals)?;
        Ok(memory)
    }

    fn regions_end(&self) -> usize {
        self.held_regions.len().saturating_sub(WIDEST_VALUE_BYTES)
    }

    fn zeroed_span(&mut self, bytes: u32) -> Result<Span, RunStop> {
        let state = || RunStop::Limit(ProgramLimit::State);
        let length = usize::try_from(bytes).map_err(|_| state())?;
        let start = self.regions_end();
        let end = start
            .checked_add(length)
            .and_then(|end| end.checked_add(WIDEST_VALUE_BYTES))
            .ok_or_else(state)?;
        if end > self.held_regions.capacity() {
            let budget = usize::try_from(self.state_budget)
                .unwrap_or(usize::MAX)
                .saturating_add(WIDEST_VALUE_BYTES);
            let grown = self
                .held_regions
                .capacity()
                .saturating_mul(2)
                .min(budget)
                .max(end);
            self.held_regions
                .try_reserve_exact(grown.saturating_sub(self.held_regions.len()))
                .map_err(|_| state())?;
        }
        if let Some(spare) = self.held_regions.get_mut(start..) {
            spare.fill(0);
        }
        self.held_regions.resize(end, 0);
        Ok(Span { start, length })
    }

    fn write_starting_globals(&mut self, globals: GlobalsView<'_>) -> Result<(), RunStop> {
        for span in globals.spans() {
            let (offset, written) = span.map_err(|_| malformed())?;
            let length = u32::try_from(written.len()).map_err(|_| malformed())?;
            let range = self.globals.within(offset, length).ok_or_else(malformed)?;
            self.held_regions
                .get_mut(range)
                .ok_or_else(malformed)?
                .copy_from_slice(written);
        }
        Ok(())
    }

    pub fn fact_bytes_mut(&mut self, index: usize) -> Option<&mut [u8]> {
        let (_, span) = self.facts.get(index)?;
        self.held_regions.get_mut(span.start..span.end())
    }

    pub fn held_bytes(&self) -> u64 {
        self.held
    }

    pub fn most_frames_visited_per_lookup(&self) -> u32 {
        self.most_visited_per_lookup.get()
    }

    fn frame_number(&self, issue: u64) -> Option<i32> {
        let issue = i64::try_from(issue).ok()?;
        i64::from(self.numbering.frame_step)
            .checked_mul(issue)?
            .checked_add(i64::from(self.numbering.first_frame))
            .and_then(|number| i32::try_from(number).ok())
    }

    fn issue_of(&self, region: i32) -> Option<u64> {
        let step = i64::from(self.numbering.frame_step);
        let distance = i64::from(region).checked_sub(i64::from(self.numbering.first_frame))?;
        let issue = if step == 0 {
            (distance == 0).then_some(0)?
        } else {
            (distance.checked_rem(step)? == 0).then(|| distance.checked_div(step))??
        };
        u64::try_from(issue)
            .ok()
            .filter(|issue| *issue < self.issued)
    }

    fn issue_frame_number(&mut self) -> Result<(u64, i32), RunStop> {
        let issue = self.issued;
        let region = self
            .frame_number(issue)
            .ok_or(RunStop::Fault(ProgramFault::FrameNumbersExhausted))?;
        self.issued = issue.saturating_add(1);
        Ok((issue, region))
    }

    fn charge(&mut self, bytes: u64) -> Result<(), RunStop> {
        let held = self.held.saturating_add(bytes);
        if held > self.state_budget {
            return Err(RunStop::Limit(ProgramLimit::State));
        }
        self.held = held;
        Ok(())
    }

    pub fn push_frame(&mut self, frame_bytes: u32, function: u32) -> Result<(), RunStop> {
        self.charge(u64::from(frame_bytes).saturating_add(NUMBER_RUN_BYTES))?;
        let span = self.zeroed_span(frame_bytes)?;
        let (issue, region) = self.issue_frame_number()?;
        self.frames.push(Frame {
            first_issues: IssueRun::starting_at(issue),
            later_issues: Vec::new(),
            region,
            span,
            function,
            resume_at: 0,
            result_slot: 0,
        });
        self.current = span;
        Ok(())
    }

    pub fn pop_frame(&mut self) -> Result<(), RunStop> {
        let frame = self
            .frames
            .pop()
            .ok_or(RunStop::Fault(ProgramFault::Malformed))?;
        let runs = bytes_of(frame.issue_runs());
        self.held = self
            .held
            .saturating_sub(bytes_of(frame.span.length))
            .saturating_sub(runs.saturating_mul(NUMBER_RUN_BYTES));
        self.held_regions
            .truncate(frame.span.start.saturating_add(WIDEST_VALUE_BYTES));
        self.current = self
            .frames
            .last()
            .map_or(Span::NO_FRAME, |caller| caller.span);
        if self.numbering.renumbered_on_return && !self.frames.is_empty() {
            let (issue, region) = self.issue_frame_number()?;
            let grew = self
                .frames
                .last_mut()
                .is_some_and(|caller| caller.renumber(issue, region));
            if grew {
                self.charge(NUMBER_RUN_BYTES)?;
            }
        }
        Ok(())
    }

    pub fn current_frame_mut(&mut self) -> Result<&mut Frame, RunStop> {
        self.frames.last_mut().ok_or_else(malformed)
    }

    pub fn current_bytes_mut(&mut self) -> Option<&mut [u8]> {
        self.held_regions
            .get_mut(self.current.start..self.current.end())
    }

    pub fn frame_address(&self, offset: u32) -> Result<Pointer, RunStop> {
        let frame = self.frames.last().ok_or_else(malformed)?;
        Ok(Pointer::composed(frame.region, offset))
    }

    fn frame_holding(&self, region: i32) -> Option<Span> {
        let issue = self.issue_of(region)?;
        let mut visited = 0u32;
        let frame = first_not_before(
            self.frames.len(),
            |index| {
                self.frames
                    .get(index)
                    .is_some_and(|frame| frame.last_issue() < issue)
            },
            &mut visited,
        );
        let held = self
            .frames
            .get(frame)
            .filter(|found| found.first_issue() <= issue && found.holds(issue, &mut visited))
            .map(|found| found.span);
        self.most_visited_per_lookup
            .set(self.most_visited_per_lookup.get().max(visited));
        held
    }

    fn region(&self, region: i32) -> Option<Span> {
        if region == self.numbering.globals {
            return Some(self.globals);
        }
        if let Some(span) = self.frame_holding(region) {
            return Some(span);
        }
        self.facts
            .iter()
            .find(|(number, _)| *number == region)
            .map(|(_, span)| *span)
    }

    pub fn held_bytes_in(&self, range: Range<usize>) -> Option<&[u8]> {
        self.held_regions.get(range)
    }

    pub fn range_at(&self, pointer: Pointer, length: u32) -> Result<Range<usize>, RunStop> {
        self.region(pointer.region())
            .and_then(|span| span.within(pointer.offset(), length))
            .ok_or_else(outside)
    }

    pub fn copy_bytes(&mut self, to: Pointer, from: Pointer, length: u32) -> Result<(), RunStop> {
        let target = self.range_at(to, length)?;
        let source = self.range_at(from, length)?;
        if source.end.max(target.end) > self.held_regions.len() {
            return Err(outside());
        }
        self.held_regions.copy_within(source, target.start);
        Ok(())
    }

    pub fn region_length(&self, pointer: Pointer) -> Result<u32, RunStop> {
        self.region(pointer.region())
            .and_then(|span| u32::try_from(span.length).ok())
            .ok_or_else(outside)
    }

    pub fn check(&self, pointer: Pointer, length: u32) -> Result<(), RunStop> {
        let size = self.region_length(pointer)?;
        let offset = pointer.offset();
        if offset < size
            && length <= size
            && offset.checked_add(length).is_some_and(|end| end <= size)
        {
            Ok(())
        } else {
            Err(outside())
        }
    }

    pub fn check_start(&self, pointer: Pointer) -> Result<(), RunStop> {
        if pointer.offset() < self.region_length(pointer)? {
            Ok(())
        } else {
            Err(outside())
        }
    }

    pub fn bytes_at(&self, pointer: Pointer, length: u32) -> Result<&[u8], RunStop> {
        let range = self.range_at(pointer, length)?;
        self.held_regions.get(range).ok_or_else(outside)
    }

    pub fn bytes_at_mut(&mut self, pointer: Pointer, length: u32) -> Result<&mut [u8], RunStop> {
        let range = self.range_at(pointer, length)?;
        self.held_regions.get_mut(range).ok_or_else(outside)
    }

    pub fn text_at(&self, pointer: Pointer) -> Result<Vec<u8>, RunStop> {
        let unreadable = || RunStop::Fault(ProgramFault::NameUnreadable);
        let from = self
            .region(pointer.region())
            .and_then(|span| span.after(pointer.offset()))
            .and_then(|range| self.held_regions.get(range))
            .ok_or_else(unreadable)?;
        let end = from
            .iter()
            .position(|byte| *byte == 0)
            .ok_or_else(unreadable)?;
        Ok(from.get(..end).unwrap_or_default().to_vec())
    }

    #[inline]
    pub fn read_frame(&self, offset: u32, width: Width) -> Option<u64> {
        let held = self
            .top_frame_tail(offset, width)?
            .first_chunk::<WIDEST_VALUE_BYTES>()?;
        Some(u64::from_le_bytes(*held) & value_mask(width))
    }

    #[inline]
    pub fn read_fitted_frame(&self, offset: u32, width: Width) -> Option<u64> {
        let start = self
            .current
            .start
            .checked_add(usize::try_from(offset).ok()?)?;
        let held = self
            .held_regions
            .get(start..)?
            .first_chunk::<WIDEST_VALUE_BYTES>()?;
        Some(u64::from_le_bytes(*held) & value_mask(width))
    }

    #[inline]
    pub fn write_fitted_frame(&mut self, offset: u32, width: Width, value: u64) -> Option<()> {
        let start = self
            .current
            .start
            .checked_add(usize::try_from(offset).ok()?)?;
        let into = self
            .held_regions
            .get_mut(start..)?
            .first_chunk_mut::<WIDEST_VALUE_BYTES>()?;
        merge_into(into, width, value);
        Some(())
    }

    #[inline]
    fn top_frame_tail(&self, offset: u32, width: Width) -> Option<&[u8]> {
        let tail = self.held_regions.get(
            self.current
                .start
                .checked_add(usize::try_from(offset).ok()?)?..,
        )?;
        fits_in_top_frame(tail.len(), offset, width).then_some(tail)
    }

    #[inline]
    fn top_frame_tail_mut(&mut self, offset: u32, width: Width) -> Option<&mut [u8]> {
        let tail = self.held_regions.get_mut(
            self.current
                .start
                .checked_add(usize::try_from(offset).ok()?)?..,
        )?;
        fits_in_top_frame(tail.len(), offset, width).then_some(tail)
    }

    #[inline]
    pub fn read_frame_below(&self, offset: u32, width: Width) -> Option<u64> {
        let caller = self
            .frames
            .len()
            .checked_sub(2)
            .and_then(|index| self.frames.get(index))?;
        self.read_width(caller.span, offset, width, Alignment::Aligned)
    }

    #[inline]
    pub fn read_global(&self, offset: u32, width: Width) -> Option<u64> {
        self.read_width(self.globals, offset, width, Alignment::Any)
    }

    #[inline]
    fn read_width(
        &self,
        span: Span,
        offset: u32,
        width: Width,
        alignment: Alignment,
    ) -> Option<u64> {
        let start = span.start_of(offset, width, alignment)?;
        let held = self
            .held_regions
            .get(start..)?
            .first_chunk::<WIDEST_VALUE_BYTES>()?;
        Some(u64::from_le_bytes(*held) & value_mask(width))
    }

    #[inline]
    pub fn write_frame(&mut self, offset: u32, width: Width, value: u64) -> Option<()> {
        let into = self
            .top_frame_tail_mut(offset, width)?
            .first_chunk_mut::<WIDEST_VALUE_BYTES>()?;
        merge_into(into, width, value);
        Some(())
    }
}

#[inline]
fn merge_into(into: &mut [u8; WIDEST_VALUE_BYTES], width: Width, value: u64) {
    let mask = written_mask(width);
    let merged = (u64::from_le_bytes(*into) & !mask) | (value & mask);
    *into = merged.to_le_bytes();
}

#[inline]
fn fits_in_top_frame(tail: usize, offset: u32, width: Width) -> bool {
    let bytes = width.bytes();
    let aligned = offset & bytes.wrapping_sub(1) == 0;
    let needed = usize::try_from(bytes)
        .ok()
        .and_then(|bytes| bytes.checked_add(WIDEST_VALUE_BYTES));
    aligned && needed.is_some_and(|needed| tail >= needed)
}

#[inline]
pub fn value_mask(width: Width) -> u64 {
    match width {
        Width::Bit => 1,
        Width::Byte => u64::from(u8::MAX),
        Width::Half => u64::from(u16::MAX),
        Width::Word => u64::from(u32::MAX),
        Width::Double => u64::MAX,
    }
}

#[inline]
fn written_mask(width: Width) -> u64 {
    match width {
        Width::Bit | Width::Byte => u64::from(u8::MAX),
        Width::Half => u64::from(u16::MAX),
        Width::Word => u64::from(u32::MAX),
        Width::Double => u64::MAX,
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Alignment {
    Aligned,
    Any,
}

impl Span {
    #[inline]
    fn start_of(self, offset: u32, width: Width, alignment: Alignment) -> Option<usize> {
        let bytes = width.bytes();
        let misaligned = alignment == Alignment::Aligned && offset & bytes.wrapping_sub(1) != 0;
        let offset = usize::try_from(offset).ok()?;
        let end = offset.checked_add(usize::try_from(bytes).ok()?)?;
        if misaligned || end > self.length {
            return None;
        }
        self.start.checked_add(offset)
    }
}

#[inline]
pub fn value_of(bytes: &[u8], width: Width) -> u64 {
    match width {
        Width::Bit => bytes.first().map_or(0, |byte| u64::from(byte & 1)),
        Width::Byte => bytes.first().map_or(0, |byte| u64::from(*byte)),
        Width::Half => bytes
            .first_chunk::<2>()
            .map_or(0, |held| u64::from(u16::from_le_bytes(*held))),
        Width::Word => bytes
            .first_chunk::<4>()
            .map_or(0, |held| u64::from(u32::from_le_bytes(*held))),
        Width::Double => bytes
            .first_chunk::<8>()
            .map_or(0, |held| u64::from_le_bytes(*held)),
    }
}

#[inline]
pub fn write_value(into: &mut [u8], value: u64) {
    let written = value.to_le_bytes();
    let length = into.len().min(written.len());
    if let (Some(into), Some(from)) = (into.get_mut(..length), written.get(..length)) {
        into.copy_from_slice(from);
    }
}
