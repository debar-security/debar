use std::cell::Cell;
use std::cmp::Ordering;
use std::ops::Range;

use debar_image::{FactRegion, GlobalsView, PointerNumbering, Width};

use super::globals_between_runs::{GlobalsBetweenRuns, GlobalsWritten};
use super::{ProgramFault, ProgramLimit, RunStop, malformed, stopped_by_the_store};
use crate::program_buffers::{ProgramBuffer, ProgramBuffers};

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

const BOUNCE_BYTES: usize = 4096;

pub enum TextPiece {
    Ended { read: usize, text: usize },
    Continues { read: usize },
}

#[derive(Clone, Copy)]
struct HeldBuffer {
    buffer: ProgramBuffer,
    length: u32,
}

#[derive(Clone, Copy)]
enum Place {
    Held(Span),
    Buffer(HeldBuffer),
}

impl Place {
    fn length(self) -> usize {
        match self {
            Self::Held(span) => span.length,
            Self::Buffer(held) => usize::try_from(held.length).unwrap_or(usize::MAX),
        }
    }
}

pub fn room_in(bytes: &mut Vec<u8>, length: usize) -> Result<&mut [u8], RunStop> {
    if bytes.len() < length {
        bytes.resize(length, 0);
    }
    bytes.get_mut(..length).ok_or_else(malformed)
}

pub struct Memory<'b> {
    store: &'b dyn ProgramBuffers,
    moved: Vec<u8>,
    compared: Vec<u8>,
    buffers: Vec<HeldBuffer>,
    most_visited_per_lookup: Cell<u32>,
    numbering: PointerNumbering,
    held_regions: Vec<u8>,
    globals: Span,
    globals_written: Option<GlobalsWritten>,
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

impl<'b> Memory<'b> {
    pub fn unheld(numbering: PointerNumbering, store: &'b dyn ProgramBuffers) -> Self {
        Self {
            store,
            moved: Vec::new(),
            compared: Vec::new(),
            buffers: Vec::new(),
            most_visited_per_lookup: Cell::new(0),
            numbering,
            held_regions: Vec::new(),
            globals: Span::default(),
            globals_written: None,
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
        store: &'b dyn ProgramBuffers,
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
            ..Self::unheld(numbering, store)
        };
        memory.globals = memory.zeroed_span(globals.length)?;
        for region in facts {
            let span = memory.zeroed_span(region.bytes)?;
            memory.facts.push((region.number, span));
        }
        memory.write_starting_globals(globals)?;
        Ok(memory)
    }

    pub fn globals_last(&mut self, between_runs: &GlobalsBetweenRuns) -> Result<(), RunStop> {
        between_runs.read(|changed| {
            let length = u32::try_from(changed.bytes.len()).map_err(|_| malformed())?;
            let range = self
                .globals
                .within(changed.from, length)
                .ok_or_else(malformed)?;
            self.held_regions
                .get_mut(range)
                .ok_or_else(malformed)?
                .copy_from_slice(&changed.bytes);
            self.globals_written = Some(GlobalsWritten::after(changed));
            Ok(())
        })
    }

    pub fn globals_to_hold(&self) -> Option<(u32, &[u8])> {
        let written = self
            .globals_written
            .as_ref()
            .filter(|globals| globals.is_written)?;
        let length = written.held.end.saturating_sub(written.held.start);
        let range = self.globals.within(written.held.start, length)?;
        Some((written.held.start, self.held_regions.get(range)?))
    }

    #[inline]
    fn writes_to(&mut self, span: Span, offset: u32, length: u32) -> Result<(), RunStop> {
        if self.globals_written.is_some() && span == self.globals && length > 0 {
            return self.writes_globals(offset..offset.saturating_add(length));
        }
        Ok(())
    }

    #[inline(never)]
    fn writes_globals(&mut self, range: Range<u32>) -> Result<(), RunStop> {
        let growth = self
            .globals_written
            .as_ref()
            .map_or(0, |globals| globals.growth_for(&range));
        self.charge(growth)?;
        if let Some(globals) = &mut self.globals_written {
            globals.covers(range);
        }
        Ok(())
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

    fn place(&self, region: i32) -> Option<Place> {
        if region == self.numbering.globals {
            return Some(Place::Held(self.globals));
        }
        if let Some(held) = self.buffer_numbered(region) {
            return Some(Place::Buffer(held));
        }
        if let Some(span) = self.frame_holding(region) {
            return Some(Place::Held(span));
        }
        self.facts
            .iter()
            .find(|(number, _)| *number == region)
            .map(|(_, span)| Place::Held(*span))
    }

    fn buffer_numbered(&self, region: i32) -> Option<HeldBuffer> {
        let index = region.checked_sub(self.numbering.first_buffer)?;
        self.buffers.get(usize::try_from(index).ok()?).copied()
    }

    pub fn allocate(&mut self, length: u32) -> Result<Pointer, RunStop> {
        let number = i32::try_from(self.buffers.len())
            .ok()
            .and_then(|index| self.numbering.first_buffer.checked_add(index))
            .ok_or(RunStop::Fault(ProgramFault::FrameNumbersExhausted))?;
        let buffer = self.store.allocate(length).map_err(stopped_by_the_store)?;
        self.buffers.push(HeldBuffer { buffer, length });
        Ok(Pointer::composed(number, 0))
    }

    pub fn store(&self) -> &'b dyn ProgramBuffers {
        self.store
    }

    pub fn is_a_buffer(&self, pointer: Pointer) -> bool {
        self.buffer_numbered(pointer.region()).is_some()
    }

    pub fn first_buffer(&self) -> Option<ProgramBuffer> {
        self.buffers.first().map(|held| held.buffer)
    }

    fn located(&self, pointer: Pointer, length: u32) -> Result<(Place, u32), RunStop> {
        let place = self.place(pointer.region()).ok_or_else(outside)?;
        let size = u32::try_from(place.length()).map_err(|_| outside())?;
        let offset = pointer.offset();
        if offset < size
            && length <= size
            && offset.checked_add(length).is_some_and(|end| end <= size)
        {
            Ok((place, offset))
        } else {
            Err(outside())
        }
    }

    pub fn read(&self, pointer: Pointer, into: &mut [u8]) -> Result<(), RunStop> {
        let length = u32::try_from(into.len()).map_err(|_| outside())?;
        match self.located(pointer, length)? {
            (Place::Held(span), offset) => {
                let range = span.within(offset, length).ok_or_else(outside)?;
                into.copy_from_slice(self.held_regions.get(range).ok_or_else(outside)?);
                Ok(())
            }
            (Place::Buffer(held), offset) => self
                .store
                .read(held.buffer, offset, into)
                .map_err(stopped_by_the_store),
        }
    }

    pub fn write(&mut self, pointer: Pointer, bytes: &[u8]) -> Result<(), RunStop> {
        let length = u32::try_from(bytes.len()).map_err(|_| outside())?;
        match self.located(pointer, length)? {
            (Place::Held(span), offset) => {
                let range = span.within(offset, length).ok_or_else(outside)?;
                self.writes_to(span, offset, length)?;
                self.held_regions
                    .get_mut(range)
                    .ok_or_else(outside)?
                    .copy_from_slice(bytes);
                Ok(())
            }
            (Place::Buffer(held), offset) => self
                .store
                .write(held.buffer, offset, bytes)
                .map_err(stopped_by_the_store),
        }
    }

    pub fn fill(&mut self, pointer: Pointer, length: u32, byte: u8) -> Result<(), RunStop> {
        match self.located(pointer, length)? {
            (Place::Held(span), offset) => {
                let range = span.within(offset, length).ok_or_else(outside)?;
                self.writes_to(span, offset, length)?;
                self.held_regions
                    .get_mut(range)
                    .ok_or_else(outside)?
                    .fill(byte);
                Ok(())
            }
            (Place::Buffer(_), _) => {
                let longest = usize::try_from(length)
                    .unwrap_or(usize::MAX)
                    .min(BOUNCE_BYTES);
                let filled = vec![byte; longest];
                for (at, piece) in Pieces::of(length).forwards() {
                    let bytes = filled.get(..piece).ok_or_else(outside)?;
                    self.write(pointer.moved_within_region(at), bytes)?;
                }
                Ok(())
            }
        }
    }

    pub fn copy_bytes(&mut self, to: Pointer, from: Pointer, length: u32) -> Result<(), RunStop> {
        let (target, target_offset) = self.located(to, length)?;
        let (source, source_offset) = self.located(from, length)?;
        if let (Place::Held(target_span), Place::Held(source_span)) = (target, source) {
            let target = target_span
                .within(target_offset, length)
                .ok_or_else(outside)?;
            let source = source_span
                .within(source_offset, length)
                .ok_or_else(outside)?;
            if source.end.max(target.end) > self.held_regions.len() {
                return Err(outside());
            }
            self.writes_to(target_span, target_offset, length)?;
            self.held_regions.copy_within(source, target.start);
            return Ok(());
        }
        let pieces = Pieces::of(length);
        let mut moved = std::mem::take(&mut self.moved);
        let mut move_one = |(at, piece): (i32, usize)| {
            let held = room_in(&mut moved, piece)?;
            self.read(from.moved_within_region(at), held)?;
            self.write(to.moved_within_region(at), held)
        };
        let done = if to.region() == from.region() && target_offset > source_offset {
            pieces.backwards().try_for_each(&mut move_one)
        } else {
            pieces.forwards().try_for_each(&mut move_one)
        };
        self.moved = moved;
        done
    }

    pub fn compare(
        &mut self,
        left: Pointer,
        right: Pointer,
        length: u32,
    ) -> Result<Ordering, RunStop> {
        let (left_place, left_offset) = self.located(left, length)?;
        let (right_place, right_offset) = self.located(right, length)?;
        if let (Place::Held(left_span), Place::Held(right_span)) = (left_place, right_place) {
            let held = |span: Span, offset| {
                span.within(offset, length)
                    .and_then(|range| self.held_regions.get(range))
                    .ok_or_else(outside)
            };
            return Ok(held(left_span, left_offset)?.cmp(held(right_span, right_offset)?));
        }
        let mut left_bytes = std::mem::take(&mut self.moved);
        let mut right_bytes = std::mem::take(&mut self.compared);
        let order = self.compared_by_pieces(
            (left, &mut left_bytes),
            (right, &mut right_bytes),
            &Pieces::of(length),
        );
        (self.moved, self.compared) = (left_bytes, right_bytes);
        order
    }

    fn compared_by_pieces(
        &self,
        (left, left_bytes): (Pointer, &mut Vec<u8>),
        (right, right_bytes): (Pointer, &mut Vec<u8>),
        pieces: &Pieces,
    ) -> Result<Ordering, RunStop> {
        for (at, piece) in pieces.forwards() {
            let held_left = room_in(left_bytes, piece)?;
            self.read(left.moved_within_region(at), held_left)?;
            let held_right = room_in(right_bytes, piece)?;
            self.read(right.moved_within_region(at), held_right)?;
            let order = (*held_left).cmp(&*held_right);
            if order != Ordering::Equal {
                return Ok(order);
            }
        }
        Ok(Ordering::Equal)
    }

    pub fn held_bytes_in(&self, range: Range<usize>) -> Option<&[u8]> {
        self.held_regions.get(range)
    }

    pub fn held_range(
        &self,
        pointer: Pointer,
        length: u32,
    ) -> Result<Option<Range<usize>>, RunStop> {
        match self.located(pointer, length)? {
            (Place::Held(span), offset) => {
                span.within(offset, length).ok_or_else(outside).map(Some)
            }
            (Place::Buffer(_), _) => Ok(None),
        }
    }

    pub fn held_bytes_mut(
        &mut self,
        pointer: Pointer,
        length: u32,
    ) -> Result<Option<&mut [u8]>, RunStop> {
        match self.located(pointer, length)? {
            (Place::Held(span), offset) => {
                let range = span.within(offset, length).ok_or_else(outside)?;
                self.writes_to(span, offset, length)?;
                Ok(Some(self.held_regions.get_mut(range).ok_or_else(outside)?))
            }
            (Place::Buffer(_), _) => Ok(None),
        }
    }

    pub fn region_length(&self, pointer: Pointer) -> Result<u32, RunStop> {
        self.place(pointer.region())
            .and_then(|place| u32::try_from(place.length()).ok())
            .ok_or_else(outside)
    }

    pub fn check(&self, pointer: Pointer, length: u32) -> Result<(), RunStop> {
        self.located(pointer, length).map(|_| ())
    }

    pub fn check_start(&self, pointer: Pointer) -> Result<(), RunStop> {
        if pointer.offset() < self.region_length(pointer)? {
            Ok(())
        } else {
            Err(outside())
        }
    }

    pub fn text_piece(&self, pointer: Pointer, into: &mut [u8]) -> Result<TextPiece, RunStop> {
        let unreadable = || RunStop::Fault(ProgramFault::NameUnreadable);
        let place = self.place(pointer.region()).ok_or_else(unreadable)?;
        let size = u32::try_from(place.length()).map_err(|_| unreadable())?;
        let left = size
            .checked_sub(pointer.offset())
            .filter(|left| *left > 0)
            .ok_or_else(unreadable)?;
        let read = usize::try_from(left).unwrap_or(usize::MAX).min(into.len());
        let held = into.get_mut(..read).ok_or_else(unreadable)?;
        self.read(pointer, held)?;
        Ok(match held.iter().position(|byte| *byte == 0) {
            Some(end) => TextPiece::Ended { read, text: end },
            None => TextPiece::Continues { read },
        })
    }

    pub fn hold(&mut self, bytes: u64) -> Result<(), RunStop> {
        self.charge(bytes)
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
            .get(start..start.checked_add(WIDEST_VALUE_BYTES)?)?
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
            .get_mut(start..start.checked_add(WIDEST_VALUE_BYTES)?)?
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
            .get(start..start.checked_add(WIDEST_VALUE_BYTES)?)?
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

struct Pieces {
    length: usize,
    count: usize,
}

impl Pieces {
    fn of(length: u32) -> Self {
        let length = usize::try_from(length).unwrap_or(0);
        Self {
            length,
            count: length.div_ceil(BOUNCE_BYTES),
        }
    }

    fn nth(&self, index: usize) -> (i32, usize) {
        let at = index.saturating_mul(BOUNCE_BYTES);
        (
            i32::try_from(at).unwrap_or(i32::MAX),
            self.length.saturating_sub(at).min(BOUNCE_BYTES),
        )
    }

    fn forwards(&self) -> impl Iterator<Item = (i32, usize)> + '_ {
        (0..self.count).map(|index| self.nth(index))
    }

    fn backwards(&self) -> impl Iterator<Item = (i32, usize)> + '_ {
        (0..self.count).rev().map(|index| self.nth(index))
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
