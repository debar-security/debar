use std::cell::Cell;
use std::cmp::Ordering;
use std::ops::Range;

use debar_platform::input::ObjectBytes;

use debar_image::{FactRegion, GlobalsView, PointerNumbering, Width};

use super::done_buffers::{DoneBuffers, RoomTaken};
use super::lent_regions::{Lent, LentBytes, LentRegion, LentRegions, Loan};
use super::priced_store::PricedStore;
use super::stored_blocks::Block;
use super::work_of_a_run::{ByteWork, WorkOfARun};
use super::{ProgramFault, ProgramLimit, RunStop, malformed};
use crate::program_buffers::{ProgramBuffer, bytes_in_whole_pages};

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
    last_issue: u64,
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

    fn holds(&self, issue: u64) -> bool {
        if self.first_issues.last() >= issue {
            return self.first_issues.holds(issue);
        }
        let run = self.later_issues.partition_point(|run| run.last() < issue);
        self.later_issues
            .get(run)
            .is_some_and(|run| run.holds(issue))
    }

    fn renumber(&mut self, issue: u64, region: i32) -> bool {
        self.region = region;
        self.last_issue = issue;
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

fn halvings_to_search(count: usize) -> u32 {
    usize::BITS.saturating_sub(count.leading_zeros())
}

const BOUNCE_BYTES: usize = 4096;
const FRAMES_VISITED_PER_UNIT: u32 = 4;
const VIEW_READ_WORK: u64 = 2;
const DONE_BUFFER_WORK: u64 = 3;

pub enum TextPiece {
    Ended { read: usize, text: usize },
    Continues { read: usize },
}

#[derive(Clone, Copy)]
struct StoredRegion {
    block: Block,
    length: u32,
}

impl StoredRegion {
    fn at(self, offset: u32) -> Block {
        Block {
            buffer: self.block.buffer,
            at: self.block.at.saturating_add(offset),
        }
    }
}

#[derive(Clone, Copy)]
enum Place {
    Held(Span),
    Buffer(StoredRegion),
    View(View),
}

#[derive(Clone, Copy)]
struct View {
    number: u32,
    length: u32,
    bytes: ViewedBytes,
}

#[derive(Clone, Copy)]
enum ViewedBytes {
    OfTheObject { at: u32 },
    SharedUntilWritten(Block),
}

impl Place {
    fn length(self) -> usize {
        match self {
            Self::Held(span) => span.length,
            Self::Buffer(StoredRegion { length, .. }) | Self::View(View { length, .. }) => {
                usize::try_from(length).unwrap_or(usize::MAX)
            }
        }
    }
}

#[derive(Clone, Copy)]
pub struct Located {
    place: Place,
    offset: u32,
}

impl Located {
    fn moved(self, by: u32) -> Self {
        Self {
            place: self.place,
            offset: self.offset.saturating_add(by),
        }
    }

    fn lies_onwards_in_the_buffer_of(self, other: Self) -> bool {
        match (self.place, other.place) {
            (Place::Buffer(held), Place::Buffer(others)) => {
                let (at, others_at) = (held.at(self.offset), others.at(other.offset));
                at.buffer == others_at.buffer && at.at > others_at.at
            }
            _ => false,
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
    store: PricedStore<'b>,
    object: &'b dyn ObjectBytes,
    moved: Vec<u8>,
    compared: Vec<u8>,
    buffers: Vec<StoredRegion>,
    lent: Option<Box<LentRegions>>,
    done: Option<Box<DoneBuffers>>,
    first_taken: Option<ProgramBuffer>,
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

#[inline]
fn within(place: Option<Place>, offset: u32, length: u32) -> Result<Located, RunStop> {
    let place = place.ok_or_else(outside)?;
    let size = u32::try_from(place.length()).map_err(|_| outside())?;
    if offset < size && length <= size && offset.checked_add(length).is_some_and(|end| end <= size)
    {
        Ok(Located { place, offset })
    } else {
        Err(outside())
    }
}

impl<'b> Memory<'b> {
    pub fn unheld(
        numbering: PointerNumbering,
        store: PricedStore<'b>,
        object: &'b dyn ObjectBytes,
    ) -> Self {
        Self {
            store,
            object,
            moved: Vec::new(),
            compared: Vec::new(),
            buffers: Vec::new(),
            lent: None,
            done: None,
            first_taken: None,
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

    #[inline]
    pub fn work(&self) -> &WorkOfARun<'b> {
        &self.store.work
    }

    pub fn hold_fixed_state(
        &mut self,
        globals: GlobalsView<'_>,
        facts: &[FactRegion],
        state_budget: u64,
    ) -> Result<(), RunStop> {
        let held = facts
            .iter()
            .fold(u64::from(globals.length), |held, region| {
                held.saturating_add(u64::from(region.bytes))
            });
        if held > state_budget {
            return Err(RunStop::Limit(ProgramLimit::State));
        }
        self.held = held;
        self.state_budget = state_budget;
        self.globals = self.zeroed_span(globals.length)?;
        for region in facts {
            let span = self.zeroed_span(region.bytes)?;
            self.facts.push((region.number, span));
        }
        self.write_starting_globals(globals)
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

    #[inline]
    fn issue_of(&self, region: i32) -> Option<u64> {
        let step = i64::from(self.numbering.frame_step);
        let distance = i64::from(region).checked_sub(i64::from(self.numbering.first_frame))?;
        let issue = match step {
            0 => (distance == 0).then_some(0)?,
            1 => distance,
            -1 => distance.checked_neg()?,
            _ => (distance.checked_rem(step)? == 0).then(|| distance.checked_div(step))??,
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
            last_issue: issue,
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

    #[inline]
    fn frame_holding(&self, region: i32) -> Option<Span> {
        let issue = self.issue_of(region)?;
        let found = self
            .frames
            .partition_point(|frame| frame.last_issue < issue);
        let frame = self.frames.get(found)?;
        self.owe_for_a_search(frame.later_issues.len());
        (frame.first_issues.first <= issue && frame.holds(issue)).then_some(frame.span)
    }

    #[inline]
    fn owe_for_a_search(&self, later_issues: usize) {
        let visited =
            halvings_to_search(self.frames.len()).saturating_add(halvings_to_search(later_issues));
        if visited > self.most_visited_per_lookup.get() {
            self.most_visited_per_lookup.set(visited);
        }
        if visited >= FRAMES_VISITED_PER_UNIT {
            self.store
                .work
                .owe(u64::from(visited / FRAMES_VISITED_PER_UNIT));
        }
    }

    #[inline]
    fn place(&self, region: i32) -> Result<Option<Place>, RunStop> {
        if region == self.numbering.globals {
            return Ok(Some(Place::Held(self.globals)));
        }
        if let Some(buffer) = self.buffer_numbered(region) {
            return Ok(Some(Place::Buffer(buffer)));
        }
        if let Some(span) = self.frame_holding(region) {
            return Ok(Some(Place::Held(span)));
        }
        self.lent_or_fact_place(region)
    }

    fn place_beyond_the_frames(&self, region: i32) -> Result<Option<Place>, RunStop> {
        if let Some(buffer) = self.buffer_numbered(region) {
            return Ok(Some(Place::Buffer(buffer)));
        }
        self.lent_or_fact_place(region)
    }

    fn lent_or_fact_place(&self, region: i32) -> Result<Option<Place>, RunStop> {
        if let Some(lent) = &self.lent
            && let Some(place) = self.lent_place(lent, region)?
        {
            return Ok(Some(place));
        }
        Ok(self
            .facts
            .iter()
            .find(|(number, _)| *number == region)
            .map(|(_, span)| Place::Held(*span)))
    }

    fn buffer_numbered(&self, region: i32) -> Option<StoredRegion> {
        let index = region.checked_sub(self.numbering.first_buffer)?;
        self.buffers.get(usize::try_from(index).ok()?).copied()
    }

    fn lent_number(&self, region: i32) -> Option<u32> {
        region
            .checked_sub(self.numbering.first_buffer)
            .and_then(|index| usize::try_from(index).ok())
            .and_then(|index| index.checked_sub(self.buffers.len()))
            .and_then(|index| u32::try_from(index).ok())
    }

    #[inline(never)]
    fn lent_place(&self, lent: &LentRegions, region: i32) -> Result<Option<Place>, RunStop> {
        let index = self.lent_number(region);
        let Some(index) = index else {
            return Ok(None);
        };
        match lent.region(&self.store, index)? {
            Lent::Known(LentRegion { bytes, length }) => {
                let view = |bytes| {
                    Place::View(View {
                        number: index,
                        length,
                        bytes,
                    })
                };
                Ok(Some(match bytes {
                    LentBytes::Block { block, .. } => Place::Buffer(StoredRegion { block, length }),
                    LentBytes::OfTheObject { at } => view(ViewedBytes::OfTheObject { at }),
                    LentBytes::SharedUntilWritten(block) => {
                        view(ViewedBytes::SharedUntilWritten(block))
                    }
                }))
            }
            Lent::Withdrawn => Err(outside()),
            Lent::NotThisNumber => Ok(None),
        }
    }

    pub fn allocate(&mut self, length: u32) -> Result<Pointer, RunStop> {
        let buffer = self.take_store_buffer(length)?;
        if self.lent.is_some() {
            return self.lend(LentRegion {
                bytes: LentBytes::Block {
                    block: Block { buffer, at: 0 },
                    loan: None,
                },
                length,
            });
        }
        let number = self.region_number(self.buffers.len())?;
        self.buffers.push(StoredRegion {
            block: Block { buffer, at: 0 },
            length,
        });
        Ok(Pointer::composed(number, 0))
    }

    fn region_number(&self, index: usize) -> Result<i32, RunStop> {
        i32::try_from(index)
            .ok()
            .and_then(|index| self.numbering.first_buffer.checked_add(index))
            .ok_or(RunStop::Fault(ProgramFault::FrameNumbersExhausted))
    }

    pub fn take_store_buffer(&mut self, length: u32) -> Result<ProgramBuffer, RunStop> {
        self.take_room(length).map(|taken| taken.buffer)
    }

    pub fn take_room(&mut self, length: u32) -> Result<RoomTaken, RunStop> {
        let (taken, was_used_before) = self.room_in_the_store_or_done(length)?;
        if was_used_before {
            self.zero(taken, length)?;
        }
        Ok(taken)
    }

    pub fn take_room_written_to_by_no_one(&mut self, length: u32) -> Result<RoomTaken, RunStop> {
        self.room_in_the_store_or_done(length)
            .map(|(taken, _)| taken)
    }

    fn room_in_the_store_or_done(&mut self, length: u32) -> Result<(RoomTaken, bool), RunStop> {
        match self.store.allocate(length) {
            Ok(buffer) => {
                self.first_taken = self.first_taken.or(Some(buffer));
                let room = u32::try_from(bytes_in_whole_pages(length)).unwrap_or(length);
                Ok((RoomTaken { buffer, room }, false))
            }
            Err(RunStop::Limit(refused)) if matches!(refused, ProgramLimit::Buffers(_)) => {
                self.work().charge(DONE_BUFFER_WORK)?;
                self.take_a_done_buffer(length)
                    .map(|taken| (taken, true))
                    .ok_or(RunStop::Limit(refused))
            }
            Err(stop) => Err(stop),
        }
    }

    pub fn leave_to_the_next(
        &mut self,
        taken: RoomTaken,
        loan: Option<Loan>,
    ) -> Result<(), RunStop> {
        self.work().charge(DONE_BUFFER_WORK)?;
        self.charge(DoneBuffers::STATE_BYTES)?;
        self.done.get_or_insert_default().leave(taken, loan);
        Ok(())
    }

    fn take_a_done_buffer(&mut self, length: u32) -> Option<RoomTaken> {
        let (taken, loan) = self.done.as_mut()?.take(length)?;
        self.let_go(DoneBuffers::STATE_BYTES);
        if let Some(loan) = loan {
            self.withdraw(loan);
        }
        Some(taken)
    }

    fn zero(&self, taken: RoomTaken, length: u32) -> Result<(), RunStop> {
        let zeros: &'static [u8] = &[0u8; BOUNCE_BYTES];
        for (at, piece) in Pieces::of(length).forwards() {
            let to = Block {
                buffer: taken.buffer,
                at,
            };
            self.store
                .write(to, zeros.get(..piece).ok_or_else(malformed)?)?;
        }
        Ok(())
    }

    fn read_a_view(&self, view: View, offset: u32, into: &mut [u8]) -> Result<(), RunStop> {
        match view.bytes {
            ViewedBytes::SharedUntilWritten(block) => {
                self.store.read(block.moved(u64::from(offset))?, into)
            }
            ViewedBytes::OfTheObject { at } => {
                let work = self.work();
                work.charge(VIEW_READ_WORK)?;
                work.charge_bytes(ByteWork::ObjectRead, bytes_of(into.len()))?;
                let at = u64::from(at).saturating_add(u64::from(offset));
                self.object.read_at(at, into).map_err(RunStop::from)
            }
        }
    }

    #[inline]
    fn writable(&mut self, to: Located, written: u32) -> Result<Located, RunStop> {
        match to.place {
            Place::View(view) if written > 0 => Ok(Located {
                place: self.copy_of_its_own(view)?,
                offset: to.offset,
            }),
            _ => Ok(to),
        }
    }

    fn copy_of_its_own(&mut self, view: View) -> Result<Place, RunStop> {
        let View { number, length, .. } = view;
        let buffer = self.take_store_buffer(length)?;
        let block = Block { buffer, at: 0 };
        let copy = Place::Buffer(StoredRegion { block, length });
        let whole = |place| Located { place, offset: 0 };
        self.copy_bytes(whole(copy), whole(Place::View(view)), length)?;
        let bytes = LentBytes::Block { block, loan: None };
        self.lent.as_ref().ok_or_else(malformed)?.record(
            &self.store,
            number,
            LentRegion { bytes, length },
        )?;
        Ok(copy)
    }

    pub fn lend(&mut self, region: LentRegion) -> Result<Pointer, RunStop> {
        let mut lent = self.lent.take().unwrap_or_default();
        if lent.needs_a_page() {
            lent.add_page(self.take_store_buffer(LentRegions::page_bytes())?);
        }
        let index = usize::try_from(lent.lend(&self.store, region)?).map_err(|_| malformed())?;
        self.lent = Some(lent);
        let number = self.region_number(self.buffers.len().saturating_add(index))?;
        Ok(Pointer::composed(number, 0))
    }

    pub fn new_loan(&mut self) -> Result<Loan, RunStop> {
        self.lent.get_or_insert_default().new_loan()
    }

    pub fn withdraw(&mut self, loan: Loan) {
        if let Some(lent) = &mut self.lent {
            lent.withdraw(loan);
        }
    }

    pub fn store(&self) -> &PricedStore<'b> {
        &self.store
    }

    pub fn first_buffer(&self) -> Option<ProgramBuffer> {
        self.first_taken
    }

    #[inline]
    pub fn located(&self, pointer: Pointer, length: u32) -> Result<Located, RunStop> {
        let place = self.place(pointer.region())?;
        within(place, pointer.offset(), length)
    }

    #[inline(never)]
    fn load_beyond_the_frames(&self, pointer: Pointer, width: Width) -> Result<u64, RunStop> {
        let place = self.place_beyond_the_frames(pointer.region())?;
        match within(place, pointer.offset(), width.bytes())? {
            Located {
                place: Place::Held(span),
                offset,
            } => self
                .read_width(span, offset, width, Alignment::Any)
                .ok_or_else(outside),
            from => {
                let mut value = [0u8; WIDEST_VALUE_BYTES];
                let wanted = value.get_mut(..width_bytes(width)).ok_or_else(outside)?;
                self.read_at(from, wanted)?;
                Ok(value_of(wanted, width))
            }
        }
    }

    pub fn read(&self, pointer: Pointer, into: &mut [u8]) -> Result<(), RunStop> {
        let length = u32::try_from(into.len()).map_err(|_| outside())?;
        self.read_at(self.located(pointer, length)?, into)
    }

    #[inline]
    pub fn load(&self, pointer: Pointer, width: Width) -> Result<u64, RunStop> {
        let region = pointer.region();
        let held = if region == self.numbering.globals {
            Some(self.globals)
        } else {
            self.frame_holding(region)
        };
        if let Some(span) = held {
            return self
                .read_width(span, pointer.offset(), width, Alignment::Any)
                .ok_or_else(outside);
        }
        self.load_beyond_the_frames(pointer, width)
    }

    pub fn write(&mut self, pointer: Pointer, bytes: &[u8]) -> Result<(), RunStop> {
        let length = u32::try_from(bytes.len()).map_err(|_| outside())?;
        let to = self.located(pointer, length)?;
        let to = self.writable(to, length)?;
        self.write_at(to, bytes)
    }

    fn read_at(&self, from: Located, into: &mut [u8]) -> Result<(), RunStop> {
        match from.place {
            Place::Held(span) => {
                let length = u32::try_from(into.len()).map_err(|_| outside())?;
                let range = span.within(from.offset, length).ok_or_else(outside)?;
                into.copy_from_slice(self.held_regions.get(range).ok_or_else(outside)?);
                Ok(())
            }
            Place::Buffer(held) => self.store.read(held.at(from.offset), into),
            Place::View(view) => self.read_a_view(view, from.offset, into),
        }
    }

    fn write_at(&mut self, to: Located, bytes: &[u8]) -> Result<(), RunStop> {
        match to.place {
            Place::Held(span) => {
                let length = u32::try_from(bytes.len()).map_err(|_| outside())?;
                let range = span.within(to.offset, length).ok_or_else(outside)?;
                self.held_regions
                    .get_mut(range)
                    .ok_or_else(outside)?
                    .copy_from_slice(bytes);
                Ok(())
            }
            Place::Buffer(held) => self.store.write(held.at(to.offset), bytes),
            Place::View(_) => Err(malformed()),
        }
    }

    pub fn fill(&mut self, to: Located, length: u32, byte: u8) -> Result<(), RunStop> {
        if let Place::Held(span) = to.place {
            let range = span.within(to.offset, length).ok_or_else(outside)?;
            self.held_regions
                .get_mut(range)
                .ok_or_else(outside)?
                .fill(byte);
            return Ok(());
        }
        let longest = usize::try_from(length)
            .unwrap_or(usize::MAX)
            .min(BOUNCE_BYTES);
        let filled = vec![byte; longest];
        let to = self.writable(to, length)?;
        for (at, piece) in Pieces::of(length).forwards() {
            self.write_at(to.moved(at), filled.get(..piece).ok_or_else(outside)?)?;
        }
        Ok(())
    }

    pub fn copy_bytes(&mut self, to: Located, from: Located, length: u32) -> Result<(), RunStop> {
        if let (Place::Held(target), Place::Held(source)) = (to.place, from.place) {
            let target = target.within(to.offset, length).ok_or_else(outside)?;
            let source = source.within(from.offset, length).ok_or_else(outside)?;
            if source.end.max(target.end) > self.held_regions.len() {
                return Err(outside());
            }
            self.held_regions.copy_within(source, target.start);
            return Ok(());
        }
        let to = self.writable(to, length)?;
        let pieces = Pieces::of(length);
        let mut moved = std::mem::take(&mut self.moved);
        let mut move_one = |(at, piece): (u32, usize)| {
            let held = room_in(&mut moved, piece)?;
            self.read_at(from.moved(at), held)?;
            self.write_at(to.moved(at), held)
        };
        let done = if to.lies_onwards_in_the_buffer_of(from) {
            pieces.backwards().try_for_each(&mut move_one)
        } else {
            pieces.forwards().try_for_each(&mut move_one)
        };
        self.moved = moved;
        done
    }

    pub fn compare(
        &mut self,
        left: Located,
        right: Located,
        length: u32,
    ) -> Result<Ordering, RunStop> {
        if let (Place::Held(left_span), Place::Held(right_span)) = (left.place, right.place) {
            let held = |span: Span, offset| {
                span.within(offset, length)
                    .and_then(|range| self.held_regions.get(range))
                    .ok_or_else(outside)
            };
            return Ok(held(left_span, left.offset)?.cmp(held(right_span, right.offset)?));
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
        (left, left_bytes): (Located, &mut Vec<u8>),
        (right, right_bytes): (Located, &mut Vec<u8>),
        pieces: &Pieces,
    ) -> Result<Ordering, RunStop> {
        for (at, piece) in pieces.forwards() {
            let held_left = room_in(left_bytes, piece)?;
            self.read_at(left.moved(at), held_left)?;
            let held_right = room_in(right_bytes, piece)?;
            self.read_at(right.moved(at), held_right)?;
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
            Located {
                place: Place::Held(span),
                offset,
            } => span.within(offset, length).ok_or_else(outside).map(Some),
            Located {
                place: Place::Buffer(_) | Place::View(_),
                ..
            } => Ok(None),
        }
    }

    pub fn held_bytes_mut(
        &mut self,
        pointer: Pointer,
        length: u32,
    ) -> Result<Option<&mut [u8]>, RunStop> {
        match self.located(pointer, length)? {
            Located {
                place: Place::Held(span),
                offset,
            } => {
                let range = span.within(offset, length).ok_or_else(outside)?;
                Ok(Some(self.held_regions.get_mut(range).ok_or_else(outside)?))
            }
            Located {
                place: Place::Buffer(_) | Place::View(_),
                ..
            } => Ok(None),
        }
    }

    pub fn region_length(&self, pointer: Pointer) -> Result<u32, RunStop> {
        self.place(pointer.region())?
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
        let place = self.place(pointer.region())?.ok_or_else(unreadable)?;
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

    pub fn let_go(&mut self, bytes: u64) {
        self.held = self.held.saturating_sub(bytes);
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

    fn nth(&self, index: usize) -> (u32, usize) {
        let at = index.saturating_mul(BOUNCE_BYTES);
        (
            u32::try_from(at).unwrap_or(u32::MAX),
            self.length.saturating_sub(at).min(BOUNCE_BYTES),
        )
    }

    fn forwards(&self) -> impl Iterator<Item = (u32, usize)> + '_ {
        (0..self.count).map(|index| self.nth(index))
    }

    fn backwards(&self) -> impl Iterator<Item = (u32, usize)> + '_ {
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

pub fn width_bytes(width: Width) -> usize {
    usize::try_from(width.bytes())
        .unwrap_or(WIDEST_VALUE_BYTES)
        .min(WIDEST_VALUE_BYTES)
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
