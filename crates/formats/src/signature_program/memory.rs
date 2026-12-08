use std::cell::Cell;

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
}

pub struct Frame {
    issues: Vec<IssueRun>,
    pub region: i32,
    pub bytes: Vec<u8>,
    pub function: u32,
    pub resume_at: u32,
    pub result_slot: u32,
}

impl Frame {
    fn first_issue(&self) -> u64 {
        self.issues.first().map_or(0, |run| run.first)
    }

    fn last_issue(&self) -> u64 {
        self.issues.last().map_or(0, |run| run.last())
    }

    fn holds(&self, issue: u64, visited: &mut u32) -> bool {
        let run = first_not_before(&self.issues, |run| run.last() < issue, visited);
        self.issues.get(run).is_some_and(|run| run.holds(issue))
    }

    fn renumber(&mut self, issue: u64, region: i32) -> bool {
        self.region = region;
        if let Some(run) = self.issues.last_mut() {
            let step = issue.saturating_sub(run.last());
            if run.count == 1 || run.step == step {
                run.step = step;
                run.count = run.count.saturating_add(1);
                return false;
            }
        }
        self.issues.push(IssueRun::starting_at(issue));
        true
    }
}

fn first_not_before<T>(items: &[T], before: impl Fn(&T) -> bool, visited: &mut u32) -> usize {
    let (mut low, mut high) = (0usize, items.len());
    while low < high {
        let middle = low.saturating_add(high.saturating_sub(low).checked_div(2).unwrap_or(0));
        *visited = visited.saturating_add(1);
        if items.get(middle).is_some_and(&before) {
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
    globals: Vec<u8>,
    facts: Vec<(i32, Vec<u8>)>,
    pub frames: Vec<Frame>,
    issued: u64,
    held: u64,
    state_budget: u64,
}

fn bytes_of(length: usize) -> u64 {
    u64::try_from(length).unwrap_or(u64::MAX)
}

impl Memory {
    pub fn new(
        numbering: PointerNumbering,
        globals: GlobalsView<'_>,
        facts: Vec<(i32, Vec<u8>)>,
        state_budget: u64,
    ) -> Result<Self, RunStop> {
        let held = facts
            .iter()
            .fold(u64::from(globals.length), |held, (_, bytes)| {
                held.saturating_add(bytes_of(bytes.len()))
            });
        if held > state_budget {
            return Err(RunStop::Limit(ProgramLimit::State));
        }
        Ok(Self {
            most_visited_per_lookup: Cell::new(0),
            numbering,
            globals: starting_globals(globals)?,
            facts,
            frames: Vec::new(),
            issued: 0,
            held,
            state_budget,
        })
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

    pub fn push_frame(&mut self, frame_bytes: u32, function: u32) -> Result<&mut Frame, RunStop> {
        let length = usize::try_from(frame_bytes).map_err(|_| malformed())?;
        self.charge(u64::from(frame_bytes).saturating_add(NUMBER_RUN_BYTES))?;
        let mut bytes = Vec::new();
        bytes
            .try_reserve_exact(length)
            .map_err(|_| RunStop::Limit(ProgramLimit::State))?;
        bytes.resize(length, 0);
        let (issue, region) = self.issue_frame_number()?;
        self.frames.push(Frame {
            issues: vec![IssueRun::starting_at(issue)],
            region,
            bytes,
            function,
            resume_at: 0,
            result_slot: 0,
        });
        self.frames.last_mut().ok_or_else(malformed)
    }

    pub fn pop_frame(&mut self) -> Result<Frame, RunStop> {
        let frame = self
            .frames
            .pop()
            .ok_or(RunStop::Fault(ProgramFault::Malformed))?;
        let runs = bytes_of(frame.issues.len());
        self.held = self
            .held
            .saturating_sub(bytes_of(frame.bytes.len()))
            .saturating_sub(runs.saturating_mul(NUMBER_RUN_BYTES));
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
        Ok(frame)
    }

    pub fn current(&self) -> Result<&Frame, RunStop> {
        self.frames
            .last()
            .ok_or(RunStop::Fault(ProgramFault::Malformed))
    }

    fn current_mut(&mut self) -> Result<&mut Frame, RunStop> {
        self.frames
            .last_mut()
            .ok_or(RunStop::Fault(ProgramFault::Malformed))
    }

    pub fn frame_address(&self, offset: u32) -> Result<Pointer, RunStop> {
        Ok(Pointer::composed(self.current()?.region, offset))
    }

    fn frame_holding(&self, region: i32) -> Option<usize> {
        let issue = self.issue_of(region)?;
        let mut visited = 0u32;
        let frame = first_not_before(
            &self.frames,
            |frame| frame.last_issue() < issue,
            &mut visited,
        );
        let held = self
            .frames
            .get(frame)
            .filter(|found| found.first_issue() <= issue && found.holds(issue, &mut visited))
            .map(|_| frame);
        self.most_visited_per_lookup
            .set(self.most_visited_per_lookup.get().max(visited));
        held
    }

    fn region_mut(&mut self, region: i32) -> Option<&mut Vec<u8>> {
        if region == self.numbering.globals {
            return Some(&mut self.globals);
        }
        if let Some(index) = self.frame_holding(region) {
            return self.frames.get_mut(index).map(|frame| &mut frame.bytes);
        }
        self.facts
            .iter_mut()
            .find(|(number, _)| *number == region)
            .map(|(_, bytes)| bytes)
    }

    fn region(&self, region: i32) -> Option<&[u8]> {
        if region == self.numbering.globals {
            return Some(&self.globals);
        }
        if let Some(index) = self.frame_holding(region) {
            return self.frames.get(index).map(|frame| frame.bytes.as_slice());
        }
        self.facts
            .iter()
            .find(|(number, _)| *number == region)
            .map(|(_, bytes)| bytes.as_slice())
    }

    fn place_of(&self, region: i32) -> Option<Place> {
        if region == self.numbering.globals {
            return Some(Place::Globals);
        }
        if let Some(frame) = self.frame_holding(region) {
            return Some(Place::Frame(frame));
        }
        self.facts
            .iter()
            .position(|(number, _)| *number == region)
            .map(Place::Fact)
    }

    fn place(&self, place: Place) -> Option<&[u8]> {
        match place {
            Place::Globals => Some(&self.globals),
            Place::Frame(frame) => self.frames.get(frame).map(|frame| frame.bytes.as_slice()),
            Place::Fact(fact) => self.facts.get(fact).map(|(_, bytes)| bytes.as_slice()),
        }
    }

    fn place_mut(&mut self, place: Place) -> Option<&mut [u8]> {
        match place {
            Place::Globals => Some(&mut self.globals),
            Place::Frame(frame) => self
                .frames
                .get_mut(frame)
                .map(|frame| frame.bytes.as_mut_slice()),
            Place::Fact(fact) => self
                .facts
                .get_mut(fact)
                .map(|(_, bytes)| bytes.as_mut_slice()),
        }
    }

    fn two_places(&mut self, target: Place, source: Place) -> Option<(&mut [u8], &[u8])> {
        match (target, source) {
            (Place::Globals, Place::Frame(frame)) => {
                Some((&mut self.globals, &self.frames.get(frame)?.bytes))
            }
            (Place::Globals, Place::Fact(fact)) => {
                Some((&mut self.globals, &self.facts.get(fact)?.1))
            }
            (Place::Frame(frame), Place::Globals) => {
                Some((&mut self.frames.get_mut(frame)?.bytes, &self.globals))
            }
            (Place::Frame(frame), Place::Fact(fact)) => Some((
                &mut self.frames.get_mut(frame)?.bytes,
                &self.facts.get(fact)?.1,
            )),
            (Place::Fact(fact), Place::Globals) => {
                Some((&mut self.facts.get_mut(fact)?.1, &self.globals))
            }
            (Place::Fact(fact), Place::Frame(frame)) => Some((
                &mut self.facts.get_mut(fact)?.1,
                &self.frames.get(frame)?.bytes,
            )),
            (Place::Frame(target), Place::Frame(source)) => {
                let (target, source) = apart(&mut self.frames, target, source)?;
                Some((&mut target.bytes, &source.bytes))
            }
            (Place::Fact(target), Place::Fact(source)) => {
                let (target, source) = apart(&mut self.facts, target, source)?;
                Some((&mut target.1, &source.1))
            }
            (Place::Globals, Place::Globals) => None,
        }
    }

    pub fn copy_bytes(&mut self, to: Pointer, from: Pointer, length: u32) -> Result<(), RunStop> {
        let outside = || RunStop::Fault(ProgramFault::OutsideRegion);
        let target = self.place_of(to.region()).ok_or_else(outside)?;
        let source = self.place_of(from.region()).ok_or_else(outside)?;
        let target_span = self
            .place(target)
            .and_then(|bytes| span_range(bytes.len(), to.offset(), length))
            .ok_or_else(outside)?;
        let source_span = self
            .place(source)
            .and_then(|bytes| span_range(bytes.len(), from.offset(), length))
            .ok_or_else(outside)?;
        if target == source {
            self.place_mut(target)
                .ok_or_else(outside)?
                .copy_within(source_span, target_span.start);
            return Ok(());
        }
        let (into, out_of) = self.two_places(target, source).ok_or_else(outside)?;
        into.get_mut(target_span)
            .ok_or_else(outside)?
            .copy_from_slice(out_of.get(source_span).ok_or_else(outside)?);
        Ok(())
    }

    pub fn region_length(&self, pointer: Pointer) -> Result<u32, RunStop> {
        self.region(pointer.region())
            .and_then(|bytes| u32::try_from(bytes.len()).ok())
            .ok_or(RunStop::Fault(ProgramFault::OutsideRegion))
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
            Err(RunStop::Fault(ProgramFault::OutsideRegion))
        }
    }

    pub fn check_start(&self, pointer: Pointer) -> Result<(), RunStop> {
        if pointer.offset() < self.region_length(pointer)? {
            Ok(())
        } else {
            Err(RunStop::Fault(ProgramFault::OutsideRegion))
        }
    }

    pub fn bytes_at(&self, pointer: Pointer, length: u32) -> Result<&[u8], RunStop> {
        let bytes = self
            .region(pointer.region())
            .ok_or(RunStop::Fault(ProgramFault::OutsideRegion))?;
        span(bytes, pointer.offset(), length).ok_or(RunStop::Fault(ProgramFault::OutsideRegion))
    }

    pub fn bytes_at_mut(&mut self, pointer: Pointer, length: u32) -> Result<&mut [u8], RunStop> {
        let bytes = self
            .region_mut(pointer.region())
            .ok_or(RunStop::Fault(ProgramFault::OutsideRegion))?;
        span_mut(bytes, pointer.offset(), length).ok_or(RunStop::Fault(ProgramFault::OutsideRegion))
    }

    pub fn text_at(&self, pointer: Pointer) -> Result<Vec<u8>, RunStop> {
        let bytes = self
            .region(pointer.region())
            .ok_or(RunStop::Fault(ProgramFault::NameUnreadable))?;
        let from = bytes
            .get(usize::try_from(pointer.offset()).unwrap_or(usize::MAX)..)
            .ok_or(RunStop::Fault(ProgramFault::NameUnreadable))?;
        let end = from
            .iter()
            .position(|byte| *byte == 0)
            .ok_or(RunStop::Fault(ProgramFault::NameUnreadable))?;
        Ok(from.get(..end).unwrap_or_default().to_vec())
    }

    pub fn read_frame(&self, offset: u32, width: Width) -> Result<u64, RunStop> {
        let bytes = &self.current()?.bytes;
        let held = aligned_span(bytes, offset, width)?;
        Ok(value_of(held, width))
    }

    pub fn write_frame(&mut self, offset: u32, width: Width, value: u64) -> Result<(), RunStop> {
        let frame = self.current_mut()?;
        write_value(aligned_span_mut(&mut frame.bytes, offset, width)?, value);
        Ok(())
    }

    pub fn read_global(&self, offset: u32, width: Width) -> Result<u64, RunStop> {
        let held = span(&self.globals, offset, width.bytes())
            .ok_or(RunStop::Fault(ProgramFault::OutsideRegion))?;
        Ok(value_of(held, width))
    }
}

fn starting_globals(globals: GlobalsView<'_>) -> Result<Vec<u8>, RunStop> {
    let mut bytes = vec![0; usize::try_from(globals.length).map_err(|_| malformed())?];
    for span in globals.spans() {
        let (offset, written) = span.map_err(|_| malformed())?;
        let length = u32::try_from(written.len()).map_err(|_| malformed())?;
        span_mut(&mut bytes, offset, length)
            .ok_or_else(malformed)?
            .copy_from_slice(written);
    }
    Ok(bytes)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Place {
    Globals,
    Frame(usize),
    Fact(usize),
}

fn apart<T>(items: &mut [T], target: usize, source: usize) -> Option<(&mut T, &T)> {
    match target.cmp(&source) {
        std::cmp::Ordering::Less => {
            let (low, high) = items.split_at_mut_checked(source)?;
            Some((low.get_mut(target)?, high.first()?))
        }
        std::cmp::Ordering::Greater => {
            let (low, high) = items.split_at_mut_checked(target)?;
            let source = low.get(source)?;
            Some((high.first_mut()?, source))
        }
        std::cmp::Ordering::Equal => None,
    }
}

fn span_range(held: usize, offset: u32, length: u32) -> Option<std::ops::Range<usize>> {
    let start = usize::try_from(offset).ok()?;
    let end = start.checked_add(usize::try_from(length).ok()?)?;
    (end <= held).then_some(start..end)
}

fn span(bytes: &[u8], offset: u32, length: u32) -> Option<&[u8]> {
    let start = usize::try_from(offset).ok()?;
    let end = start.checked_add(usize::try_from(length).ok()?)?;
    bytes.get(start..end)
}

fn span_mut(bytes: &mut [u8], offset: u32, length: u32) -> Option<&mut [u8]> {
    let start = usize::try_from(offset).ok()?;
    let end = start.checked_add(usize::try_from(length).ok()?)?;
    bytes.get_mut(start..end)
}

fn aligned(offset: u32, width: Width) -> Result<(), RunStop> {
    if offset.is_multiple_of(width.bytes()) {
        Ok(())
    } else {
        Err(RunStop::Fault(ProgramFault::OutsideRegion))
    }
}

fn aligned_span(bytes: &[u8], offset: u32, width: Width) -> Result<&[u8], RunStop> {
    aligned(offset, width)?;
    span(bytes, offset, width.bytes()).ok_or(RunStop::Fault(ProgramFault::OutsideRegion))
}

fn aligned_span_mut(bytes: &mut [u8], offset: u32, width: Width) -> Result<&mut [u8], RunStop> {
    aligned(offset, width)?;
    span_mut(bytes, offset, width.bytes()).ok_or(RunStop::Fault(ProgramFault::OutsideRegion))
}

pub fn value_of(bytes: &[u8], width: Width) -> u64 {
    let mut value = [0u8; 8];
    for (to, from) in value.iter_mut().zip(bytes) {
        *to = *from;
    }
    let value = u64::from_le_bytes(value);
    if width == Width::Bit {
        value & 1
    } else {
        value
    }
}

pub fn write_value(into: &mut [u8], value: u64) {
    for (to, from) in into.iter_mut().zip(value.to_le_bytes()) {
        *to = from;
    }
}

pub fn fact_regions(regions: &[FactRegion]) -> Result<Vec<(i32, Vec<u8>)>, RunStop> {
    regions
        .iter()
        .map(|region| {
            let length =
                usize::try_from(region.bytes).map_err(|_| RunStop::Limit(ProgramLimit::State))?;
            let mut bytes = Vec::new();
            bytes
                .try_reserve_exact(length)
                .map_err(|_| RunStop::Limit(ProgramLimit::State))?;
            bytes.resize(length, 0);
            Ok((region.number, bytes))
        })
        .collect()
}
