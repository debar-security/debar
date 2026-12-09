use debar_matching::{ByteWork, WorkMeter};

use crate::module::ModuleError;
use crate::rar::rar5_filters::{Emit, FilterKind, emit_filtered};
use crate::rar::rar5_window::Rar5Window;

pub const MOST_FILTERS_WAITING: usize = 8192;
const WRITTEN_AT_THE_LATEST_WITHIN: u64 = 4100;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FilteredBlock {
    Transformed(FilterKind),
    LeftOut,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeclaredSize {
    Stated(u64),
    Unknown,
    ReadAsNegative,
}

impl DeclaredSize {
    const fn plain_bytes_written(self) -> u64 {
        match self {
            Self::Stated(size) => size,
            Self::Unknown => u64::MAX,
            Self::ReadAsNegative => 0,
        }
    }

    const fn filtered_blocks_written(self) -> bool {
        match self {
            Self::Stated(_) | Self::Unknown => true,
            Self::ReadAsNegative => false,
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct StreamPoint {
    pub decoded: u64,
    pub position: u64,
}

impl StreamPoint {
    const fn position_of(self, offset: u64) -> u64 {
        self.position
            .wrapping_sub(self.decoded.wrapping_sub(offset))
    }
}

struct WaitingFilter {
    aimed_at: u64,
    length: u64,
    block: FilteredBlock,
    passed_over_until_its_position_is_reached: bool,
}

impl WaitingFilter {
    const fn leaves_bytes_out(&self) -> bool {
        matches!(self.block, FilteredBlock::LeftOut) && self.length > 0
    }
}

enum Placed {
    Released,
    Waiting,
    HoldingTheRelease,
}

pub struct Releases {
    released: u64,
    border: u64,
    offsets_ahead_of_the_decoded_count: u64,
    decoded_bytes_lost: bool,
    next_release_misplaced_by_growth: bool,
    waiting: Vec<WaitingFilter>,
}

pub struct EntryOutput<'s> {
    work: WorkMeter,
    written: u64,
    declared: DeclaredSize,
    filtered_bytes_lost: bool,
    sink: &'s mut Emit<'s>,
}

impl Releases {
    pub const fn new() -> Self {
        Self {
            released: 0,
            border: 0,
            offsets_ahead_of_the_decoded_count: 0,
            decoded_bytes_lost: false,
            next_release_misplaced_by_growth: false,
            waiting: Vec::new(),
        }
    }

    pub fn start_a_stream(&mut self, window: &Rar5Window) {
        self.released = 0;
        self.border = window.write_span();
        self.offsets_ahead_of_the_decoded_count = 0;
        self.decoded_bytes_lost = false;
        self.next_release_misplaced_by_growth = false;
        self.waiting.clear();
    }

    pub fn unreleased(&self, at: StreamPoint) -> u64 {
        self.in_the_stage(at).decoded.saturating_sub(self.released)
    }

    pub const fn decoded_bytes_lost_since_last_asked(&mut self) -> bool {
        let lost = self.decoded_bytes_lost;
        self.decoded_bytes_lost = false;
        lost
    }

    pub fn window_grown(&mut self, smaller: &Rar5Window, larger: &Rar5Window, at: StreamPoint) {
        let decoded_in_the_smaller = self.in_the_stage(at).decoded & smaller.mask();
        let released_in_the_smaller = self.released & smaller.mask();
        let border_in_the_smaller = self.border & smaller.mask();
        let unreleased_before = self.unreleased(at);
        self.offsets_ahead_of_the_decoded_count = self
            .offsets_ahead_of_the_decoded_count
            .saturating_add(larger.size());
        let decoded = self.in_the_stage(at).decoded;
        let unreleased =
            decoded_in_the_smaller.wrapping_sub(released_in_the_smaller) & larger.mask();
        let border_ahead =
            border_in_the_smaller.wrapping_sub(decoded_in_the_smaller) & larger.mask();
        if unreleased != unreleased_before {
            self.next_release_misplaced_by_growth = true;
        }
        self.released = decoded.saturating_sub(unreleased);
        self.border = decoded.saturating_add(border_ahead);
    }

    const fn in_the_stage(&self, at: StreamPoint) -> StreamPoint {
        StreamPoint {
            decoded: at
                .decoded
                .saturating_add(self.offsets_ahead_of_the_decoded_count),
            position: at.position,
        }
    }

    pub fn left_out_block_passed_over(&self, at: StreamPoint) -> bool {
        let decoded = self.in_the_stage(at).decoded;
        self.waiting
            .iter()
            .any(|filter| filter.leaves_bytes_out() && filter.aimed_at < decoded)
    }

    pub fn filter_block_starting_at(&self, at: StreamPoint) -> bool {
        let decoded = self.in_the_stage(at).decoded;
        self.waiting
            .iter()
            .any(|filter| filter.length > 0 && filter.aimed_at == decoded)
    }

    pub fn start_an_entry(&mut self) {
        self.drop_the_waiting_filters();
    }

    fn drop_the_waiting_filters(&mut self) {
        if self.waiting.iter().any(WaitingFilter::leaves_bytes_out) {
            self.decoded_bytes_lost = true;
        }
        self.waiting.clear();
    }

    pub fn due(&self, window: &Rar5Window, at: StreamPoint) -> bool {
        let at = self.in_the_stage(at);
        let border_ahead = self.border.wrapping_sub(at.decoded) & window.mask();
        (1..=WRITTEN_AT_THE_LATEST_WITHIN).contains(&border_ahead)
    }

    pub fn add_filter(
        &mut self,
        window: &Rar5Window,
        at: StreamPoint,
        (start, length): (u32, u32),
        block: FilteredBlock,
        output: &mut EntryOutput<'_>,
    ) -> Result<(), ModuleError> {
        if self.waiting.len() >= MOST_FILTERS_WAITING {
            self.release(window, at, output)?;
            if self.waiting.len() >= MOST_FILTERS_WAITING {
                self.drop_the_waiting_filters();
            }
        }
        let at = self.in_the_stage(at);
        let start = u64::from(start);
        let unreleased_in_the_window = at.decoded.wrapping_sub(self.released) & window.mask();
        self.waiting.push(WaitingFilter {
            aimed_at: at.decoded.wrapping_add(start),
            length: u64::from(length),
            block,
            passed_over_until_its_position_is_reached: unreleased_in_the_window != 0
                && start >= window.size().saturating_sub(unreleased_in_the_window),
        });
        Ok(())
    }

    pub fn release(
        &mut self,
        window: &Rar5Window,
        at: StreamPoint,
        output: &mut EntryOutput<'_>,
    ) -> Result<(), ModuleError> {
        let at = self.in_the_stage(at);
        output.charge_a_walk_over(self.waiting.len())?;
        if self.next_release_misplaced_by_growth {
            self.next_release_misplaced_by_growth = false;
            self.decoded_bytes_lost = true;
        }
        self.pass_over_overwritten_bytes(window, at);
        let span_start = self.released;
        let mut waiting = std::mem::take(&mut self.waiting);
        let mut failed = None;
        let mut held = false;
        waiting.retain_mut(|filter| {
            if failed.is_some() {
                return true;
            }
            if held {
                filter.passed_over_until_its_position_is_reached = false;
                return true;
            }
            if filter.passed_over_until_its_position_is_reached {
                if first_at_or_after(window, span_start, filter.aimed_at) <= at.decoded {
                    filter.passed_over_until_its_position_is_reached = false;
                }
                return true;
            }
            match self.place(filter, window, at, output) {
                Ok(Placed::Released) => false,
                Ok(Placed::Waiting) => true,
                Ok(Placed::HoldingTheRelease) => {
                    held = true;
                    true
                }
                Err(error) => {
                    failed = Some(error);
                    true
                }
            }
        });
        self.waiting = waiting;
        if let Some(error) = failed {
            return Err(error);
        }
        if !held {
            output.plain(window, at, self.released, at.decoded)?;
            self.released = at.decoded;
        }
        self.border = at
            .decoded
            .saturating_add(window.write_span())
            .min(self.released.saturating_add(window.size()));
        Ok(())
    }

    fn pass_over_overwritten_bytes(&mut self, window: &Rar5Window, at: StreamPoint) {
        let whole_windows_behind = at.decoded.saturating_sub(self.released) & !window.mask();
        if whole_windows_behind > 0 {
            self.decoded_bytes_lost = true;
        }
        self.released = self.released.saturating_add(whole_windows_behind);
    }

    fn place(
        &mut self,
        filter: &WaitingFilter,
        window: &Rar5Window,
        at: StreamPoint,
        output: &mut EntryOutput<'_>,
    ) -> Result<Placed, ModuleError> {
        let start = first_at_or_after(window, self.released, filter.aimed_at);
        if start >= at.decoded {
            return Ok(Placed::Waiting);
        }
        output.plain(window, at, self.released, start)?;
        self.released = start;
        if filter.length == 0 {
            return Ok(Placed::Waiting);
        }
        let end = start.saturating_add(filter.length);
        if end > at.decoded {
            return Ok(Placed::HoldingTheRelease);
        }
        output.filtered(window, at, start, filter.length, filter.block)?;
        self.released = end;
        Ok(Placed::Released)
    }
}

fn first_at_or_after(window: &Rar5Window, from: u64, aimed_at: u64) -> u64 {
    from.saturating_add(aimed_at.wrapping_sub(from) & window.mask())
}

impl<'s> EntryOutput<'s> {
    pub fn new(declared: DeclaredSize, work: WorkMeter, sink: &'s mut Emit<'s>) -> Self {
        Self {
            work,
            written: 0,
            declared,
            filtered_bytes_lost: false,
            sink,
        }
    }

    pub const fn past_the_declared_size(&self) -> bool {
        self.written > self.declared.plain_bytes_written()
    }

    pub const fn filtered_bytes_lost(&self) -> bool {
        self.filtered_bytes_lost
    }

    fn charge_a_walk_over(&self, filters: usize) -> Result<(), ModuleError> {
        self.work.charge_bytes_within_the_budget(
            ByteWork::Decoded,
            u64::try_from(filters).unwrap_or(u64::MAX),
        )?;
        Ok(())
    }

    fn plain(
        &mut self,
        window: &Rar5Window,
        at: StreamPoint,
        from: u64,
        to: u64,
    ) -> Result<(), ModuleError> {
        let length = to.saturating_sub(from);
        let kept = length.min(
            self.declared
                .plain_bytes_written()
                .saturating_sub(self.written),
        );
        if kept > 0 {
            window.emit(at.position_of(from), kept, &mut *self.sink)?;
        }
        self.counted(length);
        Ok(())
    }

    fn filtered(
        &mut self,
        window: &Rar5Window,
        at: StreamPoint,
        start: u64,
        length: u64,
        block: FilteredBlock,
    ) -> Result<(), ModuleError> {
        match block {
            FilteredBlock::Transformed(_) if !self.declared.filtered_blocks_written() => {}
            FilteredBlock::Transformed(kind) => {
                self.work
                    .charge_bytes_within_the_budget(ByteWork::Decoded, length)?;
                let first = at.position_of(start);
                let source =
                    |offset_in_the_block: u64| window.byte(first.wrapping_add(offset_in_the_block));
                emit_filtered(kind, &source, length, self.written, &mut *self.sink)?;
            }
            FilteredBlock::LeftOut => self.filtered_bytes_lost = true,
        }
        self.counted(length);
        Ok(())
    }

    const fn counted(&mut self, length: u64) {
        self.written = self.written.saturating_add(length);
    }
}
