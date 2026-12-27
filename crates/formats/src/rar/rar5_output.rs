use debar_matching::{DecodingWork, RarFilter, WorkMeter};

use crate::module::ModuleError;
use crate::rar::declared_size::DeclaredSize;
use crate::rar::rar_window::RarWindow;
use crate::rar::rar5_filters::{Emit, FilterKind, emit_filtered};

pub const MOST_FILTERS_WAITING: usize = 8192;
const WRITTEN_AT_THE_LATEST_WITHIN: u64 = 4100;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FilteredBlock {
    Transformed(FilterKind),
    LeftOut,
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
    unchanged_by_a_release_before: Option<u64>,
}

pub struct EntryOutput<'s> {
    work: WorkMeter,
    written: u64,
    declared: DeclaredSize,
    filtered_bytes_lost: bool,
    more_than_declared: bool,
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
            unchanged_by_a_release_before: None,
        }
    }

    pub fn start_a_stream(&mut self, window: &RarWindow) {
        self.released = 0;
        self.border = window.write_span();
        self.offsets_ahead_of_the_decoded_count = 0;
        self.decoded_bytes_lost = false;
        self.next_release_misplaced_by_growth = false;
        self.waiting.clear();
        self.unchanged_by_a_release_before = None;
    }

    pub fn unreleased(&self, at: StreamPoint) -> u64 {
        self.in_the_stage(at).decoded.saturating_sub(self.released)
    }

    pub const fn decoded_bytes_lost_since_last_asked(&mut self) -> bool {
        let lost = self.decoded_bytes_lost;
        self.decoded_bytes_lost = false;
        lost
    }

    pub fn window_grown(&mut self, smaller: &RarWindow, larger: &RarWindow, at: StreamPoint) {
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
        self.unchanged_by_a_release_before = None;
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

    pub fn entry_ended(&mut self) {
        self.drop_the_waiting_filters();
        self.waiting = Vec::new();
    }

    fn drop_the_waiting_filters(&mut self) {
        if self.waiting.iter().any(WaitingFilter::leaves_bytes_out) {
            self.decoded_bytes_lost = true;
        }
        self.waiting.clear();
        self.unchanged_by_a_release_before = None;
    }

    pub fn due(&self, window: &RarWindow, at: StreamPoint) -> bool {
        let at = self.in_the_stage(at);
        if self
            .unchanged_by_a_release_before
            .is_some_and(|unchanged_before| at.decoded < unchanged_before)
        {
            return false;
        }
        let border_ahead = self.border.wrapping_sub(at.decoded) & window.mask();
        (1..=WRITTEN_AT_THE_LATEST_WITHIN).contains(&border_ahead)
    }

    pub fn add_filter(
        &mut self,
        window: &RarWindow,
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
        self.unchanged_by_a_release_before = None;
        Ok(())
    }

    pub fn release(
        &mut self,
        window: &RarWindow,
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
        self.unchanged_by_a_release_before = None;
        let span_start = self.released;
        let mut waiting = std::mem::take(&mut self.waiting);
        let mut failed = None;
        let mut kept_before_the_hold = 0usize;
        let mut holding = None;
        waiting.retain_mut(|filter| {
            if failed.is_some() {
                return true;
            }
            if holding.is_some() {
                filter.passed_over_until_its_position_is_reached = false;
                return true;
            }
            if filter.passed_over_until_its_position_is_reached {
                if first_at_or_after(window, span_start, filter.aimed_at) <= at.decoded {
                    filter.passed_over_until_its_position_is_reached = false;
                }
                kept_before_the_hold = kept_before_the_hold.saturating_add(1);
                return true;
            }
            match self.place(filter, window, at, output) {
                Ok(Placed::Released) => false,
                Ok(Placed::Waiting) => {
                    kept_before_the_hold = kept_before_the_hold.saturating_add(1);
                    true
                }
                Ok(Placed::HoldingTheRelease) => {
                    holding = Some(kept_before_the_hold);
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
        if holding.is_none() {
            output.plain(window, at, self.released, at.decoded)?;
            self.released = at.decoded;
        }
        let one_window_past_the_released = self.released.saturating_add(window.size());
        self.border = at
            .decoded
            .saturating_add(window.write_span())
            .min(one_window_past_the_released);
        if let Some(holding) = holding
            && self.border == one_window_past_the_released
        {
            output.charge_a_walk_over(holding)?;
            self.unchanged_by_a_release_before = self.unchanged_while_held_by(window, holding);
        }
        Ok(())
    }

    fn unchanged_while_held_by(&self, window: &RarWindow, holding: usize) -> Option<u64> {
        let held_block = self.waiting.get(holding)?;
        let completed_or_overwritten = self
            .released
            .saturating_add(held_block.length.min(window.size()));
        self.waiting
            .get(..holding)?
            .iter()
            .filter_map(|filter| self.first_change_by(window, filter))
            .chain(std::iter::once(completed_or_overwritten))
            .min()
    }

    fn first_change_by(&self, window: &RarWindow, filter: &WaitingFilter) -> Option<u64> {
        let start = first_at_or_after(window, self.released, filter.aimed_at);
        if filter.passed_over_until_its_position_is_reached {
            return Some(start);
        }
        if filter.length == 0 && start == self.released {
            return None;
        }
        Some(start.saturating_add(1))
    }

    fn pass_over_overwritten_bytes(&mut self, window: &RarWindow, at: StreamPoint) {
        let whole_windows_behind = at.decoded.saturating_sub(self.released) & !window.mask();
        if whole_windows_behind > 0 {
            self.decoded_bytes_lost = true;
        }
        self.released = self.released.saturating_add(whole_windows_behind);
    }

    fn place(
        &mut self,
        filter: &WaitingFilter,
        window: &RarWindow,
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

fn first_at_or_after(window: &RarWindow, from: u64, aimed_at: u64) -> u64 {
    from.saturating_add(aimed_at.wrapping_sub(from) & window.mask())
}

impl<'s> EntryOutput<'s> {
    pub fn new(declared: DeclaredSize, work: WorkMeter, sink: &'s mut Emit<'s>) -> Self {
        Self {
            work,
            written: 0,
            declared,
            filtered_bytes_lost: false,
            more_than_declared: false,
            sink,
        }
    }

    pub const fn past_the_declared_size(&self) -> bool {
        self.written > self.declared.plain_bytes_written()
    }

    pub const fn held_more_than_declared(&self) -> bool {
        self.more_than_declared
    }

    pub const fn filtered_bytes_lost(&self) -> bool {
        self.filtered_bytes_lost
    }

    fn charge_a_walk_over(&self, filters: usize) -> Result<(), ModuleError> {
        self.work
            .charge_decoding_within_the_budget(DecodingWork::RarFiltersWalked {
                filters: u64::try_from(filters).unwrap_or(u64::MAX),
            })?;
        Ok(())
    }

    fn plain(
        &mut self,
        window: &RarWindow,
        at: StreamPoint,
        from: u64,
        to: u64,
    ) -> Result<(), ModuleError> {
        if from >= to {
            return Ok(());
        }
        let start = at.position_of(from);
        let length = to.saturating_sub(from);
        let to_the_end = window.size().saturating_sub(start & window.mask());
        let first = length.min(to_the_end);
        self.plain_run(window, start, first)?;
        if length > first {
            self.plain_run(
                window,
                start.wrapping_add(first),
                length.saturating_sub(first),
            )?;
        }
        Ok(())
    }

    fn plain_run(
        &mut self,
        window: &RarWindow,
        start: u64,
        length: u64,
    ) -> Result<(), ModuleError> {
        if !self.declared.plain_bytes_counted_after(self.written) {
            self.more_than_declared |= length > 0;
            return Ok(());
        }
        let kept = length.min(
            self.declared
                .plain_bytes_written()
                .saturating_sub(self.written),
        );
        self.more_than_declared |= kept < length;
        if kept > 0 {
            window.emit(start, kept, &mut *self.sink)?;
        }
        self.counted(length);
        Ok(())
    }

    fn filtered(
        &mut self,
        window: &RarWindow,
        at: StreamPoint,
        start: u64,
        length: u64,
        block: FilteredBlock,
    ) -> Result<(), ModuleError> {
        match block {
            FilteredBlock::Transformed(_) if !self.declared.filtered_blocks_written() => {}
            FilteredBlock::Transformed(kind) => {
                self.work
                    .charge_decoding_within_the_budget(DecodingWork::RarFiltered {
                        by: match kind {
                            FilterKind::Delta { .. } => RarFilter::Delta,
                            FilterKind::X86Calls
                            | FilterKind::X86CallsAndJumps
                            | FilterKind::ArmCalls => RarFilter::Code,
                        },
                        bytes: length,
                    })?;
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

#[cfg(test)]
mod tests {
    use std::cell::RefCell;

    use debar_matching::{Codec, WorkMeter};

    use super::*;
    use crate::decoder_history::{DecoderHistory, DecoderHistoryHeld};
    use crate::decoding_tally::DecodingTally;
    use crate::rar::rar_window::SMALLEST_WINDOW;

    fn window_holding(bytes: &[u8]) -> RarWindow {
        let held = DecoderHistoryHeld::default();
        let history = DecoderHistory::within(&held, SMALLEST_WINDOW, 0x4_0000).unwrap();
        let mut window = RarWindow::of(history);
        let mut tally = DecodingTally::new(WorkMeter::unlimited(), Codec::Rar);
        for (at, byte) in bytes.iter().enumerate() {
            window.set(u64::try_from(at).unwrap(), *byte, &mut tally);
        }
        window
    }

    fn at(decoded: usize) -> StreamPoint {
        let decoded = u64::try_from(decoded).unwrap();
        StreamPoint {
            decoded,
            position: decoded,
        }
    }

    fn released_through(
        declared: DeclaredSize,
        window: &RarWindow,
        filters: &[((u32, u32), FilteredBlock)],
        decoded: &[usize],
    ) -> (Vec<u8>, bool) {
        let emitted = RefCell::new(Vec::new());
        let mut sink = |bytes: &[u8]| {
            emitted.borrow_mut().extend_from_slice(bytes);
            Ok(())
        };
        let mut output = EntryOutput::new(declared, WorkMeter::unlimited(), &mut sink);
        let mut releases = Releases::new();
        releases.start_a_stream(window);
        for (start_and_length, block) in filters {
            releases
                .add_filter(window, at(0), *start_and_length, *block, &mut output)
                .unwrap();
        }
        for decoded in decoded {
            releases.release(window, at(*decoded), &mut output).unwrap();
        }
        let lost = output.filtered_bytes_lost();
        drop(output);
        (emitted.into_inner(), lost)
    }

    fn work_of(charges: impl IntoIterator<Item = DecodingWork>) -> u64 {
        let work = WorkMeter::unlimited();
        for charge in charges {
            work.charge_decoding(charge);
        }
        work.spent()
    }

    #[test]
    fn each_release_is_charged_for_the_filters_it_walks_and_the_bytes_it_filters() {
        const BLOCK: u32 = 30_000;
        const WAITING: u32 = 2_000;
        let window = window_holding(&vec![1; 40_000]);
        let walked = |filters: u32| DecodingWork::RarFiltersWalked {
            filters: u64::from(filters),
        };
        let filtered = |by| DecodingWork::RarFiltered {
            by,
            bytes: u64::from(BLOCK),
        };
        let delta = FilteredBlock::Transformed(FilterKind::Delta { channels: 1 });
        let calls = FilteredBlock::Transformed(FilterKind::X86Calls);
        let due_later = vec![((100_000, 1), delta); usize::try_from(WAITING).unwrap()];
        let due_at_once = std::iter::repeat_n(((0, 0), delta), due_later.len())
            .chain(std::iter::once(((0, 200_000), delta)))
            .collect();
        for (name, filters, decoded, charges) in [
            (
                "waiting filters are walked at every release",
                due_later,
                vec![10, 20, 30],
                vec![walked(WAITING), walked(WAITING), walked(WAITING)],
            ),
            (
                "filters before a block not yet whole are walked again for the next release",
                due_at_once,
                vec![40_000],
                vec![walked(WAITING + 1), walked(WAITING)],
            ),
            (
                "a delta filter",
                vec![((0, BLOCK), delta)],
                vec![40_000],
                vec![walked(1), filtered(RarFilter::Delta)],
            ),
            (
                "a filter of calls",
                vec![((0, BLOCK), calls)],
                vec![40_000],
                vec![walked(1), filtered(RarFilter::Code)],
            ),
        ] {
            let mut sink = |_: &[u8]| Ok(());
            let work = WorkMeter::unlimited();
            let mut output = EntryOutput::new(DeclaredSize::Unknown, work.clone(), &mut sink);
            let mut releases = Releases::new();
            releases.start_a_stream(&window);
            for (start_and_length, block) in filters {
                releases
                    .add_filter(&window, at(0), start_and_length, block, &mut output)
                    .unwrap();
            }
            for decoded in decoded {
                releases.release(&window, at(decoded), &mut output).unwrap();
            }
            assert_eq!(work.spent(), work_of(charges), "{name}");
        }
    }

    #[test]
    fn each_release_writes_only_the_bytes_decoded_since_the_last() {
        let window = window_holding(b"0123456789");
        let (written, lost) = released_through(DeclaredSize::Unknown, &window, &[], &[4, 10]);
        assert_eq!(written, b"0123456789");
        assert!(!lost);
    }

    #[test]
    fn bytes_past_the_declared_size_are_not_written() {
        let window = window_holding(b"0123456789");
        let (written, _) = released_through(DeclaredSize::Stated(6), &window, &[], &[10]);
        assert_eq!(written, b"012345");
    }

    #[test]
    fn a_negative_declared_size_writes_no_plain_bytes() {
        let window = window_holding(b"0123456789");
        let (written, _) = released_through(DeclaredSize::ReadAsNegative, &window, &[], &[10]);
        assert_eq!(written, b"");
    }

    #[test]
    fn a_filtered_block_is_held_until_all_of_it_is_decoded_then_written_transformed() {
        let window = window_holding(&[1, 1, 1, 1, 1, 1]);
        let delta = FilteredBlock::Transformed(FilterKind::Delta { channels: 1 });
        let filters = [((2, 3), delta)];
        let (before_the_block_ends, _) =
            released_through(DeclaredSize::Unknown, &window, &filters, &[4]);
        assert_eq!(before_the_block_ends, [1, 1]);
        let (whole, _) = released_through(DeclaredSize::Unknown, &window, &filters, &[4, 6]);
        assert_eq!(whole, [1, 1, 255, 254, 253, 1]);
    }

    #[test]
    fn a_left_out_block_is_skipped_and_named_as_lost() {
        let window = window_holding(&[1, 2, 3, 4, 5, 6]);
        let (written, lost) = released_through(
            DeclaredSize::Unknown,
            &window,
            &[((2, 2), FilteredBlock::LeftOut)],
            &[6],
        );
        assert_eq!(written, [1, 2, 5, 6]);
        assert!(lost);
    }

    #[test]
    fn bytes_decoded_and_not_yet_released_are_counted() {
        let window = window_holding(b"0123456789");
        let mut releases = Releases::new();
        releases.start_a_stream(&window);
        assert_eq!(releases.unreleased(at(7)), 7);
    }

    #[test]
    fn a_release_is_due_only_when_the_decoder_nears_the_end_of_what_it_may_write_ahead() {
        let window = window_holding(b"");
        let mut releases = Releases::new();
        releases.start_a_stream(&window);
        let write_span = usize::try_from(window.write_span()).unwrap();
        assert!(!releases.due(&window, at(0)));
        assert!(releases.due(&window, at(write_span - 100)));
    }
}
