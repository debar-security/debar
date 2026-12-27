use std::ops::Range;

use crate::module::ModuleError;
use crate::rar::rar_window::RarWindow;
use crate::rar::rar5_filter_records::{FilterRecord, FilteredBlock};
use crate::rar::rar5_matches::LONGEST_MATCH;
use crate::rar::rar5_output::EntryOutput;

pub const MOST_FILTERS_WAITING: usize = 8192;

struct Block {
    length: u64,
    kind: FilteredBlock,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Standing {
    Considered,
    Deferred,
    Applied,
}

struct WaitingFilter {
    aimed_at: u64,
    block: Option<Block>,
    standing: Standing,
}

impl WaitingFilter {
    const fn leaves_bytes_out(&self) -> bool {
        matches!(
            self.block,
            Some(Block {
                kind: FilteredBlock::LeftOut,
                ..
            })
        )
    }

    fn first_place_from(&self, offset: u64, window: &RarWindow) -> u64 {
        offset.saturating_add(self.aimed_at.wrapping_sub(offset) & window.mask())
    }

    fn reach_of_a_release(&self, unreleased: &Range<u64>, window: &RarWindow) -> Reach {
        let from = self.first_place_from(unreleased.start, window);
        if from >= unreleased.end {
            return Reach::NotYet;
        }
        let Some(Block { length, kind }) = self.block else {
            return Reach::AtAnIdleFilter { at: from };
        };
        let end = from.saturating_add(length);
        if end > unreleased.end {
            return Reach::InsideItsBlock { from };
        }
        Reach::PastItsBlock {
            block: from..end,
            kind,
        }
    }
}

enum Reach {
    NotYet,
    AtAnIdleFilter {
        at: u64,
    },
    InsideItsBlock {
        from: u64,
    },
    PastItsBlock {
        block: Range<u64>,
        kind: FilteredBlock,
    },
}

pub struct Releases {
    released: u64,
    limit: u64,
    none_due_before: u64,
    left_behind_by_growth: u64,
    waiting: Vec<WaitingFilter>,
    decoded_bytes_lost: bool,
    next_release_misplaced_by_growth: bool,
}

impl Releases {
    pub const fn new() -> Self {
        Self {
            released: 0,
            limit: 0,
            none_due_before: 0,
            left_behind_by_growth: 0,
            waiting: Vec::new(),
            decoded_bytes_lost: false,
            next_release_misplaced_by_growth: false,
        }
    }

    pub fn start_a_stream(&mut self, window: &RarWindow) {
        *self = Self::new();
        self.limit = window.write_span();
    }

    pub fn entry_ended(&mut self) {
        self.drop_the_waiting_filters();
        self.waiting = Vec::new();
    }

    pub const fn unreleased(&self, reached: u64) -> u64 {
        reached.saturating_sub(self.released)
    }

    pub const fn decoded_bytes_lost_since_last_asked(&mut self) -> bool {
        std::mem::replace(&mut self.decoded_bytes_lost, false)
    }

    pub fn left_out_block_passed_over(&self, reached: u64) -> bool {
        self.waiting
            .iter()
            .any(|filter| filter.leaves_bytes_out() && filter.aimed_at < reached)
    }

    pub fn window_grown(&mut self, smaller: &RarWindow, larger: &RarWindow, reached: u64) -> u64 {
        let place_in_the_smaller =
            |offset: u64| offset.wrapping_add(self.left_behind_by_growth) & smaller.mask();
        let place_reached = place_in_the_smaller(reached);
        let unreleased =
            place_reached.wrapping_sub(place_in_the_smaller(self.released)) & larger.mask();
        let left_to_the_limit =
            place_in_the_smaller(self.limit).wrapping_sub(place_reached) & larger.mask();
        if unreleased != self.unreleased(reached) {
            self.next_release_misplaced_by_growth = true;
        }
        let reached_in_the_larger = (reached & smaller.mask()).saturating_add(larger.size());
        self.left_behind_by_growth = self
            .left_behind_by_growth
            .wrapping_add(reached & !smaller.mask());
        self.released = reached_in_the_larger.saturating_sub(unreleased);
        self.limit = reached_in_the_larger.saturating_add(left_to_the_limit);
        self.any_release_may_be_due();
        reached_in_the_larger
    }

    const fn any_release_may_be_due(&mut self) {
        self.none_due_before = self.released;
    }

    #[inline]
    pub fn due(&mut self, window: &RarWindow, reached: u64) -> bool {
        reached >= self.none_due_before && self.due_at(window, reached)
    }

    fn due_at(&mut self, window: &RarWindow, reached: u64) -> bool {
        let left_to_a_limit = self.limit.wrapping_sub(reached) & window.mask();
        if (1..=LONGEST_MATCH).contains(&left_to_a_limit) {
            return true;
        }
        let none_due_for = left_to_a_limit.wrapping_sub(LONGEST_MATCH) & window.mask();
        self.none_due_before = reached.saturating_add(none_due_for);
        false
    }

    fn drop_the_waiting_filters(&mut self) {
        if self.waiting.iter().any(WaitingFilter::leaves_bytes_out) {
            self.decoded_bytes_lost = true;
        }
        self.waiting.clear();
        self.any_release_may_be_due();
    }

    pub fn take_filter(
        &mut self,
        window: &RarWindow,
        reached: u64,
        record: FilterRecord,
        output: &mut EntryOutput<'_>,
    ) -> Result<(), ModuleError> {
        if self.waiting.len() >= MOST_FILTERS_WAITING {
            self.release(window, reached, output)?;
            if self.waiting.len() >= MOST_FILTERS_WAITING {
                self.drop_the_waiting_filters();
            }
        }
        let start = u64::from(record.start);
        let unreleased = self.unreleased(reached) & window.mask();
        self.waiting.push(WaitingFilter {
            aimed_at: reached.saturating_add(start),
            block: (record.length > 0 && !record.is_too_long_to_apply()).then(|| Block {
                length: u64::from(record.length),
                kind: record.block,
            }),
            standing: if unreleased > 0 && start.saturating_add(unreleased) >= window.size() {
                Standing::Deferred
            } else {
                Standing::Considered
            },
        });
        self.any_release_may_be_due();
        Ok(())
    }

    pub fn release(
        &mut self,
        window: &RarWindow,
        reached: u64,
        output: &mut EntryOutput<'_>,
    ) -> Result<(), ModuleError> {
        output.charge_a_walk_over(self.waiting.len())?;
        self.pass_over_overwritten_bytes(window, reached);
        let holder = self.release_up_to_a_holder(window, reached, output)?;
        if holder.is_none() {
            self.release_plain_up_to(reached, window, output)?;
        }
        let one_window_past_the_released = self.released.saturating_add(window.size());
        self.limit = reached
            .saturating_add(window.write_span())
            .min(one_window_past_the_released);
        self.any_release_may_be_due();
        if let Some(holder) = holder
            && self.limit == one_window_past_the_released
        {
            output.charge_a_walk_over(holder)?;
            self.none_due_before = self.nothing_changes_before(window, holder);
        }
        Ok(())
    }

    fn pass_over_overwritten_bytes(&mut self, window: &RarWindow, reached: u64) {
        let whole_windows_behind = self.unreleased(reached) & !window.mask();
        let misplaced = std::mem::replace(&mut self.next_release_misplaced_by_growth, false);
        if misplaced || whole_windows_behind > 0 {
            self.decoded_bytes_lost = true;
        }
        self.released = self.released.saturating_add(whole_windows_behind);
    }

    fn release_up_to_a_holder(
        &mut self,
        window: &RarWindow,
        reached: u64,
        output: &mut EntryOutput<'_>,
    ) -> Result<Option<usize>, ModuleError> {
        let release_from = self.released;
        let mut applied = 0usize;
        let mut holder = None;
        for turn in 0..self.waiting.len() {
            let Some(filter) = self.waiting.get_mut(turn) else {
                break;
            };
            if filter.standing == Standing::Deferred {
                if filter.first_place_from(release_from, window) <= reached {
                    filter.standing = Standing::Considered;
                }
                continue;
            }
            match filter.reach_of_a_release(&(self.released..reached), window) {
                Reach::NotYet => {}
                Reach::AtAnIdleFilter { at } => self.release_plain_up_to(at, window, output)?,
                Reach::InsideItsBlock { from } => {
                    self.release_plain_up_to(from, window, output)?;
                    self.consider_from_now_on_all_after(turn);
                    holder = Some(turn.saturating_sub(applied));
                    break;
                }
                Reach::PastItsBlock { block, kind } => {
                    filter.standing = Standing::Applied;
                    applied = applied.saturating_add(1);
                    self.release_plain_up_to(block.start, window, output)?;
                    output.filtered(window, &block, kind)?;
                    self.released = block.end;
                }
            }
        }
        if applied > 0 {
            self.waiting
                .retain(|filter| filter.standing != Standing::Applied);
        }
        Ok(holder)
    }

    fn consider_from_now_on_all_after(&mut self, holder: usize) {
        for filter in self.waiting.iter_mut().skip(holder.saturating_add(1)) {
            filter.standing = Standing::Considered;
        }
    }

    fn release_plain_up_to(
        &mut self,
        end: u64,
        window: &RarWindow,
        output: &mut EntryOutput<'_>,
    ) -> Result<(), ModuleError> {
        output.plain(window, self.released..end)?;
        self.released = end;
        Ok(())
    }

    fn nothing_changes_before(&self, window: &RarWindow, holder: usize) -> u64 {
        let held_length = self
            .waiting
            .get(holder)
            .and_then(|filter| filter.block.as_ref())
            .map_or(0, |block| block.length.min(window.size()));
        let held_block_complete_or_overwritten = self.released.saturating_add(held_length);
        self.waiting
            .iter()
            .take(holder)
            .filter_map(|filter| self.first_change_by(window, filter))
            .fold(held_block_complete_or_overwritten, u64::min)
    }

    fn first_change_by(&self, window: &RarWindow, filter: &WaitingFilter) -> Option<u64> {
        let place = filter.first_place_from(self.released, window);
        if filter.standing == Standing::Deferred {
            return Some(place);
        }
        if filter.block.is_none() && place == self.released {
            return None;
        }
        Some(place.saturating_add(1))
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;

    use debar_matching::{Codec, DecodingWork, RarFilter, WorkMeter};

    use super::*;
    use crate::decoder_history::{DecoderHistory, DecoderHistoryHeld};
    use crate::decoding_tally::DecodingTally;
    use crate::rar::declared_size::DeclaredSize;
    use crate::rar::rar_window::SMALLEST_WINDOW;
    use crate::rar::rar5_filter_records::FilteredBlock;
    use crate::rar::rar5_filters::FilterKind;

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

    fn at(decoded: usize) -> u64 {
        u64::try_from(decoded).unwrap()
    }

    const fn record((start, length): (u32, u32), block: FilteredBlock) -> FilterRecord {
        FilterRecord {
            start,
            length,
            block,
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
                .take_filter(
                    window,
                    at(0),
                    record(*start_and_length, *block),
                    &mut output,
                )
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
                    .take_filter(&window, at(0), record(start_and_length, block), &mut output)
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
