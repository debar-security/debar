use std::cell::{Cell, RefCell};
use std::rc::Rc;

use debar_platform::input::InputError;
use debar_platform::untouched_memory::UntouchedMemory;

use crate::decoding_tally::DecodingTally;
use crate::limits::Limit;

pub const DECODERS_HOLD_BESIDE_A_PICTURE_OR_SCRIPT: u64 = 64 * 1024 * 1024;

#[derive(Debug, Clone, Copy, Default)]
pub struct RoomAsked {
    pub most: Option<u64>,
    pub most_beside_every_decoder: Option<u64>,
}

#[derive(Debug, Default)]
struct RoomOfOneScan {
    held: Cell<u64>,
    most_while_lent: RefCell<Vec<u64>>,
}

#[derive(Debug, Clone, Default)]
pub struct DecoderHistoryHeld(Rc<RoomOfOneScan>);

impl DecoderHistoryHeld {
    #[must_use]
    pub fn bytes(&self) -> u64 {
        self.0.held.get()
    }

    #[must_use]
    pub fn lent_to_a_picture_or_script(&self, asked: RoomAsked) -> RoomLent {
        let most_while_lent = self.bytes().max(DECODERS_HOLD_BESIDE_A_PICTURE_OR_SCRIPT);
        let taken = most_while_lent.saturating_sub(DECODERS_HOLD_BESIDE_A_PICTURE_OR_SCRIPT);
        let most = asked.most.map(|most| {
            let beside_every_decoder = asked.most_beside_every_decoder.unwrap_or(most).min(most);
            most.saturating_sub(taken).max(beside_every_decoder)
        });
        self.0.most_while_lent.borrow_mut().push(most_while_lent);
        RoomLent {
            most,
            most_while_lent,
            room: self.clone(),
        }
    }

    fn charged(&self, bytes: u64) -> HistoryCharged {
        self.0.held.set(self.bytes().saturating_add(bytes));
        HistoryCharged {
            bytes,
            held: self.clone(),
        }
    }

    fn room_left_of(&self, largest: u64) -> u64 {
        self.0
            .most_while_lent
            .borrow()
            .iter()
            .fold(largest, |most, while_lent| most.min(*while_lent))
            .saturating_sub(self.bytes())
    }
}

#[derive(Debug)]
pub struct RoomLent {
    most: Option<u64>,
    most_while_lent: u64,
    room: DecoderHistoryHeld,
}

impl RoomLent {
    #[must_use]
    pub const fn most(&self) -> Option<u64> {
        self.most
    }
}

impl Drop for RoomLent {
    fn drop(&mut self) {
        let mut lent = self.room.0.most_while_lent.borrow_mut();
        if let Some(at) = lent.iter().position(|most| *most == self.most_while_lent) {
            lent.swap_remove(at);
        }
    }
}

pub struct HistoryCharged {
    bytes: u64,
    held: DecoderHistoryHeld,
}

impl HistoryCharged {
    pub(crate) const fn bytes(&self) -> u64 {
        self.bytes
    }

    pub(crate) fn is_now(&mut self, bytes: u64) {
        let others = self.held.bytes().saturating_sub(self.bytes);
        self.held.0.held.set(others.saturating_add(bytes));
        self.bytes = bytes;
    }
}

impl Drop for HistoryCharged {
    fn drop(&mut self) {
        self.held
            .0
            .held
            .set(self.held.bytes().saturating_sub(self.bytes));
    }
}

#[derive(Debug, Clone)]
pub struct DecoderMemory {
    held: DecoderHistoryHeld,
    largest: u64,
}

impl DecoderMemory {
    #[must_use]
    pub const fn within(held: DecoderHistoryHeld, largest: u64) -> Self {
        Self { held, largest }
    }

    #[must_use]
    pub fn of_its_own(largest: u64) -> Self {
        Self::within(DecoderHistoryHeld::default(), largest)
    }

    pub(crate) const fn held_at_most(&self) -> u64 {
        self.largest
    }

    pub(crate) fn held(&self) -> u64 {
        self.held.bytes()
    }

    pub(crate) fn room_left(&self) -> u64 {
        self.held.room_left_of(self.largest)
    }

    pub(crate) fn nothing_charged(&self) -> HistoryCharged {
        self.held.charged(0)
    }

    pub(crate) fn charged_more(&self, charge: &mut HistoryCharged, more: u64) -> Result<(), Limit> {
        if more > self.room_left() || !Rc::ptr_eq(&charge.held.0, &self.held.0) {
            return Err(Limit::LargestDecoderHistory);
        }
        self.held.0.held.set(self.held.bytes().saturating_add(more));
        charge.bytes = charge.bytes.saturating_add(more);
        Ok(())
    }

    pub(crate) fn history(&self, length: usize) -> Result<DecoderHistory, Limit> {
        DecoderHistory::within(&self.held, self.largest, length)
    }

    pub(crate) fn model(&self, length: usize) -> Result<ModelMemory, Limit> {
        let wanted = u64::try_from(length).map_err(|_| Limit::LargestDecoderHistory)?;
        let charged = self.charged(wanted)?;
        let zeros = UntouchedMemory::of_zeros(length).map_err(|_| Limit::LargestDecoderHistory)?;
        Ok(ModelMemory {
            zeros,
            _charged: charged,
        })
    }

    pub(crate) fn charged(&self, bytes: u64) -> Result<HistoryCharged, Limit> {
        if bytes > self.room_left() {
            return Err(Limit::LargestDecoderHistory);
        }
        Ok(self.held.charged(bytes))
    }
}

pub struct ModelMemory {
    zeros: UntouchedMemory,
    _charged: HistoryCharged,
}

impl ModelMemory {
    pub fn bytes_mut(&mut self) -> &mut [u8] {
        self.zeros.bytes_mut()
    }
}

const BYTES_COPIED_ONE_BY_ONE: usize = 8;

pub struct DecoderHistory {
    written: Vec<u8>,
    length: usize,
    _charged: HistoryCharged,
}

impl DecoderHistory {
    pub(crate) fn within(
        held: &DecoderHistoryHeld,
        largest: u64,
        length: usize,
    ) -> Result<Self, Limit> {
        let wanted = u64::try_from(length).map_err(|_| Limit::LargestDecoderHistory)?;
        if wanted > held.room_left_of(largest) {
            return Err(Limit::LargestDecoderHistory);
        }
        let charged = held.charged(wanted);
        let mut written = Vec::new();
        written
            .try_reserve_exact(length)
            .map_err(|_| Limit::LargestDecoderHistory)?;
        Ok(Self {
            written,
            length,
            _charged: charged,
        })
    }

    pub(crate) fn held_alone(length: usize) -> Result<Self, Limit> {
        Self::within(&DecoderHistoryHeld::default(), u64::MAX, length)
    }

    pub(crate) fn counted_within(
        &mut self,
        held: &DecoderHistoryHeld,
        largest: u64,
    ) -> Result<(), Limit> {
        let wanted = u64::try_from(self.length).map_err(|_| Limit::LargestDecoderHistory)?;
        if wanted > held.room_left_of(largest) {
            return Err(Limit::LargestDecoderHistory);
        }
        self.charged_to(held.charged(wanted));
        Ok(())
    }

    pub(crate) fn counted_alone(&mut self) {
        let wanted = u64::try_from(self.length).unwrap_or(u64::MAX);
        self.charged_to(DecoderHistoryHeld::default().charged(wanted));
    }

    fn charged_to(&mut self, charged: HistoryCharged) {
        let written = std::mem::take(&mut self.written);
        *self = Self {
            written,
            length: self.length,
            _charged: charged,
        };
    }

    pub const fn len(&self) -> usize {
        self.length
    }

    pub fn byte(&self, at: usize) -> Option<u8> {
        (at < self.length).then(|| self.written.get(at).copied().unwrap_or(0))
    }

    #[inline]
    #[must_use]
    pub fn made_at(&mut self, at: usize, byte: u8, tally: &mut DecodingTally) -> bool {
        tally.bytes_made(1);
        let Some(slot) = at
            .checked_add(1)
            .and_then(|end| self.written_up_to(end))
            .and_then(|()| self.written.get_mut(at))
        else {
            return false;
        };
        *slot = byte;
        true
    }

    #[must_use]
    pub fn run_made_at(&mut self, at: usize, run: &[u8], tally: &mut DecodingTally) -> bool {
        tally.bytes_made(u64::try_from(run.len()).unwrap_or(u64::MAX));
        let Some(slots) = self.bytes_mut(at..at.saturating_add(run.len())) else {
            return false;
        };
        slots.copy_from_slice(run);
        true
    }

    pub fn zeros_made_at(&mut self, range: std::ops::Range<usize>, tally: &mut DecodingTally) {
        if let Some(lost) = self.bytes_mut(range) {
            tally.bytes_made(u64::try_from(lost.len()).unwrap_or(u64::MAX));
            lost.fill(0);
        }
    }

    pub fn bytes(&self, range: std::ops::Range<usize>) -> Option<&[u8]> {
        self.written.get(range)
    }

    pub fn written_and_never_written(
        &self,
        range: std::ops::Range<usize>,
    ) -> Option<(&[u8], usize)> {
        if range.end > self.length || range.start > range.end {
            return None;
        }
        let written_end = range.end.min(self.written.len());
        let written = self
            .written
            .get(range.start.min(written_end)..written_end)
            .unwrap_or_default();
        let never_written = range
            .end
            .saturating_sub(range.start)
            .saturating_sub(written.len());
        Some((written, never_written))
    }

    pub fn bytes_mut(&mut self, range: std::ops::Range<usize>) -> Option<&mut [u8]> {
        self.written_up_to(range.end)?;
        self.written.get_mut(range)
    }

    pub fn copy_from_behind(
        &mut self,
        ring: usize,
        to: usize,
        distance: usize,
        length: usize,
        tally: &mut DecodingTally,
    ) -> Result<bool, InputError> {
        let Some(runs) = self.runs_copied_from_behind(ring, to, distance, length) else {
            return Ok(false);
        };
        tally.match_copied(runs, u64::try_from(length).unwrap_or(u64::MAX))?;
        Ok(true)
    }

    fn runs_copied_from_behind(
        &mut self,
        ring: usize,
        to: usize,
        distance: usize,
        length: usize,
    ) -> Option<u64> {
        let mut to = to.checked_rem(ring)?;
        let behind = distance.checked_rem(ring)?;
        if length <= BYTES_COPIED_ONE_BY_ONE
            && (1..=to).contains(&behind)
            && length <= ring.checked_sub(to)?
        {
            self.copy_one_by_one(to, behind, length)?;
            return Some(0);
        }
        let mut runs = 0u64;
        let mut left = length;
        while left > 0 {
            let from = to
                .checked_add(ring.checked_sub(behind)?)?
                .checked_rem(ring)?;
            let run = left.min(ring.checked_sub(from.max(to))?);
            runs = runs.saturating_add(self.copy_forward(from, to, run)?);
            to = to.checked_add(run)?.checked_rem(ring)?;
            left = left.checked_sub(run)?;
        }
        Some(runs)
    }

    fn copy_one_by_one(&mut self, to: usize, behind: usize, length: usize) -> Option<()> {
        let end = to.checked_add(length)?;
        self.written_up_to(end)?;
        let copied = self.written.get_mut(to.checked_sub(behind)?..end)?;
        for from in 0..length {
            let byte = *copied.get(from)?;
            *copied.get_mut(from.checked_add(behind)?)? = byte;
        }
        Some(())
    }

    fn copy_forward(&mut self, from: usize, to: usize, length: usize) -> Option<u64> {
        let end = to.checked_add(length)?;
        let written_before = self.written.len();
        self.written_up_to(end)?;
        if from >= to {
            let source_end = from.checked_add(length)?;
            let written_end = source_end.min(written_before).max(from);
            let copied = written_end.checked_sub(from)?;
            if copied > 0 && from != to {
                self.written.copy_within(from..written_end, to);
            }
            if from != to {
                self.written.get_mut(to.checked_add(copied)?..end)?.fill(0);
            }
            return Some(1);
        }
        let mut runs = 0u64;
        let mut filled = to;
        while filled < end {
            let chunk = filled.checked_sub(from)?.min(end.checked_sub(filled)?);
            self.written
                .copy_within(from..from.checked_add(chunk)?, filled);
            filled = filled.checked_add(chunk)?;
            runs = runs.saturating_add(1);
        }
        Some(runs)
    }

    fn written_up_to(&mut self, end: usize) -> Option<()> {
        if end > self.length {
            return None;
        }
        if end > self.written.len() {
            self.written.resize(end, 0);
        }
        Some(())
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::arithmetic_side_effects)]

    use debar_matching::{Codec, Decoded, WorkMeter};

    use super::{DecoderHistory, DecoderHistoryHeld, DecoderMemory, RoomAsked};
    use crate::decoding_tally::DecodingTally;

    fn tally() -> DecodingTally {
        DecodingTally::new(WorkMeter::unlimited(), Codec::Rar)
    }

    const MEBIBYTE: u64 = 1024 * 1024;

    const fn asked(mebibytes: u64) -> RoomAsked {
        RoomAsked {
            most: Some(mebibytes * MEBIBYTE),
            most_beside_every_decoder: Some(180 * MEBIBYTE),
        }
    }

    #[test]
    fn a_picture_or_script_gets_what_the_decoders_past_64_mebibytes_leave_of_its_room() {
        let held = DecoderHistoryHeld::default();
        let memory = DecoderMemory::within(held.clone(), 1024 * MEBIBYTE);
        let room_of = |asked: RoomAsked| held.lent_to_a_picture_or_script(asked).most();
        assert_eq!(room_of(asked(576)), Some(576 * MEBIBYTE));
        let small = memory.charged(64 * MEBIBYTE);
        assert_eq!(room_of(asked(576)), Some(576 * MEBIBYTE));
        let large = memory.charged(192 * MEBIBYTE);
        assert_eq!(room_of(asked(576)), Some(384 * MEBIBYTE));
        assert_eq!(room_of(RoomAsked::default()), None);
        drop(large);
        assert_eq!(room_of(asked(576)), Some(576 * MEBIBYTE));
        assert!(small.is_ok());
    }

    #[test]
    fn a_picture_or_script_keeps_the_room_that_matching_has_beside_every_decoder() {
        let held = DecoderHistoryHeld::default();
        let memory = DecoderMemory::within(held.clone(), 1024 * MEBIBYTE);
        let room_of = |asked: RoomAsked| held.lent_to_a_picture_or_script(asked).most();
        let largest = memory.charged(1024 * MEBIBYTE);
        assert_eq!(room_of(asked(576)), Some(180 * MEBIBYTE));
        assert_eq!(room_of(asked(160)), Some(160 * MEBIBYTE));
        assert_eq!(room_of(asked(0)), Some(0));
        assert_eq!(
            room_of(RoomAsked {
                most_beside_every_decoder: None,
                ..asked(576)
            }),
            Some(576 * MEBIBYTE)
        );
        assert!(largest.is_ok());
    }

    #[test]
    fn a_decoder_takes_none_of_the_room_lent_to_a_picture_or_script() {
        let held = DecoderHistoryHeld::default();
        let memory = DecoderMemory::within(held.clone(), 264 * MEBIBYTE);
        let around = memory.charged(100 * MEBIBYTE);
        let outer = held.lent_to_a_picture_or_script(asked(576));
        assert_eq!(outer.most(), Some(540 * MEBIBYTE));
        assert_eq!(memory.room_left(), 0);
        assert!(memory.charged(1).is_err());
        assert!(memory.history(1).is_err());
        drop(around);
        assert_eq!(memory.room_left(), 100 * MEBIBYTE);
        let inner = held.lent_to_a_picture_or_script(asked(576));
        assert_eq!(memory.room_left(), 64 * MEBIBYTE);
        drop(outer);
        assert_eq!(memory.room_left(), 64 * MEBIBYTE);
        drop(inner);
        assert_eq!(memory.room_left(), 264 * MEBIBYTE);
    }

    #[test]
    fn every_byte_the_history_is_given_to_make_is_tallied_with_how_it_was_made() {
        let mut history = history_of(RING);
        let mut tally = tally();
        assert!(history.made_at(0, 7, &mut tally));
        assert!(matches!(
            history.copy_from_behind(RING, 4, 3, 9, &mut tally),
            Ok(true)
        ));
        history.zeros_made_at(2..7, &mut tally);
        assert_eq!(
            tally.uncharged(),
            Decoded {
                bytes_made: 1 + 9 + 5,
                matches: 1,
                copying_runs: 2,
                ..Decoded::default()
            }
        );
    }

    #[test]
    fn a_history_byte_never_written_reads_as_zero_and_nothing_past_its_length_is_reached() {
        let held = DecoderHistoryHeld::default();
        let Ok(mut history) = DecoderHistory::within(&held, 1024, 64) else {
            panic!("64 bytes fit within 1,024");
        };
        assert_eq!(history.byte(0), Some(0));
        assert_eq!(history.byte(63), Some(0));
        assert_eq!(history.byte(64), None);
        assert!(history.made_at(0, 7, &mut tally()));
        assert_eq!(history.byte(0), Some(7));
        assert_eq!(history.byte(1), Some(0));
        assert_eq!(history.bytes(0..1), Some(&[7u8][..]));
        assert_eq!(history.bytes(0..2), None);
        assert!(!history.made_at(64, 7, &mut tally()));
        assert!(history.bytes_mut(60..65).is_none());
        assert_eq!(history.bytes_mut(60..64).map(|bytes| bytes.len()), Some(4));
        assert_eq!(held.bytes(), 64);
    }

    const RING: usize = 16;

    fn history_of(written: usize) -> DecoderHistory {
        let Ok(mut history) = DecoderHistory::held_alone(RING) else {
            panic!("a history of its own holds any length");
        };
        for at in 0..written {
            let byte = u8::try_from(at + 1).unwrap_or(0);
            assert!(history.made_at(at, byte, &mut tally()));
        }
        history
    }

    fn copied_byte_by_byte(
        history: &mut DecoderHistory,
        to: usize,
        distance: usize,
        length: usize,
    ) {
        for step in 0..length {
            let from = (to + step + RING - distance) % RING;
            let byte = history.byte(from).unwrap_or(0);
            assert!(history.made_at((to + step) % RING, byte, &mut tally()));
        }
    }

    fn held(history: &DecoderHistory) -> Vec<Option<u8>> {
        (0..RING).map(|at| history.byte(at)).collect()
    }

    #[test]
    fn a_copy_from_behind_gives_what_copying_byte_by_byte_gives() {
        for written in [0, 5, RING] {
            for to in 0..RING {
                for distance in 0..=RING {
                    for length in 0..=2 * RING + 3 {
                        let mut copied = history_of(written);
                        let mut by_bytes = history_of(written);
                        assert!(matches!(
                            copied.copy_from_behind(RING, to, distance, length, &mut tally()),
                            Ok(true)
                        ));
                        copied_byte_by_byte(&mut by_bytes, to, distance, length);
                        assert_eq!(
                            held(&copied),
                            held(&by_bytes),
                            "{length} bytes to {to} from {distance} behind, {written} written"
                        );
                    }
                }
            }
        }
    }
    #[test]
    fn a_copy_from_behind_counts_the_runs_it_needs_and_a_short_one_needs_none() {
        for (to, distance, length, runs) in [
            (8, 1, 8, 0),
            (4, 1, 9, 4),
            (4, 3, 9, 2),
            (0, 15, 9, 1),
            (12, 8, 8, 2),
            (15, 1, 2, 2),
        ] {
            assert_eq!(
                history_of(RING).runs_copied_from_behind(RING, to, distance, length),
                Some(runs),
                "{length} bytes to {to} from {distance} behind"
            );
        }
    }
}
