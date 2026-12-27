use debar_matching::{ByteWork, WorkMeter};
use debar_platform::input::InputError;

use crate::byte_store::Production;
use crate::decoder_history::{DecoderMemory, HistoryCharged};
use crate::lzma_decoder::{EarlierOutput, EarlierRead};

const SMALLEST_GROWTH: usize = 64 * 1024;
const SHORTEST_BULK_COPY: usize = 17;
pub const RECENT_OUTPUT_BYTES: u64 = 1024 * 1024;

pub trait OutputSoFar {
    fn length(&self) -> u64;

    fn kept_whole(&self) -> bool;

    fn read_back(&self, offset: u64, into: &mut [u8], work: &WorkMeter) -> Result<(), InputError>;
}

impl<P: Production + ?Sized> OutputSoFar for P {
    fn length(&self) -> u64 {
        Production::length(self)
    }

    fn kept_whole(&self) -> bool {
        Production::kept_whole(self).is_ok()
    }

    fn read_back(&self, offset: u64, into: &mut [u8], _work: &WorkMeter) -> Result<(), InputError> {
        Production::read_back(self, offset, into)
    }
}

pub struct OutputKept<'p, K: OutputSoFar + ?Sized> {
    pub kept_so_far: &'p K,
    pub output_starts_at: u64,
    pub work: &'p WorkMeter,
}

impl<K: OutputSoFar + ?Sized> EarlierOutput for OutputKept<'_, K> {
    fn read(&mut self, position: u64, into: &mut [u8]) -> Result<EarlierRead, InputError> {
        let wanted = u64::try_from(into.len()).unwrap_or(u64::MAX);
        let from = self.output_starts_at.saturating_add(position);
        let written = from
            .checked_add(wanted)
            .is_some_and(|end| end <= self.kept_so_far.length());
        if !self.kept_so_far.kept_whole() || !written {
            return Ok(EarlierRead::NotKept);
        }
        self.work
            .charge_bytes_within_the_budget(ByteWork::Read, wanted)?;
        self.kept_so_far.read_back(from, into, self.work)?;
        Ok(EarlierRead::Read)
    }
}

pub struct History {
    bytes: Vec<u8>,
    memory: DecoderMemory,
    charged: HistoryCharged,
    reach: usize,
    size: usize,
    next: usize,
    held_before_next: usize,
    handed_from: usize,
    last_written: u8,
    smallest_growth: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HistoryNotGrown;

impl History {
    pub fn growing(reach: usize, memory: DecoderMemory) -> Self {
        Self {
            bytes: Vec::new(),
            charged: memory.nothing_charged(),
            memory,
            reach,
            size: reach.max(1),
            next: 0,
            held_before_next: 0,
            handed_from: 0,
            last_written: 0,
            smallest_growth: SMALLEST_GROWTH,
        }
    }

    pub fn lent(bytes: Vec<u8>, reach: usize) -> Result<Self, Vec<u8>> {
        if bytes.is_empty() || reach > bytes.len() {
            return Err(bytes);
        }
        let memory = DecoderMemory::of_its_own(0);
        Ok(Self {
            bytes,
            charged: memory.nothing_charged(),
            memory,
            reach,
            size: reach.max(1),
            next: 0,
            held_before_next: 0,
            handed_from: 0,
            last_written: 0,
            smallest_growth: SMALLEST_GROWTH,
        })
    }

    pub const fn grow_by_no_less_than(&mut self, bytes: usize) {
        self.smallest_growth = bytes;
    }

    pub fn into_bytes(self) -> Vec<u8> {
        self.bytes
    }

    pub const fn reach(&self) -> usize {
        self.reach
    }

    pub fn reaches(&self, distance: u32) -> bool {
        usize::try_from(distance).is_ok_and(|distance| distance < self.reach.min(self.held()))
    }

    pub const fn forget(&mut self) {
        self.held_before_next = 0usize.wrapping_sub(self.next);
        self.last_written = 0;
    }

    fn held(&self) -> usize {
        self.held_before_next.wrapping_add(self.next).min(self.size)
    }

    pub const fn previous_byte(&self) -> u8 {
        self.last_written
    }

    pub fn back(&self, distance: usize) -> Option<u8> {
        if distance >= self.held() {
            return None;
        }
        let behind = distance.wrapping_add(1);
        let at = if self.next >= behind {
            self.next.wrapping_sub(behind)
        } else {
            self.next.wrapping_add(self.size).wrapping_sub(behind)
        };
        self.bytes.get(at).copied()
    }

    pub fn hand_over(&mut self, output: &mut Vec<u8>) {
        output.extend_from_slice(
            self.bytes
                .get(self.handed_from..self.next)
                .unwrap_or_default(),
        );
        self.handed_from = self.next;
    }

    pub const fn count_as_handed_over(&mut self) {
        self.handed_from = self.next;
    }

    pub fn made_at(&self, position: u64, most: u64) -> &[u8] {
        let size = u64::try_from(self.size).unwrap_or(u64::MAX);
        let at = position.checked_rem(size).unwrap_or(0);
        let end = at.saturating_add(most).min(size);
        usize::try_from(at)
            .ok()
            .zip(usize::try_from(end).ok())
            .and_then(|(at, end)| self.bytes.get(at..end))
            .unwrap_or_default()
    }

    #[inline]
    pub fn push(&mut self, byte: u8, output: &mut Vec<u8>) -> Result<(), HistoryNotGrown> {
        if let Some(slot) = self.bytes.get_mut(self.next) {
            *slot = byte;
        } else {
            self.make_room(self.next.saturating_add(1))?;
            let slot = self.bytes.get_mut(self.next).ok_or(HistoryNotGrown)?;
            *slot = byte;
        }
        self.last_written = byte;
        self.advance(1, output);
        Ok(())
    }

    pub fn extend(
        &mut self,
        mut bytes: &[u8],
        output: &mut Vec<u8>,
    ) -> Result<(), HistoryNotGrown> {
        while !bytes.is_empty() {
            let run = bytes.len().min(self.size.saturating_sub(self.next));
            let (now, later) = bytes.split_at(run);
            let end = self.next.saturating_add(run);
            self.make_room(end)?;
            let slots = self.bytes.get_mut(self.next..end).ok_or(HistoryNotGrown)?;
            slots.copy_from_slice(now);
            if let Some(last) = now.last() {
                self.last_written = *last;
            }
            self.advance(run, output);
            bytes = later;
        }
        Ok(())
    }

    #[inline]
    pub fn copy_match(
        &mut self,
        distance: u32,
        count: usize,
        output: &mut Vec<u8>,
    ) -> Result<(), HistoryNotGrown> {
        let back = usize::try_from(distance)
            .ok()
            .and_then(|distance| distance.checked_add(1))
            .filter(|back| *back <= self.held())
            .ok_or(HistoryNotGrown)?;
        if count < SHORTEST_BULK_COPY
            && let Some(from) = self.next.checked_sub(back)
            && let Some(window) = self.bytes.get_mut(from..self.next.saturating_add(count))
        {
            for at in back..window.len() {
                if let Some(&byte) = window.get(at.saturating_sub(back))
                    && let Some(slot) = window.get_mut(at)
                {
                    *slot = byte;
                }
            }
            if let Some(last) = window.last() {
                self.last_written = *last;
            }
            self.advance(count, output);
            return Ok(());
        }
        let mut left = count;
        while left > 0 {
            let from = match self.next.checked_sub(back) {
                Some(from) => from,
                None => self
                    .next
                    .checked_add(self.size)
                    .and_then(|end| end.checked_sub(back))
                    .ok_or(HistoryNotGrown)?,
            };
            let run = left
                .min(self.size.saturating_sub(from))
                .min(self.size.saturating_sub(self.next));
            self.make_room(self.next.saturating_add(run))?;
            self.repeat(from, run)?;
            if let Some(last) = self.bytes.get(self.next.wrapping_add(run).wrapping_sub(1)) {
                self.last_written = *last;
            }
            self.advance(run, output);
            left = left.saturating_sub(run);
        }
        Ok(())
    }

    #[inline]
    fn repeat(&mut self, from: usize, run: usize) -> Result<(), HistoryNotGrown> {
        let to = self.next;
        if run < SHORTEST_BULK_COPY {
            for offset in 0..run {
                let byte = *self
                    .bytes
                    .get(from.wrapping_add(offset))
                    .ok_or(HistoryNotGrown)?;
                let slot = self
                    .bytes
                    .get_mut(to.wrapping_add(offset))
                    .ok_or(HistoryNotGrown)?;
                *slot = byte;
            }
            return Ok(());
        }
        let Some(period) = to
            .checked_sub(from)
            .filter(|period| (1..run).contains(period))
        else {
            let source_end = from.checked_add(run).ok_or(HistoryNotGrown)?;
            if source_end > self.bytes.len() || to.saturating_add(run) > self.bytes.len() {
                return Err(HistoryNotGrown);
            }
            self.bytes.copy_within(from..source_end, to);
            return Ok(());
        };
        let window_end = to.checked_add(run).ok_or(HistoryNotGrown)?;
        let window = self
            .bytes
            .get_mut(from..window_end)
            .ok_or(HistoryNotGrown)?;
        let mut filled = period;
        while filled < window.len() {
            let chunk = filled.min(window.len().wrapping_sub(filled));
            window.copy_within(..chunk, filled);
            filled = filled.wrapping_add(chunk);
        }
        Ok(())
    }

    #[inline]
    fn advance(&mut self, count: usize, output: &mut Vec<u8>) {
        self.next = self.next.wrapping_add(count);
        if self.next >= self.size {
            self.held_before_next = self.held();
            self.hand_over(output);
            self.next = 0;
            self.handed_from = 0;
        }
    }

    #[inline]
    fn make_room(&mut self, end: usize) -> Result<(), HistoryNotGrown> {
        if end <= self.bytes.len() {
            return Ok(());
        }
        self.grow(end)
    }

    pub fn bytes_to_grow_by(&self, ahead: usize) -> u64 {
        let end = self.next.saturating_add(ahead).min(self.size);
        if end <= self.bytes.len() {
            return 0;
        }
        let more = self
            .capacity_grown_to(end)
            .saturating_sub(self.bytes.capacity());
        u64::try_from(more).unwrap_or(u64::MAX)
    }

    pub fn grow_ahead(&mut self, ahead: usize) -> Result<(), HistoryNotGrown> {
        self.make_room(self.next.saturating_add(ahead).min(self.size))
    }

    fn length_grown_to(&self, end: usize) -> usize {
        end.max(self.bytes.len().saturating_add(self.smallest_growth))
            .min(self.size)
    }

    fn capacity_grown_to(&self, end: usize) -> usize {
        let held = self.bytes.capacity();
        let length = self.length_grown_to(end);
        if length <= held {
            return held;
        }
        let room = usize::try_from(self.memory.room_left()).unwrap_or(usize::MAX);
        length
            .max(held.saturating_mul(2))
            .min(self.size)
            .min(held.saturating_add(room))
            .max(end)
    }

    #[cold]
    #[inline(never)]
    fn grow(&mut self, end: usize) -> Result<(), HistoryNotGrown> {
        if end > self.size {
            return Err(HistoryNotGrown);
        }
        let length = self.length_grown_to(end);
        if length > self.bytes.capacity() {
            let held = self.bytes.capacity();
            let capacity = self.capacity_grown_to(end);
            let more = u64::try_from(capacity.saturating_sub(held)).unwrap_or(u64::MAX);
            self.memory
                .charged_more(&mut self.charged, more)
                .map_err(|_| HistoryNotGrown)?;
            self.bytes
                .try_reserve_exact(capacity.saturating_sub(self.bytes.len()))
                .map_err(|_| HistoryNotGrown)?;
        }
        self.bytes
            .resize(length.min(self.bytes.capacity()).max(end), 0);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::History;

    fn written(history: &mut History, output: &mut Vec<u8>) -> Vec<u8> {
        history.hand_over(output);
        output.clone()
    }

    #[test]
    fn a_match_reaching_across_the_wrap_copies_what_was_written_before_it() {
        let mut history = History::growing(
            8,
            crate::decoder_history::DecoderMemory::of_its_own(u64::MAX),
        );
        let mut output = Vec::new();
        history.extend(b"abcdefg", &mut output).unwrap();
        history.copy_match(5, 6, &mut output).unwrap();
        assert_eq!(written(&mut history, &mut output), b"abcdefgbcdefg");
        assert_eq!(history.previous_byte(), b'g');
        assert_eq!(history.back(0), Some(b'g'));
        assert_eq!(history.back(7), Some(b'f'));
        assert_eq!(history.back(8), None);
    }

    #[test]
    fn a_match_as_far_back_as_a_full_history_repeats_its_oldest_bytes() {
        let mut history = History::growing(
            32,
            crate::decoder_history::DecoderMemory::of_its_own(u64::MAX),
        );
        let mut output = Vec::new();
        let first: Vec<u8> = (0..32).collect();
        history.extend(&first, &mut output).unwrap();
        history.copy_match(31, 20, &mut output).unwrap();
        let mut expected = first.clone();
        expected.extend_from_slice(&first[..20]);
        assert_eq!(written(&mut history, &mut output), expected);
    }

    #[test]
    fn a_match_one_byte_back_repeats_that_byte() {
        let mut history = History::growing(
            4,
            crate::decoder_history::DecoderMemory::of_its_own(u64::MAX),
        );
        let mut output = Vec::new();
        history.push(b'x', &mut output).unwrap();
        history.copy_match(0, 9, &mut output).unwrap();
        assert_eq!(written(&mut history, &mut output), b"xxxxxxxxxx");
    }

    #[test]
    fn a_forgotten_history_reaches_nothing_until_written_again() {
        let mut history = History::growing(
            16,
            crate::decoder_history::DecoderMemory::of_its_own(u64::MAX),
        );
        let mut output = Vec::new();
        history.extend(b"abc", &mut output).unwrap();
        history.forget();
        assert!(!history.reaches(0));
        assert_eq!(history.previous_byte(), 0);
        assert_eq!(history.back(0), None);
        history.push(b'd', &mut output).unwrap();
        assert_eq!(history.back(0), Some(b'd'));
        assert!(history.copy_match(1, 1, &mut output).is_err());
        assert_eq!(written(&mut history, &mut output), b"abcd");
    }

    #[test]
    fn a_history_forgotten_part_way_reaches_only_what_was_written_since_across_the_wrap() {
        let mut history = History::growing(
            8,
            crate::decoder_history::DecoderMemory::of_its_own(u64::MAX),
        );
        let mut output = Vec::new();
        history.extend(b"abcde", &mut output).unwrap();
        history.forget();
        history.extend(b"fgh", &mut output).unwrap();
        history.push(b'i', &mut output).unwrap();
        assert!(history.reaches(3));
        assert!(!history.reaches(4));
        assert_eq!(history.back(3), Some(b'f'));
        assert_eq!(history.back(4), None);
        history.copy_match(3, 5, &mut output).unwrap();
        assert!(history.reaches(7));
        assert_eq!(history.back(7), Some(b'g'));
        assert_eq!(history.back(8), None);
        history.copy_match(7, 9, &mut output).unwrap();
        assert!(history.reaches(7));
        assert_eq!(
            written(&mut history, &mut output),
            b"abcdefghifghifghifghifg"
        );
        assert_eq!(history.previous_byte(), b'g');
    }

    #[test]
    fn a_lent_buffer_is_written_in_place_and_handed_over_as_written() {
        let mut history = History::lent(vec![9; 6], 4).unwrap();
        let mut output = Vec::new();
        history.extend(b"ab", &mut output).unwrap();
        history.copy_match(1, 2, &mut output).unwrap();
        assert_eq!(output, b"abab");
        assert_eq!(history.into_bytes(), b"abab\x09\x09");
    }
}
