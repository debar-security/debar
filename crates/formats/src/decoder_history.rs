use std::cell::Cell;
use std::rc::Rc;

use crate::limits::Limit;

#[derive(Debug, Clone, Default)]
pub struct DecoderHistoryHeld(Rc<Cell<u64>>);

impl DecoderHistoryHeld {
    #[must_use]
    pub fn bytes(&self) -> u64 {
        self.0.get()
    }

    fn charged(&self, bytes: u64) -> HistoryCharged {
        self.0.set(self.0.get().saturating_add(bytes));
        HistoryCharged {
            bytes,
            held: self.clone(),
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
}

impl Drop for HistoryCharged {
    fn drop(&mut self) {
        self.held
            .0
            .set(self.held.0.get().saturating_sub(self.bytes));
    }
}

#[derive(Debug, Clone)]
pub struct DecoderMemory {
    held: DecoderHistoryHeld,
    largest: u64,
}

impl DecoderMemory {
    pub(crate) const fn within(held: DecoderHistoryHeld, largest: u64) -> Self {
        Self { held, largest }
    }

    #[must_use]
    pub fn of_its_own(largest: u64) -> Self {
        Self::within(DecoderHistoryHeld::default(), largest)
    }

    pub(crate) fn room_left(&self) -> u64 {
        self.largest.saturating_sub(self.held.bytes())
    }

    pub(crate) fn nothing_charged(&self) -> HistoryCharged {
        self.held.charged(0)
    }

    pub(crate) fn charged_more(&self, charge: &mut HistoryCharged, more: u64) -> Result<(), Limit> {
        if more > self.room_left() || !Rc::ptr_eq(&charge.held.0, &self.held.0) {
            return Err(Limit::LargestDecoderHistory);
        }
        self.held.0.set(self.held.0.get().saturating_add(more));
        charge.bytes = charge.bytes.saturating_add(more);
        Ok(())
    }

    pub(crate) fn history(&self, length: usize) -> Result<DecoderHistory, Limit> {
        DecoderHistory::within(&self.held, self.largest, length)
    }

    pub(crate) fn charged(&self, bytes: u64) -> Result<HistoryCharged, Limit> {
        if self.held.bytes().saturating_add(bytes) > self.largest {
            return Err(Limit::LargestDecoderHistory);
        }
        Ok(self.held.charged(bytes))
    }
}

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
        if held.bytes().saturating_add(wanted) > largest {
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
        if held.bytes().saturating_add(wanted) > largest {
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

    pub fn byte_mut(&mut self, at: usize) -> Option<&mut u8> {
        self.written_up_to(at.checked_add(1)?)?;
        self.written.get_mut(at)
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
    use super::{DecoderHistory, DecoderHistoryHeld};

    #[test]
    fn a_history_byte_never_written_reads_as_zero_and_nothing_past_its_length_is_reached() {
        let held = DecoderHistoryHeld::default();
        let Ok(mut history) = DecoderHistory::within(&held, 1024, 64) else {
            panic!("64 bytes fit within 1,024");
        };
        assert_eq!(history.byte(0), Some(0));
        assert_eq!(history.byte(63), Some(0));
        assert_eq!(history.byte(64), None);
        if let Some(slot) = history.byte_mut(0) {
            *slot = 7;
        }
        assert_eq!(history.byte(0), Some(7));
        assert_eq!(history.byte(1), Some(0));
        assert_eq!(history.bytes(0..1), Some(&[7u8][..]));
        assert_eq!(history.bytes(0..2), None);
        assert!(history.byte_mut(64).is_none());
        assert!(history.bytes_mut(60..65).is_none());
        assert_eq!(history.bytes_mut(60..64).map(|bytes| bytes.len()), Some(4));
        assert_eq!(held.bytes(), 64);
    }
}
