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

struct HistoryCharged {
    bytes: u64,
    held: DecoderHistoryHeld,
}

impl Drop for HistoryCharged {
    fn drop(&mut self) {
        self.held
            .0
            .set(self.held.0.get().saturating_sub(self.bytes));
    }
}

pub struct DecoderHistory {
    bytes: Vec<u8>,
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
        let mut bytes = Vec::new();
        bytes
            .try_reserve_exact(length)
            .map_err(|_| Limit::LargestDecoderHistory)?;
        bytes.resize(length, 0);
        Ok(Self {
            bytes,
            _charged: charged,
        })
    }

    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    pub fn byte(&self, at: usize) -> Option<u8> {
        self.bytes.get(at).copied()
    }

    pub fn byte_mut(&mut self, at: usize) -> Option<&mut u8> {
        self.bytes.get_mut(at)
    }

    pub fn bytes(&self, range: std::ops::Range<usize>) -> Option<&[u8]> {
        self.bytes.get(range)
    }

    pub fn bytes_mut(&mut self, range: std::ops::Range<usize>) -> Option<&mut [u8]> {
        self.bytes.get_mut(range)
    }
}
