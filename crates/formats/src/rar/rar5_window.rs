use crate::decoder_history::DecoderHistory;

pub const SMALLEST_WINDOW: u64 = 0x4_0000;
pub const LARGEST_WINDOW: u64 = 0x4000_0000;
const LARGEST_WRITE: u64 = 0x40_0000;

pub struct Rar5Window {
    history: DecoderHistory,
    mask: u64,
}

pub fn window_bytes_for(dictionary: u64) -> u64 {
    dictionary.clamp(SMALLEST_WINDOW, LARGEST_WINDOW)
}

impl Rar5Window {
    pub fn of(history: DecoderHistory) -> Self {
        let size = u64::try_from(history.len()).unwrap_or(0);
        Self {
            history,
            mask: size.saturating_sub(1),
        }
    }

    pub const fn mask(&self) -> u64 {
        self.mask
    }

    pub const fn size(&self) -> u64 {
        self.mask.saturating_add(1)
    }

    pub fn write_span(&self) -> u64 {
        self.size().min(LARGEST_WRITE)
    }

    pub fn first_write_border(&self) -> u64 {
        self.write_span() & self.mask
    }

    pub fn byte(&self, at: u64) -> u8 {
        usize::try_from(at & self.mask)
            .ok()
            .and_then(|at| self.history.byte(at))
            .unwrap_or(0)
    }

    pub fn set(&mut self, at: u64, byte: u8) {
        if let Some(slot) = usize::try_from(at & self.mask)
            .ok()
            .and_then(|at| self.history.byte_mut(at))
        {
            *slot = byte;
        }
    }

    pub fn bytes(&self, start: u64, length: u64) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(usize::try_from(length).unwrap_or(0));
        let mut at = start & self.mask;
        let mut left = length;
        while left > 0 {
            let run = left.min(self.size().saturating_sub(at));
            let from = usize::try_from(at).unwrap_or(usize::MAX);
            let to = from.saturating_add(usize::try_from(run).unwrap_or(0));
            match self.history.bytes(from..to) {
                Some(held) => bytes.extend_from_slice(held),
                None => {
                    for index in at..at.saturating_add(run) {
                        bytes.push(self.byte(index));
                    }
                }
            }
            left = left.saturating_sub(run);
            at = at.saturating_add(run) & self.mask;
        }
        bytes
    }

    pub fn grown_into(&self, mut larger: Self, position: u64) -> Self {
        for back in 1..=self.size() {
            let at = position.wrapping_sub(back);
            larger.set(at, self.byte(at));
        }
        larger
    }
}
