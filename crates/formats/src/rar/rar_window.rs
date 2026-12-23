use debar_image::FoundBy;

use crate::decoder_history::DecoderHistory;
use crate::module::ModuleError;
use crate::rar::rar5_filters::Emit;

pub const SMALLEST_WINDOW: u64 = 0x4_0000;
pub const LARGEST_WINDOW: u64 = 0x4000_0000;
const LARGEST_WRITE: u64 = 0x40_0000;
static NEVER_WRITTEN: [u8; 0x1000] = [0; 0x1000];

pub struct RarWindow {
    history: DecoderHistory,
    mask: u64,
}

pub fn window_bytes_for(dictionary: u64, decoded_by: FoundBy) -> u64 {
    match decoded_by {
        FoundBy::TheReference => dictionary
            .clamp(SMALLEST_WINDOW, LARGEST_WINDOW)
            .checked_next_power_of_two()
            .unwrap_or(LARGEST_WINDOW),
        FoundBy::DebarAlone => dictionary
            .max(SMALLEST_WINDOW)
            .checked_next_power_of_two()
            .unwrap_or(u64::MAX),
    }
}

impl RarWindow {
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

    pub fn write(&mut self, at: u64, bytes: &[u8]) {
        let start = usize::try_from(at & self.mask).unwrap_or(0);
        let to_the_end = self.history.len().saturating_sub(start).min(bytes.len());
        let (first, wrapped) = bytes.split_at(to_the_end);
        for (at, run) in [(start, first), (0, wrapped)] {
            if run.is_empty() {
                continue;
            }
            if let Some(slots) = self.history.bytes_mut(at..at.saturating_add(run.len())) {
                slots.copy_from_slice(run);
            }
        }
    }

    pub fn copy_from_behind(&mut self, position: u64, distance: u64, length: u64) {
        let ring = self.history.len();
        let within = |value: u64| usize::try_from(value & self.mask).unwrap_or(0);
        let (to, distance) = (within(position), within(distance));
        let length = usize::try_from(length).unwrap_or(usize::MAX);
        let _ = self.history.copy_from_behind(ring, to, distance, length);
    }

    pub fn emit(&self, start: u64, length: u64, emit: &mut Emit<'_>) -> Result<(), ModuleError> {
        let mut at = start & self.mask;
        let mut left = length;
        while left > 0 {
            let run = left.min(self.size().saturating_sub(at));
            let from = usize::try_from(at).unwrap_or(usize::MAX);
            let to = from.saturating_add(usize::try_from(run).unwrap_or(0));
            let (written, mut never_written) = self
                .history
                .written_and_never_written(from..to)
                .unwrap_or((&[], to.saturating_sub(from)));
            if !written.is_empty() {
                emit(written)?;
            }
            while never_written > 0 {
                let zeros = NEVER_WRITTEN
                    .get(..never_written.min(NEVER_WRITTEN.len()))
                    .unwrap_or_default();
                emit(zeros)?;
                never_written = never_written.saturating_sub(zeros.len().max(1));
            }
            left = left.saturating_sub(run.max(1));
            at = at.saturating_add(run) & self.mask;
        }
        Ok(())
    }

    pub fn grown_into(&self, mut larger: Self, position: u64) -> Self {
        let start = usize::try_from(position & self.mask).unwrap_or(0);
        let older = self.history.len().saturating_sub(start);
        let older_at = usize::try_from(position.wrapping_sub(self.size()) & larger.mask);
        for (from, length, to) in [(0, start, Ok(0)), (start, older, older_at)] {
            let (Ok(to), Some((written, _))) = (
                to,
                self.history
                    .written_and_never_written(from..from.saturating_add(length)),
            ) else {
                continue;
            };
            if let Some(kept) = larger
                .history
                .bytes_mut(to..to.saturating_add(written.len()))
            {
                kept.copy_from_slice(written);
            }
        }
        larger
    }
}

#[cfg(test)]
mod tests {
    use super::{RarWindow, SMALLEST_WINDOW};
    use crate::decoder_history::DecoderHistory;

    fn window_of(size: u64) -> RarWindow {
        let size = usize::try_from(size).unwrap_or(0);
        let Ok(history) = DecoderHistory::held_alone(size) else {
            panic!("a history of its own holds any length");
        };
        RarWindow::of(history)
    }

    #[test]
    fn a_grown_window_holds_every_byte_as_far_behind_the_position_as_before() {
        for (position, written) in [
            (0, 0),
            (3, 3),
            (0, SMALLEST_WINDOW),
            (7, SMALLEST_WINDOW),
            (SMALLEST_WINDOW - 1, SMALLEST_WINDOW),
        ] {
            let mut window = window_of(SMALLEST_WINDOW);
            for at in 0..written {
                window.set(at, u8::try_from(at % 251).unwrap_or(0));
            }
            let grown = window.grown_into(window_of(4 * SMALLEST_WINDOW), position);
            assert_eq!(grown.size(), 4 * SMALLEST_WINDOW);
            for back in 1..=SMALLEST_WINDOW {
                let at = position.wrapping_sub(back);
                assert_eq!(grown.byte(at), window.byte(at), "{back} behind {position}");
            }
        }
    }
}
