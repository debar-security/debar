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
        for back in 1..=self.size() {
            let at = position.wrapping_sub(back);
            larger.set(at, self.byte(at));
        }
        larger
    }
}
