use debar_image::FoundBy;
use debar_platform::input::InputError;

use crate::decoder_history::DecoderHistory;
use crate::decoding_tally::DecodingTally;
use crate::module::ModuleError;
use crate::object::Object;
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

    #[inline]
    pub fn set(&mut self, at: u64, byte: u8, tally: &mut DecodingTally) {
        let _ = self.history.made_at(self.held_at(at), byte, tally);
    }

    pub fn write(&mut self, at: u64, bytes: &[u8], tally: &mut DecodingTally) {
        let start = self.held_at(at);
        let to_the_end = self.history.len().saturating_sub(start).min(bytes.len());
        let (first, wrapped) = bytes.split_at(to_the_end);
        for (at, run) in [(start, first), (0, wrapped)] {
            if !run.is_empty() {
                let _ = self.history.run_made_at(at, run, tally);
            }
        }
    }

    pub fn copy_from_behind(
        &mut self,
        position: u64,
        distance: u64,
        length: u64,
        tally: &mut DecodingTally,
    ) -> Result<(), InputError> {
        let ring = self.history.len();
        let (to, distance) = (self.held_at(position), self.held_at(distance));
        let length = usize::try_from(length).unwrap_or(usize::MAX);
        self.history
            .copy_from_behind(ring, to, distance, length, tally)
            .map(|_| ())
    }

    fn held_at(&self, position: u64) -> usize {
        usize::try_from(position & self.mask).unwrap_or(0)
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

    pub fn grown_into(
        &self,
        mut larger: Self,
        position: u64,
        packed: &Object<'_>,
    ) -> Result<Self, InputError> {
        packed.charge_decoded(larger.history.len())?;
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
        Ok(larger)
    }
}

#[cfg(test)]
mod tests {
    use debar_matching::{ByteWork, Codec, WorkMeter};

    use super::{RarWindow, SMALLEST_WINDOW};
    use crate::decoder_history::DecoderHistory;
    use crate::decoding_tally::DecodingTally;
    use crate::object::Object;

    fn window_of(size: u64) -> RarWindow {
        let size = usize::try_from(size).unwrap_or(0);
        let Ok(history) = DecoderHistory::held_alone(size) else {
            panic!("a history of its own holds any length");
        };
        RarWindow::of(history)
    }

    #[test]
    fn a_window_is_grown_only_within_the_work_budget_for_the_larger_window() {
        let packed = Object::held(Vec::new(), WorkMeter::unlimited());
        let larger = 4 * SMALLEST_WINDOW;
        window_of(SMALLEST_WINDOW)
            .grown_into(window_of(larger), 0, &packed)
            .unwrap();
        let price = WorkMeter::unlimited();
        price.charge_bytes(ByteWork::Decoded, larger);
        assert_eq!(packed.work().spent(), price.spent());

        let packed = Object::held(Vec::new(), WorkMeter::allowing(0));
        assert!(
            window_of(SMALLEST_WINDOW)
                .grown_into(window_of(larger), 0, &packed)
                .is_err()
        );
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
            let packed = Object::held(Vec::new(), WorkMeter::unlimited());
            let mut tally = DecodingTally::new(packed.work(), Codec::Rar);
            let mut window = window_of(SMALLEST_WINDOW);
            for at in 0..written {
                window.set(at, u8::try_from(at % 251).unwrap_or(0), &mut tally);
            }
            let grown = window
                .grown_into(window_of(4 * SMALLEST_WINDOW), position, &packed)
                .unwrap();
            assert_eq!(grown.size(), 4 * SMALLEST_WINDOW);
            for back in 1..=SMALLEST_WINDOW {
                let at = position.wrapping_sub(back);
                assert_eq!(grown.byte(at), window.byte(at), "{back} behind {position}");
            }
        }
    }
}
