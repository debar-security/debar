use debar_platform::input::InputError;

const FEWEST_READ: u64 = 16;
const READ_AT_ONCE: u64 = 4 * 1024;

pub const WORD_BYTES: u64 = 4;

pub struct LengthWords {
    held: Vec<u8>,
    held_from: u64,
    at_once: u64,
}

impl LengthWords {
    pub const fn none_read() -> Self {
        Self {
            held: Vec::new(),
            held_from: 0,
            at_once: FEWEST_READ,
        }
    }

    pub fn at(
        &mut self,
        at: u64,
        length: u64,
        read: impl FnOnce(u64, &mut [u8]) -> Result<(), InputError>,
    ) -> Result<Option<u32>, InputError> {
        let Some(present) = length.checked_sub(at).filter(|left| *left >= WORD_BYTES) else {
            return Ok(None);
        };
        if let Some(word) = self.held_at(at) {
            return Ok(Some(word));
        }
        let held_to = self
            .held_from
            .saturating_add(u64::try_from(self.held.len()).unwrap_or(u64::MAX));
        let goes_on = at >= self.held_from && at <= held_to;
        self.at_once = if goes_on {
            self.at_once.saturating_mul(2).min(READ_AT_ONCE)
        } else {
            FEWEST_READ
        };
        let wanted = present.min(self.at_once);
        self.held.clear();
        self.held.resize(usize::try_from(wanted).unwrap_or(0), 0);
        self.held_from = at;
        read(at, &mut self.held)?;
        Ok(self.held_at(at))
    }

    fn held_at(&self, at: u64) -> Option<u32> {
        let from = usize::try_from(at.checked_sub(self.held_from)?).ok()?;
        let word = self.held.get(from..)?.first_chunk()?;
        Some(u32::from_le_bytes(*word))
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::arithmetic_side_effects)]

    use super::LengthWords;

    #[test]
    fn words_one_behind_the_other_are_read_in_ever_longer_stretches() {
        let words: Vec<u8> = (0..4_000u32).flat_map(u32::to_le_bytes).collect();
        let length = u64::try_from(words.len()).unwrap();
        let mut reads = 0;
        let mut read = LengthWords::none_read();
        for expected in 0..4_000u32 {
            let at = u64::from(expected) * 4;
            let word = read.at(at, length, |at, into| {
                reads += 1;
                let at = usize::try_from(at).unwrap();
                into.copy_from_slice(words.get(at..at + into.len()).unwrap());
                Ok(())
            });
            assert_eq!(word.unwrap(), Some(expected));
        }
        assert!(reads < 16, "{reads}");
        for past in [length - 3, length, length + 1] {
            let word = read.at(past, length, |_, _| Ok(()));
            assert_eq!(word.unwrap(), None);
        }
    }
}
