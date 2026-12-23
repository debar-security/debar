use crate::module::ModuleError;

pub type Take<'t> = dyn FnMut(&[u8]) -> Result<(), ModuleError> + 't;

pub const WINDOW_BYTES: usize = 26_624;
const WINDOW: i32 = 26_624;

pub struct SlidingOutput<'w> {
    window: &'w mut [u8],
    at: usize,
    produced: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Copied {
    Whole,
    FromOutsideTheWindow,
}

impl<'w> SlidingOutput<'w> {
    pub const fn into(window: &'w mut [u8]) -> Self {
        Self {
            window,
            at: 0,
            produced: 0,
        }
    }

    pub const fn produced(&self) -> u64 {
        self.produced
    }

    #[inline]
    pub fn put(&mut self, byte: u8, take: &mut Take<'_>) -> Result<(), ModuleError> {
        self.produced = self.produced.saturating_add(1);
        self.write(byte, take)
    }

    pub fn copy(
        &mut self,
        distance: u16,
        length: u16,
        take: &mut Take<'_>,
    ) -> Result<Copied, ModuleError> {
        self.produced = self.produced.saturating_add(u64::from(length));
        let Some(mut from) = self.place_before(distance) else {
            return Ok(Copied::FromOutsideTheWindow);
        };
        let mut left = usize::from(length);
        while left > 0 {
            let behind = self.at.checked_sub(from).filter(|behind| *behind > 0);
            let run = left
                .min(WINDOW_BYTES.saturating_sub(self.at))
                .min(WINDOW_BYTES.saturating_sub(from))
                .min(behind.unwrap_or(WINDOW_BYTES));
            let source = from..from.saturating_add(run);
            if source.end > self.window.len() || run == 0 {
                return Ok(Copied::FromOutsideTheWindow);
            }
            self.window.copy_within(source, self.at);
            left = left.saturating_sub(run);
            if behind != Some(run) {
                from = from.saturating_add(run);
                if from >= WINDOW_BYTES {
                    from = 0;
                }
            }
            self.moved_on_by(run, take)?;
        }
        Ok(Copied::Whole)
    }

    pub fn rest(self, take: &mut Take<'_>) -> Result<(), ModuleError> {
        match self.window.get(..self.at) {
            Some(rest) if !rest.is_empty() => take(rest),
            _ => Ok(()),
        }
    }

    #[inline]
    fn write(&mut self, byte: u8, take: &mut Take<'_>) -> Result<(), ModuleError> {
        if let Some(slot) = self.window.get_mut(self.at) {
            *slot = byte;
        }
        self.moved_on_by(1, take)
    }

    #[inline]
    fn moved_on_by(&mut self, bytes: usize, take: &mut Take<'_>) -> Result<(), ModuleError> {
        self.at = self.at.saturating_add(bytes);
        if self.at >= WINDOW_BYTES {
            self.at = 0;
            take(self.window)?;
        }
        Ok(())
    }

    fn place_before(&self, distance: u16) -> Option<usize> {
        let back = i32::from(distance.cast_signed()).saturating_add(1);
        let at = in_sixteen_bits(i32::try_from(self.at).ok()?.saturating_sub(back));
        let within = if at < 0 {
            in_sixteen_bits(at.saturating_add(WINDOW))
        } else {
            at
        };
        usize::try_from(within)
            .ok()
            .filter(|place| *place < WINDOW_BYTES)
    }
}

fn in_sixteen_bits(place: i32) -> i32 {
    let [first, second, ..] = place.to_le_bytes();
    i32::from(i16::from_le_bytes([first, second]))
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects
    )]

    use super::*;

    #[test]
    fn a_copy_repeats_what_it_writes_itself_and_goes_round_the_window() {
        for before in [1, 5, 300, WINDOW_BYTES - 100, WINDOW_BYTES + 40] {
            for distance in [0u16, 1, 6, 70, 255, 700, 26_000, 26_623] {
                for length in [3u16, 7, 64, 258] {
                    let mut window = vec![0; WINDOW_BYTES];
                    let mut taken = Vec::new();
                    let mut take = |bytes: &[u8]| {
                        taken.extend_from_slice(bytes);
                        Ok(())
                    };
                    let mut output = SlidingOutput::into(&mut window);
                    let mut expected = vec![0u8; WINDOW_BYTES];
                    for at in 0..before {
                        let byte = u8::try_from(at % 251).unwrap();
                        output.put(byte, &mut take).unwrap();
                        expected.push(byte);
                    }
                    assert_eq!(
                        output.copy(distance, length, &mut take).unwrap(),
                        Copied::Whole
                    );
                    output.rest(&mut take).unwrap();
                    for _ in 0..length {
                        expected.push(expected[expected.len() - 1 - usize::from(distance)]);
                    }
                    assert_eq!(
                        taken,
                        expected[WINDOW_BYTES..],
                        "{before} {distance} {length}"
                    );
                }
            }
        }
    }
}
