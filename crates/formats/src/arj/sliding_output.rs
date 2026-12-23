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
        for _ in 0..length {
            let byte = self.window.get(from).copied().unwrap_or(0);
            self.write(byte, take)?;
            from = from.saturating_add(1);
            if from >= WINDOW_BYTES {
                from = 0;
            }
        }
        Ok(Copied::Whole)
    }

    pub fn rest(self, take: &mut Take<'_>) -> Result<(), ModuleError> {
        match self.window.get(..self.at) {
            Some(rest) if !rest.is_empty() => take(rest),
            _ => Ok(()),
        }
    }

    fn write(&mut self, byte: u8, take: &mut Take<'_>) -> Result<(), ModuleError> {
        if let Some(slot) = self.window.get_mut(self.at) {
            *slot = byte;
        }
        self.at = self.at.saturating_add(1);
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
