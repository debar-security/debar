use debar_platform::input::{InputError, ObjectBytes};

use crate::object::Object;

const BYTES_READ_AT_ONCE: u64 = 4096;
const BYTES_OF_A_CHARACTER: usize = 2;
const CHARACTERS_FOR_A_UNIT: u64 = 3;
const ZEROS_FOR_A_UNIT: u64 = 16;
const FIRST_ORDINARY_CHARACTER: u16 = 32;

pub struct ReadingAhead<'o> {
    source: Object<'o>,
    ahead: Vec<u8>,
    ahead_from: u64,
}

pub struct OrdinaryCharacters {
    pub end_at: u64,
    pub ended_by: Option<u16>,
}

impl<'o> ReadingAhead<'o> {
    pub const fn of(source: Object<'o>) -> Self {
        Self {
            source,
            ahead: Vec::new(),
            ahead_from: 0,
        }
    }

    pub fn length(&self) -> u64 {
        self.source.length()
    }

    pub fn work_on_a_step(&self, units: u64) -> Result<(), InputError> {
        self.source.work().charge_within_the_budget(units)
    }

    pub fn u8_at(&mut self, at: u64) -> Result<Option<u8>, InputError> {
        Ok(self.bytes_at(at)?.map(u8::from_le_bytes))
    }

    pub fn u16_at(&mut self, at: u64) -> Result<Option<u16>, InputError> {
        Ok(self.bytes_at(at)?.map(u16::from_le_bytes))
    }

    pub fn u32_at(&mut self, at: u64) -> Result<Option<u32>, InputError> {
        Ok(self.bytes_at(at)?.map(u32::from_le_bytes))
    }

    pub fn past_ordinary_characters(
        &mut self,
        from: u64,
    ) -> Result<OrdinaryCharacters, InputError> {
        let mut at = from;
        loop {
            let held = self.held_from(at, BYTES_OF_A_CHARACTER)?;
            let mut looked_at = 0u64;
            let ended_by = held
                .as_chunks::<BYTES_OF_A_CHARACTER>()
                .0
                .iter()
                .map(|character| u16::from_le_bytes(*character))
                .find(|character| {
                    looked_at = looked_at.saturating_add(1);
                    *character < FIRST_ORDINARY_CHARACTER
                });
            let ordinary = looked_at.saturating_sub(u64::from(ended_by.is_some()));
            at = at.saturating_add(ordinary.saturating_mul(2));
            self.work_on_a_step(looked_at.div_ceil(CHARACTERS_FOR_A_UNIT))?;
            if ended_by.is_some() || looked_at == 0 {
                return Ok(OrdinaryCharacters {
                    end_at: at,
                    ended_by,
                });
            }
        }
    }

    pub fn holds_only_zeros_from(&mut self, from: u64) -> Result<bool, InputError> {
        let mut at = from;
        while at < self.length() {
            let held = self.held_from(at, 1)?;
            let bytes = held.length();
            let only_zeros = held.iter().all(|byte| *byte == 0);
            self.work_on_a_step(bytes.div_ceil(ZEROS_FOR_A_UNIT))?;
            if !only_zeros {
                return Ok(false);
            }
            at = at.saturating_add(bytes);
        }
        Ok(true)
    }

    pub fn bytes_at<const N: usize>(&mut self, at: u64) -> Result<Option<[u8; N]>, InputError> {
        Ok(self.held_from(at, N)?.first_chunk().copied())
    }

    fn held_from(&mut self, at: u64, wanted: usize) -> Result<&[u8], InputError> {
        let held = at
            .checked_sub(self.ahead_from)
            .and_then(|skipped| usize::try_from(skipped).ok())
            .filter(|skipped| {
                skipped
                    .checked_add(wanted)
                    .is_some_and(|end| end <= self.ahead.len())
            });
        if let Some(skipped) = held {
            return Ok(self.ahead.get(skipped..).unwrap_or_default());
        }
        let left = self.source.length().saturating_sub(at);
        self.ahead.resize(
            usize::try_from(left.min(BYTES_READ_AT_ONCE)).unwrap_or(0),
            0,
        );
        self.ahead_from = at;
        if !self.ahead.is_empty() {
            self.source.read_at(at, &mut self.ahead)?;
        }
        Ok(&self.ahead)
    }
}
