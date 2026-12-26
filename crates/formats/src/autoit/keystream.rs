use debar_matching::WorkMeter;
use debar_platform::input::InputError;

use crate::charged_instructions::charge_instructions;

const MERSENNE_WORDS: usize = 624;
const MERSENNE_MIDDLE: usize = 397;
const MERSENNE_SEED_FACTOR: u32 = 0x6C07_8965;
const MERSENNE_TWIST: u32 = 0x9908_B0DF;
const INSTRUCTIONS_TO_SEED_MERSENNE: u64 = 4_000;
const INSTRUCTIONS_FOR_A_MERSENNE_BLOCK: u64 = 12_000;
const LAGGED_WORDS: usize = 17;
const LAGGED_SEED_FACTOR: u32 = 0x53A9_B4FB;
const LAGGED_SECOND_INDEX: usize = 10;
const LAGGED_STEPS_BEFORE_THE_FIRST_BYTE: usize = 9;
const INSTRUCTIONS_TO_SEED_LAGGED: u64 = 500;
const INSTRUCTIONS_FOR_A_LAGGED_BYTE: u64 = 40;

pub enum Keystream {
    Mersenne(Box<Mersenne>),
    Lagged(Lagged),
}

impl Keystream {
    pub fn mersenne(seed: u32, work: &WorkMeter) -> Result<Self, InputError> {
        charge_instructions(work, INSTRUCTIONS_TO_SEED_MERSENNE)?;
        Ok(Self::Mersenne(Box::new(Mersenne::seeded_with(seed))))
    }

    pub fn lagged(seed: u32, work: &WorkMeter) -> Result<Self, InputError> {
        charge_instructions(work, INSTRUCTIONS_TO_SEED_LAGGED)?;
        Ok(Self::Lagged(Lagged::seeded_with(seed)))
    }

    pub fn apply(&mut self, bytes: &mut [u8], work: &WorkMeter) -> Result<(), InputError> {
        match self {
            Self::Mersenne(mersenne) => mersenne.apply(bytes, work),
            Self::Lagged(lagged) => {
                let length = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
                charge_instructions(work, length.saturating_mul(INSTRUCTIONS_FOR_A_LAGGED_BYTE))?;
                for byte in bytes {
                    *byte ^= lagged.next_byte();
                }
                Ok(())
            }
        }
    }
}

pub struct Mersenne {
    words: [u32; MERSENNE_WORDS],
    used: usize,
}

impl Mersenne {
    fn seeded_with(seed: u32) -> Self {
        let mut words = [0; MERSENNE_WORDS];
        let mut before = seed;
        for (at, word) in (0u32..).zip(&mut words) {
            if at > 0 {
                before = (before ^ (before >> 30))
                    .wrapping_mul(MERSENNE_SEED_FACTOR)
                    .wrapping_add(at);
            }
            *word = before;
        }
        Self {
            words,
            used: MERSENNE_WORDS,
        }
    }

    fn apply(&mut self, bytes: &mut [u8], work: &WorkMeter) -> Result<(), InputError> {
        let mut left = bytes.iter_mut();
        while left.len() > 0 {
            if self.used >= MERSENNE_WORDS {
                charge_instructions(work, INSTRUCTIONS_FOR_A_MERSENNE_BLOCK)?;
                self.make_the_next_block();
            }
            let words = self.words.get(self.used..).unwrap_or_default();
            let applied = words.len().min(left.len());
            for (word, byte) in words.iter().zip(left.by_ref().take(applied)) {
                *byte ^= tempered(*word);
            }
            self.used = self.used.saturating_add(applied);
        }
        Ok(())
    }

    fn word(&self, at: usize) -> u32 {
        self.words.get(at).copied().unwrap_or(0)
    }

    fn make_the_next_block(&mut self) {
        for at in 0..MERSENNE_WORDS {
            let next = if at.saturating_add(1) < MERSENNE_WORDS {
                at.saturating_add(1)
            } else {
                0
            };
            let middle = at.saturating_add(MERSENNE_MIDDLE);
            let middle = middle.checked_sub(MERSENNE_WORDS).unwrap_or(middle);
            let joined = (self.word(at) & 0x8000_0000) | (self.word(next) & 0x7FFF_FFFF);
            let twist = if joined & 1 == 1 { MERSENNE_TWIST } else { 0 };
            let made = self.word(middle) ^ (joined >> 1) ^ twist;
            if let Some(word) = self.words.get_mut(at) {
                *word = made;
            }
        }
        self.used = 0;
    }
}

const fn tempered(word: u32) -> u8 {
    let mut word = word ^ (word >> 11);
    word ^= (word << 7) & 0x9D2C_5680;
    word ^= (word << 15) & 0xEFC6_0000;
    word ^= word >> 18;
    let [low, ..] = (word >> 1).to_le_bytes();
    low
}

pub struct Lagged {
    words: [u32; LAGGED_WORDS],
    first: usize,
    second: usize,
}

impl Lagged {
    fn seeded_with(seed: u32) -> Self {
        let mut words = [0; LAGGED_WORDS];
        let mut before = seed;
        for word in &mut words {
            before = 1u32.wrapping_sub(before.wrapping_mul(LAGGED_SEED_FACTOR));
            *word = before;
        }
        let mut lagged = Self {
            words,
            first: 0,
            second: LAGGED_SECOND_INDEX,
        };
        for _ in 0..LAGGED_STEPS_BEFORE_THE_FIRST_BYTE {
            lagged.next_word();
        }
        lagged
    }

    fn next_word(&mut self) -> u32 {
        let word = |at: usize| self.words.get(at).copied().unwrap_or(0);
        let made = word(self.first)
            .rotate_left(9)
            .wrapping_add(word(self.second).rotate_left(13));
        if let Some(word) = self.words.get_mut(self.first) {
            *word = made;
        }
        self.first = one_before(self.first);
        self.second = one_before(self.second);
        made
    }

    fn next_byte(&mut self) -> u8 {
        self.next_word();
        let [high, ..] = self.next_word().to_be_bytes();
        high
    }
}

fn one_before(at: usize) -> usize {
    at.checked_sub(1)
        .unwrap_or_else(|| LAGGED_WORDS.saturating_sub(1))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    fn bytes_of(mut keystream: Keystream, pieces: &[usize]) -> Vec<u8> {
        let mut made = Vec::new();
        for length in pieces {
            let mut piece = vec![0; *length];
            keystream
                .apply(&mut piece, &WorkMeter::unlimited())
                .unwrap();
            made.extend(piece);
        }
        made
    }

    #[test]
    fn the_first_words_are_those_the_generator_is_published_with() {
        let mut mersenne = Mersenne::seeded_with(5489);
        mersenne.make_the_next_block();
        let published = [3_499_211_612u32, 581_869_302, 3_890_346_734, 3_586_334_585];
        let expected: Vec<u8> = published
            .iter()
            .map(|word| (word >> 1).to_le_bytes()[0])
            .collect();
        assert_eq!(
            bytes_of(
                Keystream::mersenne(5489, &WorkMeter::unlimited()).unwrap(),
                &[4]
            ),
            expected
        );
    }

    #[test]
    fn a_keystream_is_the_same_in_whatever_pieces_it_is_taken() {
        for start in [Keystream::mersenne, Keystream::lagged] {
            let whole = bytes_of(start(7, &WorkMeter::unlimited()).unwrap(), &[2_000]);
            let pieces = [1, 622, 1, 1, 624, 0, 750, 1];
            assert_eq!(
                bytes_of(start(7, &WorkMeter::unlimited()).unwrap(), &pieces),
                whole
            );
        }
    }

    #[test]
    fn no_block_is_made_past_the_work_allowed() {
        for start in [Keystream::mersenne, Keystream::lagged] {
            let work = WorkMeter::allowing(1_000);
            let mut keystream = start(1, &work).unwrap();
            assert!(keystream.apply(&mut vec![0; 100_000], &work).is_err());
            assert!(work.spent() <= 1_000);
        }
    }
}
