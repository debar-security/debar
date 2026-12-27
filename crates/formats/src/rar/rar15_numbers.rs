use debar_platform::input::InputError;

use crate::rar::rar_bits::{PEEKED_BITS, PackedBits};

const WINDOW_BITS: u32 = 12;
const WINDOWS: usize = 1 << WINDOW_BITS;
const WORD_LENGTH_BITS: u32 = 4;
const WORD_LENGTH_MASK: u16 = (1 << WORD_LENGTH_BITS) - 1;

pub static LENGTHS_WHILE_SHORT: NumberCode = NumberCode::with(&[
    (2, 2),
    (3, 1),
    (4, 2),
    (5, 2),
    (6, 4),
    (7, 5),
    (8, 4),
    (9, 4),
    (10, 8),
    (12, 224),
]);
pub static LENGTHS_WHILE_LONG: NumberCode = NumberCode::with(&[
    (3, 5),
    (4, 2),
    (5, 2),
    (6, 4),
    (7, 5),
    (8, 4),
    (9, 4),
    (10, 8),
    (11, 2),
    (12, 220),
]);
pub static PLACES_NEAREST_THE_FRONT: NumberCode =
    NumberCode::with(&[(4, 8), (5, 8), (6, 8), (7, 9), (12, 224)]);
pub static PLACES_NEAR_THE_FRONT: NumberCode = NumberCode::with(&[
    (5, 4),
    (6, 40),
    (7, 16),
    (8, 16),
    (9, 4),
    (11, 47),
    (12, 130),
]);
pub static PLACES_IN_THE_FIRST_HALF: NumberCode =
    NumberCode::with(&[(5, 2), (6, 5), (7, 46), (8, 64), (9, 116), (10, 24)]);
pub static PLACES_AROUND_THE_MIDDLE: NumberCode =
    NumberCode::with(&[(6, 2), (7, 14), (8, 202), (9, 33), (10, 6)]);
pub static PLACES_ANYWHERE: NumberCode = NumberCode::with(&[(8, 255), (9, 2)]);

pub struct NumberCode {
    word_at_each_window: [Word; WINDOWS],
}

#[derive(Clone, Copy)]
struct Word {
    number_and_length: u16,
}

impl Word {
    const fn of(number: u16, length: u16) -> Self {
        Self {
            number_and_length: number << WORD_LENGTH_BITS | length,
        }
    }

    fn number(self) -> u32 {
        u32::from(self.number_and_length >> WORD_LENGTH_BITS)
    }

    fn length(self) -> u32 {
        u32::from(self.number_and_length & WORD_LENGTH_MASK)
    }
}

impl NumberCode {
    const fn with(mut words_of_each_length: &[(u16, u16)]) -> Self {
        let mut word_at_each_window = [Word::of(0, 0); WINDOWS];
        let mut unassigned: &mut [Word] = &mut word_at_each_window;
        let mut number = 0u16;
        while let Some(((length, words), longer)) = words_of_each_length.split_first() {
            let windows_of_a_word = WINDOWS >> *length;
            let mut assigned = 0u16;
            while assigned < *words {
                let (windows, rest) = unassigned.split_at_mut(windows_of_a_word);
                fill(windows, Word::of(number, *length));
                unassigned = rest;
                number = number.saturating_add(1);
                assigned = assigned.saturating_add(1);
            }
            words_of_each_length = longer;
        }
        assert!(unassigned.is_empty());
        Self {
            word_at_each_window,
        }
    }

    pub fn read_from(&self, bits: &mut PackedBits<'_>) -> Result<u32, InputError> {
        let window = bits.peek(PEEKED_BITS)? >> (PEEKED_BITS - WINDOW_BITS);
        let word = usize::try_from(window)
            .ok()
            .and_then(|window| self.word_at_each_window.get(window))
            .copied()
            .unwrap_or(Word::of(0, 0));
        bits.skip(word.length());
        Ok(word.number())
    }
}

const fn fill(mut windows: &mut [Word], word: Word) {
    while let Some((window, rest)) = windows.split_first_mut() {
        *window = word;
        windows = rest;
    }
}

#[cfg(test)]
mod tests {
    use debar_matching::WorkMeter;

    use super::*;
    use crate::object::Object;

    fn number_and_bits(code: &NumberCode, packed: u16) -> (u32, u64) {
        let packed = Object::held(packed.to_be_bytes().to_vec(), WorkMeter::unlimited());
        let mut bits = PackedBits::new(packed);
        (code.read_from(&mut bits).unwrap(), bits.consumed())
    }

    #[test]
    fn the_shortest_words_stand_for_the_smallest_numbers() {
        for (code, packed, number, length) in [
            (&LENGTHS_WHILE_SHORT, 0b0000_0000_0000_0000, 0, 2),
            (&LENGTHS_WHILE_SHORT, 0b0100_0000_0000_0000, 1, 2),
            (&LENGTHS_WHILE_SHORT, 0b1000_0000_0000_0000, 2, 3),
            (&LENGTHS_WHILE_SHORT, 0b1111_1111_1111_0000, 255, 12),
            (&LENGTHS_WHILE_LONG, 0b1111_1111_1111_0000, 255, 12),
            (&PLACES_NEAREST_THE_FRONT, 0b1111_1111_1111_0000, 256, 12),
            (&PLACES_NEAR_THE_FRONT, 0b1111_1111_1111_0000, 256, 12),
            (&PLACES_IN_THE_FIRST_HALF, 0b0000_0111_1111_1111, 0, 5),
            (&PLACES_IN_THE_FIRST_HALF, 0b1111_1111_1100_0000, 256, 10),
            (&PLACES_AROUND_THE_MIDDLE, 0b1111_1111_1100_0000, 256, 10),
            (&PLACES_ANYWHERE, 0b1111_1110_0000_0000, 254, 8),
            (&PLACES_ANYWHERE, 0b1111_1111_1000_0000, 256, 9),
        ] {
            assert_eq!(number_and_bits(code, packed), (number, length));
        }
    }
}
