use debar_platform::input::InputError;

use crate::rar::rar_bits::PackedBits;

const WORD_BITS_PEEKED: u32 = 8;
const LAST_PLAIN_LENGTH: u32 = 10;
const ONES_BEFORE_THE_LAST_PLAIN_LENGTHS: u32 = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShortForm {
    PlainLength(u32),
    Repeat,
    Remembered { back: usize },
    Far,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LengthsAfterAZero {
    Two,
    TwoToFour,
}

impl LengthsAfterAZero {
    const fn next(self) -> u32 {
        match self {
            Self::Two => 3,
            Self::TwoToFour => 5,
        }
    }
}

pub fn short_form(
    bits: &mut PackedBits<'_>,
    after_a_zero: LengthsAfterAZero,
    far_in_use: bool,
) -> Result<ShortForm, InputError> {
    let ahead = u8::try_from(bits.peek(WORD_BITS_PEEKED)?).unwrap_or(0);
    let (form, word_bits) = form_and_word_bits(ahead, after_a_zero, far_in_use);
    bits.skip(word_bits);
    Ok(form)
}

const fn form_and_word_bits(
    ahead: u8,
    after_a_zero: LengthsAfterAZero,
    far_in_use: bool,
) -> (ShortForm, u32) {
    let next = after_a_zero.next();
    match ahead {
        0b0000_0000..=0b0111_1111 => match (after_a_zero, ahead) {
            (LengthsAfterAZero::Two, _) => (ShortForm::PlainLength(2), 1),
            (LengthsAfterAZero::TwoToFour, ..=0b0011_1111) => (ShortForm::PlainLength(2), 2),
            (LengthsAfterAZero::TwoToFour, ..=0b0101_1111) => (ShortForm::PlainLength(3), 3),
            (LengthsAfterAZero::TwoToFour, _) => (ShortForm::PlainLength(4), 3),
        },
        0b1000_0000..=0b1000_1111 => (ShortForm::Remembered { back: 1 }, 4),
        0b1001_0000..=0b1001_0111 => (ShortForm::Remembered { back: 2 }, 5),
        0b1001_1000..=0b1001_1011 => (ShortForm::Remembered { back: 3 }, 6),
        0b1001_1100..=0b1001_1111 => (ShortForm::Remembered { back: 4 }, 6),
        0b1010_0000..=0b1011_1111 if !far_in_use => (ShortForm::PlainLength(next), 3),
        0b1010_0000..=0b1010_1111 => (ShortForm::PlainLength(next), 4),
        0b1011_0000..=0b1011_1111 => (ShortForm::Far, 4),
        0b1100_0000..=0b1100_1111 => (ShortForm::Repeat, 4),
        0b1101_0000..=0b1101_1111 => (ShortForm::PlainLength(next.saturating_add(1)), 4),
        0b1110_0000..=0b1110_1111 => (ShortForm::PlainLength(next.saturating_add(2)), 4),
        0b1111_0000..=0b1111_1111 => last_plain_lengths(ahead.leading_ones(), next),
    }
}

const fn last_plain_lengths(ones: u32, next: u32) -> (ShortForm, u32) {
    let first = next.saturating_add(3);
    let length = first.saturating_add(ones.saturating_sub(ONES_BEFORE_THE_LAST_PLAIN_LENGTHS));
    if length < LAST_PLAIN_LENGTH {
        return (ShortForm::PlainLength(length), ones.saturating_add(1));
    }
    let ones_only =
        ONES_BEFORE_THE_LAST_PLAIN_LENGTHS.saturating_add(LAST_PLAIN_LENGTH.saturating_sub(first));
    (ShortForm::PlainLength(LAST_PLAIN_LENGTH), ones_only)
}
