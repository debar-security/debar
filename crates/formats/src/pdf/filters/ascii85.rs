use debar_platform::input::InputError;

use crate::pdf::document_flags::{DocumentFlag, DocumentFlags};
use crate::pdf::filters::{Decoder, EndOfTheData, PastTheMark, StageOutcome, step_full};

const FIRST_DIGIT: u8 = b'!';
const LAST_DIGIT: u8 = b'u';
const ZEROS: u8 = b'z';
const BASE: u64 = 85;
const GROUP: u32 = 5;
const LAST_GROUP_PADDING: u64 = 0x00ff_ffff;

pub struct Ascii85 {
    sum: u64,
    digits: u32,
    is_white_space: fn(u8) -> bool,
    ends_with_its_input: bool,
    is_given_a_digit: bool,
    leaves_a_group: bool,
    past_the_mark: Option<PastTheMark>,
    finished: Option<StageOutcome>,
}

impl Ascii85 {
    pub const fn passing_over(is_white_space: fn(u8) -> bool) -> Self {
        Self {
            sum: 0,
            digits: 0,
            is_white_space,
            ends_with_its_input: false,
            is_given_a_digit: false,
            leaves_a_group: false,
            past_the_mark: None,
            finished: None,
        }
    }

    pub const fn ending_with_its_input(mut self) -> Self {
        self.ends_with_its_input = true;
        self
    }

    fn after_the_mark(&mut self, input: &[u8], from: usize, last: bool) -> usize {
        let outcome = self.finished.unwrap_or(StageOutcome::Decoded);
        let past_the_mark = self
            .past_the_mark
            .get_or_insert(PastTheMark::of_data_that_was(outcome));
        past_the_mark.reads(input.get(from..).unwrap_or_default(), last);
        self.finished = past_the_mark.finished();
        input.len()
    }

    fn digit(&mut self, byte: u8, output: &mut Vec<u8>) {
        self.is_given_a_digit = true;
        self.sum = self
            .sum
            .wrapping_mul(BASE)
            .wrapping_add(u64::from(byte.saturating_sub(FIRST_DIGIT)));
        self.digits = self.digits.saturating_add(1);
        if self.digits == GROUP {
            output.extend_from_slice(&low_word(self.sum));
            self.digits = 0;
            self.sum = 0;
        }
    }

    fn end_of_data(&mut self, output: &mut Vec<u8>) {
        if self.digits == 0 {
            self.finished = Some(StageOutcome::Decoded);
            return;
        }
        if self.digits == 1 {
            self.finished = Some(StageOutcome::Failed);
            return;
        }
        for _ in self.digits..GROUP {
            self.sum = self.sum.wrapping_mul(BASE);
        }
        let shift = self.digits.saturating_sub(2).saturating_mul(8);
        self.sum = self
            .sum
            .wrapping_add(LAST_GROUP_PADDING.checked_shr(shift).unwrap_or(0));
        let word = low_word(self.sum);
        let kept = usize::try_from(self.digits.saturating_sub(1)).unwrap_or(0);
        output.extend_from_slice(word.get(..kept).unwrap_or_default());
        self.finished = Some(StageOutcome::Decoded);
    }
}

fn low_word(sum: u64) -> [u8; 4] {
    let [first, second, third, fourth, ..] = sum.to_le_bytes();
    [fourth, third, second, first]
}

impl Ascii85 {
    fn decoded_within(&mut self, input: &[u8], last: bool, output: &mut Vec<u8>) -> usize {
        if self.past_the_mark.is_some() {
            return self.after_the_mark(input, 0, last);
        }
        let mut at = 0usize;
        while let Some(byte) = input.get(at).copied() {
            if step_full(output) {
                return at;
            }
            if byte == b'~' {
                match input.get(at.saturating_add(1)) {
                    Some(b'>') => {
                        self.end_of_data(output);
                        return self.after_the_mark(input, at.saturating_add(2), last);
                    }
                    None if !last => return at,
                    _ => {}
                }
            }
            at = at.saturating_add(1);
            match byte {
                FIRST_DIGIT..=LAST_DIGIT => self.digit(byte, output),
                ZEROS if self.digits == 0 => {
                    self.is_given_a_digit = true;
                    output.extend_from_slice(&[0; 4]);
                }
                ZEROS => {
                    self.finished = Some(StageOutcome::Failed);
                    return input.len();
                }
                _ if (self.is_white_space)(byte) => {}
                _ => {
                    self.finished = Some(StageOutcome::Failed);
                    return input.len();
                }
            }
        }
        if last && self.ends_with_its_input {
            self.end_of_data(output);
        } else if last {
            self.leaves_a_group = self.digits > 0;
            self.finished = Some(StageOutcome::Decoded);
        }
        at
    }
}

impl Decoder for Ascii85 {
    fn decode(
        &mut self,
        input: &[u8],
        last: bool,
        output: &mut Vec<u8>,
    ) -> Result<usize, InputError> {
        Ok(self.decoded_within(input, last, output))
    }

    fn finished(&self) -> Option<StageOutcome> {
        self.finished
    }

    fn damage_met(&self) -> DocumentFlags {
        let mut met = DocumentFlags::default();
        if self.finished == Some(StageOutcome::Failed) {
            met.set(DocumentFlag::AsciiDataDamaged);
        }
        met
    }

    fn ends(&self) -> EndOfTheData {
        match self.past_the_mark {
            Some(past) => past.ends(),
            None if self.leaves_a_group => EndOfTheData::BeforeDataLeftUndecoded,
            None if self.is_given_a_digit => EndOfTheData::WithoutTheMarkItNeeds,
            None => EndOfTheData::WhereTheInputEnds,
        }
    }
}
