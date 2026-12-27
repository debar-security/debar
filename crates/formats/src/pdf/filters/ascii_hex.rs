use debar_platform::input::InputError;

use crate::pdf::document_flags::{DocumentFlag, DocumentFlags};
use crate::pdf::filters::{Decoder, EndOfTheData, PastTheMark, StageOutcome, step_full};
use crate::pdf::tokens::{hex_pair, hex_value, is_structure_space};

const TAIL_FORGIVEN: usize = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Given {
    NoDigit,
    Digits,
    DigitsPassedOver,
}

struct EndOfDigits {
    given: Given,
    past_the_mark: Option<PastTheMark>,
    finished: Option<StageOutcome>,
}

impl EndOfDigits {
    const fn not_met() -> Self {
        Self {
            given: Given::NoDigit,
            past_the_mark: None,
            finished: None,
        }
    }

    fn passes_over(&mut self, byte: u8) {
        if !is_structure_space(byte) {
            self.given = Given::DigitsPassedOver;
        }
    }

    fn reads_past_the_mark(&mut self, rest: &[u8], last: bool) {
        let past_the_mark = self
            .past_the_mark
            .get_or_insert(PastTheMark::of_data_that_was(StageOutcome::Decoded));
        past_the_mark.reads(rest, last);
        self.finished = past_the_mark.finished();
    }

    fn ends(&self) -> EndOfTheData {
        match (self.given, self.past_the_mark) {
            (Given::DigitsPassedOver, _) => EndOfTheData::BeforeDataLeftUndecoded,
            (Given::NoDigit | Given::Digits, Some(past)) => past.ends(),
            (Given::Digits, None) => EndOfTheData::WithoutTheMarkItNeeds,
            (Given::NoDigit, None) => EndOfTheData::WhereTheInputEnds,
        }
    }
}

pub struct AsciiHex(EndOfDigits);

impl AsciiHex {
    pub const fn new() -> Self {
        Self(EndOfDigits::not_met())
    }

    fn decoded_within(&mut self, input: &[u8], last: bool, output: &mut Vec<u8>) -> usize {
        if self.0.past_the_mark.is_some() {
            self.0.reads_past_the_mark(input, last);
            return input.len();
        }
        let mut at = 0usize;
        loop {
            let left = input.len().saturating_sub(at);
            if !last && left < TAIL_FORGIVEN {
                return at;
            }
            let byte = input.get(at).copied();
            if byte == Some(b'>') && (left < 2 || !step_full(output)) {
                let rest = input.get(at.saturating_add(1)..).unwrap_or_default();
                self.0.reads_past_the_mark(rest, last);
                return input.len();
            }
            if left < 2 {
                if let Some(byte) = byte {
                    self.0.passes_over(byte);
                }
                self.0.finished = Some(StageOutcome::Decoded);
                return input.len();
            }
            if step_full(output) {
                return at;
            }
            let byte = byte.unwrap_or_default();
            if byte == b' ' {
                at = at.saturating_add(1);
                continue;
            }
            let low = input.get(at.saturating_add(1)).copied().unwrap_or_default();
            if let Some(value) = hex_pair(byte, low) {
                if self.0.given == Given::NoDigit {
                    self.0.given = Given::Digits;
                }
                output.push(value);
                at = at.saturating_add(2);
            } else if left < TAIL_FORGIVEN {
                self.0.passes_over(byte);
                at = at.saturating_add(1);
            } else {
                self.0.finished = Some(StageOutcome::Failed);
                return input.len();
            }
        }
    }
}

impl Decoder for AsciiHex {
    fn decode(
        &mut self,
        input: &[u8],
        last: bool,
        output: &mut Vec<u8>,
    ) -> Result<usize, InputError> {
        Ok(self.decoded_within(input, last, output))
    }

    fn finished(&self) -> Option<StageOutcome> {
        self.0.finished
    }

    fn damage_met(&self) -> DocumentFlags {
        let mut met = DocumentFlags::default();
        if self.0.finished == Some(StageOutcome::Failed) {
            met.set(DocumentFlag::AsciiDataDamaged);
        }
        met
    }

    fn ends(&self) -> EndOfTheData {
        self.0.ends()
    }
}

pub struct AsciiHexOfTheFormat {
    high: Option<u8>,
    end: EndOfDigits,
}

impl AsciiHexOfTheFormat {
    pub const fn new() -> Self {
        Self {
            high: None,
            end: EndOfDigits::not_met(),
        }
    }

    fn gives_its_odd_digit(&mut self, output: &mut Vec<u8>) {
        if let Some(high) = self.high.take() {
            output.push(high.wrapping_shl(4));
        }
    }
}

impl Decoder for AsciiHexOfTheFormat {
    fn decode(
        &mut self,
        input: &[u8],
        last: bool,
        output: &mut Vec<u8>,
    ) -> Result<usize, InputError> {
        if self.end.past_the_mark.is_some() {
            self.end.reads_past_the_mark(input, last);
            return Ok(input.len());
        }
        for (at, byte) in input.iter().copied().enumerate() {
            if step_full(output) {
                return Ok(at);
            }
            if is_structure_space(byte) {
                continue;
            }
            if byte == b'>' {
                self.gives_its_odd_digit(output);
                let rest = input.get(at.saturating_add(1)..).unwrap_or_default();
                self.end.reads_past_the_mark(rest, last);
                return Ok(input.len());
            }
            let Some(digit) = hex_value(byte) else {
                self.end.finished = Some(StageOutcome::Failed);
                return Ok(input.len());
            };
            self.end.given = Given::Digits;
            match self.high.take() {
                None => self.high = Some(digit),
                Some(high) => output.push(high.wrapping_shl(4) | digit),
            }
        }
        if last {
            self.gives_its_odd_digit(output);
            self.end.finished = Some(StageOutcome::Decoded);
        }
        Ok(input.len())
    }

    fn finished(&self) -> Option<StageOutcome> {
        self.end.finished
    }

    fn ends(&self) -> EndOfTheData {
        self.end.ends()
    }
}
