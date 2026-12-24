use debar_platform::input::InputError;

use crate::pdf::filters::{Decoder, EndOfTheData, StageOutcome, step_full};
use crate::pdf::tokens::{hex_pair, hex_value, is_structure_space};

const TAIL_FORGIVEN: usize = 4;

pub struct AsciiHex {
    ends: EndOfTheData,
    finished: Option<StageOutcome>,
}

impl AsciiHex {
    pub const fn new() -> Self {
        Self {
            ends: EndOfTheData::WhereTheInputEnds,
            finished: None,
        }
    }
}

impl AsciiHex {
    fn decoded_within(&mut self, input: &[u8], last: bool, output: &mut Vec<u8>) -> usize {
        let mut at = 0usize;
        loop {
            let left = input.len().saturating_sub(at);
            if !last && left < TAIL_FORGIVEN {
                return at;
            }
            if left < 2 {
                if input.get(at) == Some(&b'>') {
                    self.ends = EndOfTheData::Marked;
                }
                self.finished = Some(StageOutcome::Decoded);
                return input.len();
            }
            if step_full(output) {
                return at;
            }
            let byte = input.get(at).copied().unwrap_or_default();
            if byte == b' ' {
                at = at.saturating_add(1);
                continue;
            }
            if byte == b'>' {
                self.ends = EndOfTheData::Marked;
                self.finished = Some(StageOutcome::Decoded);
                return input.len();
            }
            let low = input.get(at.saturating_add(1)).copied().unwrap_or_default();
            if let Some(value) = hex_pair(byte, low) {
                output.push(value);
                at = at.saturating_add(2);
            } else if left < TAIL_FORGIVEN {
                at = at.saturating_add(1);
            } else {
                self.finished = Some(StageOutcome::Failed);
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
        self.finished
    }

    fn ends(&self) -> EndOfTheData {
        self.ends
    }
}

pub struct AsciiHexOfTheFormat {
    high: Option<u8>,
    ends: EndOfTheData,
    finished: Option<StageOutcome>,
}

impl AsciiHexOfTheFormat {
    pub const fn new() -> Self {
        Self {
            high: None,
            ends: EndOfTheData::WhereTheInputEnds,
            finished: None,
        }
    }

    fn end_of_data(&mut self, output: &mut Vec<u8>) {
        if let Some(high) = self.high.take() {
            output.push(high.wrapping_shl(4));
        }
        self.finished = Some(StageOutcome::Decoded);
    }
}

impl Decoder for AsciiHexOfTheFormat {
    fn decode(
        &mut self,
        input: &[u8],
        last: bool,
        output: &mut Vec<u8>,
    ) -> Result<usize, InputError> {
        for (at, byte) in input.iter().copied().enumerate() {
            if step_full(output) {
                return Ok(at);
            }
            if is_structure_space(byte) {
                continue;
            }
            match (hex_value(byte), self.high.take()) {
                (Some(digit), None) => self.high = Some(digit),
                (Some(low), Some(high)) => output.push(high.wrapping_shl(4) | low),
                (None, high) if byte == b'>' => {
                    self.high = high;
                    self.ends = EndOfTheData::Marked;
                    self.end_of_data(output);
                    return Ok(input.len());
                }
                (None, _) => {
                    self.finished = Some(StageOutcome::Failed);
                    return Ok(input.len());
                }
            }
        }
        if last {
            self.end_of_data(output);
        }
        Ok(input.len())
    }

    fn finished(&self) -> Option<StageOutcome> {
        self.finished
    }

    fn ends(&self) -> EndOfTheData {
        self.ends
    }
}
