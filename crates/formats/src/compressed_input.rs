use debar_matching::Codec;
use debar_platform::input::InputError;

use crate::decoding_tally::DecodingTally;
use crate::object::Object;

const INPUT_READ_BYTES: usize = 4096;
const BYTES_AFTER_THE_INPUT: [u8; 2] = [0, 0];
const INPUT_HELD_BYTES: usize = INPUT_READ_BYTES + BYTES_AFTER_THE_INPUT.len();

pub enum InputHalt {
    Input(InputError),
    Failed,
}

impl From<InputError> for InputHalt {
    fn from(error: InputError) -> Self {
        Self::Input(error)
    }
}

pub trait CompressedBytes {
    fn read_into(
        &mut self,
        object: &Object<'_>,
        wanted: u64,
        into: &mut Vec<u8>,
    ) -> Result<bool, InputError>;

    fn read_up_to(&self) -> u64;

    fn declared_decoded_length(&self) -> Option<u64>;
}

pub struct DecoderInput<'o, B> {
    object: Object<'o>,
    bytes: B,
    handed_out: u64,
    handed_out_after_the_input: u64,
    held: Vec<u8>,
    used: usize,
    goes_back_to: usize,
    ended: bool,
    data_taken_past_its_end: bool,
    tally: DecodingTally,
}

impl<'o, B: CompressedBytes> DecoderInput<'o, B> {
    pub fn new(object: Object<'o>, bytes: B, codec: Codec) -> Self {
        Self {
            tally: DecodingTally::new(object.work(), codec),
            object,
            bytes,
            handed_out: 0,
            handed_out_after_the_input: 0,
            held: Vec::with_capacity(INPUT_HELD_BYTES),
            used: 0,
            goes_back_to: 0,
            ended: false,
            data_taken_past_its_end: false,
        }
    }

    pub fn read_on_by(&mut self, object: Object<'o>) {
        self.tally.charge_from_now_on(object.work());
        self.object = object;
    }

    pub const fn gone_on_after(&mut self, handed_out: u64) {
        self.handed_out = handed_out;
    }

    pub fn read_up_to(&self) -> u64 {
        self.bytes.read_up_to()
    }

    pub fn declared_decoded_length(&self) -> Option<u64> {
        self.bytes.declared_decoded_length()
    }

    pub const fn bytes_handed_out(&self) -> u64 {
        self.handed_out
    }

    pub const fn bytes_of_the_input_handed_out(&self) -> u64 {
        self.handed_out
            .saturating_sub(self.handed_out_after_the_input)
    }

    pub fn byte(&mut self) -> Result<u8, InputHalt> {
        if self.used >= self.held.len() {
            self.read()?;
        }
        let byte = self.held.get(self.used).copied().ok_or(InputHalt::Failed)?;
        self.used = self.used.saturating_add(1);
        self.handed_out = self.handed_out.saturating_add(1);
        if self.ended {
            self.handed_out_after_the_input = self.handed_out_after_the_input.saturating_add(1);
        }
        Ok(byte)
    }

    pub fn data_byte(&mut self) -> Result<u8, InputHalt> {
        let byte = self.byte()?;
        if self.ended {
            self.note_data_taken_past_its_end();
        }
        Ok(byte)
    }

    pub const fn handing_out_bytes_after_its_end(&self) -> bool {
        self.ended
    }

    pub const fn note_data_taken_past_its_end(&mut self) {
        self.data_taken_past_its_end = true;
    }

    pub const fn data_taken_past_its_end(&self) -> bool {
        self.data_taken_past_its_end
    }

    pub const fn tally(&mut self) -> &mut DecodingTally {
        &mut self.tally
    }

    pub const fn may_go_back_to_here(&mut self) {
        self.goes_back_to = self.used;
    }

    pub fn go_back_in_the_run_held(&mut self) -> Result<(), InputError> {
        let again = u64::try_from(self.used.saturating_sub(self.goes_back_to)).unwrap_or(u64::MAX);
        self.used = self.goes_back_to;
        self.handed_out = self.handed_out.saturating_sub(again);
        if self.ended {
            self.handed_out_after_the_input = self.handed_out_after_the_input.saturating_sub(again);
        }
        self.tally.bytes_taken(again)
    }

    fn read(&mut self) -> Result<(), InputHalt> {
        let handed_out = self.handed_out_of_those_held();
        self.held.clear();
        self.used = 0;
        self.goes_back_to = 0;
        self.tally.bytes_taken(handed_out)?;
        if !self.bytes.read_into(
            &self.object,
            u64::try_from(INPUT_READ_BYTES).unwrap_or(u64::MAX),
            &mut self.held,
        )? {
            self.held.clear();
            return Err(InputHalt::Failed);
        }
        if self.held.is_empty() {
            if self.ended {
                return Err(InputHalt::Failed);
            }
            self.ended = true;
            self.held.extend_from_slice(&BYTES_AFTER_THE_INPUT);
        }
        Ok(())
    }
}

impl<B> DecoderInput<'_, B> {
    fn handed_out_of_those_held(&self) -> u64 {
        u64::try_from(self.used).unwrap_or(u64::MAX)
    }
}

impl<B> Drop for DecoderInput<'_, B> {
    fn drop(&mut self) {
        let handed_out = self.handed_out_of_those_held();
        self.tally.last_bytes_taken(handed_out);
    }
}
