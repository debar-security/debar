use debar_platform::input::InputError;

use crate::cabinet::data_blocks::DataBlocks;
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

pub struct DecoderInput<'o> {
    cabinet: Object<'o>,
    blocks: DataBlocks,
    held: Vec<u8>,
    used: usize,
    ended: bool,
    data_taken_past_its_end: bool,
    bytes_read: u64,
}

impl<'o> DecoderInput<'o> {
    pub fn new(cabinet: Object<'o>, blocks: DataBlocks) -> Self {
        Self {
            cabinet,
            blocks,
            held: Vec::with_capacity(INPUT_HELD_BYTES),
            used: 0,
            ended: false,
            data_taken_past_its_end: false,
            bytes_read: 0,
        }
    }

    pub const fn cabinet(&self) -> &Object<'o> {
        &self.cabinet
    }

    pub const fn read_up_to(&self) -> u64 {
        self.blocks.read_up_to()
    }

    pub const fn declared_decoded_length(&self) -> Option<u64> {
        self.blocks.declared_decoded_length()
    }

    pub fn byte(&mut self) -> Result<u8, InputHalt> {
        if self.used >= self.held.len() {
            self.read()?;
        }
        let byte = self.held.get(self.used).copied().ok_or(InputHalt::Failed)?;
        self.used = self.used.saturating_add(1);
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

    pub fn bytes_handed_out(&self) -> u64 {
        if self.ended {
            return self.bytes_read;
        }
        let unused = self.held.len().saturating_sub(self.used);
        self.bytes_read
            .saturating_sub(u64::try_from(unused).unwrap_or(u64::MAX))
    }

    pub const fn note_data_taken_past_its_end(&mut self) {
        self.data_taken_past_its_end = true;
    }

    pub const fn data_taken_past_its_end(&self) -> bool {
        self.data_taken_past_its_end
    }

    fn read(&mut self) -> Result<(), InputHalt> {
        self.held.clear();
        self.used = 0;
        if !self.blocks.read_into(
            &self.cabinet,
            u64::try_from(INPUT_READ_BYTES).unwrap_or(u64::MAX),
            &mut self.held,
        )? {
            self.held.clear();
            return Err(InputHalt::Failed);
        }
        self.bytes_read = self
            .bytes_read
            .saturating_add(u64::try_from(self.held.len()).unwrap_or(u64::MAX));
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
