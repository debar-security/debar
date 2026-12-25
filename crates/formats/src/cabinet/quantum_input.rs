use std::collections::VecDeque;

use debar_matching::SetupWork;
use debar_platform::input::InputError;

use crate::cabinet::data_blocks::{BlockOpened, DataBlocks};
use crate::cabinet::decoder_input::InputHalt;
use crate::object::Object;

const INPUT_READ_BYTES: usize = 4096;
const BYTE_AFTER_EACH_BLOCK: u8 = 0xff;
const BYTES_AFTER_THE_INPUT: [u8; 2] = [0, 0];
const WORD_BITS: u32 = 16;
const REFILLED_WITHIN_A_LONG_READ_AT: u32 = 16;
const BYTE_BITS: u32 = 8;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ReadBits {
    pub value: u32,
    pub missing: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameStart {
    pub word: ReadBits,
    pub declared_length: u64,
}

#[derive(Debug, Clone, Copy)]
struct BitsWaiting {
    value: u32,
    not_in_the_file: u32,
}

pub struct QuantumInput<'o> {
    cabinet: Object<'o>,
    blocks: DataBlocks,
    held: Vec<u8>,
    held_from_the_file: Vec<bool>,
    used: usize,
    declared_lengths: VecDeque<u64>,
    block_end_due: bool,
    what_follows_is_missing: bool,
    ended: bool,
    waiting: BitsWaiting,
    bits_waiting: u32,
    bytes_of_the_file_read_ahead: u64,
}

impl<'o> QuantumInput<'o> {
    pub const fn new(cabinet: Object<'o>, blocks: DataBlocks) -> Self {
        Self {
            cabinet,
            blocks,
            held: Vec::new(),
            held_from_the_file: Vec::new(),
            used: 0,
            declared_lengths: VecDeque::new(),
            block_end_due: false,
            what_follows_is_missing: false,
            ended: false,
            waiting: BitsWaiting {
                value: 0,
                not_in_the_file: 0,
            },
            bits_waiting: 0,
            bytes_of_the_file_read_ahead: 0,
        }
    }

    pub const fn cabinet(&self) -> &Object<'o> {
        &self.cabinet
    }

    pub fn bytes_of_the_file_taken(&self) -> u64 {
        let waiting = shifted_left(1, self.bits_waiting).wrapping_sub(1);
        let of_the_file = !self.waiting.not_in_the_file & waiting;
        self.bytes_of_the_file_read_ahead
            .saturating_sub(u64::from(of_the_file.count_ones() / BYTE_BITS))
    }

    pub const fn read_up_to(&self) -> u64 {
        self.blocks.read_up_to()
    }

    pub fn first_word_of_a_frame(&mut self) -> Result<FrameStart, InputHalt> {
        if self.bits_waiting < WORD_BITS {
            self.refill()?;
        }
        Ok(FrameStart {
            word: self.taken(WORD_BITS),
            declared_length: self.declared_lengths.pop_front().unwrap_or(0),
        })
    }

    pub fn shifted_in(&mut self, count: u32) -> Result<ReadBits, InputHalt> {
        self.gathered(count, 0)
    }

    pub fn number(&mut self, bits: u32) -> Result<ReadBits, InputHalt> {
        self.gathered(bits, REFILLED_WITHIN_A_LONG_READ_AT)
    }

    pub fn start_after_the_next_block_end_mark(&mut self) -> Result<(), InputHalt> {
        self.taken(self.bits_waiting % BYTE_BITS);
        loop {
            self.cabinet
                .work()
                .charge_setup_within_the_budget(SetupWork::BytePassedOverAfterAQuantumFrame)?;
            if self.bits_waiting < BYTE_BITS {
                self.refill()?;
            }
            let byte = self.taken_whatever_block_they_are_of(BYTE_BITS);
            let ends_a_block = byte.not_in_the_file != 0;
            self.what_follows_is_missing |= byte.value != 0 && !ends_a_block;
            if byte.value == u32::from(BYTE_AFTER_EACH_BLOCK) {
                return Ok(());
            }
        }
    }

    fn gathered(&mut self, count: u32, refilled_at: u32) -> Result<ReadBits, InputHalt> {
        if count <= self.bits_waiting && self.bits_waiting > refilled_at {
            return Ok(self.taken(count));
        }
        let mut gathered = ReadBits::default();
        let mut wanted = count;
        while wanted > 0 {
            if self.bits_waiting <= refilled_at {
                self.refill()?;
            }
            let run = wanted.min(self.bits_waiting);
            let next = self.taken(run);
            gathered.value = shifted_left(gathered.value, run) | next.value;
            gathered.missing = shifted_left(gathered.missing, run) | next.missing;
            wanted = wanted.saturating_sub(run);
        }
        Ok(gathered)
    }

    fn taken(&mut self, count: u32) -> ReadBits {
        let taken = self.taken_whatever_block_they_are_of(count);
        let missing = if self.what_follows_is_missing {
            shifted_left(1, count).wrapping_sub(1)
        } else {
            every_bit_from_the_first_set(taken.not_in_the_file)
        };
        self.what_follows_is_missing |= missing != 0;
        ReadBits {
            value: taken.value,
            missing,
        }
    }

    fn taken_whatever_block_they_are_of(&mut self, count: u32) -> BitsWaiting {
        self.bits_waiting = self.bits_waiting.saturating_sub(count);
        let left = self.bits_waiting;
        let kept = shifted_left(1, count).wrapping_sub(1);
        BitsWaiting {
            value: shifted_right(self.waiting.value, left) & kept,
            not_in_the_file: shifted_right(self.waiting.not_in_the_file, left) & kept,
        }
    }

    fn refill(&mut self) -> Result<(), InputHalt> {
        for _ in 0..WORD_BITS / BYTE_BITS {
            if self.used >= self.held.len() {
                self.read()?;
            }
            let byte = self.held.get(self.used).copied().ok_or(InputHalt::Failed)?;
            let from_the_file = self
                .held_from_the_file
                .get(self.used)
                .copied()
                .unwrap_or(false);
            self.used = self.used.saturating_add(1);
            self.bytes_of_the_file_read_ahead = self
                .bytes_of_the_file_read_ahead
                .saturating_add(u64::from(from_the_file));
            self.waiting.value = shifted_left(self.waiting.value, BYTE_BITS) | u32::from(byte);
            self.waiting.not_in_the_file = shifted_left(self.waiting.not_in_the_file, BYTE_BITS)
                | if from_the_file { 0 } else { u32::from(u8::MAX) };
            self.bits_waiting = self.bits_waiting.saturating_add(BYTE_BITS);
        }
        Ok(())
    }

    fn read(&mut self) -> Result<(), InputHalt> {
        self.held.clear();
        self.held_from_the_file.clear();
        self.used = 0;
        if !self.read_blocks()? {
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

    fn read_blocks(&mut self) -> Result<bool, InputError> {
        while self.held.len() < INPUT_READ_BYTES {
            let unread = self.blocks.unread_in_the_block();
            if unread > 0 {
                let room = INPUT_READ_BYTES.saturating_sub(self.held.len());
                let wanted = unread.min(u64::try_from(room).unwrap_or(u64::MAX));
                self.blocks
                    .read_into(&self.cabinet, wanted, &mut self.held)?;
                self.held_from_the_file.resize(self.held.len(), true);
            } else if std::mem::take(&mut self.block_end_due) {
                self.held.push(BYTE_AFTER_EACH_BLOCK);
                self.held_from_the_file.push(false);
            } else {
                self.cabinet
                    .work()
                    .charge_setup_within_the_budget(SetupWork::QuantumBlock)?;
                let declared_before = self.blocks.declared_decoded_so_far();
                match self.blocks.open_next(&self.cabinet)? {
                    BlockOpened::Opened => {
                        self.block_end_due = true;
                        if !self.what_follows_is_missing {
                            self.declared_lengths.push_back(
                                self.blocks
                                    .declared_decoded_so_far()
                                    .saturating_sub(declared_before),
                            );
                        }
                    }
                    BlockOpened::NoneLeft => break,
                    BlockOpened::Unreadable => return Ok(false),
                }
            }
        }
        Ok(true)
    }
}

fn every_bit_from_the_first_set(bits: u32) -> u32 {
    if bits == 0 {
        return 0;
    }
    shifted_right(u32::MAX, bits.leading_zeros())
}

fn shifted_left(value: u32, count: u32) -> u32 {
    value.checked_shl(count).unwrap_or(0)
}

fn shifted_right(value: u32, count: u32) -> u32 {
    value.checked_shr(count).unwrap_or(0)
}
