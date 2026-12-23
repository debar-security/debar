use debar_platform::input::{InputError, ObjectBytes};

use crate::alz::decoded_output::{DecodedOutput, Room};
use crate::alz::member_decoding::{Reading, StreamEnd, StreamRead};
use crate::bzip2_stream::{Bzip2, Event};
use crate::decoded_byte_work::DecodedBy;
use crate::module::ModuleError;
use crate::object::Object;

const OUTPUT_AT_ONCE: usize = 8192;
const LOADED_AT_ONCE: u64 = 1024;
const BYTES_PER_LEVEL: u64 = 100_000;
const LEVEL_AT: u64 = 3;
const SHORT_FORM_START: [u8; 3] = *b"DLZ";
const BITS_IN_A_BYTE: u64 = 8;

pub fn decoded(
    packed: &Object<'_>,
    reading: Reading,
    output: &mut DecodedOutput,
) -> Result<StreamRead, ModuleError> {
    if is_in_the_short_form(packed)? {
        return match reading {
            Reading::AsTheReferenceReads => Ok(StreamRead {
                read: 0,
                end: StreamEnd::Broken,
            }),
            Reading::AsTheFormatStates => {
                every_block(packed, Bzip2::of_alz_blocks(packed.clone()), None, output)
            }
        };
    }
    let blocks = Bzip2::decoding_randomised_blocks(packed.clone());
    let loaded = match reading {
        Reading::AsTheReferenceReads => Some(Loaded::from(packed)?),
        Reading::AsTheFormatStates => None,
    };
    every_block(packed, blocks, loaded, output)
}

fn is_in_the_short_form(packed: &Object<'_>) -> Result<bool, InputError> {
    let mut start = SHORT_FORM_START;
    if packed.length() < start.length() {
        return Ok(false);
    }
    packed.read_at(0, &mut start)?;
    Ok(start == SHORT_FORM_START)
}

fn every_block(
    packed: &Object<'_>,
    mut blocks: Bzip2<'_>,
    mut loaded: Option<Loaded>,
    output: &mut DecodedOutput,
) -> Result<StreamRead, ModuleError> {
    let mut read = 0u64;
    let mut piece = [0u8; OUTPUT_AT_ONCE];
    let end = loop {
        match blocks.next_event()? {
            Event::BlockDecoded => {}
            Event::StreamEnded => {
                read = blocks.bytes_taken();
                break StreamEnd::Whole;
            }
            Event::Failed | Event::InputEnded => break StreamEnd::Broken,
        }
        let block = blocks.last_block();
        if let Some(loaded) = &mut loaded {
            loaded.up_to_the_block_at(block.starts_at_bit / BITS_IN_A_BYTE);
            if block.randomised
                || block
                    .words_reach
                    .max(block.ends_at_bit.div_ceil(BITS_IN_A_BYTE))
                    > loaded.bytes
            {
                break StreamEnd::Broken;
            }
        }
        read = blocks.bytes_taken();
        while !blocks.block_emitted() {
            let written = blocks.emit(&mut piece);
            let emitted = piece.get(..written).unwrap_or_default();
            DecodedBy::WritingBzip2Blocks.charge(packed, emitted)?;
            if output.take(packed, emitted)? == Room::IsUsedUp {
                return Ok(StreamRead {
                    read,
                    end: StreamEnd::BeyondTheRoom,
                });
            }
        }
        if !blocks.close_block() {
            break StreamEnd::Broken;
        }
    };
    Ok(StreamRead { read, end })
}

struct Loaded {
    bytes: u64,
    length: u64,
    at_most_for_a_block: u64,
}

impl Loaded {
    fn from(packed: &Object<'_>) -> Result<Self, InputError> {
        let mut level = [0u8];
        if packed.length() > LEVEL_AT {
            packed.read_at(LEVEL_AT, &mut level)?;
        }
        let [level] = level;
        Ok(Self {
            bytes: packed.length().min(LOADED_AT_ONCE),
            length: packed.length(),
            at_most_for_a_block: u64::from(level.saturating_sub(b'0'))
                .saturating_mul(BYTES_PER_LEVEL),
        })
    }

    fn up_to_the_block_at(&mut self, starts_at: u64) {
        let wanted = starts_at.saturating_add(self.at_most_for_a_block);
        if self.bytes >= wanted || self.bytes >= self.length {
            return;
        }
        let last_but_one = wanted.saturating_sub(self.bytes) / LOADED_AT_ONCE;
        self.bytes = self
            .bytes
            .saturating_add(last_but_one.saturating_mul(LOADED_AT_ONCE));
        if self.bytes < wanted {
            self.bytes = self
                .bytes
                .saturating_add(LOADED_AT_ONCE)
                .min(wanted.saturating_add(1));
        }
        self.bytes = self.bytes.min(self.length);
    }
}
