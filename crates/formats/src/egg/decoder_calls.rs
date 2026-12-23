use debar_platform::input::{InputError, ObjectBytes};

use crate::bzip2_stream::Bzip2;
use crate::decoded_byte_work::DecodedBy;
use crate::decoding::Decoding;
use crate::deflate_decoder::{DeflateDecoder, DeflateStop};
use crate::egg::block_decoding::{BlockEnd, Produced, Reading, next_piece};
use crate::module::ModuleError;
use crate::object::Object;

const OUTPUT_OF_A_CALL: usize = 8192;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum After {
    OutputFull,
    InputUsedUp,
    StreamEnded,
    Failed,
}

pub trait DecoderCalls {
    fn call(&mut self, output: &mut Vec<u8>) -> Result<After, InputError>;

    fn read(&self) -> u64;

    fn decoded_by(&self) -> DecodedBy;
}

pub fn called(
    decoder: &mut dyn DecoderCalls,
    packed: &Object<'_>,
    reading: Reading,
    produced: &mut Produced<'_>,
) -> Result<(u64, BlockEnd), ModuleError> {
    let mut output = Vec::with_capacity(OUTPUT_OF_A_CALL);
    loop {
        output.clear();
        let after = decoder.call(&mut output)?;
        decoder.decoded_by().charge(packed, &output)?;
        let nothing_yet = produced.length() == 0 && output.is_empty();
        produced.more(packed, &output)?;
        let all_read = decoder.read() >= packed.length();
        let end = match (after, reading) {
            (After::StreamEnded | After::Failed, Reading::AsTheReferenceReads) if nothing_yet => {
                BlockEnd::RefusedAtItsStart
            }
            (After::StreamEnded, _) => BlockEnd::WhereItsStreamEnds,
            (After::Failed | After::InputUsedUp, _) => BlockEnd::Broken,
            (After::OutputFull, Reading::AsTheReferenceReads) if all_read => {
                BlockEnd::WithoutItsLastBytes
            }
            (After::OutputFull, _) if produced.is_more_than_listed() => BlockEnd::Broken,
            (After::OutputFull, _) => continue,
        };
        return Ok((decoder.read(), end));
    }
}

pub struct InflateCalls<'p, 'o> {
    packed: &'p Object<'o>,
    decoder: DeflateDecoder,
    piece: Vec<u8>,
    piece_at: u64,
    used: usize,
}

impl<'p, 'o> InflateCalls<'p, 'o> {
    pub fn of(packed: &'p Object<'o>) -> Self {
        Self {
            packed,
            decoder: DeflateDecoder::raw(packed.work()),
            piece: Vec::new(),
            piece_at: 0,
            used: 0,
        }
    }
}

impl DecoderCalls for InflateCalls<'_, '_> {
    fn call(&mut self, output: &mut Vec<u8>) -> Result<After, InputError> {
        loop {
            if self.used >= self.piece.len() {
                self.piece_at = self.read();
                self.used = 0;
                next_piece(self.packed, self.piece_at, &mut self.piece)?;
            }
            let input = self.piece.get(self.used..).unwrap_or_default();
            let room = OUTPUT_OF_A_CALL.saturating_sub(output.len());
            let decoded = self.decoder.decode(input, output, room);
            self.used = self.used.saturating_add(decoded.used);
            return Ok(match decoded.stop {
                DeflateStop::InputShort if self.read() < self.packed.length() => continue,
                DeflateStop::InputShort => After::InputUsedUp,
                DeflateStop::OutputFull => After::OutputFull,
                DeflateStop::StreamEnd => After::StreamEnded,
                DeflateStop::Corrupt | DeflateStop::NeedsADictionary => After::Failed,
                DeflateStop::WorkSpent => return Err(InputError::WorkSpent),
            });
        }
    }

    fn read(&self) -> u64 {
        self.piece_at
            .saturating_add(u64::try_from(self.used).unwrap_or(u64::MAX))
    }

    fn decoded_by(&self) -> DecodedBy {
        DecodedBy::Inflating
    }
}

pub struct BunzipCalls<'o>(Bzip2<'o>);

impl<'o> BunzipCalls<'o> {
    pub fn of(packed: &Object<'o>, reading: Reading) -> Self {
        Self(match reading {
            Reading::AsTheReferenceReads => Bzip2::as_the_reference_reads_egg(packed.clone()),
            Reading::AsTheFormatStates => Bzip2::decoding_randomised_blocks(packed.clone()),
        })
    }
}

impl DecoderCalls for BunzipCalls<'_> {
    fn call(&mut self, output: &mut Vec<u8>) -> Result<After, InputError> {
        output.resize(OUTPUT_OF_A_CALL, 0);
        let filled = self.0.fill(output)?;
        output.truncate(filled.written);
        Ok(match filled.decoding {
            Decoding::Going => After::OutputFull,
            Decoding::CutShort => After::InputUsedUp,
            Decoding::Ended => After::StreamEnded,
            Decoding::Failed => After::Failed,
        })
    }

    fn read(&self) -> u64 {
        self.0.bytes_taken()
    }

    fn decoded_by(&self) -> DecodedBy {
        DecodedBy::WritingBzip2Blocks
    }
}
