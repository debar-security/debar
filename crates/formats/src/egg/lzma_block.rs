use debar_matching::SetupWork;
use debar_platform::input::{InputError, ObjectBytes};

use crate::context::ModuleContext;
use crate::egg::block_decoding::{BlockEnd, PIECE_BYTES, Produced, next_piece};
use crate::egg::records::bytes_at;
use crate::limits::Limit;
use crate::lzma_decoder::{LzmaBounds, LzmaDecoder, LzmaProperties, LzmaStop};
use crate::module::ModuleError;
use crate::object::Object;

const HEAD_BYTES: u64 = 9;
const PROPERTIES_BYTES: u16 = 5;
const OUTPUT_AT_ONCE: usize = 16 * 1024;
const ROOM_TO_SEE_AN_END_MARKER: usize = 1;
const RANGE_CODER_BYTES_LEFT_UNREAD: u64 = 5;
const LITERAL_CONTEXT_VALUES: u8 = 9;
const LITERAL_POSITION_VALUES: u8 = 5;
const UNITS_FOR_A_BYTE_OUT: u64 = 5;
const UNITS_FOR_A_BYTE_IN: u64 = 8;

pub fn decoded(
    packed: &Object<'_>,
    unpacked: u64,
    context: &ModuleContext,
    produced: &mut Produced<'_>,
) -> Result<Result<(u64, BlockEnd), Limit>, ModuleError> {
    let Some([_, _, low, high, literals_and_positions, dictionary @ ..]) =
        bytes_at::<9>(packed, 0)?
    else {
        return Ok(Ok((packed.length(), BlockEnd::Broken)));
    };
    let read = LzmaProperties::read(literals_and_positions, u32::from_le_bytes(dictionary));
    let Some(properties) = read.filter(|_| u16::from_le_bytes([low, high]) == PROPERTIES_BYTES)
    else {
        return Ok(Err(Limit::UndecodedCompression));
    };
    let memory = context.decoder_memory();
    let _tables = match memory.charged(properties.probability_bytes()) {
        Ok(charged) => charged,
        Err(limit) => return Ok(Err(limit)),
    };
    packed
        .work()
        .charge_setup_within_the_budget(SetupWork::LzmaModel {
            literal_coders: literal_coders(literals_and_positions),
        })?;
    let bounds = LzmaBounds {
        most_output: unpacked,
        history: memory,
    };
    let Ok(decoder) = LzmaDecoder::new(properties, bounds) else {
        return Ok(Err(Limit::LargestDecoderHistory));
    };
    let mut stream = LzmaStream {
        packed,
        decoder,
        input: Vec::new(),
        read_up_to: HEAD_BYTES,
        consumed_up_to: HEAD_BYTES,
    };
    let mut output = Vec::with_capacity(OUTPUT_AT_ONCE);
    while produced.length() < unpacked {
        let left = unpacked.saturating_sub(produced.length());
        let room = usize::try_from(left)
            .unwrap_or(usize::MAX)
            .min(OUTPUT_AT_ONCE);
        let stop = stream.decode(&mut output, room)?;
        produced.more(packed, &output)?;
        match stop {
            LzmaStop::OutputFull | LzmaStop::OutputFullInsideAMatch => {}
            LzmaStop::HistoryOutgrown => return Ok(Err(Limit::LargestDecoderHistory)),
            LzmaStop::InputShort
            | LzmaStop::EndMarker
            | LzmaStop::EndMarkerUnfinished
            | LzmaStop::Corrupt => return Ok(Ok((stream.consumed_up_to, BlockEnd::Broken))),
        }
    }
    Ok(Ok((
        stream.where_its_bytes_end(&mut output)?,
        BlockEnd::WhereItsStreamEnds,
    )))
}

struct LzmaStream<'p, 'o> {
    packed: &'p Object<'o>,
    decoder: LzmaDecoder,
    input: Vec<u8>,
    read_up_to: u64,
    consumed_up_to: u64,
}

impl LzmaStream<'_, '_> {
    fn decode(&mut self, output: &mut Vec<u8>, room: usize) -> Result<LzmaStop, ModuleError> {
        output.clear();
        loop {
            let left = room.saturating_sub(output.len());
            let step = self.decoder.decode(&self.input, output, left);
            self.input.drain(..step.consumed.min(self.input.len()));
            self.consumed_up_to = self
                .consumed_up_to
                .saturating_add(u64::try_from(step.consumed).unwrap_or(u64::MAX));
            if step.stop != LzmaStop::InputShort || self.read_up_to >= self.packed.length() {
                charge(self.packed, output, UNITS_FOR_A_BYTE_OUT)?;
                return Ok(step.stop);
            }
            let mut piece = Vec::with_capacity(PIECE_BYTES);
            next_piece(self.packed, self.read_up_to, &mut piece)?;
            charge(self.packed, &piece, UNITS_FOR_A_BYTE_IN)?;
            self.read_up_to = self.read_up_to.saturating_add(piece.as_slice().length());
            self.input.extend_from_slice(&piece);
        }
    }

    fn where_its_bytes_end(&mut self, output: &mut Vec<u8>) -> Result<u64, ModuleError> {
        let ends_at = self.consumed_up_to;
        if self.packed.length().saturating_sub(ends_at) <= RANGE_CODER_BYTES_LEFT_UNREAD {
            return Ok(self.packed.length());
        }
        Ok(match self.decode(output, ROOM_TO_SEE_AN_END_MARKER)? {
            LzmaStop::EndMarker => self.consumed_up_to,
            LzmaStop::OutputFull
            | LzmaStop::OutputFullInsideAMatch
            | LzmaStop::InputShort
            | LzmaStop::EndMarkerUnfinished
            | LzmaStop::Corrupt
            | LzmaStop::HistoryOutgrown => ends_at,
        })
    }
}

fn charge(packed: &Object<'_>, bytes: &[u8], units_for_each: u64) -> Result<(), InputError> {
    packed
        .work()
        .charge_within_the_budget(bytes.length().saturating_mul(units_for_each))
}

fn literal_coders(literals_and_positions: u8) -> u64 {
    let context_bits = literals_and_positions % LITERAL_CONTEXT_VALUES;
    let position_bits = literals_and_positions / LITERAL_CONTEXT_VALUES % LITERAL_POSITION_VALUES;
    1u64.checked_shl(u32::from(context_bits.saturating_add(position_bits)))
        .unwrap_or(u64::MAX)
}
