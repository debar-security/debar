use debar_matching::SetupWork;
use debar_platform::input::ObjectBytes;

use crate::context::ModuleContext;
use crate::decoded_byte_work::{DecodedBy, charge_bytes_into_lzma};
use crate::egg::block_decoding::{BlockEnd, PIECE_BYTES, Produced, next_piece};
use crate::egg::records::bytes_at;
use crate::limits::Limit;
use crate::lzma_decoder::{LzmaBounds, LzmaDecoder, LzmaProperties, LzmaStop};
use crate::module::ModuleError;
use crate::object::Object;

const HEAD_BYTES: u64 = 9;
const PROPERTIES_BYTES: u16 = 5;
const OUTPUT_AT_ONCE: usize = 16 * 1024;
const RANGE_CODER_BYTES_LEFT_UNREAD: u64 = 5;
const LITERAL_CONTEXT_VALUES: u8 = 9;
const LITERAL_POSITION_VALUES: u8 = 5;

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
    let Ok(mut decoder) = LzmaDecoder::new(properties, bounds) else {
        return Ok(Err(Limit::LargestDecoderHistory));
    };
    let mut input: Vec<u8> = Vec::new();
    let mut piece = Vec::with_capacity(PIECE_BYTES);
    let mut output = Vec::with_capacity(OUTPUT_AT_ONCE);
    let mut read_up_to = HEAD_BYTES;
    let mut consumed_up_to = HEAD_BYTES;
    while produced.length() < unpacked {
        let left = unpacked.saturating_sub(produced.length());
        let room = usize::try_from(left)
            .unwrap_or(usize::MAX)
            .min(OUTPUT_AT_ONCE);
        output.clear();
        let step = decoder.decode(&input, &mut output, room);
        input.drain(..step.consumed.min(input.len()));
        consumed_up_to =
            consumed_up_to.saturating_add(u64::try_from(step.consumed).unwrap_or(u64::MAX));
        DecodedBy::Lzma.charge(packed, &output)?;
        produced.more(packed, &output)?;
        match step.stop {
            LzmaStop::OutputFull | LzmaStop::OutputFullInsideAMatch => {}
            LzmaStop::InputShort if read_up_to < packed.length() => {
                next_piece(packed, read_up_to, &mut piece)?;
                charge_bytes_into_lzma(packed, &piece)?;
                read_up_to = read_up_to.saturating_add(piece.as_slice().length());
                input.extend_from_slice(&piece);
            }
            LzmaStop::HistoryOutgrown => return Ok(Err(Limit::LargestDecoderHistory)),
            LzmaStop::InputShort
            | LzmaStop::EndMarker
            | LzmaStop::EndMarkerUnfinished
            | LzmaStop::Corrupt => return Ok(Ok((consumed_up_to, BlockEnd::Broken))),
        }
    }
    let unread = packed.length().saturating_sub(consumed_up_to);
    let taken = if unread <= RANGE_CODER_BYTES_LEFT_UNREAD {
        packed.length()
    } else {
        consumed_up_to
    };
    Ok(Ok((taken, BlockEnd::WhereItsStreamEnds)))
}

fn literal_coders(literals_and_positions: u8) -> u64 {
    let context_bits = literals_and_positions % LITERAL_CONTEXT_VALUES;
    let position_bits = literals_and_positions / LITERAL_CONTEXT_VALUES % LITERAL_POSITION_VALUES;
    1u64.checked_shl(u32::from(context_bits.saturating_add(position_bits)))
        .unwrap_or(u64::MAX)
}
