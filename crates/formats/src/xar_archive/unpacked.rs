use debar_matching::{ByteWork, SetupWork};
use debar_platform::input::{InputError, ObjectBytes};

use crate::beyond_the_reference::refused;
use crate::byte_store::Production;
use crate::decoder_history::DecoderMemory;
use crate::deflate_decoder::DeflateDecoder;
use crate::limits::Limit;
use crate::lzma_decoder::{LzmaBounds, LzmaDecoder, LzmaProperties, LzmaStop};
use crate::lzma_history::OutputKept;
use crate::module::{ModuleError, ObjectWindow};
use crate::object::Object;
use crate::unpacking::{Unpacking, UnpackingEnd};

const FIRST_READ_AT_ONCE: u64 = 512;
const READ_AT_ONCE: u64 = 16 * 1024;
const LZMA_OUTPUT_AT_ONCE: usize = 16 * 1024;
const LZMA_HEADER_BYTES: usize = 13;
const LARGEST_LZMA_DICTIONARY: u32 = 1 << 30;
const UNITS_TO_SET_A_DECODER_UP: u64 = 400;
const UNITS_FOR_AN_LZMA_SYMBOL: u64 = 6;
const UNITS_FOR_A_BYTE_OF_LZMA: u64 = 3;
const BYTES_COPIED_BY_LZMA_FOR_A_UNIT: u64 = 16;
const BYTES_CHECKED_FOR_A_UNIT: u64 = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Unpacked {
    pub ended: UnpackingEnd,
    pub read: u64,
}

struct Pieces<'a, 'o> {
    object: &'a Object<'o>,
    left: ObjectWindow,
    at_once: u64,
    piece: Vec<u8>,
}

impl Pieces<'_, '_> {
    fn next(&mut self) -> Result<Option<&[u8]>, InputError> {
        let length = self.left.length.min(self.at_once);
        self.at_once = self.at_once.saturating_mul(2).min(READ_AT_ONCE);
        if length == 0 {
            return Ok(None);
        }
        self.piece.resize(usize::try_from(length).unwrap_or(0), 0);
        self.object.read_at(self.left.offset, &mut self.piece)?;
        self.left = ObjectWindow {
            offset: self.left.offset.saturating_add(length),
            length: self.left.length.saturating_sub(length),
        };
        Ok(Some(&self.piece))
    }
}

pub fn inflate(
    object: &Object<'_>,
    window: ObjectWindow,
    most_written: Option<u64>,
    production: &mut dyn Production,
) -> Result<Unpacked, ModuleError> {
    let work = object.work();
    work.charge_within_the_budget(UNITS_TO_SET_A_DECODER_UP)?;
    let mut unpacking = Unpacking::new(
        DeflateDecoder::zlib(work.clone()),
        most_written,
        production,
        work.clone(),
    );
    let mut pieces = Pieces {
        object,
        left: window,
        at_once: FIRST_READ_AT_ONCE,
        piece: Vec::new(),
    };
    while !unpacking.has_ended()
        && let Some(piece) = pieces.next()?
    {
        let before = unpacking.produced();
        unpacking.read(piece)?;
        let checked = unpacking.produced().saturating_sub(before);
        work.charge_within_the_budget(checked.div_ceil(BYTES_CHECKED_FOR_A_UNIT))?;
    }
    let read = window
        .length
        .saturating_sub(pieces.left.length)
        .saturating_sub(unpacking.input_after_the_end);
    Ok(Unpacked {
        ended: unpacking.finish()?,
        read,
    })
}

pub fn unpack_lzma(
    object: &Object<'_>,
    window: ObjectWindow,
    most_written: Option<u64>,
    history: DecoderMemory,
    production: &mut dyn Production,
) -> Result<Option<Unpacked>, ModuleError> {
    let mut header = [0; LZMA_HEADER_BYTES];
    let header_length = header.length();
    if window.length < header_length {
        return Ok(None);
    }
    let work = object.work();
    work.charge_within_the_budget(UNITS_TO_SET_A_DECODER_UP)?;
    object.read_at(window.offset, &mut header)?;
    let [lc_lp_pb, d0, d1, d2, d3, declared @ ..] = header;
    let dictionary = u32::from_le_bytes([d0, d1, d2, d3]);
    let Some(properties) = LzmaProperties::read(lc_lp_pb, dictionary)
        .filter(|_| dictionary <= LARGEST_LZMA_DICTIONARY)
    else {
        return Ok(None);
    };
    let declared = Some(u64::from_le_bytes(declared)).filter(|declared| *declared != u64::MAX);
    let most_written = most_written.unwrap_or(u64::MAX);
    let most_decoded = declared
        .unwrap_or(u64::MAX)
        .min(most_written.saturating_add(1));
    work.charge_setup_within_the_budget(SetupWork::LzmaModel {
        literal_coders: properties.literal_coders(),
    })?;
    let Ok(decoder) = LzmaDecoder::new(
        properties,
        LzmaBounds {
            most_output: most_decoded,
            history,
        },
    ) else {
        return Ok(None);
    };
    let mut pieces = Pieces {
        object,
        left: ObjectWindow {
            offset: window.offset.saturating_add(header_length),
            length: window.length.saturating_sub(header_length),
        },
        at_once: FIRST_READ_AT_ONCE,
        piece: Vec::new(),
    };
    let (ended, unread) = decode_lzma(decoder, &mut pieces, declared, most_decoded, production)?;
    Ok(Some(Unpacked {
        ended,
        read: window
            .length
            .saturating_sub(pieces.left.length)
            .saturating_sub(unread),
    }))
}

fn decode_lzma(
    mut decoder: LzmaDecoder,
    pieces: &mut Pieces<'_, '_>,
    declared: Option<u64>,
    most_decoded: u64,
    production: &mut dyn Production,
) -> Result<(UnpackingEnd, u64), ModuleError> {
    let work = pieces.object.work();
    let mut waiting = Vec::new();
    let mut fresh = Vec::new();
    loop {
        let left = most_decoded.saturating_sub(production.length());
        if left == 0 {
            let ended = if declared == Some(production.length()) {
                UnpackingEnd::AsTheFormatEndsIt
            } else {
                UnpackingEnd::PastTheMostWritten
            };
            return Ok((ended, waiting.length()));
        }
        fresh.clear();
        let symbols_before = decoder.symbols_decoded();
        let room =
            usize::try_from(left).map_or(LZMA_OUTPUT_AT_ONCE, |left| left.min(LZMA_OUTPUT_AT_ONCE));
        let outcome = decoder.decode_reading_back(
            &waiting,
            &mut fresh,
            room,
            &mut OutputKept {
                kept_so_far: &*production,
                output_starts_at: 0,
                work: &work,
            },
        )?;
        waiting.drain(..outcome.consumed.min(waiting.len()));
        let symbols = decoder.symbols_decoded().wrapping_sub(symbols_before);
        let consumed = u64::try_from(outcome.consumed).unwrap_or(u64::MAX);
        work.charge_within_the_budget(
            symbols
                .saturating_mul(UNITS_FOR_AN_LZMA_SYMBOL)
                .saturating_add(consumed.saturating_mul(UNITS_FOR_A_BYTE_OF_LZMA))
                .saturating_add(fresh.length().div_ceil(BYTES_COPIED_BY_LZMA_FOR_A_UNIT)),
        )?;
        work.charge_bytes_within_the_budget(ByteWork::Decoded, fresh.length())?;
        production.write(&fresh)?;
        match outcome.stop {
            LzmaStop::OutputFull | LzmaStop::OutputFullInsideAMatch => {}
            LzmaStop::InputShort => match pieces.next()? {
                Some(piece) => waiting.extend_from_slice(piece),
                None => return Ok((UnpackingEnd::InputRanOut, 0)),
            },
            LzmaStop::EndMarker => {
                return Ok((UnpackingEnd::AsTheFormatEndsIt, waiting.length()));
            }
            LzmaStop::HistoryOutgrown => return Err(refused(Limit::LargestDecoderHistory)),
            LzmaStop::EndMarkerUnfinished | LzmaStop::Corrupt => {
                return Ok((UnpackingEnd::Damaged, waiting.length()));
            }
        }
    }
}
