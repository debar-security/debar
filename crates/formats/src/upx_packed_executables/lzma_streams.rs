use debar_matching::{ByteWork, WorkMeter};
use debar_platform::input::InputError;

use crate::decoder_history::DecoderMemory;
use crate::lzma_decoder::{LzmaDecoder, LzmaProperties, LzmaStop};
use crate::packed_executables::working_image::WorkingImage;
use crate::upx_packed_executables::image_fields::u32_at;

pub const LZMA_IMPORT_POINTER_PLACES: [u32; 2] = [0xb16, 0xb1e];

const FIXED_PROPERTIES_DECOMPRESSOR: [u8; 20] = [
    0x56, 0x83, 0xc3, 0x04, 0x53, 0x50, 0xc7, 0x03, 0x03, 0x00, 0x02, 0x00, 0x90, 0x90, 0x90, 0x90,
    0x90, 0x55, 0x57, 0x56,
];
const LATER_DECOMPRESSOR: [u8; 19] = [
    0x56, 0x83, 0xc3, 0x04, 0x53, 0x50, 0xc7, 0x03, 0x03, 0x00, 0x02, 0x00, 0x55, 0x57, 0x56, 0x53,
    0x83, 0xec, 0x7c,
];
const FIXED_PROPERTIES_AT: usize = 0x2f;
const FIXED_PROPERTIES_OUTPUT_LENGTH_AT: usize = 0x21;
const FIXED_PROPERTIES: u32 = 0x0002_0003;
const READ_PROPERTIES_START: [u8; 8] = [0x56, 0x83, 0xc3, 0x04, 0x53, 0x50, 0xc7, 0x03];
const READ_PROPERTIES_START_AT: usize = 0x39;
const READ_PROPERTIES_END: [u8; 8] = [0x90, 0x90, 0x90, 0x55, 0x57, 0x56, 0x53, 0x83];
const READ_PROPERTIES_END_AT: usize = 0x45;
const READ_PROPERTIES_OUTPUT_LENGTH_AT: usize = 0x2b;
const READ_PROPERTIES_AT: usize = 0x41;

const SAVES_THE_REGISTERS: u8 = 0x60;
const LOADS_THE_PACKED_DATA: u8 = 0xbe;
const PACKED_DATA_ADDRESS_AT: usize = 2;
const THE_ONE_SKEW: u32 = 0x15;
const ADDRESS_SPACE: i64 = 1 << 32;

const UPX_HEADER_BYTES: usize = 2;
const LOW_NIBBLE: u8 = 0x0f;
const POSITION_BITS_MASK: u8 = 0x07;
const LITERAL_CONTEXT_BITS_LIMIT: u32 = 9;
const POSITION_BITS_LIMIT: u32 = 5;
pub const DECODED_BETWEEN_CHARGES: usize = 64 * 1024;
const RANGE_CODER_START_BYTES: usize = 5;

pub struct LzmaStub {
    pub output_length: u32,
    properties: u32,
    pub form: LzmaStubForm,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LzmaStubForm {
    TheReferenceRecognises,
    WrittenByLaterUpx,
    PropertiesInTheData,
}

impl LzmaStub {
    pub fn properties_in_the_data(output_length: u32, stream: &[u8]) -> Option<Self> {
        let [shared, literal] = *stream.first_chunk::<UPX_HEADER_BYTES>()?;
        let literal_context_bits = literal & LOW_NIBBLE;
        let literal_position_bits = literal >> 4;
        let position_bits = shared & POSITION_BITS_MASK;
        Some(Self {
            output_length,
            properties: u32::from_le_bytes([
                literal_context_bits,
                literal_position_bits,
                position_bits,
                0,
            ]),
            form: LzmaStubForm::PropertiesInTheData,
        })
    }
}

pub enum LzmaDecoding {
    Decoded,
    DecodedShort,
    Failed,
    PastTheDecoderBound,
    WorkRanOut,
}

pub fn lzma_stub(entry_code: &[u8]) -> Option<LzmaStub> {
    let holds = |at: usize, expected: &[u8]| {
        at.checked_add(expected.len())
            .and_then(|end| entry_code.get(at..end))
            == Some(expected)
    };
    if holds(FIXED_PROPERTIES_AT, &FIXED_PROPERTIES_DECOMPRESSOR) {
        return Some(LzmaStub {
            output_length: u32_at(entry_code, FIXED_PROPERTIES_OUTPUT_LENGTH_AT)?,
            properties: FIXED_PROPERTIES,
            form: LzmaStubForm::TheReferenceRecognises,
        });
    }
    if holds(FIXED_PROPERTIES_AT, &LATER_DECOMPRESSOR) {
        return Some(LzmaStub {
            output_length: u32_at(entry_code, FIXED_PROPERTIES_OUTPUT_LENGTH_AT)?,
            properties: FIXED_PROPERTIES,
            form: LzmaStubForm::WrittenByLaterUpx,
        });
    }
    if holds(READ_PROPERTIES_START_AT, &READ_PROPERTIES_START)
        && holds(READ_PROPERTIES_END_AT, &READ_PROPERTIES_END)
    {
        return Some(LzmaStub {
            output_length: u32_at(entry_code, READ_PROPERTIES_OUTPUT_LENGTH_AT)?,
            properties: u32_at(entry_code, READ_PROPERTIES_AT)?,
            form: LzmaStubForm::TheReferenceRecognises,
        });
    }
    None
}

pub fn lzma_skew(
    entry_code: &[u8],
    packed_length: usize,
    packed_address: u32,
    image_base: u32,
) -> u32 {
    let loads_the_packed_data = entry_code.first() == Some(&SAVES_THE_REGISTERS)
        && entry_code.get(1) == Some(&LOADS_THE_PACKED_DATA);
    let Some(address) = u32_at(entry_code, PACKED_DATA_ADDRESS_AT) else {
        return 0;
    };
    let displacement = i64::from(address)
        .checked_sub(i64::from(packed_address))
        .and_then(|rest| rest.checked_sub(i64::from(image_base)))
        .map(|displacement| displacement.rem_euclid(ADDRESS_SPACE));
    let is_the_one_skew = displacement == Some(i64::from(THE_ONE_SKEW));
    let long_enough = usize::try_from(THE_ONE_SKEW).is_ok_and(|skew| packed_length > skew);
    if loads_the_packed_data && is_the_one_skew && long_enough {
        THE_ONE_SKEW
    } else {
        0
    }
}

pub fn lzma_decoded(
    stub: &LzmaStub,
    stream: &[u8],
    image: &mut WorkingImage<'_, '_>,
    decoder_memory: &DecoderMemory,
) -> LzmaDecoding {
    let Some(properties) = properties_of(stub) else {
        return LzmaDecoding::Failed;
    };
    let Ok(output_length) = usize::try_from(stub.output_length) else {
        return LzmaDecoding::Failed;
    };
    let input = stream.get(UPX_HEADER_BYTES..).unwrap_or_default();
    if output_length == 0 {
        return LzmaDecoding::Decoded;
    }
    if input.len() < RANGE_CODER_START_BYTES {
        return LzmaDecoding::DecodedShort;
    }
    let decoding_holds = properties
        .probability_bytes()
        .saturating_add(u64::try_from(DECODED_BETWEEN_CHARGES).unwrap_or(u64::MAX));
    let Ok(_decoding_charged) = decoder_memory.charged(decoding_holds) else {
        return LzmaDecoding::PastTheDecoderBound;
    };
    image
        .lent(|bytes, work| {
            match LzmaDecoder::writing_into(properties, bytes, output_length, work.clone()) {
                Ok(mut decoder) => {
                    let decoding = decoded_through(&mut decoder, input, output_length, &work);
                    (decoder.into_buffer(), decoding)
                }
                Err(bytes) => (bytes, Ok(LzmaDecoding::PastTheDecoderBound)),
            }
        })
        .unwrap_or(LzmaDecoding::WorkRanOut)
}

fn properties_of(stub: &LzmaStub) -> Option<LzmaProperties> {
    let [
        literal_context_bits,
        literal_position_bits,
        position_bits,
        _,
    ] = stub.properties.to_le_bytes();
    if u32::from(literal_context_bits) >= LITERAL_CONTEXT_BITS_LIMIT
        || u32::from(literal_position_bits) >= POSITION_BITS_LIMIT
        || u32::from(position_bits) >= POSITION_BITS_LIMIT
    {
        return None;
    }
    let combined = u32::from(position_bits)
        .checked_mul(5)?
        .checked_add(u32::from(literal_position_bits))?
        .checked_mul(9)?
        .checked_add(u32::from(literal_context_bits))?;
    LzmaProperties::read(u8::try_from(combined).ok()?, stub.output_length)
}

fn decoded_through(
    decoder: &mut LzmaDecoder,
    input: &[u8],
    output_length: usize,
    work: &WorkMeter,
) -> Result<LzmaDecoding, InputError> {
    let mut consumed = 0usize;
    let mut written = Vec::new();
    if written.try_reserve_exact(DECODED_BETWEEN_CHARGES).is_err() {
        return Ok(LzmaDecoding::PastTheDecoderBound);
    }
    loop {
        written.clear();
        let step = decoder.decode(
            input.get(consumed..).unwrap_or_default(),
            &mut written,
            DECODED_BETWEEN_CHARGES,
        )?;
        consumed = consumed.saturating_add(step.consumed);
        work.charge_bytes_within_the_budget(
            ByteWork::Decoded,
            u64::try_from(written.len()).unwrap_or(u64::MAX),
        )?;
        match step.stop {
            LzmaStop::OutputFull | LzmaStop::OutputFullInsideAMatch if !written.is_empty() => {}
            LzmaStop::OutputFull
            | LzmaStop::OutputFullInsideAMatch
            | LzmaStop::InputShort
            | LzmaStop::EndMarker => {
                let whole = u64::try_from(output_length).unwrap_or(u64::MAX);
                return Ok(if decoder.produced() == whole {
                    LzmaDecoding::Decoded
                } else {
                    LzmaDecoding::DecodedShort
                });
            }
            LzmaStop::EndMarkerUnfinished | LzmaStop::Corrupt | LzmaStop::HistoryOutgrown => {
                return Ok(LzmaDecoding::Failed);
            }
        }
    }
}
