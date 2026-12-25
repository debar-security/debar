#![forbid(unsafe_code)]
#![no_main]

use debar_matching::WorkMeter;
use std::alloc::System;
use std::io::{Read, Write};
use std::num::NonZeroU64;

use cap::Cap;
use debar_formats::{
    DecoderMemory, Lzma2Decoder, Lzma2Stop, LzmaBounds, LzmaDecoder, LzmaProperties, LzmaStop,
};
use lzma_rust2::{Lzma2Options, Lzma2Reader, Lzma2Writer, LzmaOptions, LzmaReader, LzmaWriter};

#[global_allocator]
static ALLOCATOR: Cap<System> = Cap::new(System, usize::MAX);

const MEMORY_BOUND_BYTES: usize = 32 * 1024 * 1024;
const LARGEST_HISTORY: u64 = 1 << 20;
const LARGEST_OUTPUT: usize = 4 << 20;
const LARGEST_ROUND_TRIP_BODY: usize = LARGEST_OUTPUT - 1;
const SETTINGS_BYTES: usize = 8;
const DICTIONARIES: [u32; 4] = [4096, 6144, 1 << 16, 1 << 20];
const PRESETS: u8 = 10;
const LITERAL_BITS: u8 = 5;
const POSITION_BITS: u8 = 5;

#[derive(Debug, Clone, Copy)]
struct Feeding {
    piece: usize,
    room: usize,
}

#[derive(Debug, Clone, Copy)]
struct Encoding {
    preset: u32,
    lc: u32,
    lp: u32,
    pb: u32,
    dictionary: u32,
    chunk_size: Option<NonZeroU64>,
    end_marker: bool,
}

#[derive(Debug)]
struct Chunked {
    output: Vec<u8>,
    stop: Lzma2Stop,
    consumed: usize,
}

#[expect(clippy::unwrap_used)]
fn chunks_decoded(dictionary: u32, stream: &[u8], feeding: Feeding) -> Option<Chunked> {
    let mut decoder = Lzma2Decoder::new(
        dictionary,
        DecoderMemory::of_its_own(LARGEST_HISTORY),
        WorkMeter::unlimited(),
    )
    .ok()?;
    let mut output = Vec::new();
    let mut consumed = 0usize;
    loop {
        let end = consumed.saturating_add(feeding.piece).min(stream.len());
        let piece = stream.get(consumed..end).unwrap_or_default();
        let room = LARGEST_OUTPUT
            .saturating_sub(output.len())
            .min(feeding.room);
        let before = output.len();
        let step = decoder.decode(piece, &mut output, room).unwrap();
        assert!(
            output.len().saturating_sub(before) <= room,
            "the decoder wrote past the room it was given"
        );
        assert!(
            step.consumed <= piece.len(),
            "consumed more than it was given"
        );
        consumed = consumed.saturating_add(step.consumed);
        match step.stop {
            Lzma2Stop::InputShort => {
                assert_eq!(
                    step.consumed,
                    piece.len(),
                    "the decoder ran short of input without taking all it was given"
                );
                if consumed >= stream.len() {
                    return Some(Chunked {
                        output,
                        stop: step.stop,
                        consumed,
                    });
                }
            }
            Lzma2Stop::OutputFull if output.len() < LARGEST_OUTPUT => {}
            ended => {
                return Some(Chunked {
                    output,
                    stop: ended,
                    consumed,
                });
            }
        }
    }
}

fn arbitrary_chunks_decode_alike_whole_and_in_pieces(
    dictionary: u32,
    stream: &[u8],
    feeding: Feeding,
) {
    let whole = chunks_decoded(
        dictionary,
        stream,
        Feeding {
            piece: stream.len().max(1),
            room: usize::MAX,
        },
    );
    let pieces = chunks_decoded(dictionary, stream, feeding);
    if let (Some(whole), Some(pieces)) = (whole, pieces) {
        let consumed_alike = whole.stop != Lzma2Stop::Ended || whole.consumed == pieces.consumed;
        assert!(
            whole.output == pieces.output && whole.stop == pieces.stop && consumed_alike,
            "decoding in pieces of {} with room {} gave a different result",
            feeding.piece,
            feeding.room
        );
    }
}

#[expect(clippy::unwrap_used)]
fn encoded_in_chunks(encoding: Encoding, body: &[u8]) -> Vec<u8> {
    let mut options = Lzma2Options::with_preset(encoding.preset);
    options.lzma_options.lc = encoding.lc;
    options.lzma_options.lp = encoding.lp;
    options.lzma_options.pb = encoding.pb;
    options.lzma_options.dict_size = encoding.dictionary;
    options.set_chunk_size(encoding.chunk_size);
    let mut writer = Lzma2Writer::new(Vec::new(), options);
    writer.write_all(body).unwrap();
    writer.finish().unwrap()
}

#[expect(clippy::unwrap_used)]
fn encoded(encoding: Encoding, body: &[u8]) -> (u8, Vec<u8>) {
    let mut options = LzmaOptions::with_preset(encoding.preset);
    options.lc = encoding.lc;
    options.lp = encoding.lp;
    options.pb = encoding.pb;
    options.dict_size = encoding.dictionary;
    let mut writer = LzmaWriter::new_no_header(Vec::new(), &options, encoding.end_marker).unwrap();
    let properties = writer.props();
    writer.write_all(body).unwrap();
    (properties, writer.finish().unwrap())
}

#[expect(clippy::unwrap_used)]
fn crate_decoded_chunks(dictionary: u32, stream: &[u8]) -> Vec<u8> {
    let mut output = Vec::new();
    Lzma2Reader::new(stream, dictionary, None)
        .read_to_end(&mut output)
        .unwrap();
    output
}

#[expect(clippy::unwrap_used)]
fn crate_decoded(encoding: Encoding, properties: u8, stream: &[u8], length: usize) -> Vec<u8> {
    let mut output = Vec::new();
    LzmaReader::new_with_props(
        stream,
        u64::try_from(length).unwrap(),
        properties,
        encoding.dictionary,
        None,
    )
    .unwrap()
    .read_to_end(&mut output)
    .unwrap();
    output
}

fn encoded_chunks_round_trip(encoding: Encoding, body: &[u8], feeding: Feeding) {
    let stream = encoded_in_chunks(encoding, body);
    let theirs = crate_decoded_chunks(encoding.dictionary, &stream);
    assert!(
        theirs == body,
        "lzma-rust2 decoded a valid LZMA2 stream from {encoding:?} to {} bytes, not its body",
        theirs.len()
    );
    let decoded = chunks_decoded(encoding.dictionary, &stream, feeding);
    assert!(
        decoded
            .as_ref()
            .is_some_and(|decoded| decoded.output == theirs
                && decoded.output == body
                && decoded.stop == Lzma2Stop::Ended
                && decoded.consumed == stream.len()),
        "a valid LZMA2 stream from {encoding:?} fed {feeding:?} decoded to {:?}",
        decoded.map(|decoded| (decoded.output.len(), decoded.stop, decoded.consumed))
    );
}

#[expect(clippy::unwrap_used)]
fn lzma_decoded(
    properties: LzmaProperties,
    stream: &[u8],
    length: usize,
    feeding: Feeding,
) -> Option<(Vec<u8>, LzmaStop)> {
    let bounds = LzmaBounds {
        most_output: u64::try_from(length).unwrap_or(u64::MAX),
        history: DecoderMemory::of_its_own(LARGEST_HISTORY),
    };
    let mut decoder = LzmaDecoder::new(properties, bounds, WorkMeter::unlimited()).ok()?;
    let mut output = Vec::new();
    let mut held = Vec::new();
    let mut fed = 0usize;
    loop {
        let end = fed.saturating_add(feeding.piece).min(stream.len());
        held.extend_from_slice(stream.get(fed..end).unwrap_or_default());
        fed = end;
        let room = length.saturating_sub(output.len()).min(feeding.room);
        let step = decoder.decode(&held, &mut output, room).unwrap();
        held.drain(..step.consumed.min(held.len()));
        match step.stop {
            LzmaStop::InputShort if fed < stream.len() => {}
            LzmaStop::OutputFull | LzmaStop::OutputFullInsideAMatch if output.len() < length => {}
            ended => return Some((output, ended)),
        }
    }
}

fn encoded_lzma_round_trips(encoding: Encoding, body: &[u8], feeding: Feeding) {
    let (written_properties, stream) = encoded(encoding, body);
    let Some(properties) = LzmaProperties::read(written_properties, encoding.dictionary) else {
        return;
    };
    let theirs = crate_decoded(encoding, written_properties, &stream, body.len());
    let decoded = lzma_decoded(properties, &stream, body.len(), feeding);
    assert!(
        decoded.as_ref().is_some_and(|(output, stop)| {
            *output == theirs
                && output == body
                && (*stop == LzmaStop::OutputFull
                    || (body.is_empty() && *stop != LzmaStop::Corrupt))
        }),
        "a valid LZMA stream from {encoding:?} fed {feeding:?}, decoded to its length, gave {:?}",
        decoded.map(|(output, stop)| (output.len(), stop))
    );
    if encoding.end_marker {
        let unbounded = lzma_decoded(properties, &stream, LARGEST_OUTPUT, feeding);
        assert!(
            unbounded
                .as_ref()
                .is_some_and(|(output, stop)| output == body && *stop == LzmaStop::EndMarker),
            "a valid LZMA stream from {encoding:?} fed {feeding:?}, decoded to its end marker, gave {:?}",
            unbounded.map(|(output, stop)| (output.len(), stop))
        );
    }
}

#[expect(clippy::unwrap_used)]
fn set_memory_limit(bytes: usize) {
    ALLOCATOR.set_limit(bytes).unwrap();
}

fn fuzzed(input: &[u8]) {
    let Some((settings, data)) = input.split_first_chunk::<SETTINGS_BYTES>() else {
        return;
    };
    let [
        preset,
        literal,
        position,
        dictionary,
        chunking,
        piece,
        room,
        flags,
    ] = *settings;
    let lc = literal % LITERAL_BITS;
    let lp = (literal / LITERAL_BITS)
        .checked_rem(LITERAL_BITS.saturating_sub(lc))
        .unwrap_or(0);
    let dictionary = DICTIONARIES
        .get(
            usize::from(dictionary)
                .checked_rem(DICTIONARIES.len())
                .unwrap_or(0),
        )
        .copied()
        .unwrap_or(4096);
    let encoding = Encoding {
        preset: u32::from(preset % PRESETS),
        lc: u32::from(lc),
        lp: u32::from(lp),
        pb: u32::from(position % POSITION_BITS),
        dictionary,
        chunk_size: NonZeroU64::new(u64::from(chunking).saturating_mul(97)),
        end_marker: flags & 1 == 1,
    };
    let feeding = Feeding {
        piece: usize::from(piece % 32).saturating_add(1),
        room: usize::from(room).saturating_mul(97).saturating_add(1),
    };
    set_memory_limit(ALLOCATOR.allocated().saturating_add(MEMORY_BOUND_BYTES));
    arbitrary_chunks_decode_alike_whole_and_in_pieces(dictionary, data, feeding);
    set_memory_limit(usize::MAX);
    let body = data.get(..LARGEST_ROUND_TRIP_BODY).unwrap_or(data);
    match (flags >> 1) & 1 {
        0 => encoded_chunks_round_trip(encoding, body, feeding),
        _ => encoded_lzma_round_trips(encoding, body, feeding),
    }
}

#[allow(clippy::disallowed_types)]
mod entry {
    libfuzzer_sys::fuzz_target!(|data: &[u8]| super::fuzzed(data));
}
