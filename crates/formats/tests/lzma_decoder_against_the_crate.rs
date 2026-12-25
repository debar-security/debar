#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use debar_matching::WorkMeter;
use debar_platform::input::InputError;
use std::io::{Read as _, Write as _};
use std::num::NonZeroU64;

use debar_formats::{
    DecoderMemory, EarlierOutput, EarlierRead, Lzma2Decoder, Lzma2Stop, LzmaBounds, LzmaDecoder,
    LzmaProperties, LzmaStop,
};
use lzma_rust2::{Lzma2Options, Lzma2Reader, Lzma2Writer, LzmaOptions, LzmaReader, LzmaWriter};

const STREAMS: u32 = 120;
fn bounds() -> LzmaBounds {
    LzmaBounds {
        most_output: u64::MAX,
        history: DecoderMemory::of_its_own(1 << 20),
    }
}
const DICTIONARIES: [u32; 3] = [4096, 1 << 16, 1 << 20];

struct Sequence(u64);

impl Sequence {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, bound: u64) -> u64 {
        self.next() % bound
    }
}

fn body(sequence: &mut Sequence) -> Vec<u8> {
    let length = usize::try_from(sequence.below(40_000)).unwrap();
    let mut body = Vec::with_capacity(length);
    while body.len() < length {
        match sequence.below(4) {
            0 => body.push(u8::try_from(sequence.below(256)).unwrap()),
            1 => {
                let byte = u8::try_from(sequence.below(256)).unwrap();
                let run = usize::try_from(sequence.below(300)).unwrap();
                body.extend(std::iter::repeat_n(byte, run));
            }
            2 if !body.is_empty() => {
                let back =
                    usize::try_from(sequence.below(u64::try_from(body.len()).unwrap())).unwrap();
                let run = usize::try_from(sequence.below(200)).unwrap();
                let start = body.len() - 1 - back;
                for at in 0..run {
                    body.push(body[start + at % (back + 1)]);
                }
            }
            _ => body.extend_from_slice(format!("word {} ", sequence.below(1000)).as_bytes()),
        }
    }
    body.truncate(length);
    body
}

fn ours(properties: LzmaProperties, stream: &[u8], piece: usize) -> (Vec<u8>, LzmaStop) {
    let mut decoder = LzmaDecoder::new(properties, bounds(), WorkMeter::unlimited()).unwrap();
    let mut output = Vec::new();
    let mut held = Vec::new();
    let mut fed = 0;
    loop {
        let end = (fed + piece).min(stream.len());
        held.extend_from_slice(&stream[fed..end]);
        fed = end;
        let result = decoder.decode(&held, &mut output, usize::MAX).unwrap();
        held.drain(..result.consumed);
        match result.stop {
            LzmaStop::InputShort if fed < stream.len() => {}
            ended => return (output, ended),
        }
    }
}

#[test]
fn the_decoder_gives_what_the_crate_gives_on_well_formed_streams() {
    let mut sequence = Sequence(0x9e37_79b9_7f4a_7c15);
    for stream_number in 0..STREAMS {
        let body = body(&mut sequence);
        let mut options = LzmaOptions::with_preset(u32::try_from(sequence.below(10)).unwrap());
        options.lc = u32::try_from(sequence.below(5)).unwrap();
        options.lp = u32::try_from(sequence.below(5 - u64::from(options.lc).min(4))).unwrap();
        options.pb = u32::try_from(sequence.below(5)).unwrap();
        options.dict_size = DICTIONARIES[usize::try_from(sequence.below(3)).unwrap()];
        let end_marker = sequence.below(2) == 0;
        let mut writer = LzmaWriter::new_no_header(Vec::new(), &options, end_marker).unwrap();
        let props = writer.props();
        writer.write_all(&body).unwrap();
        let stream = writer.finish().unwrap();

        let mut crate_output = Vec::new();
        LzmaReader::new_with_props(
            &stream[..],
            u64::try_from(body.len()).unwrap(),
            props,
            options.dict_size,
            None,
        )
        .unwrap()
        .read_to_end(&mut crate_output)
        .unwrap();
        let properties = LzmaProperties::read(props, options.dict_size).unwrap();
        let piece = usize::try_from(sequence.below(9000)).unwrap() + 1;
        let (output, stop) = ours(properties, &stream, piece);

        let case = format!(
            "stream {stream_number}: {} bytes, marker {end_marker}",
            body.len()
        );
        assert_eq!(crate_output, body, "{case}: the crate");
        if end_marker {
            assert_eq!(stop, LzmaStop::EndMarker, "{case}");
            assert_eq!(output, crate_output, "{case}");
        } else {
            assert_eq!(stop, LzmaStop::InputShort, "{case}");
            assert!(
                output.len() >= crate_output.len(),
                "{case}: {} decoded",
                output.len()
            );
            assert_eq!(output[..crate_output.len()], crate_output[..], "{case}");
        }
    }
}

fn ours_in_chunks(
    dictionary: u32,
    stream: &[u8],
    piece: usize,
    room: usize,
) -> (Vec<u8>, Lzma2Stop, usize) {
    let mut decoder = Lzma2Decoder::new(
        dictionary,
        DecoderMemory::of_its_own(1 << 24),
        WorkMeter::unlimited(),
    )
    .unwrap();
    let mut output = Vec::new();
    let mut fed = 0;
    loop {
        let end = (fed + piece).min(stream.len());
        let result = decoder
            .decode(&stream[fed..end], &mut output, room)
            .unwrap();
        fed += result.consumed;
        match result.stop {
            Lzma2Stop::OutputFull => {}
            Lzma2Stop::InputShort if fed < stream.len() => assert_eq!(fed, end),
            ended => return (output, ended, fed),
        }
    }
}

#[test]
fn the_chunk_decoder_gives_what_the_crate_gives_on_well_formed_streams() {
    let mut sequence = Sequence(0x2545_f491_4f6c_dd1d);
    for stream_number in 0..STREAMS {
        let body = body(&mut sequence);
        let mut options = Lzma2Options::with_preset(u32::try_from(sequence.below(10)).unwrap());
        options.lzma_options.lc = u32::try_from(sequence.below(5)).unwrap();
        options.lzma_options.lp =
            u32::try_from(sequence.below(5 - u64::from(options.lzma_options.lc))).unwrap();
        options.lzma_options.pb = u32::try_from(sequence.below(5)).unwrap();
        let dictionary = DICTIONARIES[usize::try_from(sequence.below(3)).unwrap()];
        options.lzma_options.dict_size = dictionary;
        if sequence.below(2) == 0 {
            options.set_chunk_size(NonZeroU64::new(sequence.below(20_000) + 1));
        }
        let mut writer = Lzma2Writer::new(Vec::new(), options);
        writer.write_all(&body).unwrap();
        let stream = writer.finish().unwrap();

        let mut crate_output = Vec::new();
        Lzma2Reader::new(&stream[..], dictionary, None)
            .read_to_end(&mut crate_output)
            .unwrap();
        let piece = usize::try_from(sequence.below(9000)).unwrap() + 1;
        let room = usize::try_from(sequence.below(70_000)).unwrap() + 1;
        let (output, stop, consumed) = ours_in_chunks(dictionary, &stream, piece, room);

        let case = format!(
            "stream {stream_number}: {} bytes, pieces of {piece}, room {room}",
            body.len()
        );
        assert_eq!(crate_output, body, "{case}: the crate");
        assert_eq!(stop, Lzma2Stop::Ended, "{case}");
        assert_eq!(consumed, stream.len(), "{case}");
        assert_eq!(output, body, "{case}");
    }
}

struct KeptSoFar {
    kept: Vec<u8>,
    reads: usize,
}

impl EarlierOutput for KeptSoFar {
    fn read(&mut self, position: u64, into: &mut [u8]) -> Result<EarlierRead, InputError> {
        let from = usize::try_from(position).unwrap();
        let Some(kept) = self.kept.get(from..from + into.len()) else {
            return Ok(EarlierRead::NotKept);
        };
        into.copy_from_slice(kept);
        self.reads += 1;
        Ok(EarlierRead::Read)
    }
}

fn uncompressed_chunk(control: u8, bytes: &[u8]) -> Vec<u8> {
    let mut chunk = vec![control];
    chunk.extend_from_slice(&u16::try_from(bytes.len() - 1).unwrap().to_be_bytes());
    chunk.extend_from_slice(bytes);
    chunk
}

fn lzma_chunk(control: u8, unpacked: usize, packed: &[u8], properties: Option<u8>) -> Vec<u8> {
    let unpacked = unpacked - 1;
    let packed_length = packed.len() - 1;
    let mut chunk = vec![
        control | u8::try_from(unpacked >> 16).unwrap(),
        u8::try_from((unpacked >> 8) & 0xff).unwrap(),
        u8::try_from(unpacked & 0xff).unwrap(),
        u8::try_from(packed_length >> 8).unwrap(),
        u8::try_from(packed_length & 0xff).unwrap(),
    ];
    chunk.extend(properties);
    chunk.extend_from_slice(packed);
    chunk
}

const FAR_STORED: usize = 2 << 20;
const FAR_MATCHED: usize = 273 * 15;
const FAR_DICTIONARY: u32 = 4 << 20;
const FAR_HELD: u64 = 1 << 20;

fn a_literal_after_a_far_match_and_an_uncompressed_chunk() -> Vec<u8> {
    const STORED: usize = FAR_STORED;
    const MATCHED_FROM: usize = 512 * 1024;
    const MATCHED: usize = FAR_MATCHED;
    const DICTIONARY: u32 = FAR_DICTIONARY;
    let mut sequence = Sequence(0x2545_f491_4f6c_dd1d);
    let stored: Vec<u8> = (0..STORED)
        .map(|_| u8::try_from(sequence.below(256)).unwrap())
        .collect();
    let mut stream = Vec::new();
    for (index, piece) in stored.chunks(64 * 1024).enumerate() {
        stream.extend(uncompressed_chunk(
            if index == 0 { 0x01 } else { 0x02 },
            piece,
        ));
    }
    let mut options = LzmaOptions::with_preset(6);
    options.dict_size = DICTIONARY;
    options.preset_dict = Some(stored.clone());
    let mut writer = LzmaWriter::new_no_header(Vec::new(), &options, false).unwrap();
    let properties = writer.props();
    writer
        .write_all(&stored[MATCHED_FROM..MATCHED_FROM + MATCHED])
        .unwrap();
    let packed = writer.finish().unwrap();
    stream.extend(lzma_chunk(0xc0, MATCHED, &packed, Some(properties)));
    stream.extend(uncompressed_chunk(0x02, b"X"));
    stream.extend(lzma_chunk(0x80, 1, &[0, 0, 0, 0, 0, 0], None));
    stream.push(0x00);
    stream
}

#[test]
fn a_literal_after_a_far_match_and_an_uncompressed_chunk_reads_its_match_byte_back() {
    let stream = a_literal_after_a_far_match_and_an_uncompressed_chunk();
    let mut expected = Vec::new();
    Lzma2Reader::new(&stream[..], FAR_DICTIONARY, None)
        .read_to_end(&mut expected)
        .unwrap();
    assert_eq!(expected.len(), FAR_STORED + FAR_MATCHED + 2);

    let mut decoder = Lzma2Decoder::new(
        FAR_DICTIONARY,
        DecoderMemory::of_its_own(FAR_HELD),
        WorkMeter::unlimited(),
    )
    .unwrap();
    let mut earlier = KeptSoFar {
        kept: Vec::new(),
        reads: 0,
    };
    let mut fed = 0;
    let stop = loop {
        let mut output = Vec::new();
        let result = decoder
            .decode_reading_back(&stream[fed..], &mut output, 64 * 1024, &mut earlier)
            .unwrap();
        fed += result.consumed;
        earlier.kept.extend_from_slice(&output);
        match result.stop {
            Lzma2Stop::OutputFull => {}
            ended => break ended,
        }
    };
    assert_eq!(stop, Lzma2Stop::Ended);
    assert_eq!(earlier.kept, expected);
    assert!(earlier.reads > 0, "the match was beyond the history held");
}

struct MatchesKeptButNotSingleBytes(KeptSoFar);

impl EarlierOutput for MatchesKeptButNotSingleBytes {
    fn read(&mut self, position: u64, into: &mut [u8]) -> Result<EarlierRead, InputError> {
        if into.len() == 1 {
            return Ok(EarlierRead::NotKept);
        }
        self.0.read(position, into)
    }
}

#[test]
fn a_literal_whose_match_byte_the_earlier_output_no_longer_keeps_outgrows_the_history() {
    let stream = a_literal_after_a_far_match_and_an_uncompressed_chunk();
    let mut decoder = Lzma2Decoder::new(
        FAR_DICTIONARY,
        DecoderMemory::of_its_own(FAR_HELD),
        WorkMeter::unlimited(),
    )
    .unwrap();
    let mut earlier = MatchesKeptButNotSingleBytes(KeptSoFar {
        kept: Vec::new(),
        reads: 0,
    });
    let mut fed = 0;
    let stop = loop {
        let mut output = Vec::new();
        let result = decoder
            .decode_reading_back(&stream[fed..], &mut output, 64 * 1024, &mut earlier)
            .unwrap();
        fed += result.consumed;
        earlier.0.kept.extend_from_slice(&output);
        match result.stop {
            Lzma2Stop::OutputFull => {}
            ended => break ended,
        }
    };
    assert!(
        earlier.0.reads > 0,
        "the match was read from the earlier output"
    );
    assert_eq!(stop, Lzma2Stop::HistoryOutgrown);
}
