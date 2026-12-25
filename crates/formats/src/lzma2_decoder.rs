use debar_matching::{SetupWork, WorkMeter};
use debar_platform::input::InputError;

use crate::decoder_history::DecoderMemory;
use crate::lzma_decoder::{
    EarlierOutput, HistoryNotAllocated, LONGEST_SYMBOL_INPUT, LzmaBounds, LzmaDecoder,
    LzmaProperties, LzmaStop, NoEarlierOutput,
};

const END_OF_CHUNKS: u8 = 0x00;
const UNCOMPRESSED_RESETTING_THE_DICTIONARY: u8 = 0x01;
const UNCOMPRESSED_KEEPING_THE_DICTIONARY: u8 = 0x02;
const FIRST_LZMA_CONTROL: u8 = 0x80;
const RESET_SHIFT: u32 = 5;
const RESET_BITS: u8 = 0x03;
const UNPACKED_HIGH_BITS: u8 = 0x1f;
const UNCOMPRESSED_HEADER_BYTES: usize = 2;
const LZMA_HEADER_BYTES: usize = 4;
const LZMA_HEADER_WITH_PROPERTIES_BYTES: usize = 5;
const LARGEST_DICTIONARY_PROPERTY: u8 = 40;
const DICTIONARY_SHIFT: u32 = 11;

#[must_use]
pub fn lzma2_dictionary(property: u8) -> Option<u32> {
    match property {
        LARGEST_DICTIONARY_PROPERTY => Some(u32::MAX),
        0..LARGEST_DICTIONARY_PROPERTY => (2u32 | u32::from(property & 1))
            .checked_shl(u32::from(property / 2).saturating_add(DICTIONARY_SHIFT)),
        _ => None,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lzma2Stop {
    OutputFull,
    InputShort,
    Ended,
    Corrupt,
    HistoryOutgrown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Lzma2Decoded {
    pub consumed: usize,
    pub stop: Lzma2Stop,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Reset {
    Nothing,
    State,
    StateAndProperties,
    Everything,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Chunk {
    Uncompressed { resets_the_dictionary: bool },
    Lzma { reset: Reset, unpacked_high: u8 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Expecting {
    Control,
    Header {
        chunk: Chunk,
        bytes: [u8; LZMA_HEADER_WITH_PROPERTIES_BYTES],
        read: usize,
    },
    Uncompressed {
        left: u32,
    },
    Compressed {
        unpacked_left: u32,
        packed_left: u32,
    },
    Stopped(Lzma2Stop),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Owed {
    dictionary_reset: bool,
    state_reset: bool,
    properties: bool,
}

pub struct Lzma2Decoder {
    work: WorkMeter,
    lzma: LzmaDecoder,
    expecting: Expecting,
    owed: Owed,
    held: Vec<u8>,
    window: Vec<u8>,
}

struct Call<'i> {
    input: &'i [u8],
    taken: usize,
    limit: usize,
}

enum Next {
    Going,
    Stop(Lzma2Stop),
}

impl Lzma2Decoder {
    pub fn new(
        dictionary: u32,
        history: DecoderMemory,
        work: WorkMeter,
    ) -> Result<Self, HistoryNotAllocated> {
        let bounds = LzmaBounds {
            most_output: u64::MAX,
            history,
        };
        Ok(Self {
            lzma: LzmaDecoder::for_chunks(dictionary, bounds, work.clone())?,
            work,
            expecting: Expecting::Control,
            owed: Owed {
                dictionary_reset: true,
                state_reset: true,
                properties: true,
            },
            held: Vec::new(),
            window: Vec::new(),
        })
    }

    pub fn decode(
        &mut self,
        input: &[u8],
        output: &mut Vec<u8>,
        room: usize,
    ) -> Result<Lzma2Decoded, InputError> {
        self.decode_reading_back(input, output, room, &mut NoEarlierOutput)
    }

    pub fn decode_reading_back<E: EarlierOutput>(
        &mut self,
        input: &[u8],
        output: &mut Vec<u8>,
        room: usize,
        earlier: &mut E,
    ) -> Result<Lzma2Decoded, InputError> {
        let mut call = Call {
            input,
            taken: 0,
            limit: output.len().saturating_add(room),
        };
        let stop = loop {
            let next = match self.expecting {
                Expecting::Stopped(stop) => Next::Stop(stop),
                Expecting::Control => self.control(&mut call)?,
                Expecting::Header { chunk, bytes, read } => {
                    self.header(&mut call, chunk, bytes, read)
                }
                Expecting::Uncompressed { left } => self.uncompressed(&mut call, output, left),
                Expecting::Compressed {
                    unpacked_left,
                    packed_left,
                } => self.compressed(&mut call, output, unpacked_left, packed_left, earlier)?,
            };
            if let Next::Stop(stop) = next {
                break stop;
            }
        };
        Ok(Lzma2Decoded {
            consumed: call.taken,
            stop,
        })
    }

    fn stopped(&mut self, stop: Lzma2Stop) -> Next {
        self.expecting = Expecting::Stopped(stop);
        Next::Stop(stop)
    }

    fn control(&mut self, call: &mut Call<'_>) -> Result<Next, InputError> {
        let Some(control) = call.next_byte() else {
            return Ok(Next::Stop(Lzma2Stop::InputShort));
        };
        let chunk = match control {
            END_OF_CHUNKS => return Ok(self.stopped(Lzma2Stop::Ended)),
            UNCOMPRESSED_RESETTING_THE_DICTIONARY => Chunk::Uncompressed {
                resets_the_dictionary: true,
            },
            UNCOMPRESSED_KEEPING_THE_DICTIONARY => Chunk::Uncompressed {
                resets_the_dictionary: false,
            },
            FIRST_LZMA_CONTROL.. => Chunk::Lzma {
                reset: match (control >> RESET_SHIFT) & RESET_BITS {
                    0 => Reset::Nothing,
                    1 => Reset::State,
                    2 => Reset::StateAndProperties,
                    _ => Reset::Everything,
                },
                unpacked_high: control & UNPACKED_HIGH_BITS,
            },
            _ => return Ok(self.stopped(Lzma2Stop::Corrupt)),
        };
        self.work
            .charge_setup_within_the_budget(SetupWork::Lzma2Chunk)?;
        self.expecting = Expecting::Header {
            chunk,
            bytes: [0; LZMA_HEADER_WITH_PROPERTIES_BYTES],
            read: 0,
        };
        Ok(Next::Going)
    }

    fn header(
        &mut self,
        call: &mut Call<'_>,
        chunk: Chunk,
        mut bytes: [u8; LZMA_HEADER_WITH_PROPERTIES_BYTES],
        mut read: usize,
    ) -> Next {
        let length = chunk.header_bytes();
        while read < length {
            let Some(byte) = call.next_byte() else {
                self.expecting = Expecting::Header { chunk, bytes, read };
                return Next::Stop(Lzma2Stop::InputShort);
            };
            if let Some(slot) = bytes.get_mut(read) {
                *slot = byte;
            }
            read = read.saturating_add(1);
        }
        match chunk {
            Chunk::Uncompressed {
                resets_the_dictionary,
            } => self.uncompressed_chunk_begun(resets_the_dictionary, bytes),
            Chunk::Lzma {
                reset,
                unpacked_high,
            } => self.lzma_chunk_begun(reset, unpacked_high, bytes),
        }
    }

    fn uncompressed_chunk_begun(
        &mut self,
        resets_the_dictionary: bool,
        [u1, u0, ..]: [u8; LZMA_HEADER_WITH_PROPERTIES_BYTES],
    ) -> Next {
        if resets_the_dictionary {
            self.lzma.reset_dictionary();
            self.owed = Owed {
                dictionary_reset: false,
                state_reset: true,
                properties: true,
            };
        } else if self.owed.dictionary_reset {
            return self.stopped(Lzma2Stop::Corrupt);
        }
        self.lzma.restart_range_coder();
        self.expecting = Expecting::Uncompressed {
            left: u32::from(u16::from_be_bytes([u1, u0])).saturating_add(1),
        };
        Next::Going
    }

    fn lzma_chunk_begun(
        &mut self,
        reset: Reset,
        unpacked_high: u8,
        [u1, u0, p1, p0, properties]: [u8; LZMA_HEADER_WITH_PROPERTIES_BYTES],
    ) -> Next {
        match reset {
            Reset::Nothing | Reset::State if self.owed.properties => {
                return self.stopped(Lzma2Stop::Corrupt);
            }
            Reset::Nothing | Reset::State => {}
            Reset::StateAndProperties | Reset::Everything => {
                match LzmaProperties::read(properties, 0).filter(|read| read.fit_chunks()) {
                    Some(read) => self.lzma.take_properties(read),
                    None => return self.stopped(Lzma2Stop::Corrupt),
                }
                self.owed.properties = false;
            }
        }
        let resets_the_dictionary = reset == Reset::Everything;
        let resets_the_state = reset != Reset::Nothing;
        if (self.owed.dictionary_reset && !resets_the_dictionary)
            || (self.owed.state_reset && !resets_the_state)
        {
            return self.stopped(Lzma2Stop::Corrupt);
        }
        if resets_the_dictionary {
            self.lzma.reset_dictionary();
        }
        if resets_the_state {
            self.lzma.reset_state();
        }
        self.owed.dictionary_reset = false;
        self.owed.state_reset = false;
        self.lzma.restart_range_coder();
        self.held.clear();
        let unpacked = u32::from_be_bytes([0, unpacked_high, u1, u0]).saturating_add(1);
        let packed = u32::from(u16::from_be_bytes([p1, p0])).saturating_add(1);
        self.expecting = Expecting::Compressed {
            unpacked_left: unpacked,
            packed_left: packed,
        };
        Next::Going
    }

    fn uncompressed(&mut self, call: &mut Call<'_>, output: &mut Vec<u8>, left: u32) -> Next {
        if left == 0 {
            self.expecting = Expecting::Control;
            return Next::Going;
        }
        let room = call.limit.saturating_sub(output.len());
        if room == 0 {
            return Next::Stop(Lzma2Stop::OutputFull);
        }
        let count = usize::try_from(left).unwrap_or(usize::MAX).min(room);
        let bytes = call.next_bytes(count);
        if bytes.is_empty() {
            return Next::Stop(Lzma2Stop::InputShort);
        }
        if let Some(stop) = self.lzma.take_uncompressed(bytes, output) {
            return self.stopped(lzma2_stop(stop));
        }
        let taken = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
        self.expecting = Expecting::Uncompressed {
            left: left.saturating_sub(taken),
        };
        Next::Going
    }

    fn compressed<E: EarlierOutput>(
        &mut self,
        call: &mut Call<'_>,
        output: &mut Vec<u8>,
        unpacked_left: u32,
        packed_left: u32,
        earlier: &mut E,
    ) -> Result<Next, InputError> {
        if unpacked_left == 0 {
            return Ok(self.chunk_ended(packed_left));
        }
        let room = call.limit.saturating_sub(output.len());
        if room == 0 {
            return Ok(Next::Stop(Lzma2Stop::OutputFull));
        }
        let fresh = call.peek(usize::try_from(packed_left).unwrap_or(usize::MAX));
        let held = self.held.len();
        let window: &[u8] = if held == 0 {
            fresh
        } else {
            self.window.clear();
            self.window.extend_from_slice(&self.held);
            self.window.extend_from_slice(
                fresh
                    .get(..fresh.len().min(LONGEST_SYMBOL_INPUT))
                    .unwrap_or_default(),
            );
            &self.window
        };
        let room = room.min(usize::try_from(unpacked_left).unwrap_or(usize::MAX));
        let before = output.len();
        let step = self
            .lzma
            .decode_reading_back(window, output, room, earlier)?;
        let unread = window.get(step.consumed..).unwrap_or_default();
        let fresh_runs_past_the_window = window.len().saturating_sub(held) < fresh.len();
        let taken_from_fresh = match step.stop {
            LzmaStop::InputShort if fresh_runs_past_the_window => {
                step.consumed.saturating_sub(held)
            }
            LzmaStop::InputShort => window.len().saturating_sub(held),
            LzmaStop::OutputFull
            | LzmaStop::OutputFullInsideAMatch
            | LzmaStop::EndMarker
            | LzmaStop::EndMarkerUnfinished
            | LzmaStop::Corrupt
            | LzmaStop::HistoryOutgrown => step.consumed.saturating_sub(held),
        };
        let now_held: Vec<u8> = match step.stop {
            LzmaStop::InputShort if fresh_runs_past_the_window => Vec::new(),
            LzmaStop::InputShort => unread.to_vec(),
            LzmaStop::OutputFull
            | LzmaStop::OutputFullInsideAMatch
            | LzmaStop::EndMarker
            | LzmaStop::EndMarkerUnfinished
            | LzmaStop::Corrupt
            | LzmaStop::HistoryOutgrown => self
                .held
                .get(step.consumed.min(held)..)
                .unwrap_or_default()
                .to_vec(),
        };
        self.held = now_held;
        call.skip(taken_from_fresh);
        let produced = u32::try_from(output.len().saturating_sub(before)).unwrap_or(u32::MAX);
        let packed_left =
            packed_left.saturating_sub(u32::try_from(taken_from_fresh).unwrap_or(u32::MAX));
        self.expecting = Expecting::Compressed {
            unpacked_left: unpacked_left.saturating_sub(produced),
            packed_left,
        };
        Ok(match step.stop {
            LzmaStop::OutputFull | LzmaStop::OutputFullInsideAMatch => Next::Going,
            LzmaStop::InputShort if packed_left == 0 => self.stopped(Lzma2Stop::Corrupt),
            LzmaStop::InputShort if call.has_more() => Next::Going,
            LzmaStop::InputShort => Next::Stop(Lzma2Stop::InputShort),
            LzmaStop::EndMarker | LzmaStop::EndMarkerUnfinished | LzmaStop::Corrupt => {
                self.stopped(Lzma2Stop::Corrupt)
            }
            LzmaStop::HistoryOutgrown => self.stopped(Lzma2Stop::HistoryOutgrown),
        })
    }

    fn chunk_ended(&mut self, packed_left: u32) -> Next {
        if packed_left != 0 || !self.held.is_empty() || !self.lzma.ended_cleanly() {
            return self.stopped(Lzma2Stop::Corrupt);
        }
        self.expecting = Expecting::Control;
        Next::Going
    }
}

impl Chunk {
    const fn header_bytes(self) -> usize {
        match self {
            Self::Uncompressed { .. } => UNCOMPRESSED_HEADER_BYTES,
            Self::Lzma {
                reset: Reset::Nothing | Reset::State,
                ..
            } => LZMA_HEADER_BYTES,
            Self::Lzma {
                reset: Reset::StateAndProperties | Reset::Everything,
                ..
            } => LZMA_HEADER_WITH_PROPERTIES_BYTES,
        }
    }
}

impl<'i> Call<'i> {
    fn next_byte(&mut self) -> Option<u8> {
        let byte = self.input.get(self.taken).copied()?;
        self.taken = self.taken.saturating_add(1);
        Some(byte)
    }

    fn next_bytes(&mut self, most: usize) -> &'i [u8] {
        let bytes = self.peek(most);
        self.skip(bytes.len());
        bytes
    }

    fn peek(&self, most: usize) -> &'i [u8] {
        let rest = self.input.get(self.taken..).unwrap_or_default();
        rest.get(..most.min(rest.len())).unwrap_or_default()
    }

    fn skip(&mut self, count: usize) {
        self.taken = self.taken.saturating_add(count).min(self.input.len());
    }

    fn has_more(&self) -> bool {
        self.taken < self.input.len()
    }
}

const fn lzma2_stop(stop: LzmaStop) -> Lzma2Stop {
    match stop {
        LzmaStop::OutputFull | LzmaStop::OutputFullInsideAMatch => Lzma2Stop::OutputFull,
        LzmaStop::InputShort => Lzma2Stop::InputShort,
        LzmaStop::EndMarker | LzmaStop::EndMarkerUnfinished | LzmaStop::Corrupt => {
            Lzma2Stop::Corrupt
        }
        LzmaStop::HistoryOutgrown => Lzma2Stop::HistoryOutgrown,
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects
    )]

    use debar_matching::WorkMeter;
    use std::io::Write as _;

    use lzma_rust2::{LzmaOptions, LzmaWriter};

    use super::{Lzma2Decoder, Lzma2Stop, lzma2_dictionary};
    use crate::decoder_history::DecoderMemory;

    const LARGEST_HISTORY: u64 = 1 << 24;
    const DICTIONARY: u32 = 1 << 16;

    fn body() -> Vec<u8> {
        let mut body = Vec::new();
        for line in 0..600u32 {
            body.extend_from_slice(
                format!("line {line} holds {}\n", line * 7919 % 1013).as_bytes(),
            );
        }
        body
    }

    fn lzma_stream(body: &[u8], end_marker: bool) -> (u8, Vec<u8>) {
        let mut options = LzmaOptions::with_preset(6);
        options.dict_size = DICTIONARY;
        lzma_stream_with(&options, body, end_marker)
    }

    fn lzma_stream_with(options: &LzmaOptions, body: &[u8], end_marker: bool) -> (u8, Vec<u8>) {
        let mut writer = LzmaWriter::new_no_header(Vec::new(), options, end_marker).unwrap();
        let properties = writer.props();
        writer.write_all(body).unwrap();
        (properties, writer.finish().unwrap())
    }

    fn lzma_chunk(mode: u8, unpacked: usize, packed: &[u8], properties: Option<u8>) -> Vec<u8> {
        let unpacked = unpacked - 1;
        let packed_length = packed.len() - 1;
        let mut chunk = vec![
            0x80 | (mode << 5) | u8::try_from(unpacked >> 16).unwrap(),
            u8::try_from((unpacked >> 8) & 0xff).unwrap(),
            u8::try_from(unpacked & 0xff).unwrap(),
            u8::try_from(packed_length >> 8).unwrap(),
            u8::try_from(packed_length & 0xff).unwrap(),
        ];
        chunk.extend(properties);
        chunk.extend_from_slice(packed);
        chunk
    }

    fn uncompressed_chunk(control: u8, bytes: &[u8]) -> Vec<u8> {
        let length = u16::try_from(bytes.len() - 1).unwrap();
        let mut chunk = vec![control];
        chunk.extend_from_slice(&length.to_be_bytes());
        chunk.extend_from_slice(bytes);
        chunk
    }

    fn decoded(stream: &[u8], dictionary: u32, piece: usize, room: usize) -> (Vec<u8>, Lzma2Stop) {
        let mut decoder = Lzma2Decoder::new(
            dictionary,
            DecoderMemory::of_its_own(LARGEST_HISTORY),
            WorkMeter::unlimited(),
        )
        .unwrap();
        let mut output = Vec::new();
        let mut fed = 0;
        loop {
            let end = (fed + piece).min(stream.len());
            let step = decoder
                .decode(&stream[fed..end], &mut output, room)
                .unwrap();
            fed += step.consumed;
            match step.stop {
                Lzma2Stop::OutputFull => {}
                Lzma2Stop::InputShort if fed < stream.len() => {
                    assert_eq!(fed, end, "the decoder leaves no input untaken");
                }
                ended => return (output, ended),
            }
        }
    }

    fn whole(stream: &[u8]) -> (Vec<u8>, Lzma2Stop) {
        decoded(stream, DICTIONARY, stream.len().max(1), usize::MAX)
    }

    #[test]
    fn the_dictionary_property_gives_the_sizes_the_format_defines() {
        assert_eq!(lzma2_dictionary(0), Some(4096));
        assert_eq!(lzma2_dictionary(1), Some(6144));
        assert_eq!(lzma2_dictionary(18), Some(2 << 20));
        assert_eq!(lzma2_dictionary(39), Some(3 << 30));
        assert_eq!(lzma2_dictionary(40), Some(u32::MAX));
        assert_eq!(lzma2_dictionary(41), None);
    }

    #[test]
    fn a_stream_of_chunks_decodes_the_same_however_it_is_fed_and_however_much_room_it_has() {
        let body = body();
        let (properties, packed) = lzma_stream(&body[..3000], false);
        let mut stream = lzma_chunk(3, 3000, &packed, Some(properties));
        stream.extend(uncompressed_chunk(0x02, &body[3000..3100]));
        let (properties, packed) = lzma_stream(&body[3100..], false);
        stream.extend(lzma_chunk(3, body.len() - 3100, &packed, Some(properties)));
        stream.push(0x00);
        stream.extend_from_slice(b"after the end");
        for (piece, room) in [
            (stream.len(), usize::MAX),
            (1, 1),
            (7, 1000),
            (19, 3),
            (4096, 333),
        ] {
            let (output, stop) = decoded(&stream, DICTIONARY, piece, room);
            assert_eq!(stop, Lzma2Stop::Ended, "pieces of {piece}, room {room}");
            assert_eq!(output, body, "pieces of {piece}, room {room}");
        }
    }

    #[test]
    fn the_end_byte_is_the_last_byte_taken() {
        let mut decoder = Lzma2Decoder::new(
            DICTIONARY,
            DecoderMemory::of_its_own(LARGEST_HISTORY),
            WorkMeter::unlimited(),
        )
        .unwrap();
        let mut stream = uncompressed_chunk(0x01, b"abc");
        stream.extend_from_slice(&[0x00, 0x42]);
        let mut output = Vec::new();
        let step = decoder.decode(&stream, &mut output, usize::MAX).unwrap();
        assert_eq!(step.stop, Lzma2Stop::Ended);
        assert_eq!(step.consumed, stream.len() - 1);
        assert_eq!(output, b"abc");
    }

    #[test]
    fn a_control_byte_from_3_to_7f_is_corrupt() {
        for control in [0x03, 0x42, 0x7f] {
            assert_eq!(whole(&[control, 0, 0, 0]).1, Lzma2Stop::Corrupt);
        }
    }

    #[test]
    fn the_first_chunk_must_reset_the_dictionary() {
        let body = body();
        let (properties, packed) = lzma_stream(&body[..500], false);
        assert_eq!(
            whole(&uncompressed_chunk(0x02, b"abc")),
            (Vec::new(), Lzma2Stop::Corrupt)
        );
        for mode in [0, 1, 2] {
            let stream = lzma_chunk(mode, 500, &packed, (mode == 2).then_some(properties));
            assert_eq!(
                whole(&stream),
                (Vec::new(), Lzma2Stop::Corrupt),
                "mode {mode}"
            );
        }
        let mut stream = lzma_chunk(3, 500, &packed, Some(properties));
        stream.push(0x00);
        assert_eq!(whole(&stream), (body[..500].to_vec(), Lzma2Stop::Ended));
    }

    #[test]
    fn after_an_uncompressed_dictionary_reset_the_next_lzma_chunk_must_carry_properties() {
        let body = body();
        let mut options = LzmaOptions::with_preset(6);
        options.dict_size = DICTIONARY;
        options.lc = 0;
        options.lp = 0;
        options.pb = 0;
        let (properties, packed) = lzma_stream_with(&options, &body[..500], false);
        let mut expected = b"xyz".to_vec();
        expected.extend_from_slice(&body[..500]);
        for (mode, outcome) in [
            (1, (b"xyz".to_vec(), Lzma2Stop::Corrupt)),
            (2, (expected, Lzma2Stop::Ended)),
        ] {
            let mut stream = uncompressed_chunk(0x01, b"xyz");
            stream.extend(lzma_chunk(
                mode,
                500,
                &packed,
                (mode == 2).then_some(properties),
            ));
            stream.push(0x00);
            assert_eq!(whole(&stream), outcome, "mode {mode}");
        }
    }

    #[test]
    fn properties_beyond_224_or_with_more_than_four_literal_bits_are_corrupt() {
        let body = body();
        let (_, packed) = lzma_stream(&body[..500], false);
        for properties in [225, 4 + 9] {
            let stream = lzma_chunk(3, 500, &packed, Some(properties));
            assert_eq!(whole(&stream).1, Lzma2Stop::Corrupt, "{properties}");
        }
    }

    #[test]
    fn an_lzma_chunk_must_end_exactly_with_its_sizes_and_without_an_end_marker() {
        let body = body();
        let (properties, packed) = lzma_stream(&body[..2000], false);
        let mut longer = packed.clone();
        longer.push(0);
        let (marked_properties, marked) = lzma_stream(&body[..2000], true);
        for (stream, kept) in [
            (lzma_chunk(3, 1999, &packed, Some(properties)), 1999),
            (lzma_chunk(3, 2000, &longer, Some(properties)), 2000),
            (lzma_chunk(3, 2000, &marked, Some(marked_properties)), 2000),
            (
                lzma_chunk(3, 2000, &packed[..packed.len() - 1], Some(properties)),
                0,
            ),
        ] {
            let mut stream = stream;
            stream.push(0x00);
            let (output, stop) = whole(&stream);
            assert_eq!(stop, Lzma2Stop::Corrupt);
            assert!(output.len() >= kept && body.starts_with(&output));
        }
    }

    #[test]
    fn a_match_reaching_past_the_declared_dictionary_is_corrupt_and_keeps_what_came_before() {
        let mut state = 0x9e37_79b9_u32;
        let mut body: Vec<u8> = (0..6000)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 17;
                state ^= state << 5;
                state.to_le_bytes()[0]
            })
            .collect();
        let repeated = body[..64].to_vec();
        body.extend_from_slice(&repeated);
        let (properties, packed) = lzma_stream(&body, false);
        let mut stream = lzma_chunk(3, body.len(), &packed, Some(properties));
        stream.push(0x00);
        let (output, stop) = decoded(&stream, DICTIONARY, stream.len(), usize::MAX);
        assert_eq!(
            (output.as_slice(), stop),
            (body.as_slice(), Lzma2Stop::Ended)
        );
        let (output, stop) = decoded(&stream, 4096, stream.len(), usize::MAX);
        assert_eq!(stop, Lzma2Stop::Corrupt);
        assert_eq!(output, body[..6000]);
    }
}
