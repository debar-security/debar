#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::io::Write as _;

use debar_matching::WorkMeter;
use flate2::Compression;
use flate2::write::DeflateEncoder;

use super::history::HISTORY_BYTES;
use super::{DeflateDecoder, DeflateStop, StoredLengths, WindowLeft};

const FIXED_LAST_BLOCK: u32 = 0b011;

fn stored(data: &[u8], last: bool, stored_lengths: StoredLengths) -> Vec<u8> {
    let length = u16::try_from(data.len()).unwrap();
    let mut block = vec![u8::from(last)];
    block.extend(length.to_le_bytes());
    if stored_lengths == StoredLengths::WithTheirComplements {
        block.extend((!length).to_le_bytes());
    }
    block.extend(data);
    block
}

struct Decoded {
    output: Vec<u8>,
    stop: DeflateStop,
    first_complement_at: Option<u64>,
    coded_block_ended_at: u64,
    window: WindowLeft,
}

fn decoded_after(
    window: &WindowLeft,
    stream: &[u8],
    piece: usize,
    stored_lengths: StoredLengths,
) -> Decoded {
    let mut decoder =
        DeflateDecoder::in_an_installer(stored_lengths, window, WorkMeter::unlimited());
    let mut output = Vec::new();
    let mut stop = DeflateStop::InputShort;
    for piece in stream.chunks(piece) {
        let mut rest = piece;
        loop {
            let one_call = decoder.decode(rest, &mut output, 700);
            rest = &rest[one_call.used..];
            stop = one_call.stop;
            if stop != DeflateStop::OutputFull {
                break;
            }
        }
        if stop != DeflateStop::InputShort {
            break;
        }
    }
    Decoded {
        output,
        stop,
        first_complement_at: decoder.first_complement_at(),
        coded_block_ended_at: decoder.last_coded_block_ended_at(),
        window: decoder.window_left(),
    }
}

fn decoded(stream: &[u8], stored_lengths: StoredLengths) -> Decoded {
    decoded_after(&WindowLeft::default(), stream, usize::MAX, stored_lengths)
}

fn deflated(data: &[u8]) -> Vec<u8> {
    let mut encoder = DeflateEncoder::new(Vec::new(), Compression::best());
    encoder.write_all(data).unwrap();
    encoder.finish().unwrap()
}

fn unlike_bytes(count: usize, seed: u32) -> Vec<u8> {
    let mut state = seed;
    (0..count)
        .map(|_| {
            state = state.wrapping_mul(1_103_515_245).wrapping_add(12_345);
            state.to_be_bytes()[0]
        })
        .collect()
}

#[test]
fn a_stored_block_may_state_its_length_alone() {
    let stream = [
        stored(b"held as it is", false, StoredLengths::Alone),
        stored(b", twice", true, StoredLengths::Alone),
    ]
    .concat();
    for piece in [1, 2, 3, usize::MAX] {
        let read = decoded_after(&WindowLeft::default(), &stream, piece, StoredLengths::Alone);
        assert_eq!(read.output, b"held as it is, twice");
        assert_eq!(read.stop, DeflateStop::StreamEnd);
    }
    let read = decoded(&stream, StoredLengths::Alone);
    assert_eq!(read.first_complement_at, None);
    let read = decoded(&stream, StoredLengths::WithTheirComplements);
    assert_eq!((read.output.len(), read.stop), (0, DeflateStop::Corrupt));
}

#[test]
fn a_decoder_gone_on_from_any_of_its_places_makes_the_same_bytes() {
    const ROOM: usize = 700;
    let words = b"words and words again, ".repeat(3000);
    let unlike = unlike_bytes(50_000, 7);
    let coded = [&words[..], &unlike[..], &words[..]].concat();
    let ahead = &unlike[..3000];
    let stream = [stored(ahead, false, StoredLengths::Alone), deflated(&coded)].concat();
    let mut decoder = DeflateDecoder::in_an_installer(
        StoredLengths::Alone,
        &WindowLeft::default(),
        WorkMeter::unlimited(),
    );
    let mut output = Vec::new();
    let mut taken = 0;
    loop {
        let place = decoder.place();
        assert!(decoder.bytes_a_place_holds() < 64 * 1024);
        decoder = place.gone_on_from();
        let piece = &stream[taken..stream.len().min(taken + ROOM)];
        let one_call = decoder.decode(piece, &mut output, ROOM);
        taken += one_call.used;
        match one_call.stop {
            DeflateStop::OutputFull | DeflateStop::InputShort if taken < stream.len() => {}
            stop => {
                let at_the_end = decoder.goes_on_without_looking_ahead();
                assert!(at_the_end || stop != DeflateStop::InputShort);
                if stop == DeflateStop::StreamEnd {
                    break;
                }
            }
        }
    }
    assert!(output == [ahead, &coded].concat());
}

#[test]
fn a_length_and_the_complement_behind_it_can_be_read_either_way() {
    let both = StoredLengths::WithTheirComplements;
    let stream = [stored(b"first", false, both), stored(b"second", true, both)].concat();
    let read = decoded(&stream, both);
    assert_eq!(read.output, b"firstsecond");
    assert_eq!(read.stop, DeflateStop::StreamEnd);
    let read = decoded(&stream, StoredLengths::Alone);
    assert_eq!(&read.output[..5], [0xfa, 0xff, b'f', b'i', b'r']);
    assert_eq!(read.first_complement_at, Some(0));
}

#[test]
fn a_distance_from_before_the_start_reads_what_the_streams_before_it_left_there() {
    let mut out = LowBitsFirst::default();
    out.number(FIXED_LAST_BLOCK, 3);
    out.high_bits_first(0b000_0001, 7);
    out.high_bits_first(11, 5);
    out.number(3, 4);
    out.high_bits_first(0, 7);
    let three_from_52_back = out.bytes;
    let zeros = decoded(&three_from_52_back, StoredLengths::Alone);
    assert_eq!(zeros.output, [0; 3]);
    assert_eq!(zeros.stop, DeflateStop::StreamEnd);

    for length in [
        HISTORY_BYTES - 1,
        HISTORY_BYTES,
        HISTORY_BYTES + 1,
        3 * HISTORY_BYTES - 7,
    ] {
        let before = unlike_bytes(length, 7);
        let mut window = vec![0u8; HISTORY_BYTES];
        for (at, byte) in before.iter().enumerate() {
            window[at % HISTORY_BYTES] = *byte;
        }
        let first = decoded(&deflated(&before), StoredLengths::WithTheirComplements);
        assert!(first.output == before, "{length}");
        let second = decoded_after(
            &first.window,
            &three_from_52_back,
            usize::MAX,
            StoredLengths::Alone,
        );
        let from = HISTORY_BYTES - 52;
        assert_eq!(second.output, window[from..from + 3], "{length}");
        window[..3].copy_from_slice(&second.output);
        let third = decoded_after(
            &second.window,
            &three_from_52_back,
            usize::MAX,
            StoredLengths::Alone,
        );
        assert_eq!(third.output, window[from..from + 3], "{length}");
    }
}

#[test]
fn where_the_last_coded_block_ended_is_told_and_a_stored_block_does_not_move_it() {
    let mut coded = deflated(&[b'z'; 100]);
    let read = decoded(&coded, StoredLengths::Alone);
    assert_eq!(read.coded_block_ended_at, 100);
    coded[0] &= !1;
    let mut slow = DeflateDecoder::in_an_installer(
        StoredLengths::Alone,
        &WindowLeft::default(),
        WorkMeter::unlimited(),
    );
    let mut output = Vec::new();
    for byte in &coded {
        let _ = slow.decode(std::slice::from_ref(byte), &mut output, 1_000);
    }
    assert_eq!(slow.last_coded_block_ended_at(), 100);
}

#[derive(Default)]
struct LowBitsFirst {
    bytes: Vec<u8>,
    used: u32,
}

impl LowBitsFirst {
    fn bit(&mut self, set: bool) {
        if self.used.is_multiple_of(8) {
            self.bytes.push(0);
        }
        *self.bytes.last_mut().unwrap() |= u8::from(set) << (self.used % 8);
        self.used += 1;
    }

    fn number(&mut self, value: u32, bits: u32) {
        for at in 0..bits {
            self.bit(value >> at & 1 == 1);
        }
    }

    fn high_bits_first(&mut self, value: u32, bits: u32) {
        for at in (0..bits).rev() {
            self.bit(value >> at & 1 == 1);
        }
    }
}
