#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

#[path = "modules/bzip2_blocks.rs"]
mod bzip2_blocks;
#[path = "modules/program_of_calls.rs"]
mod program_of_calls;
#[path = "modules/x86_instruction_form.rs"]
mod x86_instruction_form;

use std::io::Write;

use bzip2_blocks::{add_a_block, bzip2_of, ended, run_symbols, starts, sum_of, symbols_of};
use debar_formats::{
    DecoderMemory, Limit, ProgramBounds, ProgramBuffersInMemory, ProgramLimit, RunEnd,
};
use debar_image::{HostCall, PipeCall, StreamCall};
use flate2::write::{DeflateEncoder, GzEncoder, ZlibEncoder};
use flate2::{Compression, GzBuilder};
use lzma_rust2::{LzmaOptions, LzmaWriter};
use program_of_calls::{FAILED, Given, Held, Ran, Step, on_pipes, ran, words};

const BOUNDS: ProgramBounds = ProgramBounds {
    work: 200_000_000,
    state_bytes: 32 << 20,
};
const SOURCE: u32 = 0;
const TARGET: u32 = 1;
const STREAM: u32 = 0;
const MIB: u64 = 1 << 20;
const OUT_OF_BUFFERS: RunEnd = RunEnd::LimitReached(ProgramLimit::Buffers(Limit::ProgramBuffers));
const OUT_OF_DECODER_MEMORY: RunEnd =
    RunEnd::LimitReached(ProgramLimit::Buffers(Limit::LargestDecoderHistory));

#[derive(Clone, Copy)]
struct Calls {
    decode: StreamCall,
    close: StreamCall,
}

const LZMA: Calls = Calls {
    decode: StreamCall::DecodeLzma,
    close: StreamCall::CloseLzma,
};

const INFLATE: Calls = Calls {
    decode: StreamCall::DecodeInflate,
    close: StreamCall::CloseInflate,
};

const BZIP2: Calls = Calls {
    decode: StreamCall::DecodeBzip2,
    close: StreamCall::CloseBzip2,
};

const ANY_WRAPPING: i32 = 47;
const NO_WRAPPING: i32 = -15;
const MARKER: [u8; 5] = [0x00, 0x00, 0x00, 0xff, 0xff];

fn count(length: usize) -> u32 {
    u32::try_from(length).unwrap()
}

fn on_streams(call: StreamCall, words: &[u32]) -> Step {
    let words = words.iter().map(|word| Given::Word(*word)).collect();
    Step::Asks(HostCall::OnStreams(call), words)
}

fn open_lzma() -> Step {
    on_streams(StreamCall::OpenLzma, &[SOURCE, TARGET])
}

fn open_inflate(window: i32) -> Step {
    on_streams(
        StreamCall::OpenInflate,
        &[SOURCE, TARGET, window.cast_unsigned()],
    )
}

fn open_bzip2() -> Step {
    on_streams(StreamCall::OpenBzip2, &[SOURCE, TARGET])
}

const fn negative(answer: i32) -> u32 {
    answer.cast_unsigned()
}

fn decode(calls: Calls) -> Step {
    on_streams(calls.decode, &[STREAM])
}

fn close(calls: Calls) -> Step {
    on_streams(calls.close, &[STREAM])
}

struct Script {
    steps: Vec<Step>,
    whole_target: usize,
}

impl Script {
    fn with_pipes_of(source: usize, target: usize) -> Self {
        Self {
            steps: vec![
                on_pipes(PipeCall::MakePipe, &[count(source)]),
                on_pipes(PipeCall::MakePipe, &[count(target)]),
                on_pipes(PipeCall::PointToRoom, &[TARGET, count(target)]),
            ],
            whole_target: 2,
        }
    }

    fn feeds(&mut self, length: usize) -> &mut Self {
        let pointer = self.steps.len();
        self.steps.extend([
            on_pipes(PipeCall::PointToRoom, &[SOURCE, count(length)]),
            Step::Asks(
                HostCall::ReadObject,
                vec![Given::Answer(pointer), Given::Word(count(length))],
            ),
            on_pipes(PipeCall::BytesWereWritten, &[SOURCE, count(length)]),
        ]);
        self
    }

    fn asks(&mut self, step: Step) -> usize {
        self.steps.push(step);
        self.steps.len() - 1
    }

    fn unread_in_the_target(&mut self) -> usize {
        self.asks(on_pipes(PipeCall::UnreadBytes, &[TARGET]))
    }

    fn unread_in_the_source(&mut self) -> usize {
        self.asks(on_pipes(PipeCall::UnreadBytes, &[SOURCE]))
    }

    fn shows_the_target(&mut self, length: usize) {
        self.steps
            .push(Step::Shows(self.whole_target, 0, count(length)));
    }

    fn ran_over(&self, object: &[u8]) -> Ran {
        self.ran_within(object, 64 * MIB, &DecoderMemory::of_its_own(64 * MIB))
    }

    fn ran_within(&self, object: &[u8], buffers: u64, decoder_memory: &DecoderMemory) -> Ran {
        let held = Held {
            buffers: &ProgramBuffersInMemory::bounded_by(Some(buffers)),
            decoder_memory,
        };
        ran(&self.steps, object, held, BOUNDS)
    }

    fn ran_bounded_by(&self, object: &[u8], bounds: ProgramBounds) -> Ran {
        let held = Held {
            buffers: &ProgramBuffersInMemory::bounded_by(Some(64 * MIB)),
            decoder_memory: &DecoderMemory::of_its_own(64 * MIB),
        };
        ran(&self.steps, object, held, bounds)
    }

    fn answers_over(&self, object: &[u8]) -> Vec<u32> {
        let ran = self.ran_over(object);
        assert_finished(&ran);
        words(&ran.answers)
    }
}

fn assert_finished(ran: &Ran) {
    assert!(
        matches!(ran.run.end, RunEnd::Finished { .. }),
        "{:?}",
        ran.run.end
    );
}

fn text(length: usize) -> Vec<u8> {
    let mut state = 7u32;
    std::iter::repeat_with(|| {
        state = state.wrapping_mul(1_103_515_245).wrapping_add(12_345);
        b'a' + u8::try_from((state >> 16) % 11).unwrap()
    })
    .take(length / 2)
    .chain(b"the same again and again ".iter().copied().cycle())
    .take(length)
    .collect()
}

#[derive(Clone, Copy, PartialEq)]
enum Size {
    NotTold,
    Told(usize),
}

fn lzma_of(body: &[u8], dictionary: u32, size: Size) -> Vec<u8> {
    let mut options = LzmaOptions::with_preset(6);
    options.dict_size = dictionary;
    let marked = size == Size::NotTold;
    let mut writer = LzmaWriter::new_no_header(Vec::new(), &options, marked).unwrap();
    writer.write_all(body).unwrap();
    let mut whole = vec![writer.props()];
    whole.extend(dictionary.to_le_bytes());
    let told = match size {
        Size::NotTold => u64::MAX,
        Size::Told(size) => u64::try_from(size).unwrap(),
    };
    whole.extend(told.to_le_bytes());
    whole.extend(writer.finish().unwrap());
    whole
}

fn decoded_by_pieces_of(
    piece: usize,
    calls: Calls,
    open: &Step,
    stream: &[u8],
    room: usize,
) -> (u32, Vec<u8>) {
    let mut script = Script::with_pipes_of(stream.len(), room);
    let first = piece.max(LZMA_HEADER).min(stream.len());
    script.feeds(first).asks(open.clone());
    let mut fed = first;
    let mut last = script.asks(decode(calls));
    while fed < stream.len() {
        let next = piece.min(stream.len() - fed);
        fed += next;
        last = script.feeds(next).asks(decode(calls));
    }
    script.shows_the_target(room);
    let ran = script.ran_over(stream);
    assert_finished(&ran);
    (words(&ran.answers)[last], ran.shown)
}

const LZMA_HEADER: usize = 13;

#[test]
fn an_lzma_stream_makes_the_same_bytes_whatever_pieces_it_comes_in() {
    let body = text(20_000);
    for size in [Size::NotTold, Size::Told(body.len())] {
        let stream = lzma_of(&body, 4_096, size);
        for piece in [1, 19, 20, 333, 9_000, stream.len()] {
            let room = body.len() + 1;
            let (answer, made) = decoded_by_pieces_of(piece, LZMA, &open_lzma(), &stream, room);
            assert_eq!(answer, 2, "pieces of {piece}");
            assert!(made.starts_with(&body), "pieces of {piece}");
        }
    }
}

#[test]
fn an_lzma_stream_waits_for_room_and_then_goes_on() {
    let body = text(9_000);
    let stream = lzma_of(&body, 4_096, Size::NotTold);
    let mut script = Script::with_pipes_of(stream.len(), 1_000);
    script.feeds(stream.len()).asks(open_lzma());
    let mut decoded = Vec::new();
    for _ in 0..9 {
        decoded.push(script.asks(decode(LZMA)));
        decoded.push(script.asks(decode(LZMA)));
        script.shows_the_target(1_000);
        script.asks(on_pipes(PipeCall::BytesWereRead, &[TARGET, 1_000]));
    }
    let end = script.asks(decode(LZMA));
    let ran = script.ran_over(&stream);
    assert_finished(&ran);
    let answers = words(&ran.answers);
    let decoded: Vec<u32> = decoded.into_iter().map(|at| answers[at]).collect();
    assert_eq!(decoded, [0, FAILED].repeat(9));
    assert_eq!(answers[end], 2);
    assert_eq!(ran.shown, body);
}

#[test]
fn an_lzma_stream_needs_its_whole_header_and_a_refused_one_answers_as_damaged_once() {
    let stream = lzma_of(b"body", 4_096, Size::NotTold);
    let mut script = Script::with_pipes_of(100, 100);
    script.feeds(12).asks(open_lzma());
    script.feeds(stream.len() - 12).asks(open_lzma());
    script.asks(decode(LZMA));
    let answers = script.answers_over(&stream);
    assert_eq!((answers[6], answers[10], answers[11]), (FAILED, 0, 2));

    let mut dictionary_too_long = stream.clone();
    dictionary_too_long[1..5].copy_from_slice(&((1u32 << 30) + 1).to_le_bytes());
    let mut first_byte_too_high = stream.clone();
    first_byte_too_high[0] = 225;
    for refused in [dictionary_too_long, first_byte_too_high] {
        let mut script = Script::with_pipes_of(100, 100);
        script.feeds(refused.len());
        let first = script.asks(open_lzma());
        script.unread_in_the_source();
        script.asks(decode(LZMA));
        script.asks(decode(LZMA));
        script.asks(close(LZMA));
        let answers = script.answers_over(&refused);
        let left = count(refused.len() - LZMA_HEADER);
        assert_eq!(answers[first..], [1, left, 1, FAILED, FAILED]);
    }
}

#[test]
fn an_lzma_stream_stays_open_at_its_end_until_it_is_closed() {
    let mut stream = lzma_of(b"body", 4_096, Size::NotTold);
    let whole = stream.len();
    stream.extend(b"behind");
    let mut script = Script::with_pipes_of(100, 100);
    script.feeds(whole + 6);
    let first = script.asks(open_lzma());
    script.asks(decode(LZMA));
    script.unread_in_the_source();
    script.unread_in_the_target();
    script.asks(decode(LZMA));
    script.asks(close(LZMA));
    script.asks(close(LZMA));
    script.asks(decode(LZMA));
    assert_eq!(
        script.answers_over(&stream)[first..],
        [0, 2, 6, 4, 2, 0, FAILED, FAILED]
    );
}

#[test]
fn a_told_size_ends_an_lzma_stream_which_must_stand_at_a_clean_end_when_there_is_more_room() {
    let body = text(3_000);
    let cut_short = lzma_of(&body, 4_096, Size::Told(body.len() - 5));
    for (room, answer, made) in [
        (body.len() - 5, 2, body.len() - 5),
        (body.len() + 5, 1, body.len() - 5),
    ] {
        let mut script = Script::with_pipes_of(cut_short.len(), room);
        script.feeds(cut_short.len()).asks(open_lzma());
        let decoded = script.asks(decode(LZMA));
        script.unread_in_the_target();
        let answers = script.answers_over(&cut_short);
        assert_eq!(answers[decoded], answer, "room for {room}");
        assert!(answers[decoded + 1] <= count(made), "room for {room}");
    }
}

#[test]
fn damage_takes_back_what_an_lzma_stream_made_since_it_last_crossed_its_dictionary() {
    let whole = lzma_of(&text(20_000)[..10_000], 4_096, Size::NotTold);
    let mut damaged = 0;
    for byte in 0..=255 {
        let mut stream = whole.clone();
        let tail = stream.len() - 60;
        stream.truncate(tail);
        stream.resize(tail + 1_000, byte);
        let mut script = Script::with_pipes_of(stream.len(), 12_000);
        script.feeds(stream.len()).asks(open_lzma());
        let decoded = script.asks(decode(LZMA));
        script.unread_in_the_target();
        script.asks(decode(LZMA));
        script.asks(on_pipes(PipeCall::BytesWereWritten, &[TARGET, 12_000]));
        script.shows_the_target(12_000);
        let ran = script.ran_over(&stream);
        assert_finished(&ran);
        let answers = words(&ran.answers);
        if answers[decoded] == 1 {
            damaged += 1;
            assert_eq!(answers[decoded + 1..decoded + 3], [8_192, FAILED]);
            assert!(ran.shown[8_192..].iter().all(|byte| *byte == 0));
        }
    }
    assert!(damaged > 0);
}

#[test]
fn an_lzma_dictionary_is_held_as_it_fills_and_not_as_its_header_says() {
    let small = lzma_of(b"body", 1 << 30, Size::NotTold);
    let mut script = Script::with_pipes_of(100, 100);
    script.feeds(small.len()).asks(open_lzma());
    let decoded = script.asks(decode(LZMA));
    let ran = script.ran_within(&small, MIB / 2, &DecoderMemory::of_its_own(MIB / 2));
    assert_finished(&ran);
    assert_eq!(words(&ran.answers)[decoded], 2);

    let body = vec![b'x'; 3 << 20];
    let stream = lzma_of(&body, 1 << 30, Size::NotTold);
    let mut script = Script::with_pipes_of(stream.len(), body.len());
    script.feeds(stream.len()).asks(open_lzma());
    script.asks(decode(LZMA));
    for (buffers, decoder_memory, end) in [
        (5 * MIB, 64 * MIB, OUT_OF_BUFFERS),
        (64 * MIB, 2 * MIB, OUT_OF_DECODER_MEMORY),
    ] {
        let decoder_memory = DecoderMemory::of_its_own(decoder_memory);
        let ran = script.ran_within(&stream, buffers, &decoder_memory);
        assert_eq!(ran.run.end, end);
    }
}

#[test]
fn what_a_closed_stream_held_is_used_again_by_the_next() {
    let stream = lzma_of(&text(5_000), 4_096, Size::Told(5_000));
    let mut script = Script::with_pipes_of(stream.len(), 5_000);
    let mut ends = Vec::new();
    for number in 0..200 {
        script.feeds(stream.len()).asks(open_lzma());
        ends.push(script.asks(on_streams(LZMA.decode, &[number])));
        script.asks(on_streams(LZMA.close, &[number]));
        script.asks(on_pipes(PipeCall::BytesWereRead, &[TARGET, 5_000]));
        script.asks(on_pipes(PipeCall::BytesWereRead, &[SOURCE, 5_000]));
    }
    let object = stream.repeat(200);
    let ran = script.ran_within(&object, MIB / 2, &DecoderMemory::of_its_own(MIB / 2));
    assert_finished(&ran);
    let answers = words(&ran.answers);
    assert!(ends.into_iter().all(|at| answers[at] == 2));
}

#[test]
fn decoding_stops_when_the_program_has_no_work_left() {
    let body = vec![b'x'; 1 << 20];
    let stream = lzma_of(&body, 4_096, Size::NotTold);
    let mut script = Script::with_pipes_of(stream.len(), body.len());
    script.feeds(stream.len()).asks(open_lzma());
    script.asks(decode(LZMA));
    let held = Held {
        buffers: &ProgramBuffersInMemory::bounded_by(None),
        decoder_memory: &DecoderMemory::of_its_own(MIB),
    };
    let whole = ran(&script.steps, &stream, held, BOUNDS).run;
    assert!(matches!(whole.end, RunEnd::Finished { .. }));
    let bounds = ProgramBounds {
        work: whole.work - 1_000,
        ..BOUNDS
    };
    let stopped = ran(&script.steps, &stream, held, bounds).run;
    assert_eq!(stopped.end, RunEnd::LimitReached(ProgramLimit::Work));
    assert!(stopped.work <= bounds.work);
}

fn written<W: Write>(mut encoder: W, body: &[u8], finished: fn(W) -> Vec<u8>) -> Vec<u8> {
    encoder.write_all(body).unwrap();
    finished(encoder)
}

fn zlib_of(body: &[u8]) -> Vec<u8> {
    let encoder = ZlibEncoder::new(Vec::new(), Compression::best());
    written(encoder, body, |encoder| encoder.finish().unwrap())
}

fn gzip_of(body: &[u8]) -> Vec<u8> {
    let encoder = GzBuilder::new()
        .filename("name")
        .comment("comment")
        .extra("extra")
        .write(Vec::new(), Compression::best());
    written(encoder, body, |encoder: GzEncoder<Vec<u8>>| {
        encoder.finish().unwrap()
    })
}

fn raw_deflate_of(body: &[u8]) -> Vec<u8> {
    let encoder = DeflateEncoder::new(Vec::new(), Compression::best());
    written(encoder, body, |encoder| encoder.finish().unwrap())
}

fn stored_block(body: &[u8], is_last: bool) -> Vec<u8> {
    let length = u16::try_from(body.len()).unwrap();
    let mut block = vec![u8::from(is_last)];
    block.extend(length.to_le_bytes());
    block.extend((!length).to_le_bytes());
    block.extend(body);
    block
}

struct Decoded {
    answers: Vec<u32>,
    left_unread: u32,
    made: Vec<u8>,
}

fn decoded_whole(calls: Calls, open: &Step, stream: &[u8], room: usize, times: usize) -> Decoded {
    let mut script = Script::with_pipes_of(stream.len(), room);
    script.feeds(stream.len()).asks(open.clone());
    let first = script.asks(decode(calls));
    for _ in 1..times {
        script.asks(decode(calls));
    }
    let left_unread = script.unread_in_the_source();
    let made = script.unread_in_the_target();
    script.shows_the_target(room);
    let ran = script.ran_over(stream);
    assert_finished(&ran);
    let answers = words(&ran.answers);
    let made = usize::try_from(answers[made]).unwrap();
    Decoded {
        answers: answers[first..first + times].to_vec(),
        left_unread: answers[left_unread],
        made: ran.shown[..made].to_vec(),
    }
}

#[test]
fn a_deflated_stream_makes_the_same_bytes_whatever_pieces_and_wrapping_it_comes_in() {
    let body = text(90_000);
    for (window, stream) in [
        (15, zlib_of(&body)),
        (0, zlib_of(&body)),
        (31, gzip_of(&body)),
        (ANY_WRAPPING, zlib_of(&body)),
        (ANY_WRAPPING, gzip_of(&body)),
        (NO_WRAPPING, raw_deflate_of(&body)),
    ] {
        for piece in [97, 8_192, stream.len()] {
            let open = open_inflate(window);
            let (answer, made) =
                decoded_by_pieces_of(piece, INFLATE, &open, &stream, body.len() + 1);
            assert_eq!(answer, 1, "window {window}, pieces of {piece}");
            assert!(
                made.starts_with(&body),
                "window {window}, pieces of {piece}"
            );
        }
    }
}

#[test]
fn a_window_no_stream_can_have_takes_a_number_and_answers_so_each_time() {
    for window in [-16, -7, 1, 7, 17, 39, 48, i32::MIN] {
        let mut script = Script::with_pipes_of(100, 100);
        script.feeds(5);
        let first = script.asks(open_inflate(window));
        script.asks(decode(INFLATE));
        script.asks(decode(INFLATE));
        script.asks(close(INFLATE));
        script.asks(close(INFLATE));
        script.asks(open_inflate(15));
        assert_eq!(
            script.answers_over(b"bytes")[first..],
            [FAILED, negative(-2), negative(-2), negative(-2), FAILED, 1],
            "window {window}"
        );
    }
}

#[test]
fn the_end_of_a_deflated_stream_closes_it_and_leaves_what_follows() {
    let mut stream = zlib_of(b"body");
    stream.extend(b"behind");
    let decoded = decoded_whole(INFLATE, &open_inflate(15), &stream, 100, 2);
    assert_eq!(decoded.answers, [1, FAILED]);
    assert_eq!((decoded.left_unread, &decoded.made[..]), (6, &b"body"[..]));
}

#[test]
fn behind_damage_a_deflated_stream_goes_on_at_the_next_marker_without_its_checks() {
    let mut stream = zlib_of(b"");
    stream.truncate(2);
    stream.extend(stored_block(b"before", false));
    stream.extend([0x07, 0x07, 0x07]);
    stream.extend(MARKER);
    stream.extend(stored_block(b"behind", true));
    stream.extend(b"none");
    let whole = stream.len();
    for piece in [1, whole] {
        let (answer, made) = decoded_by_pieces_of(piece, INFLATE, &open_inflate(15), &stream, 13);
        assert_eq!((answer, &made[..]), (1, &b"beforebehind\0"[..]));
    }
    stream.push(b'!');
    let decoded = decoded_whole(INFLATE, &open_inflate(15), &stream, 100, 1);
    assert_eq!((decoded.answers[0], decoded.left_unread), (1, 1));
}

#[test]
fn damage_with_no_marker_behind_it_is_told_and_then_that_there_is_nothing_to_go_on_with() {
    let stream = [stored_block(b"before", false), vec![0x07; 40]].concat();
    let decoded = decoded_whole(INFLATE, &open_inflate(NO_WRAPPING), &stream, 100, 2);
    assert_eq!(decoded.answers, [negative(-3), FAILED]);
    assert_eq!(
        (decoded.left_unread, &decoded.made[..]),
        (0, &b"before"[..])
    );

    let damaged_at_its_last_byte = &stream[..stream.len() - 39];
    let open = open_inflate(NO_WRAPPING);
    let decoded = decoded_whole(INFLATE, &open, damaged_at_its_last_byte, 100, 1);
    assert_eq!(decoded.answers, [negative(-5)]);
}

#[test]
fn a_stored_length_that_does_not_match_is_looked_at_again_for_the_marker() {
    let mut stream = vec![0x00, 0x11, 0x00, 0x00, 0xff, 0xff];
    stream.extend(stored_block(b"behind", true));
    let decoded = decoded_whole(INFLATE, &open_inflate(NO_WRAPPING), &stream, 100, 1);
    assert_eq!((decoded.answers[0], &decoded.made[..]), (1, &b"behind"[..]));
}

#[test]
fn a_distance_reaches_past_a_small_window_only_into_what_the_same_call_made() {
    let body = [text(700), text(700)].concat();
    let stream = raw_deflate_of(&body);
    let in_one_call = decoded_whole(INFLATE, &open_inflate(-8), &stream, 2_000, 1);
    assert_eq!((in_one_call.answers[0], in_one_call.made), (1, body));

    let mut script = Script::with_pipes_of(stream.len(), 700);
    script.feeds(stream.len()).asks(open_inflate(-8));
    let first = script.asks(decode(INFLATE));
    script.asks(on_pipes(PipeCall::BytesWereRead, &[TARGET, 700]));
    script.asks(decode(INFLATE));
    let answers = script.answers_over(&stream);
    assert_eq!((answers[first], answers[first + 2]), (0, negative(-3)));
}

#[test]
fn a_stream_that_wants_a_dictionary_says_so_each_time() {
    let mut stream = vec![0x78, 0x20 + 31 - 24];
    let check = u16::from_be_bytes([stream[0], stream[1]]) % 31;
    stream[1] += u8::try_from((31 - check) % 31).unwrap();
    stream.extend([1, 2, 3, 4, 5, 6]);
    assert_ne!(stream[1] & 0x20, 0);
    let decoded = decoded_whole(INFLATE, &open_inflate(15), &stream, 100, 3);
    assert_eq!((decoded.answers, decoded.left_unread), (vec![2; 3], 2));
}

#[test]
fn a_second_stream_leaves_the_first_as_it_was() {
    let deflated = zlib_of(&text(3_000));
    let packed = bzip2_of(&[&text(3_000)]);
    for (calls, open, stream, end) in [
        (INFLATE, open_inflate(15), deflated, 1),
        (BZIP2, open_bzip2(), packed, 4),
    ] {
        let mut script = Script::with_pipes_of(stream.len(), 6_000);
        script.feeds(stream.len() / 2).asks(open.clone());
        script.asks(decode(calls));
        script.asks(open);
        script.feeds(stream.len() - stream.len() / 2);
        let last = script.asks(decode(calls));
        script.shows_the_target(3_000);
        let ran = script.ran_over(&stream);
        assert_finished(&ran);
        assert_eq!(words(&ran.answers)[last], end);
        assert!(ran.shown == text(3_000));
    }
}

#[test]
fn a_bzip2_stream_makes_the_same_bytes_whatever_pieces_it_comes_in() {
    let runs = [vec![b'x'; 4], vec![b'y'; 700], b"tail".to_vec()].concat();
    let stream = bzip2_of(&[&text(3_000), &runs, b"z"]);
    let body = [text(3_000), runs, b"z".to_vec()].concat();
    for piece in [1, 2, 77, stream.len()] {
        let (answer, made) =
            decoded_by_pieces_of(piece, BZIP2, &open_bzip2(), &stream, body.len() + 1);
        assert_eq!(answer, 4, "pieces of {piece}");
        assert!(made.starts_with(&body), "pieces of {piece}");
    }
}

#[test]
fn a_bzip2_stream_ends_once_and_leaves_what_follows() {
    let mut stream = bzip2_of(&[b"body"]);
    stream.extend(bzip2_of(&[b"next"]));
    let next = count(bzip2_of(&[b"next"]).len());
    let decoded = decoded_whole(BZIP2, &open_bzip2(), &stream, 100, 2);
    assert_eq!(decoded.answers, [4, FAILED]);
    assert_eq!(
        (decoded.left_unread, &decoded.made[..]),
        (next, &b"body"[..])
    );
    let nothing = decoded_whole(BZIP2, &open_bzip2(), &bzip2_of(&[]), 100, 1);
    assert_eq!((nothing.answers[0], nothing.made.len()), (4, 0));
}

#[test]
fn a_wrong_byte_of_a_bzip2_mark_is_passed_over_when_the_program_asks_again() {
    let mut stream = bzip2_of(&[b"body"]);
    stream.insert(6, b'?');
    stream.insert(3, b'0');
    stream.splice(0..0, *b"??");
    let decoded = decoded_whole(BZIP2, &open_bzip2(), &stream, 100, 5);
    let (no_bzip2, damaged) = (negative(-5), negative(-4));
    assert_eq!(decoded.answers, [no_bzip2, no_bzip2, no_bzip2, damaged, 4]);
    assert_eq!(decoded.made, b"body");
}

fn one_block(raw: &[u8], sum: u32) -> Vec<u8> {
    let mut bits = starts(1);
    add_a_block(&mut bits, &symbols_of(raw), sum);
    ended(bits, &[sum])
}

#[test]
fn a_block_whose_sum_is_wrong_is_given_and_its_complement_passes_the_second_time() {
    let inverted = one_block(b"body", !sum_of(b"body"));
    let decoded = decoded_whole(BZIP2, &open_bzip2(), &inverted, 100, 2);
    assert_eq!(decoded.answers, [negative(-4), 4]);
    assert_eq!(decoded.made, b"body");
    let wrong = one_block(b"body", 7);
    let decoded = decoded_whole(BZIP2, &open_bzip2(), &wrong, 100, 4);
    assert_eq!(decoded.answers, [negative(-4); 4]);
    assert_eq!(decoded.made, b"body");
}

#[test]
fn a_block_that_ends_in_a_run_without_its_count_loses_what_the_call_made_of_it() {
    let raw = [text(500), b"zzzz".to_vec()].concat();
    let stream = one_block(&raw, 7);
    let mut script = Script::with_pipes_of(stream.len(), 1_000);
    script.asks(on_pipes(PipeCall::BytesWereWritten, &[TARGET, 900]));
    script.feeds(stream.len()).asks(open_bzip2());
    let first = script.asks(decode(BZIP2));
    script.asks(on_pipes(PipeCall::BytesWereRead, &[TARGET, 1_000]));
    script.asks(decode(BZIP2));
    script.unread_in_the_target();
    script.asks(decode(BZIP2));
    script.unread_in_the_source();
    let answers = script.answers_over(&stream);
    let damaged = negative(-4);
    assert_eq!(answers[first..first + 3], [0, 0, damaged]);
    assert_eq!(answers[first + 3..first + 5], [0, damaged]);
    assert!(answers[first + 5] > 0);
}

#[test]
fn a_bzip2_stream_damaged_inside_a_block_says_so_for_ever_and_moves_nothing() {
    let mut damaged = symbols_of(b"body");
    damaged.origin = 4;
    let mut bits = starts(1);
    add_a_block(&mut bits, &damaged, 0);
    let mut stream = ended(bits, &[]);
    stream.extend(bzip2_of(&[b"next"]));
    let left = decoded_whole(BZIP2, &open_bzip2(), &stream, 100, 1).left_unread;
    let decoded = decoded_whole(BZIP2, &open_bzip2(), &stream, 100, 5);
    assert_eq!(decoded.answers, [negative(-4); 5]);
    assert_eq!((decoded.left_unread, decoded.made.len()), (left, 0));
}

#[test]
fn a_block_filled_by_one_long_run_is_held_and_paid_for_before_it_is_sorted() {
    let mut filled = symbols_of(b"a");
    filled.coded = run_symbols(900_000);
    filled.coded.push(2);
    let mut bits = starts(9);
    add_a_block(&mut bits, &filled, 7);
    let stream = ended(bits, &[7]);
    assert!(stream.len() < 60);
    let mut script = Script::with_pipes_of(stream.len(), 1);
    script.feeds(stream.len()).asks(open_bzip2());
    script.asks(decode(BZIP2));
    let whole = script.ran_over(&stream);
    assert_finished(&whole);
    assert!(whole.run.work > 500_000, "{}", whole.run.work);
    for (buffers, decoder_memory, end) in [
        (2 * MIB, 64 * MIB, OUT_OF_BUFFERS),
        (64 * MIB, 2 * MIB, OUT_OF_DECODER_MEMORY),
    ] {
        let decoder_memory = DecoderMemory::of_its_own(decoder_memory);
        let ran = script.ran_within(&stream, buffers, &decoder_memory);
        assert_eq!(ran.run.end, end);
    }
}

#[test]
fn a_decoder_that_runs_out_of_work_leaves_none_of_it_uncounted() {
    let body = text(200_000);
    for (calls, open, stream) in [
        (LZMA, open_lzma(), lzma_of(&body, 1 << 16, Size::NotTold)),
        (INFLATE, open_inflate(15), zlib_of(&body)),
        (BZIP2, open_bzip2(), bzip2_of(&[&body[..3_000]])),
    ] {
        let mut script = Script::with_pipes_of(stream.len(), body.len());
        script.feeds(stream.len()).asks(open);
        let before = script.ran_over(&stream).run.work;
        script.asks(decode(calls));
        let whole = script.ran_over(&stream).run.work;
        for work in [before.midpoint(whole), whole - (whole - before) / 8] {
            let bounds = ProgramBounds { work, ..BOUNDS };
            let ran = script.ran_bounded_by(&stream, bounds);
            assert_eq!(
                (ran.run.end, ran.run.work),
                (RunEnd::LimitReached(ProgramLimit::Work), work)
            );
        }
    }
}
