#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

#[path = "modules/program_of_calls.rs"]
mod program_of_calls;
#[path = "modules/x86_instruction_form.rs"]
mod x86_instruction_form;

use std::io::Write;

use debar_formats::{
    DecoderMemory, Limit, ProgramBounds, ProgramBuffersInMemory, ProgramLimit, RunEnd,
};
use debar_image::{HostCall, PipeCall, StreamCall};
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
