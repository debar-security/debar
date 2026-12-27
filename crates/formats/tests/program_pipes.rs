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

use debar_formats::{
    DecoderMemory, Limit, ProgramBounds, ProgramBuffers, ProgramBuffersInMemory, ProgramFault,
    ProgramLimit, RunEnd, ScriptsOfARun,
};
use debar_image::{HostCall, PipeCall};
use program_of_calls::{FIRST_BUFFER, Given, Ran, RunsWithin, Step, ran};

const FAILED: u32 = u32::MAX;
const MOST_OFFERED: u32 = 8_192;
const PAGE: u64 = 4_096;
const BOUNDS: ProgramBounds = ProgramBounds {
    work: 100_000_000,
    state_bytes: 32 << 20,
};

fn asks(call: PipeCall, words: &[u32]) -> Step {
    let words = words.iter().map(|word| Given::Word(*word)).collect();
    Step::Asks(HostCall::OnPipes(call), words)
}

fn new_pipe(length: u32) -> Step {
    asks(PipeCall::MakePipe, &[length])
}

fn over_the_input(at: u32) -> Step {
    asks(PipeCall::MakePipeOverInput, &[at])
}

fn unread(pipe: u32) -> Step {
    asks(PipeCall::UnreadBytes, &[pipe])
}

fn room(pipe: u32) -> Step {
    asks(PipeCall::RoomToWrite, &[pipe])
}

fn point_to_unread(pipe: u32, length: u32) -> Step {
    asks(PipeCall::PointToUnread, &[pipe, length])
}

fn point_to_room(pipe: u32, length: u32) -> Step {
    asks(PipeCall::PointToRoom, &[pipe, length])
}

fn was_read(pipe: u32, bytes: u32) -> Step {
    asks(PipeCall::BytesWereRead, &[pipe, bytes])
}

fn was_written(pipe: u32, bytes: u32) -> Step {
    asks(PipeCall::BytesWereWritten, &[pipe, bytes])
}

fn finish(pipe: u32) -> Step {
    asks(PipeCall::FinishPipe, &[pipe])
}

fn buffer(length: u32) -> Step {
    Step::Asks(HostCall::AllocateBuffer, vec![Given::Word(length)])
}

fn writes(bytes: &[u8]) -> Step {
    let length = Given::Word(u32::try_from(bytes.len()).unwrap());
    Step::Asks(
        HostCall::WriteContent,
        vec![Given::Bytes(bytes.to_vec()), length],
    )
}

fn reads_what_it_wrote(is_turned: bool) -> Step {
    Step::Asks(
        HostCall::SwitchInput,
        vec![Given::Word(u32::from(is_turned))],
    )
}

fn within(buffers: &dyn ProgramBuffers, bounds: ProgramBounds) -> RunsWithin<'_> {
    RunsWithin {
        buffers,
        bounds,
        decoder_memory: DecoderMemory::of_its_own(u64::MAX),
        scripts: ScriptsOfARun::default(),
    }
}

fn ran_over(object: &[u8], steps: &[Step]) -> Ran {
    ran(
        steps,
        object,
        within(&ProgramBuffersInMemory::bounded_by(None), BOUNDS),
    )
}

fn finished_over(object: &[u8], steps: &[Step]) -> Ran {
    let ran = ran_over(object, steps);
    assert!(
        matches!(ran.run.end, RunEnd::Finished { .. }),
        "{:?}",
        ran.run.end
    );
    ran
}

fn words(answers: &[u64]) -> Vec<u32> {
    answers
        .iter()
        .map(|answer| u32::try_from(answer & u64::from(u32::MAX)).unwrap())
        .collect()
}

fn answers_over(object: &[u8], asked: &[(Step, u32)]) {
    let steps: Vec<Step> = asked.iter().map(|(step, _)| step.clone()).collect();
    let expected: Vec<u32> = asked.iter().map(|(_, answer)| *answer).collect();
    assert_eq!(words(&finished_over(object, &steps).answers), expected);
}

fn end_within(most_buffer_bytes: u64, state_bytes: u64, object: &[u8], steps: &[Step]) -> RunEnd {
    let buffers = ProgramBuffersInMemory::bounded_by(Some(most_buffer_bytes));
    let bounds = ProgramBounds {
        state_bytes,
        ..BOUNDS
    };
    ran(steps, object, within(&buffers, bounds)).run.end
}

fn is_finished(end: &RunEnd) -> bool {
    matches!(end, RunEnd::Finished { .. })
}

const OUT_OF_BUFFERS: RunEnd = RunEnd::LimitReached(ProgramLimit::Buffers(Limit::ProgramBuffers));
const USED_WHAT_IS_NOT_ITS_OWN: RunEnd = RunEnd::Fault(ProgramFault::OutsideRegion);

#[test]
fn only_a_pipe_that_is_made_takes_a_number() {
    answers_over(
        b"abcd",
        &[
            (new_pipe(0), FAILED),
            (new_pipe(FAILED), FAILED),
            (new_pipe((1 << 30) + 1), FAILED),
            (over_the_input(4), FAILED),
            (over_the_input(FAILED), FAILED),
            (new_pipe(1 << 30), 0),
            (over_the_input(3), 1),
            (new_pipe(1), 2),
            (room(0), 1 << 30),
            (unread(1), 1),
            (room(1), 0),
            (room(2), 1),
        ],
    );
}

#[test]
fn a_pipe_that_is_not_there_holds_nothing_and_refuses_to_move() {
    for pipe in [0, 7, FAILED] {
        answers_over(
            b"abcd",
            &[
                (unread(pipe), 0),
                (room(pipe), 0),
                (point_to_unread(pipe, 1), 0),
                (point_to_room(pipe, 1), 0),
                (was_read(pipe, 0), FAILED),
                (was_written(pipe, 0), FAILED),
                (finish(pipe), FAILED),
            ],
        );
    }
}

#[test]
fn a_pipes_places_wrap_and_stop_at_what_is_written_and_at_its_length() {
    let back = |bytes: u32| 0u32.wrapping_sub(bytes);
    answers_over(
        b"",
        &[
            (new_pipe(100), 0),
            (was_read(0, 1), FAILED),
            (was_written(0, 60), 0),
            (was_read(0, 50), 0),
            (unread(0), 10),
            (was_read(0, back(10)), 0),
            (unread(0), 20),
            (was_written(0, back(30)), 0),
            (unread(0), 0),
            (room(0), 70),
            (was_read(0, 1), FAILED),
            (was_written(0, 1_000), 0),
            (room(0), 0),
            (unread(0), 60),
            (was_read(0, 1_000), 0),
            (room(0), 100),
            (unread(0), 0),
        ],
    );
}

#[test]
fn a_pointer_reaches_the_length_it_was_asked_with_and_takes_the_next_buffers_number() {
    let steps = [
        buffer(4),
        new_pipe(9),
        point_to_room(0, 0),
        point_to_room(0, 10),
        point_to_room(0, 9),
        point_to_unread(0, 1),
        Step::Pokes(4, 3, b'z'),
        was_written(0, 4),
        point_to_unread(0, 5),
        point_to_unread(0, 4),
        buffer(1),
        Step::Shows(9, 0, 4),
    ];
    let Ran {
        answers, content, ..
    } = finished_over(b"", &steps);
    let numbered = |number: u64| (FIRST_BUFFER + number) << 32;
    assert_eq!(answers[0], numbered(0));
    assert_eq!(answers[2..6], [0, 0, numbered(1), 0]);
    assert_eq!(answers[8..11], [0, numbered(2), numbered(3)]);
    assert_eq!(content.written, b"\0\0\0z");
    for (pointer, at) in [(4, 9), (9, 4)] {
        let mut past_it = steps.to_vec();
        past_it.push(Step::Shows(pointer, at, 1));
        assert_eq!(ran_over(b"", &past_it).run.end, USED_WHAT_IS_NOT_ITS_OWN);
    }
}

#[test]
fn a_call_reads_into_a_pipe_through_a_pointer_and_out_of_the_input_through_another() {
    let steps = [
        new_pipe(8),
        point_to_room(0, 5),
        Step::Asks(HostCall::ReadObject, vec![Given::Answer(1), Given::Word(5)]),
        was_written(0, 5),
        point_to_unread(0, 5),
        Step::Shows(4, 1, 4),
        over_the_input(5),
        point_to_unread(1, 3),
        Step::Asks(HostCall::ReadObject, vec![Given::Answer(7), Given::Word(2)]),
        Step::Shows(7, 0, 3),
    ];
    assert_eq!(
        finished_over(b"0123456789", &steps).content.written,
        b"1234567"
    );
}

#[test]
fn a_pointer_into_a_pipe_sees_what_is_written_there_when_the_pipe_starts_again() {
    let steps = [
        new_pipe(4),
        point_to_room(0, 4),
        Step::Pokes(1, 0, b'a'),
        was_written(0, 4),
        point_to_unread(0, 4),
        was_read(0, 4),
        point_to_room(0, 1),
        Step::Shows(4, 0, 1),
        Step::Pokes(6, 0, b'b'),
        Step::Shows(4, 0, 1),
    ];
    assert_eq!(finished_over(b"", &steps).content.written, b"ab");
}

#[test]
fn a_pipe_over_the_input_offers_a_piece_at_a_time_and_moves_by_any_amount() {
    let object = vec![b'x'; 10_000];
    answers_over(
        &object,
        &[
            (over_the_input(0), 0),
            (unread(0), MOST_OFFERED),
            (room(0), 0),
            (was_written(0, 1), FAILED),
            (was_read(0, 9_999), 0),
            (unread(0), 1),
            (was_read(0, 5_000), 0),
            (unread(0), 0),
            (point_to_unread(0, 1), 0),
            (was_read(0, 0), 0),
            (was_read(0, 0u32.wrapping_sub(14_997)), 0),
            (unread(0), MOST_OFFERED),
        ],
    );
}

#[test]
fn a_store_through_a_pointer_into_the_input_is_seen_through_that_pointer_alone() {
    let steps = [
        over_the_input(1),
        point_to_unread(0, 3),
        point_to_unread(0, 3),
        Step::Pokes(1, 1, b'Z'),
        Step::Shows(1, 0, 3),
        Step::Shows(2, 0, 3),
        point_to_unread(0, 3),
        Step::Shows(6, 0, 3),
        Step::Pokes(1, 2, b'Y'),
        Step::Shows(1, 0, 3),
    ];
    assert_eq!(
        finished_over(b"abcd", &steps).content.written,
        b"bZdbcdbcdbZY"
    );
}

#[test]
fn walking_the_input_by_pointers_holds_no_copy_of_it() {
    let object: Vec<u8> = (0..=255).cycle().take(1_000).collect();
    let mut steps = vec![over_the_input(0)];
    for _ in &object {
        let pointer = steps.len();
        steps.extend([
            point_to_unread(0, 1),
            Step::Shows(pointer, 0, 1),
            was_read(0, 1),
        ]);
    }
    let buffers = ProgramBuffersInMemory::bounded_by(Some(4 * PAGE));
    let walked = ran(&steps, &object, within(&buffers, BOUNDS));
    assert!(is_finished(&walked.run.end), "{:?}", walked.run.end);
    assert_eq!(walked.content.written, object);
}

#[test]
fn a_pipe_over_the_input_reads_what_the_program_turned_to() {
    let steps = [
        writes(b"written"),
        over_the_input(2),
        point_to_unread(0, 3),
        reads_what_it_wrote(true),
        unread(0),
        point_to_unread(0, 5),
        reads_what_it_wrote(false),
        Step::Shows(2, 0, 3),
        Step::Shows(5, 0, 5),
        unread(0),
    ];
    let Ran {
        answers, content, ..
    } = finished_over(b"object", &steps);
    assert_eq!(words(&[answers[4], answers[9]]), [5, 4]);
    assert_eq!(content.written, b"writtenjecitten");
}

#[test]
fn pointers_into_what_the_program_reads_back_share_one_copy_until_one_is_written_through() {
    let written: Vec<u8> = (0..=255).cycle().take(6_000).collect();
    let mut steps = vec![
        writes(&written),
        reads_what_it_wrote(true),
        over_the_input(0),
    ];
    let mut walked = written.clone();
    for _ in 0..1_500 {
        let pointer = steps.len();
        steps.extend([point_to_unread(0, 4), was_read(0, 4)]);
        steps.push(Step::Shows(pointer, 0, 4));
    }
    walked.extend(&written);
    let buffers = ProgramBuffersInMemory::bounded_by(Some(8 * PAGE));
    let run = ran(&steps, b"", within(&buffers, BOUNDS));
    assert!(is_finished(&run.run.end), "{:?}", run.run.end);
    assert_eq!(run.content.written, walked);

    let steps = [
        writes(b"abcd"),
        reads_what_it_wrote(true),
        over_the_input(0),
        point_to_unread(0, 4),
        point_to_unread(0, 4),
        Step::Pokes(3, 1, b'Z'),
        point_to_unread(0, 4),
        Step::Shows(3, 0, 4),
        Step::Shows(4, 0, 4),
        Step::Shows(6, 0, 4),
    ];
    assert_eq!(
        finished_over(b"", &steps).content.written,
        b"abcdaZcdabcdabcd"
    );
}

#[test]
fn a_finished_pipe_has_no_room_and_reads_the_input_from_where_it_stood() {
    let object = b"0123456789";
    answers_over(
        object,
        &[
            (new_pipe(9), 0),
            (was_written(0, 7), 0),
            (was_read(0, 4), 0),
            (finish(0), 0),
            (finish(0), 0),
            (room(0), 0),
            (was_written(0, 1), FAILED),
            (unread(0), 6),
            (was_read(0, 5), 0),
            (unread(0), 1),
        ],
    );
    let steps = [
        new_pipe(9),
        was_written(0, 7),
        was_read(0, 4),
        finish(0),
        point_to_unread(0, 6),
        Step::Shows(4, 0, 6),
    ];
    assert_eq!(finished_over(object, &steps).content.written, b"456789");
}

#[test]
fn a_pointer_into_a_finished_pipe_reads_its_bytes_until_they_are_used_again() {
    let finished = [
        new_pipe(5_000),
        point_to_room(0, 5_000),
        Step::Pokes(1, 4_999, b'q'),
        finish(0),
        Step::Shows(1, 4_999, 1),
    ];
    let within_three_pages = |more: &[Step]| {
        let steps = [&finished[..], more].concat();
        let buffers = ProgramBuffersInMemory::bounded_by(Some(3 * PAGE));
        ran(&steps, b"", within(&buffers, BOUNDS))
    };
    for uses_them_again in [new_pipe(6_000), buffer(6_000)] {
        let used_again = within_three_pages(std::slice::from_ref(&uses_them_again));
        assert!(is_finished(&used_again.run.end), "{:?}", used_again.run.end);
        assert_eq!(used_again.content.written, b"q");
        for used in [Step::Shows(1, 0, 1), Step::Pokes(1, 0, 1)] {
            let end = within_three_pages(&[uses_them_again.clone(), used]).run.end;
            assert_eq!(end, USED_WHAT_IS_NOT_ITS_OWN);
        }
    }
    assert_eq!(
        within_three_pages(&[new_pipe(8_193)]).run.end,
        OUT_OF_BUFFERS
    );
}

#[test]
fn bytes_used_again_are_zero_and_the_shortest_finished_pipe_that_is_long_enough_gives_them() {
    let steps = [
        new_pipe(3 * 4_096),
        new_pipe(4_096),
        point_to_room(0, 1),
        point_to_room(1, 1),
        Step::Pokes(2, 0, b'l'),
        Step::Pokes(3, 0, b's'),
        finish(0),
        finish(1),
        new_pipe(4_000),
        Step::Shows(2, 0, 1),
        point_to_room(2, 1),
        Step::Shows(10, 0, 1),
        finish(2),
        new_pipe(4_096),
        room(3),
        new_pipe(3 * 4_096),
        room(4),
    ];
    let buffers = ProgramBuffersInMemory::bounded_by(Some(5 * PAGE));
    let Ran {
        run,
        answers,
        content,
    } = ran(&steps, b"", within(&buffers, BOUNDS));
    assert!(is_finished(&run.end), "{:?}", run.end);
    assert_eq!(content.written, b"l\0");
    assert_eq!(words(&[answers[14], answers[16]]), [4_096, 3 * 4_096]);
}

#[test]
fn what_pipes_hold_counts_against_the_programs_buffers_before_it_is_held() {
    let two = [new_pipe(4_097), new_pipe(1)];
    assert!(is_finished(&end_within(3 * PAGE, 1 << 20, b"", &two)));
    assert_eq!(end_within(3 * PAGE - 1, 1 << 20, b"", &two), OUT_OF_BUFFERS);
    let copied = [
        over_the_input(0),
        point_to_unread(0, 4),
        Step::Pokes(1, 0, 1),
    ];
    assert!(is_finished(&end_within(
        2 * PAGE,
        1 << 20,
        b"abcd",
        &copied
    )));
    assert_eq!(end_within(PAGE, 1 << 20, b"abcd", &copied), OUT_OF_BUFFERS);
}

#[test]
fn the_number_of_pipes_is_bounded_by_the_state_each_one_holds() {
    let opened_and_finished = |times: usize| -> Vec<Step> {
        (0..times)
            .flat_map(|pipe| [new_pipe(9), finish(u32::try_from(pipe).unwrap())])
            .collect()
    };
    let end = |times| {
        let steps = opened_and_finished(times);
        let frame = 8 * u64::try_from(steps.len()).unwrap() * 2 + 64;
        end_within(8 * PAGE, frame + 88 * 100 + 48 * 8, b"", &steps)
    };
    assert!(is_finished(&end(100)));
    assert_eq!(end(101), RunEnd::LimitReached(ProgramLimit::State));
}

struct Random(u64);

impl Random {
    fn below(&mut self, most: u32) -> u32 {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        u32::try_from(self.0 >> 33).unwrap() % most
    }
}

struct PipeInWords {
    length: Option<u32>,
    read_to: u32,
    written_to: u32,
}

impl PipeInWords {
    fn unread(&self, object: u32) -> u32 {
        match self.length {
            Some(_) => self.written_to.saturating_sub(self.read_to),
            None => object.saturating_sub(self.read_to).min(MOST_OFFERED),
        }
    }

    fn answer(&mut self, call: PipeCall, bytes: u32, object: u32) -> u32 {
        match (call, self.length) {
            (PipeCall::UnreadBytes, _) => self.unread(object),
            (PipeCall::RoomToWrite, length) => length.map_or(0, |length| length - self.written_to),
            (PipeCall::BytesWereRead, None) => {
                self.read_to = self.read_to.wrapping_add(bytes);
                0
            }
            (PipeCall::BytesWereRead, Some(length)) => {
                if self.unread(object) == 0 {
                    return FAILED;
                }
                self.read_to = self.read_to.wrapping_add(bytes).min(self.written_to);
                if self.read_to == length {
                    (self.read_to, self.written_to) = (0, 0);
                }
                0
            }
            (PipeCall::BytesWereWritten, Some(length)) => {
                self.written_to = self.written_to.wrapping_add(bytes).min(length);
                0
            }
            (PipeCall::BytesWereWritten, None) => FAILED,
            (PipeCall::FinishPipe, _) => {
                self.length = None;
                0
            }
            _ => panic!("{call:?}"),
        }
    }
}

#[test]
fn pipes_moved_at_random_answer_as_their_places_say() {
    const CALLS: [PipeCall; 9] = [
        PipeCall::UnreadBytes,
        PipeCall::UnreadBytes,
        PipeCall::RoomToWrite,
        PipeCall::RoomToWrite,
        PipeCall::BytesWereRead,
        PipeCall::BytesWereRead,
        PipeCall::BytesWereWritten,
        PipeCall::BytesWereWritten,
        PipeCall::FinishPipe,
    ];
    let object = vec![0u8; 9_000];
    for seed in 0..200 {
        let mut random = Random(seed);
        let mut pipes: Vec<PipeInWords> = Vec::new();
        let mut asked = Vec::new();
        for length in [None, Some(1), Some(17), Some(5_000)] {
            let number = u32::try_from(pipes.len()).unwrap();
            asked.push((length.map_or(over_the_input(3), new_pipe), number));
            pipes.push(PipeInWords {
                length,
                read_to: if length.is_none() { 3 } else { 0 },
                written_to: 0,
            });
        }
        for _ in 0..60 {
            let pipe = random.below(4);
            let mut call = CALLS[usize::try_from(random.below(9)).unwrap()];
            if call == PipeCall::FinishPipe && random.below(4) != 0 {
                call = PipeCall::BytesWereWritten;
            }
            let near = random.below(20);
            let bytes = match random.below(6) {
                0 => near.wrapping_neg(),
                1 => 1 << 31,
                2 => u32::MAX,
                3 => random.below(9_000),
                _ => near,
            };
            let step = match call {
                PipeCall::BytesWereRead | PipeCall::BytesWereWritten => asks(call, &[pipe, bytes]),
                _ => asks(call, &[pipe]),
            };
            let expected = pipes[usize::try_from(pipe).unwrap()].answer(call, bytes, 9_000);
            asked.push((step, expected));
        }
        answers_over(&object, &asked);
    }
}
