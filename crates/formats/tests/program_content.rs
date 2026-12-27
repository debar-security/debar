#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

#[path = "modules/x86_instruction_form.rs"]
mod x86_instruction_form;

use debar_formats::{
    ContentCollected, DecoderMemory, ExecutableFacts, ExecutableSectionFacts, ObjectOrigin,
    ProgramBounds, ProgramBuffersInMemory, ProgramFault, ProgramHost, ProgramRun, RunEnd,
    ScanTimeCharge, ScriptsOfARun, TriggerFacts, run_program_charged,
};
use debar_image::{
    Argument, ArgumentRange, ContentKinds, ContentScannedAs, Fact, FactField, FactRegion,
    GlobalSpan, HandBackAnswers, HookRules, HostCall, NameClasses, ObjectKind, Operand,
    PointerNumbering, ProgramBody, ProgramFunction, ProgramGlobals, ProgramInstruction as I,
    ProgramKind, ProgramRules, SectionRecord, SignatureProgram, SignatureProgramId,
    SignaturePrograms, Width, build_program_section,
};
use debar_matching::WorkMeter;
use x86_instruction_form::form;

const GLOBALS: i32 = 7;
const FIRST_BUFFER: i32 = 8;
const FACTS: i32 = 5;
const FAILED: u32 = u32::MAX;
const PASSED_OVER: u32 = 12;
const PASSED_OVER_FROM: u32 = 6;
const READ_INTO: u32 = 0;
const READ_INTO_BYTES: u32 = 4_096;
const CONSTANTS_AT: u32 = 80;
const RECORD_AT: u32 = 16;
const WORK: u64 = 100_000;
const FROM_THE_START: u32 = 0;
const FROM_THE_POSITION: u32 = 1;
const FROM_THE_END: u32 = 2;
const RECOGNISED: u32 = 0;
const NO_KIND_OF_ITS_OWN: u32 = 1;
const PASSED_OVER_KIND: u32 = 5;
const TEXT_KIND: u32 = 9;
const PAST_THE_LAST_KIND: u32 = 10;
const OBJECT: &[u8] = b"0123456789abcdefghijklmnopqrstuvwxyz";
const OBJECT_LENGTH: u32 = 36;
const HEADER_BYTES: u32 = 64;

fn rules() -> ProgramRules {
    ProgramRules {
        hooks: HookRules {
            hand_back_answers: HandBackAnswers {
                scanned: 0,
                too_deep: 23,
                passed_over: PASSED_OVER,
                passed_over_from: PASSED_OVER_FROM,
            },
            content_kinds: ContentKinds {
                by_ascending_number: vec![
                    (RECOGNISED, ContentScannedAs::WhatItIsRecognisedAs),
                    (PASSED_OVER_KIND, ContentScannedAs::Nothing),
                    (TEXT_KIND, ContentScannedAs::Given(ObjectKind::Text)),
                ],
                last_number: TEXT_KIND,
            },
            ..HookRules::default()
        },
        pointers: PointerNumbering {
            globals: GLOBALS,
            first_buffer: FIRST_BUFFER,
            first_frame: -1,
            frame_step: -1,
            renumbered_on_return: true,
        },
        facts: vec![FactRegion {
            number: FACTS,
            bytes: 4,
            fields: vec![FactField {
                fact: Fact::ObjectLength,
                offset: 0,
                width: Width::Word,
                count: 1,
                absent: 0,
            }],
        }],
        section_record: SectionRecord {
            bytes: 4,
            fields: vec![FactField {
                fact: Fact::ObjectLength,
                offset: 0,
                width: Width::Word,
                count: 1,
                absent: 0,
            }],
        },
        instruction_record: form(),
        largest_buffer: 1 << 30,
        most_active_frames: 100,
        largest_frame: 65_535,
        name_classes: NameClasses::default(),
    }
}

#[derive(Debug, Clone, Copy)]
enum Step {
    Write(&'static [u8]),
    Seek(i32, u32),
    Read(u32),
    FirstWordRead,
    Find(&'static [u8]),
    FindWithin(&'static [u8], u32),
    ByteAt(u32),
    Number,
    Decode,
    Length,
    Switch(u32),
    HandBack,
    ChooseKind(u32),
    Name(&'static [u8]),
    OffsetOf(u32),
    LengthInASectionRecord,
    ReadThroughABuffer(u32),
    LastWordOfTheBuffer(u32),
    Fault,
}

struct Script {
    globals: Vec<u8>,
    constants: Vec<u64>,
    arguments: Vec<Argument>,
    instructions: Vec<I>,
}

impl Script {
    fn global(&mut self, bytes: &[u8]) -> Operand {
        let at = u32::try_from(self.globals.len()).unwrap();
        self.globals.extend_from_slice(bytes);
        self.globals.push(0);
        self.pointer(GLOBALS, at)
    }

    fn pointer(&mut self, region: i32, offset: u32) -> Operand {
        self.constant((u64::from(region.cast_unsigned()) << 32) | u64::from(offset))
    }

    fn constant(&mut self, value: u64) -> Operand {
        self.constants.push(value);
        Operand::Frame(CONSTANTS_AT + 8 * u32::try_from(self.constants.len() - 1).unwrap())
    }

    fn host(&mut self, call: HostCall, given: &[(Operand, Width)]) {
        let first = u32::try_from(self.arguments.len()).unwrap();
        self.arguments
            .extend(given.iter().map(|(value, width)| Argument {
                value: *value,
                width: *width,
                to: 0,
            }));
        self.instructions.push(I::Host {
            call,
            width: Width::Word,
            destination: 0,
            arguments: ArgumentRange {
                first,
                count: u32::try_from(given.len()).unwrap(),
            },
        });
    }

    fn bytes(&mut self, call: HostCall, bytes: &[u8], limit: Option<u32>) {
        let pointer = self.global(bytes);
        let length = self.constant(u64::try_from(bytes.len()).unwrap());
        let mut given = vec![(pointer, Width::Double), (length, Width::Word)];
        if let Some(limit) = limit {
            given.push((self.constant(u64::from(limit)), Width::Word));
        }
        self.host(call, &given);
    }

    fn words(&mut self, call: HostCall, words: &[u32]) {
        let given: Vec<_> = words
            .iter()
            .map(|word| (self.constant(u64::from(*word)), Width::Word))
            .collect();
        self.host(call, &given);
    }

    fn loading(&mut self, address: Operand) {
        self.instructions.push(I::Load {
            width: Width::Word,
            destination: 0,
            address,
        });
    }

    fn step(&mut self, step: Step) {
        match step {
            Step::Write(bytes) => self.bytes(HostCall::WriteContent, bytes, None),
            Step::Seek(offset, whence) => {
                self.words(HostCall::SeekObject, &[offset.cast_unsigned(), whence]);
            }
            Step::Read(size) => {
                let into = self.pointer(GLOBALS, READ_INTO);
                let size = self.constant(u64::from(size));
                self.host(
                    HostCall::ReadObject,
                    &[(into, Width::Double), (size, Width::Word)],
                );
            }
            Step::FirstWordRead => {
                let held = self.pointer(GLOBALS, READ_INTO);
                self.loading(held);
            }
            Step::Find(needle) => self.bytes(HostCall::FindInObject, needle, None),
            Step::FindWithin(needle, limit) => {
                self.bytes(HostCall::FindInObjectWithin, needle, Some(limit));
            }
            Step::ByteAt(offset) => self.words(HostCall::ObjectByteAt, &[offset]),
            Step::Number => self.words(HostCall::ReadNumber, &[10, 0]),
            Step::Decode => {
                let size = self.constant(64);
                self.host(
                    HostCall::DecodeInstruction,
                    &[
                        (Operand::FrameAddress(RECORD_AT), Width::Double),
                        (size, Width::Word),
                    ],
                );
            }
            Step::Length => {
                let length = self.pointer(FACTS, 0);
                self.loading(length);
            }
            Step::Switch(to) => self.words(HostCall::SwitchInput, &[to]),
            Step::HandBack => self.host(HostCall::HandBackContent, &[]),
            Step::ChooseKind(number) => self.words(HostCall::ChooseContentKind, &[number]),
            Step::Name(name) => self.bytes(HostCall::ReportDetection, name, None),
            Step::OffsetOf(address) => {
                self.words(HostCall::ExecutableOffsetOfAnAddress, &[address]);
            }
            Step::LengthInASectionRecord => {
                let record = self.pointer(GLOBALS, READ_INTO);
                let number = self.constant(0);
                self.host(
                    HostCall::ExecutableSection,
                    &[(record, Width::Double), (number, Width::Word)],
                );
                self.loading(record);
            }
            Step::ReadThroughABuffer(size) => {
                self.words(HostCall::AllocateBuffer, &[size]);
                let into = self.pointer(FIRST_BUFFER, 0);
                let size = self.constant(u64::from(size));
                self.host(
                    HostCall::ReadObject,
                    &[(into, Width::Double), (size, Width::Word)],
                );
            }
            Step::LastWordOfTheBuffer(size) => {
                let last = self.pointer(FIRST_BUFFER, size - 4);
                self.loading(last);
            }
            Step::Fault => self.instructions.push(I::Abort),
        }
    }
}

fn run_over(object: &[u8], steps: &[Step], content: &mut ContentCollected) -> ProgramRun {
    let mut script = Script {
        globals: vec![0; usize::try_from(READ_INTO_BYTES).unwrap()],
        constants: Vec::new(),
        arguments: Vec::new(),
        instructions: Vec::new(),
    };
    for step in steps {
        script.step(*step);
    }
    script.instructions.push(I::Return {
        width: Width::Word,
        value: Operand::Frame(0),
    });
    let section = build_program_section(
        &rules(),
        &[SignatureProgram {
            identifier: "test".to_owned(),
            kind: ProgramKind::Logical,
            from_signed_container: false,
            triggered: true,
            proven_inert: false,
            body: Some(ProgramBody {
                globals: ProgramGlobals {
                    length: u32::try_from(script.globals.len()).unwrap(),
                    spans: vec![GlobalSpan {
                        offset: 0,
                        bytes: script.globals,
                    }],
                },
                functions: vec![ProgramFunction {
                    frame_bytes: CONSTANTS_AT + 8 * u32::try_from(script.constants.len()).unwrap(),
                    constants_at: CONSTANTS_AT,
                    constants: script.constants,
                    instructions: script.instructions,
                    arguments: script.arguments,
                }],
            }),
        }],
    )
    .unwrap();
    let programs = SignaturePrograms::read(&section).unwrap();
    let index = programs.index().unwrap();
    let program = index.program(SignatureProgramId(0)).unwrap();
    run_program_charged(
        index.rules(),
        program.code.as_ref().unwrap(),
        &object,
        TriggerFacts {
            counts: &[],
            first_offsets: &[],
        },
        ProgramBounds {
            work: WORK,
            state_bytes: 1 << 20,
        },
        ScanTimeCharge {
            meter: &WorkMeter::unlimited(),
            units_for_program_work: 1,
        },
        ProgramHost {
            executable: Some(&ExecutableFacts {
                header_bytes: HEADER_BYTES,
                sections: vec![ExecutableSectionFacts::default()],
                ..ExecutableFacts::default()
            }),
            origin: ObjectOrigin::AsGiven,
            settings: &[],
            buffers: &ProgramBuffersInMemory::bounded_by(None),
            content,
            decoder_memory: DecoderMemory::of_its_own(u64::MAX),
            scripts: ScriptsOfARun::default(),
        },
    )
    .unwrap()
}

fn last_answer(steps: &[Step]) -> u32 {
    match run_over(OBJECT, steps, &mut ContentCollected::default()).end {
        RunEnd::Finished { result, .. } => result,
        other => panic!("{steps:?} did not finish: {other:?}"),
    }
}

fn answers(before: &[Step], asked: &[Step]) -> Vec<u32> {
    (1..=asked.len())
        .map(|count| last_answer(&[before, &asked[..count]].concat()))
        .collect()
}

#[test]
fn a_program_reads_what_it_wrote_as_its_input_until_it_turns_back() {
    use Step::{ByteAt, Find, FirstWordRead, Length, Read, Seek, Switch, Write};
    assert_eq!(
        answers(
            &[Write(b"written!abc")],
            &[
                Length,
                Switch(1),
                Length,
                Read(4),
                FirstWordRead,
                Find(b"abc"),
                Find(b"0123"),
                ByteAt(10),
                ByteAt(11),
                Seek(0, FROM_THE_END),
                Read(4),
                Switch(0),
                Length,
                Seek(0, FROM_THE_POSITION),
                ByteAt(10),
            ]
        ),
        [
            OBJECT_LENGTH,
            0,
            11,
            4,
            u32::from_le_bytes(*b"writ"),
            8,
            FAILED,
            u32::from(b'c'),
            FAILED,
            11,
            0,
            0,
            OBJECT_LENGTH,
            11,
            u32::from(b'a'),
        ]
    );
}

#[test]
fn a_program_with_nothing_left_to_hand_back_keeps_reading_the_object() {
    use Step::{HandBack, Length, Switch, Write};
    for before in [
        vec![],
        vec![Write(b"")],
        vec![Write(b"written"), HandBack],
        vec![
            Step::ChooseKind(PASSED_OVER_KIND),
            Write(b"written"),
            HandBack,
        ],
    ] {
        assert_eq!(
            answers(&before, &[Switch(1), Length, Switch(0), Length]),
            [FAILED, OBJECT_LENGTH, 0, OBJECT_LENGTH],
            "{before:?}"
        );
    }
}

#[test]
fn a_position_past_the_end_of_the_new_input_is_kept_and_only_a_seek_leaves_it() {
    use Step::{Decode, Find, FindWithin, Number, Read, Seek, Switch, Write};
    let before = [Seek(20, FROM_THE_START), Write(b"written!abc"), Switch(1)];
    for (asked, answer) in [
        (Read(1), FAILED),
        (Read(0), 0),
        (Read(READ_INTO_BYTES), FAILED),
        (Seek(0, FROM_THE_POSITION), FAILED),
        (Seek(-10, FROM_THE_POSITION), 10),
        (Seek(i32::MIN, FROM_THE_POSITION), FAILED),
        (Seek(i32::MAX, FROM_THE_POSITION), FAILED),
        (Find(b"abc"), FAILED),
        (FindWithin(b"abc", u32::MAX >> 1), FAILED),
        (Number, FAILED),
        (Decode, FAILED),
    ] {
        assert_eq!(answers(&before, &[asked]), [answer], "{asked:?}");
    }
    assert_eq!(
        answers(&before, &[Switch(0), Seek(0, FROM_THE_POSITION)]),
        [0, 20]
    );
}

#[test]
fn what_is_written_while_it_is_read_is_seen_only_after_turning_back_and_switching_again() {
    use Step::{ByteAt, Length, Switch, Write};
    assert_eq!(
        answers(
            &[Write(b"first"), Switch(1)],
            &[
                Write(b"second"),
                Length,
                ByteAt(5),
                Switch(1),
                Length,
                ByteAt(5),
                Switch(0),
                Switch(u32::MAX),
                Length,
                ByteAt(5),
            ]
        ),
        [6, 5, FAILED, 0, 5, FAILED, 0, 0, 11, u32::from(b's'),]
    );
}

#[test]
fn content_handed_back_while_it_is_read_stays_as_it_was_until_the_program_turns_back() {
    use Step::{ByteAt, HandBack, Length, Switch, Write};
    assert_eq!(
        answers(
            &[Write(b"first"), Switch(1), Write(b"+more"), HandBack],
            &[
                Length,
                ByteAt(0),
                ByteAt(5),
                Write(b"SECOND"),
                ByteAt(0),
                HandBack,
                ByteAt(0),
                Switch(1),
                Switch(0),
                Length,
                Switch(1),
            ]
        ),
        [
            5,
            u32::from(b'f'),
            FAILED,
            6,
            u32::from(b'f'),
            0,
            u32::from(b'f'),
            0,
            0,
            OBJECT_LENGTH,
            FAILED,
        ]
    );
}

#[test]
fn content_passed_over_while_it_is_read_can_no_longer_be_read() {
    use Step::{ByteAt, ChooseKind, HandBack, Read, Switch, Write};
    assert_eq!(
        answers(
            &[
                ChooseKind(PASSED_OVER_KIND),
                Write(b"first!"),
                Switch(1),
                Read(1),
            ],
            &[
                HandBack,
                ByteAt(0),
                Read(1),
                Write(b"SECOND"),
                ByteAt(0),
                Read(1),
                Switch(0),
                Switch(1),
                ByteAt(0),
            ]
        ),
        [
            PASSED_OVER,
            FAILED,
            FAILED,
            6,
            FAILED,
            FAILED,
            0,
            0,
            u32::from(b'S'),
        ]
    );
}

#[test]
fn handed_back_content_is_scanned_as_the_kind_last_chosen() {
    use Step::{ChooseKind, HandBack, Write};
    let mut content = ContentCollected::default();
    let run = run_over(
        OBJECT,
        &[
            Write(b"recognised"),
            HandBack,
            Write(b"text"),
            ChooseKind(TEXT_KIND),
            HandBack,
            ChooseKind(PAST_THE_LAST_KIND),
            Write(b"still text"),
            HandBack,
            ChooseKind(PASSED_OVER_KIND),
            Write(b"passed over"),
            HandBack,
            ChooseKind(NO_KIND_OF_ITS_OWN),
            Write(b"without a kind"),
            HandBack,
            ChooseKind(RECOGNISED),
            Write(b"left"),
        ],
        &mut content,
    );
    assert!(matches!(run.end, RunEnd::Finished { .. }), "{run:?}");
    let text = ContentScannedAs::Given(ObjectKind::Text);
    assert_eq!(
        content.handed_back,
        [
            (
                ContentScannedAs::WhatItIsRecognisedAs,
                b"recognised".to_vec()
            ),
            (text, b"text".to_vec()),
            (text, b"still text".to_vec()),
            (
                ContentScannedAs::Given(ObjectKind::Untyped),
                b"without a kind".to_vec()
            ),
        ]
    );
    assert_eq!(content.written, b"left");
}

#[test]
fn choosing_a_kind_fails_only_past_the_last_number() {
    for (number, answer) in [
        (RECOGNISED, 0),
        (NO_KIND_OF_ITS_OWN, 0),
        (PASSED_OVER_KIND, 0),
        (TEXT_KIND, 0),
        (PAST_THE_LAST_KIND, FAILED),
        (u32::MAX >> 1, FAILED),
        (u32::MAX, FAILED),
    ] {
        assert_eq!(last_answer(&[Step::ChooseKind(number)]), answer, "{number}");
    }
}

#[test]
fn reading_what_was_written_is_charged_as_reading_the_object() {
    use Step::{Read, Switch, Write};
    static WRITTEN: [u8; 2_000] = [b'x'; 2_000];
    let work = |steps: &[Step]| run_over(&WRITTEN, steps, &mut ContentCollected::default()).work;
    let reading = |before: &[Step]| work(&[before, &[Read(2_000)]].concat()) - work(before);
    let of_the_object = reading(&[Write(&WRITTEN)]);
    let of_what_was_written = reading(&[Write(&WRITTEN), Switch(1)]);
    assert_eq!(of_the_object, of_what_was_written);
    assert!(of_the_object > 2_000 / 123);
}

#[test]
fn a_run_that_faults_tells_the_name_it_had_given() {
    use Step::{Fault, Name};
    for (steps, name) in [
        (vec![Fault], None),
        (
            vec![Name(b"Test.Before"), Fault],
            Some(b"Test.Before".to_vec()),
        ),
    ] {
        let run = run_over(OBJECT, &steps, &mut ContentCollected::default());
        assert_eq!(run.end, RunEnd::Fault(ProgramFault::Abort));
        assert_eq!(run.named_before_its_fault, name, "{steps:?}");
    }
    let finished = run_over(
        OBJECT,
        &[Name(b"Test.Finished")],
        &mut ContentCollected::default(),
    );
    assert_eq!(finished.named_before_its_fault, None);
}

const NO_OPERATION: u8 = 0x90;
const TAKES_FOUR_BYTES_MORE: u8 = 0xb8;
const PAST_A_PIECE: u32 = 5_000;

fn leaked(bytes: Vec<u8>) -> &'static [u8] {
    Box::leak(bytes.into_boxed_slice())
}

#[test]
fn while_it_is_turned_each_call_reads_what_was_written_as_far_as_that_goes() {
    use Step::{
        Decode, LastWordOfTheBuffer, LengthInASectionRecord, Number, OffsetOf, ReadThroughABuffer,
        Seek, Switch, Write,
    };
    let shorter = leaked([&[NO_OPERATION; 20][..], &[TAKES_FOUR_BYTES_MORE]].concat());
    let longer = leaked([&[b'.'; 30][..], b"77", &[NO_OPERATION; 14]].concat());
    let ending_in_digits = leaked([&[b'.'; 24][..], b"0000000000000077"].concat());
    let past_a_piece = leaked([&vec![b'.'; 4_996][..], b"LAST"].concat());
    for (case, written, asked, answer) in [
        ("an instruction's bytes", shorter, vec![Decode], 1),
        (
            "an instruction cut at the end of a shorter content",
            shorter,
            vec![Seek(20, FROM_THE_START), Decode],
            FAILED,
        ),
        (
            "an instruction past the object's end",
            longer,
            vec![Seek(40, FROM_THE_START), Decode],
            41,
        ),
        (
            "a number and the bytes looked through for it",
            longer,
            vec![Number],
            77,
        ),
        (
            "a number whose digits end with a longer content",
            ending_in_digits,
            vec![Number],
            77,
        ),
        (
            "a number with less than a window left in a shorter content",
            shorter,
            vec![Seek(6, FROM_THE_START), Number],
            FAILED,
        ),
        (
            "an address of the header past the object's end",
            longer,
            vec![OffsetOf(45)],
            45,
        ),
        (
            "an address of the header past the end of what was written",
            longer,
            vec![OffsetOf(46)],
            FAILED,
        ),
        (
            "the length a section's record gives",
            longer,
            vec![LengthInASectionRecord],
            46,
        ),
        (
            "a read into a buffer, piece by piece",
            past_a_piece,
            vec![ReadThroughABuffer(PAST_A_PIECE)],
            PAST_A_PIECE,
        ),
        (
            "the last piece read into a buffer",
            past_a_piece,
            vec![
                ReadThroughABuffer(PAST_A_PIECE),
                LastWordOfTheBuffer(PAST_A_PIECE),
            ],
            u32::from_le_bytes(*b"LAST"),
        ),
    ] {
        let turned = [&[Write(written), Switch(1)][..], &asked].concat();
        assert_eq!(last_answer(&turned), answer, "{case}");
        let turned_back = [&[Write(written), Switch(1), Switch(0)][..], &asked].concat();
        let never_turned = [&[Write(written)][..], &asked].concat();
        assert_eq!(
            last_answer(&turned_back),
            last_answer(&never_turned),
            "{case}, of the object"
        );
    }
}

#[test]
fn turning_is_charged_beside_the_call_that_asks_for_it() {
    use Step::{ChooseKind, Switch, Write};
    const TURNING: u64 = 4;
    let work = |asked: [Step; 2]| {
        let steps = [&[Write(b"written")][..], &asked].concat();
        run_over(OBJECT, &steps, &mut ContentCollected::default()).work
    };
    assert_eq!(
        work([Switch(1), Switch(0)]) - work([ChooseKind(1), ChooseKind(0)]),
        2 * TURNING
    );
}

#[test]
fn content_too_short_to_be_scanned_is_not_told_as_passed_over() {
    use Step::{ChooseKind, HandBack, Write};
    for (content, answer) in [
        (&b""[..], 0),
        (b"1", 0),
        (b"12345", 0),
        (b"123456", PASSED_OVER),
        (b"1234567", PASSED_OVER),
    ] {
        assert_eq!(
            last_answer(&[ChooseKind(PASSED_OVER_KIND), Write(content), HandBack]),
            answer,
            "{} bytes",
            content.len()
        );
    }
}
