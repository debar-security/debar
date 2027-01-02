#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::panic)]

#[path = "modules/x86_instruction_form.rs"]
mod x86_instruction_form;

use debar_formats::{
    ContentCollected, ProgramBounds, ProgramBuffersInMemory, ProgramFault, ProgramHost, ProgramRun,
    RunEnd, ScanTimeCharge, TriggerFacts, run_program_charged,
};
use debar_image::{
    Argument, ArgumentRange, Computation, GlobalSpan, HookRules, HostAnswers, HostCall, HostWord,
    Indicator, NameClasses, Operand, PointerNumbering, ProgramBody, ProgramFunction,
    ProgramGlobals, ProgramInstruction as I, ProgramKind, ProgramRules, SectionRecord,
    SignatureProgram, SignatureProgramId, SignaturePrograms, Width, build_program_section,
};
use debar_matching::WorkMeter;
use x86_instruction_form::form;

const GLOBALS: i32 = 7;
const FAILED: u32 = u32::MAX;
const VARIABLE_BYTES: u32 = 32;
const ALLOWANCE: u64 = 10_000_000;
const HOST_WORDS: [u32; 2] = [0x0a21_eaea, 0x0800_0001];

#[derive(Clone, Copy)]
enum Given {
    Number(u32),
    Global(u32),
    Null,
    Variable,
    Buffer,
}

#[derive(Clone)]
struct Asked {
    call: HostCall,
    given: Vec<Given>,
}

fn asked(call: HostCall, given: &[Given]) -> Asked {
    Asked {
        call,
        given: given.to_vec(),
    }
}

fn numbers(call: HostCall, given: &[u32]) -> Asked {
    asked(
        call,
        &given
            .iter()
            .map(|number| Given::Number(*number))
            .collect::<Vec<_>>(),
    )
}

fn rules() -> ProgramRules {
    let mut host_description = vec![0xff; 4];
    for word in HOST_WORDS {
        host_description.extend(word.to_le_bytes());
    }
    let words = [(4, vec![0xff00_0000, 0xffff]), (8, vec![0x0f00_0000, 0xff])];
    ProgramRules {
        hooks: HookRules {
            host_description,
            host_answers: HostAnswers {
                host_words: words
                    .into_iter()
                    .map(|(offset, fields)| HostWord { offset, fields })
                    .collect(),
                ..HostAnswers::default()
            },
            ..HookRules::default()
        },
        pointers: PointerNumbering {
            globals: GLOBALS,
            first_buffer: 8,
            first_frame: -1,
            frame_step: -1,
            renumbered_on_return: true,
        },
        facts: Vec::new(),
        section_record: SectionRecord::default(),
        instruction_record: form(),
        largest_buffer: 1 << 30,
        most_active_frames: 10_001,
        largest_frame: 65_535,
        name_classes: NameClasses {
            by_prefix: Vec::new(),
            otherwise: Indicator::Strong,
        },
    }
}

fn function_making(calls: &[Asked]) -> ProgramFunction {
    const RESULT: u32 = 0;
    const BUFFER: u32 = 8;
    const VARIABLE: u32 = 16;
    const CONSTANTS: u32 = VARIABLE + VARIABLE_BYTES;
    let mut constants = Vec::new();
    let mut arguments = Vec::new();
    let mut instructions = Vec::new();
    for asked in calls {
        let first = u32::try_from(arguments.len()).unwrap();
        for given in &asked.given {
            let mut constant = |value: u64| {
                constants.push(value);
                Operand::Frame(
                    u32::try_from(constants.len())
                        .unwrap()
                        .wrapping_sub(1)
                        .wrapping_mul(8)
                        .wrapping_add(CONSTANTS),
                )
            };
            let (value, width) = match given {
                Given::Number(number) => (constant(u64::from(*number)), Width::Word),
                Given::Global(offset) => (
                    constant(u64::from(GLOBALS.cast_unsigned()) << 32 | u64::from(*offset)),
                    Width::Double,
                ),
                Given::Null => (Operand::Zero, Width::Double),
                Given::Variable => (Operand::FrameAddress(VARIABLE), Width::Double),
                Given::Buffer => (Operand::Frame(BUFFER), Width::Double),
            };
            arguments.push(Argument {
                value,
                width,
                to: 0,
            });
        }
        let returns_a_buffer = asked.call == HostCall::AllocateBuffer;
        instructions.push(I::Host {
            call: asked.call,
            width: if returns_a_buffer {
                Width::Double
            } else {
                Width::Word
            },
            destination: if returns_a_buffer { BUFFER } else { RESULT },
            arguments: ArgumentRange {
                first,
                count: u32::try_from(asked.given.len()).unwrap(),
            },
        });
    }
    instructions.push(I::Return {
        width: Width::Word,
        value: Operand::Frame(RESULT),
    });
    ProgramFunction {
        frame_bytes: u32::try_from(constants.len())
            .unwrap()
            .wrapping_mul(8)
            .wrapping_add(CONSTANTS),
        constants_at: CONSTANTS,
        constants,
        instructions,
        arguments,
    }
}

fn run_within(globals: &[u8], object: &[u8], calls: &[Asked], work: u64) -> ProgramRun {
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
                    length: u32::try_from(globals.len()).unwrap(),
                    spans: vec![GlobalSpan {
                        offset: 0,
                        bytes: globals.to_vec(),
                    }],
                },
                functions: vec![function_making(calls)],
            }),
        }],
    )
    .unwrap();
    let programs = SignaturePrograms::read(&section).unwrap();
    let index = programs.index().unwrap();
    let code = index
        .program(SignatureProgramId(0))
        .unwrap()
        .code
        .as_ref()
        .unwrap();
    run_program_charged(
        index.rules(),
        code,
        &object,
        TriggerFacts {
            counts: &[],
            first_offsets: &[],
        },
        ProgramBounds {
            work,
            state_bytes: 1 << 20,
        },
        ScanTimeCharge {
            meter: &WorkMeter::unlimited(),
            units_for_program_work: 1,
        },
        ProgramHost {
            executable: None,
            origin: debar_formats::ObjectOrigin::AsGiven,
            settings: &[],
            buffers: &ProgramBuffersInMemory::bounded_by(None),
            content: &mut ContentCollected::default(),
        },
    )
    .unwrap()
}

fn end_of(globals: &[u8], object: &[u8], calls: &[Asked]) -> RunEnd {
    run_within(globals, object, calls, ALLOWANCE).end
}

fn finished(end: RunEnd) -> u32 {
    match end {
        RunEnd::Finished { result, .. } => result,
        other => panic!("the run did not finish: {other:?}"),
    }
}

fn computed(call: HostCall, given: &[u32]) -> u32 {
    finished(end_of(b"", b"", &[numbers(call, given)]))
}

const OUTSIDE: RunEnd = RunEnd::Fault(ProgramFault::OutsideRegion);

#[test]
fn a_computation_answers_at_the_edges_of_its_range_and_past_it_as_the_format_fixes() {
    for (call, rows) in answers_at_the_edges() {
        for (given, answer) in rows {
            let given = given.get(..arguments_of(call)).unwrap();
            assert_eq!(computed(call, given), answer, "{call:?} {given:?}");
        }
    }
}

fn arguments_of(call: HostCall) -> usize {
    if call == HostCall::Compute(Computation::BinaryLogarithm) {
        2
    } else {
        3
    }
}

type Answers = Vec<([u32; 3], u32)>;

#[allow(clippy::too_many_lines)]
fn answers_at_the_edges() -> Vec<(HostCall, Answers)> {
    vec![
        (
            HostCall::Compute(Computation::BinaryLogarithm),
            vec![
                ([8, 1, 0], 0x0c00_0000),
                ([1, 8, 0], 0xf400_0000),
                ([10, 3, 0], 0x06f2_a71c),
                ([1, 0, 0], 0x7fff_ffff),
                ([0, 0, 0], 0x7fff_ffff),
                ([0, 1, 0], 0x8000_0000),
                ([1, 1, 0], 0x0000_0000),
                ([4_294_967_295, 1, 0], 0x8000_0000),
                ([1, 4_294_967_295, 0], 0x8000_0000),
                ([4_294_967_295, 4_294_967_295, 0], 0x0000_0000),
                ([4_294_967_295, 4_294_967_294, 0], 0x0000_0000),
                ([3, 2_147_483_648, 0], 0x8a57_0069),
                ([1000, 1024, 0], 0xffdc_f68e),
            ],
        ),
        (
            HostCall::Compute(Computation::ScaledPower),
            vec![
                ([2, 10, 1], 0x0000_0400),
                ([4_294_967_294, 3, 5], 0xffff_ffd8),
                ([4_294_967_294, 2, 5], 0x0000_0014),
                ([0, 0, 7], 0x0000_0007),
                ([0, 3, 7], 0x0000_0000),
                ([0, 4_294_967_295, 7], 0x7fff_ffff),
                ([2, 40, 1], 0x8000_0000),
                ([2, 4_294_967_295, 1], 0x0000_0001),
                ([2, 4_294_967_295, 4_294_967_295], 0xffff_ffff),
                ([2, 4_294_967_295, 4_294_967_293], 0xffff_fffe),
                ([10, 4_294_967_293, 1500], 0x0000_0002),
                ([1, 2_147_483_648, 9], 0x0000_0009),
                ([4_294_967_295, 2_147_483_647, 9], 0xffff_fff7),
                ([4_294_967_295, 2_147_483_648, 9], 0x0000_0009),
                ([2, 31, 1], 0x8000_0000),
                ([2, 31, 4_294_967_295], 0x8000_0000),
                ([2, 1024, 0], 0x8000_0000),
                ([3, 646, 0], 0x0000_0000),
                ([2_147_483_647, 2_147_483_647, 0], 0x8000_0000),
                ([2_147_483_647, 1, 1], 0x7fff_ffff),
                ([2_147_483_648, 1, 1], 0x8000_0000),
                ([2_147_483_648, 2, 1], 0x8000_0000),
                ([7, 4_294_966_396, 2_147_483_647], 0x0000_0000),
                ([3, 19, 1], 0x4546_b3db),
                ([3, 20, 1], 0x8000_0000),
            ],
        ),
        (
            HostCall::Compute(Computation::ScaledExponential),
            vec![
                ([1, 1, 1000], 0x0000_0a9e),
                ([0, 5, 7], 0x0000_0007),
                ([4_294_967_295, 1, 1000], 0x0000_0170),
                ([1, 0, 5], 0x7fff_ffff),
                ([0, 0, 0], 0x7fff_ffff),
                ([22, 1, 1], 0xd5ad_6dce),
                ([4_294_967_274, 4_294_967_295, 4_294_967_295], 0x2a52_9232),
                ([40, 1, 1], 0x2f2e_5d60),
                ([43, 1, 1], 0x7ae1_c400),
                ([43, 1, 2], 0x0000_0000),
                ([44, 1, 1], 0x0000_0000),
                ([44, 1, 4_294_967_295], 0x0000_0000),
                ([709, 1, 0], 0x0000_0000),
                ([710, 1, 0], 0x0000_0000),
                ([710, 1, 1], 0x0000_0000),
                ([2_147_483_648, 1, 2_147_483_647], 0x0000_0000),
                ([2_147_483_647, 2_147_483_647, 4_294_967_293], 0xffff_fff8),
                ([1, 2, 4_294_967_295], 0xffff_fffe),
            ],
        ),
        (
            HostCall::Compute(Computation::ScaledSine),
            vec![
                ([1, 1, 1000], 0x0000_0349),
                ([4_294_967_295, 1, 1000], 0xffff_fcb7),
                ([1, 4_294_967_295, 1000], 0xffff_fcb7),
                ([1, 1, 4_294_966_296], 0xffff_fcb7),
                ([0, 1, 9], 0x0000_0000),
                ([1, 0, 9], 0x7fff_ffff),
                ([355, 113, 2_147_483_647], 0xffff_fdc3),
                ([2_147_483_647, 1, 2_147_483_647], 0xa335_ef30),
                ([2_147_483_648, 1, 2_147_483_647], 0x7c53_e44f),
                ([2_147_483_648, 4_294_967_295, 2_147_483_647], 0x83ac_1bb1),
                ([2_147_483_647, 1, 2_147_483_648], 0x5cca_10d0),
                ([1, 2_147_483_647, 2_147_483_647], 0x0000_0001),
                ([11, 7, 2_147_483_647], 0x7fff_fe52),
                ([11, 7, 2_147_483_648], 0x8000_01ad),
                ([4_294_967_285, 7, 2_147_483_648], 0x7fff_fe53),
                ([22, 7, 1_000_000], 0xffff_fb10),
            ],
        ),
        (
            HostCall::Compute(Computation::ScaledCosine),
            vec![
                ([1, 1, 1000], 0x0000_021c),
                ([4_294_967_295, 1, 1000], 0x0000_021c),
                ([0, 1, 9], 0x0000_0009),
                ([0, 1, 4_294_967_287], 0xffff_fff7),
                ([1, 0, 9], 0x7fff_ffff),
                ([0, 1, 2_147_483_647], 0x7fff_ffff),
                ([0, 1, 2_147_483_648], 0x8000_0000),
                ([355, 113, 2_147_483_648], 0x8000_0000),
                ([2_147_483_647, 1, 2_147_483_647], 0xa7d4_3305),
                ([2_147_483_648, 1, 2_147_483_647], 0x1e70_c2d5),
                ([11, 7, 2_147_483_647], 0xffeb_4859),
                ([1, 2_147_483_647, 2_147_483_647], 0x7fff_ffff),
                ([1, 2, 1], 0x0000_0001),
            ],
        ),
    ]
}

#[test]
fn a_computation_answers_thousands_of_arguments_the_same_on_every_processor() {
    const ASKED: usize = 4_000;
    for (call, digest) in [
        (
            HostCall::Compute(Computation::BinaryLogarithm),
            0x0193_46f0_46d8_0597,
        ),
        (
            HostCall::Compute(Computation::ScaledPower),
            0x6bd7_87bd_aa49_da1a,
        ),
        (
            HostCall::Compute(Computation::ScaledExponential),
            0xb5b2_f947_e45e_fe97,
        ),
        (
            HostCall::Compute(Computation::ScaledSine),
            0x7864_59cc_09a5_6693,
        ),
        (
            HostCall::Compute(Computation::ScaledCosine),
            0x67b2_c74c_ae10_4d94,
        ),
    ] {
        let mut state = 0x9e37_79b9_7f4a_7c15_u64;
        let mut argument = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            let low = u32::try_from(state & u64::from(u32::MAX)).unwrap();
            (low.cast_signed() >> (state >> 59)).cast_unsigned()
        };
        let answered = (0..ASKED).fold(0xcbf2_9ce4_8422_2325_u64, |digest, _| {
            let given = [argument(), argument(), argument()];
            let answer = computed(call, given.get(..arguments_of(call)).unwrap());
            (digest ^ u64::from(answer)).wrapping_mul(0x100_0000_01b3)
        });
        assert_eq!(answered, digest, "{call:?}");
    }
}

#[test]
fn two_digits_spell_a_byte_that_is_negative_from_80_on_and_anything_else_fails() {
    for (high, low, answer) in [
        (b'4', b'1', 0x41),
        (b'7', b'f', 0x7f),
        (b'8', b'0', 0xffff_ff80),
        (b'F', b'f', 0xffff_ffff),
        (b'0', b'0', 0),
        (b'g', b'0', FAILED),
        (b'0', b':', FAILED),
        (0, b'0', FAILED),
    ] {
        let given = [u32::from(high), u32::from(low)];
        assert_eq!(
            computed(HostCall::Compute(Computation::ByteTwoDigitsSpell), &given),
            answer,
            "{given:?}"
        );
        let with_more_above = given.map(|character| character | 0xabcd_ef00);
        assert_eq!(
            computed(
                HostCall::Compute(Computation::ByteTwoDigitsSpell),
                &with_more_above
            ),
            answer
        );
    }
}

fn starting_number(text: &[u8], length: u32) -> RunEnd {
    end_of(
        text,
        b"",
        &[asked(
            HostCall::Compute(Computation::NumberATextStartsWith),
            &[Given::Global(0), Given::Number(length)],
        )],
    )
}

#[test]
fn a_text_that_starts_with_no_number_fails_and_one_that_does_ends_the_run_as_a_fault() {
    for (text, length) in [
        (b" \t\n\x0b\x0c\r7".as_slice(), 6),
        (b"7", 0),
        (b"+7", 1),
        (b" + 7", 4),
        (b"-7", 2),
        (b"++7", 3),
        (b"x7", 2),
        (b"\x1c7", 2),
        (b"\xa07", 2),
    ] {
        assert_eq!(finished(starting_number(text, length)), FAILED, "{text:?}");
    }
    for text in [b"7".as_slice(), b"  0", b" +9x", b" \t\n\x0b\x0c\r7"] {
        let length = u32::try_from(text.len()).unwrap();
        assert_eq!(
            starting_number(text, length),
            RunEnd::Fault(ProgramFault::UnansweredCall),
            "{text:?}"
        );
    }
    let long = [vec![b' '; 5_000], b"7".to_vec()].concat();
    assert_eq!(finished(starting_number(&long, 5_000)), FAILED);
    assert_eq!(
        starting_number(&long, 5_001),
        RunEnd::Fault(ProgramFault::UnansweredCall)
    );
}

fn of_a_variable_holding(text: &[u8], call: HostCall, length: u32) -> RunEnd {
    let read = asked(
        HostCall::ReadObject,
        &[
            Given::Variable,
            Given::Number(u32::try_from(text.len()).unwrap()),
        ],
    );
    end_of(
        b"",
        text,
        &[read, asked(call, &[Given::Variable, Given::Number(length)])],
    )
}

#[test]
fn a_text_in_a_frame_variable_may_be_told_longer_than_it_is_or_shorter_than_nothing() {
    let number = HostCall::Compute(Computation::NumberATextStartsWith);
    let less_than_nothing = u32::MAX;
    for (text, length, answer) in [
        (b" x".as_slice(), 0x7fff_ffff, FAILED),
        (b"7", less_than_nothing, 0),
        (b"+7", 0x8000_0000, 0),
        (b" 7", less_than_nothing, FAILED),
    ] {
        assert_eq!(
            finished(of_a_variable_holding(text, number, length)),
            answer,
            "{text:?}"
        );
    }
    let entropy = HostCall::Compute(Computation::EntropyOfBytes);
    assert_eq!(
        finished(of_a_variable_holding(b"abcdefgh", entropy, 8)),
        3 << 26
    );
    assert_eq!(
        finished(of_a_variable_holding(b"a", entropy, less_than_nothing)),
        FAILED
    );
    assert_eq!(of_a_variable_holding(b"a", entropy, 0x7fff_ffff), OUTSIDE);
}

fn entropy(bytes: &[u8]) -> u32 {
    let length = u32::try_from(bytes.len()).unwrap();
    finished(end_of(
        bytes,
        b"",
        &[asked(
            HostCall::Compute(Computation::EntropyOfBytes),
            &[Given::Global(0), Given::Number(length)],
        )],
    ))
}

#[test]
fn the_entropy_of_bytes_whose_shares_are_powers_of_two_is_exact_and_any_other_is_cut_down() {
    for halvings in 0..=8u32 {
        let symbols: Vec<u8> = (0..=u8::MAX)
            .filter(|byte| u32::from(*byte) < 1 << halvings)
            .collect();
        for times in [1, 2, 3, 5, 16] {
            assert_eq!(entropy(&symbols.repeat(times)), halvings << 26, "{times}");
        }
    }
    for smallest in 1..=19u32 {
        let mut bytes = vec![0xff];
        let mut bits = 0u64;
        for part in 0..smallest {
            let count = 1usize << part;
            bytes.extend(vec![u8::try_from(part).unwrap(); count]);
            bits += (1u64 << part) * u64::from(smallest - part);
        }
        bits += u64::from(smallest);
        let exact = (bits << 26) >> smallest;
        assert_eq!(entropy(&bytes), u32::try_from(exact).unwrap(), "{smallest}");
    }
    assert_eq!(entropy(b"abc"), 0x0657_0068);
    let whole_though_no_share_is_a_power_of_two =
        [&[b'a'; 9][..], &[b'b'; 8], &[b'c'; 1], &[b'd'; 6]].concat();
    assert_eq!(entropy(&whole_though_no_share_is_a_power_of_two), 7 << 24);
}

fn versions_compared(left: &[u8], right: &[u8]) -> u32 {
    let lengths = [left, right].map(|text| u32::try_from(text.len()).unwrap());
    finished(end_of(
        &[left, right, b"9"].concat(),
        b"",
        &[asked(
            HostCall::Compute(Computation::CompareVersions),
            &[
                Given::Global(0),
                Given::Number(lengths[0]),
                Given::Global(lengths[0]),
                Given::Number(lengths[1]),
            ],
        )],
    ))
}

#[test]
fn versions_compare_by_their_numbers_which_run_on_past_a_part() {
    const LOWER: u32 = u32::MAX;
    let long = [vec![b'.'; 5_000], b"1".to_vec()].concat();
    let longer = [vec![b'.'; 5_000], b"2".to_vec()].concat();
    for (left, right, answer) in [
        (b"".as_slice(), b"".as_slice(), 0),
        (b"", b"1", LOWER),
        (b"1.5", b"1.5", 0),
        (b"1.5.4", b"1.10", LOWER),
        (b"1.05", b"1.5", 1),
        (b"01", b"1", 0),
        (b"1.0", b"1", 1),
        (b"1a", b"1b", LOWER),
        (b"\xff", b"\x7f", 1),
        (b"a", b"1", 1),
        (b"18446744073709551616", b"0", 0),
        (b"18446744073709551617", b"2", LOWER),
        (b"9223372036854775809", b"2", 1),
        (&long, &longer, LOWER),
        (&long, &long, 0),
    ] {
        assert_eq!(versions_compared(left, right), answer, "{left:?} {right:?}");
        let turned = answer.wrapping_neg();
        assert_eq!(versions_compared(right, left), turned, "{right:?} {left:?}");
    }
}

#[test]
fn a_host_is_the_one_described_when_every_field_is_its_own_or_has_every_bit_set() {
    let [first, second] = HOST_WORDS;
    let described =
        |given: [u32; 2]| computed(HostCall::Compute(Computation::HostIsDescribedBy), &given);
    assert_eq!(described([first, second]), 1);
    assert_eq!(described([u32::MAX, u32::MAX]), 1);
    assert_eq!(described([0, 0]), 0);
    assert_eq!(described([first ^ 1, second]), 0);
    assert_eq!(described([first, second ^ 0x0100_0000]), 0);
    assert_eq!(described([first | 0xff00_0000, second]), 1);
    assert_eq!(described([first | 0xff00, second]), 0);
    assert_eq!(described([first ^ 0x00ff_0000, second ^ 0xf0ff_ff00]), 1);
}

const HELD: &[u8; 16] = b"0123456789abcdef";
const OBJECT: &[u8; 8] = b"ABCDEFGH";

fn refilled(length: u32, filled: u32, used: u32) -> Asked {
    asked(
        HostCall::Compute(Computation::RefillBuffer),
        &[
            Given::Global(0),
            Given::Number(length),
            Given::Number(filled),
            Given::Number(used),
            Given::Number(0),
        ],
    )
}

fn seeking(position: u32) -> Asked {
    numbers(HostCall::SeekObject, &[position, 0])
}

#[test]
fn a_buffer_refilled_keeps_what_was_not_used_and_reads_on_from_the_position() {
    for (position, [length, filled, used], answer, held) in [
        (0, [16, 0, 0], 8, b"ABCDEFGH89abcdef"),
        (0, [8, 5, 2], 8, b"234ABCDE89abcdef"),
        (6, [8, 5, 2], 5, b"234GH56789abcdef"),
        (0, [8, 5, 5], 8, b"ABCDEFGH89abcdef"),
        (7, [16, 15, 0], 16, b"0123456789abcdeH"),
        (0, [8, 8, 0], FAILED, HELD),
        (0, [8, 9, 1], FAILED, HELD),
        (0, [8, 3, 4], FAILED, HELD),
        (0, [8, 0, u32::MAX], FAILED, HELD),
        (0, [0, 0, 0], FAILED, HELD),
        (8, [8, 5, 2], 0, HELD),
        (8, [8, 9, 2], FAILED, HELD),
    ] {
        let refill = refilled(length, filled, used);
        let calls = [seeking(position), refill];
        let globals = [HELD.as_slice(), held].concat();
        assert_eq!(
            finished(end_of(&globals, OBJECT, &calls)),
            answer,
            "{length} {filled} {used} at {position}"
        );
        let is_as_expected = asked(
            HostCall::FindInMemory,
            &[
                Given::Global(0),
                Given::Number(16),
                Given::Global(16),
                Given::Number(16),
            ],
        );
        let calls = [calls.as_slice(), &[is_as_expected]].concat();
        assert_eq!(
            finished(end_of(&globals, OBJECT, &calls)),
            0,
            "what {length} {filled} {used} at {position} leaves"
        );
    }
}

#[test]
fn a_refill_moves_the_position_behind_what_it_read() {
    let calls = [refilled(8, 5, 2), numbers(HostCall::SeekObject, &[0, 1])];
    assert_eq!(finished(end_of(HELD, OBJECT, &calls)), 5);
}

#[test]
fn a_computation_over_bytes_outside_the_programs_memory_ends_the_run_as_a_fault() {
    let fault = |call, given: &[Given]| {
        assert_eq!(end_of(HELD, OBJECT, &[asked(call, given)]), OUTSIDE);
    };
    let number = Given::Number;
    let bytes_and_lengths = [
        (Given::Null, 0),
        (Given::Global(16), 0),
        (Given::Global(0), 17),
        (Given::Global(15), 2),
        (Given::Global(0), u32::MAX),
        (Given::Global(0), 0x7fff_ffff),
    ];
    for (bytes, length) in bytes_and_lengths {
        fault(
            HostCall::Compute(Computation::EntropyOfBytes),
            &[bytes, number(length)],
        );
        fault(
            HostCall::Compute(Computation::NumberATextStartsWith),
            &[bytes, number(length)],
        );
    }
    for (bytes, length) in bytes_and_lengths
        .into_iter()
        .chain([(Given::Variable, 0), (Given::Variable, 1)])
    {
        let whole = (Given::Global(0), number(1));
        let length = number(length);
        fault(
            HostCall::Compute(Computation::CompareVersions),
            &[bytes, length, whole.0, whole.1],
        );
        fault(
            HostCall::Compute(Computation::CompareVersions),
            &[whole.0, whole.1, bytes, length],
        );
        fault(
            HostCall::Compute(Computation::RefillBuffer),
            &[bytes, length, number(0), number(0), number(0)],
        );
    }
}

#[test]
fn computations_over_an_allocated_buffer_answer_as_over_the_programs_own_bytes() {
    let object: Vec<u8> = (0..=u8::MAX).cycle().take(20_000).collect();
    let allocated = numbers(HostCall::AllocateBuffer, &[10_240]);
    let refill = |filled, used| {
        asked(
            HostCall::Compute(Computation::RefillBuffer),
            &[
                Given::Buffer,
                Given::Number(10_240),
                Given::Number(filled),
                Given::Number(used),
                Given::Number(0),
            ],
        )
    };
    let entropy = asked(
        HostCall::Compute(Computation::EntropyOfBytes),
        &[Given::Buffer, Given::Number(10_240)],
    );
    let compared = asked(
        HostCall::Compute(Computation::CompareVersions),
        &[
            Given::Buffer,
            Given::Number(10_240),
            Given::Buffer,
            Given::Number(10_240),
        ],
    );
    let calls = [allocated, refill(0, 0), refill(10_240, 1_024)];
    assert_eq!(finished(end_of(b"", &object, &calls)), 10_240);
    let and_then = |call: &Asked| [calls.as_slice(), std::slice::from_ref(call)].concat();
    assert_eq!(finished(end_of(b"", &object, &and_then(&entropy))), 8 << 26);
    assert_eq!(finished(end_of(b"", &object, &and_then(&compared))), 0);
}

fn work_of(globals: &[u8], call: &Asked) -> u64 {
    let work = |calls: &[Asked]| run_within(globals, OBJECT, calls, ALLOWANCE).work;
    let mut without = call.clone();
    without.call = HostCall::HandBackContent;
    without.given.clear();
    work(std::slice::from_ref(call)).saturating_sub(work(&[without]))
}

#[test]
fn a_computation_is_charged_the_same_whatever_its_numbers_and_a_walk_for_the_bytes_it_reaches() {
    for call in [
        HostCall::Compute(Computation::BinaryLogarithm),
        HostCall::Compute(Computation::ScaledPower),
        HostCall::Compute(Computation::ScaledExponential),
        HostCall::Compute(Computation::ScaledSine),
        HostCall::Compute(Computation::ScaledCosine),
    ] {
        let given = |numbers_given: &[u32]| {
            work_of(
                b"",
                &numbers(call, numbers_given.get(..arguments_of(call)).unwrap()),
            )
        };
        let cost = given(&[1, 1, 1]);
        assert!(cost > 10, "{call:?} {cost}");
        for dear in [
            [u32::MAX, 1, 1],
            [0x7fff_ffff, 0x7fff_ffff, 9],
            [1, 0x7fff_ffff, 1],
        ] {
            assert_eq!(given(&dear), cost, "{call:?}");
        }
    }
    let bytes: Vec<u8> = vec![b'.'; 60_000];
    let over = |call, length| {
        work_of(
            &bytes,
            &asked(call, &[Given::Global(0), Given::Number(length)]),
        )
    };
    let number = HostCall::Compute(Computation::NumberATextStartsWith);
    assert_eq!(over(number, 60_000), over(number, 1));
    let entropy = HostCall::Compute(Computation::EntropyOfBytes);
    let per_byte = |length: u32| over(entropy, length).saturating_sub(over(entropy, 1));
    assert_eq!(per_byte(40_961), 2 * per_byte(20_481));
    let versions = |length| {
        work_of(
            &bytes,
            &asked(
                HostCall::Compute(Computation::CompareVersions),
                &[
                    Given::Global(0),
                    Given::Number(length),
                    Given::Global(0),
                    Given::Number(length),
                ],
            ),
        )
    };
    assert!(versions(51_200) > 15 * versions(3_200));
}

fn units_of(globals: &[u8], before: &[Asked], call: Asked) -> u64 {
    const THE_CALL_ITSELF: u64 = 1;
    let work = |calls: &[Asked]| {
        let run = run_within(globals, OBJECT, calls, ALLOWANCE);
        finished(run.end);
        run.work
    };
    let arguments = u64::try_from(call.given.len()).unwrap();
    work(&[before, &[call]].concat())
        .checked_sub(work(before))
        .and_then(|units| units.checked_sub(THE_CALL_ITSELF))
        .and_then(|units| units.checked_sub(arguments))
        .unwrap()
}

fn over_bytes(computation: Computation, bytes: Given, length: usize) -> Asked {
    let length = u32::try_from(length).unwrap();
    asked(
        HostCall::Compute(computation),
        &[bytes, Given::Number(length)],
    )
}

#[test]
fn a_computation_with_numbers_is_charged_what_its_kind_costs() {
    for (computation, units) in [
        (Computation::BinaryLogarithm, 14),
        (Computation::ScaledExponential, 14),
        (Computation::ScaledPower, 28),
        (Computation::ScaledSine, 12),
        (Computation::ScaledCosine, 12),
    ] {
        let call = HostCall::Compute(computation);
        let given = [3; 3];
        let call = numbers(call, given.get(..arguments_of(call)).unwrap());
        assert_eq!(units_of(b"", &[], call), units, "{computation:?}");
    }
}

#[test]
fn an_entropy_is_charged_for_its_counts_its_bytes_and_each_share_not_just_worked_out() {
    let once_many_times_once = |times| [vec![b'a'], vec![b'b'; times], vec![b'c']].concat();
    let (counts, share) = (40, 24);
    for (bytes, units) in [
        (vec![0; 1_000], counts + 100 + share),
        (once_many_times_once(17), counts + 2 + 2 * share),
        (once_many_times_once(33), counts + 4 + 3 * share),
    ] {
        let entropy = over_bytes(Computation::EntropyOfBytes, Given::Global(0), bytes.len());
        assert_eq!(units_of(&bytes, &[], entropy), units, "{}", bytes.len());
    }
}

#[test]
fn a_text_is_charged_a_unit_for_every_four_bytes_of_each_piece_of_64() {
    for (length, units) in [(3, 1), (64, 16), (65, 17), (128, 32)] {
        let text = vec![b' '; length];
        let number = over_bytes(Computation::NumberATextStartsWith, Given::Global(0), length);
        assert_eq!(units_of(&text, &[], number), units, "{length}");
    }
}

const OF_A_BUFFER: u32 = 64;
const ALLOCATING: HostCall = HostCall::AllocateBuffer;
const REACHING_A_BUFFER: u64 = 3;

#[test]
fn a_text_in_a_buffer_is_charged_for_reaching_the_buffer_too() {
    let object_in_a_buffer = [
        numbers(ALLOCATING, &[OF_A_BUFFER]),
        asked(
            HostCall::ReadObject,
            &[Given::Buffer, Given::Number(OF_A_BUFFER)],
        ),
    ];
    let number = over_bytes(Computation::NumberATextStartsWith, Given::Buffer, 64);
    assert_eq!(
        units_of(b"", &object_in_a_buffer, number),
        16 + REACHING_A_BUFFER
    );
}

#[test]
fn a_refill_is_charged_for_itself_for_what_it_moves_and_for_reaching_the_buffer_at_both_ends() {
    let refill = |buffer, filled, used| {
        asked(
            HostCall::Compute(Computation::RefillBuffer),
            &[
                buffer,
                Given::Number(OF_A_BUFFER),
                Given::Number(filled),
                Given::Number(used),
                Given::Number(0),
            ],
        )
    };
    let globals = [b'g'; 64];
    let of_the_globals =
        |filled, used| units_of(&globals, &[], refill(Given::Global(0), filled, used));
    let (refilling, reading, moving) = (2, 3, 1);
    assert_eq!(of_the_globals(0, 0), refilling + reading);
    assert_eq!(of_the_globals(5, 5), refilling + reading);
    assert_eq!(of_the_globals(5, 2), refilling + reading + moving);
    let allocated = [numbers(ALLOCATING, &[OF_A_BUFFER])];
    let of_a_buffer = |filled, used| units_of(b"", &allocated, refill(Given::Buffer, filled, used));
    assert_eq!(
        of_a_buffer(5, 2) - of_a_buffer(5, 5),
        moving + 2 * REACHING_A_BUFFER
    );
}

#[test]
fn comparing_versions_is_charged_four_units_for_every_two_numbers_beside_the_bytes_walked() {
    let work_over = |text: &[u8]| {
        let length = u32::try_from(text.len()).unwrap();
        let each = [Given::Global(0), Given::Number(length)];
        let versions = HostCall::Compute(Computation::CompareVersions);
        work_of(text, &asked(versions, &[each, each].concat()))
    };
    let numbers = 3_000;
    assert_eq!(
        work_over(&b"7.".repeat(numbers)),
        work_over(&b"..".repeat(numbers)) + 4 * u64::try_from(numbers).unwrap()
    );
}

#[test]
fn a_walk_over_bytes_stops_at_the_work_a_run_may_do() {
    let bytes = vec![b' '; 60_000];
    for call in [
        HostCall::Compute(Computation::NumberATextStartsWith),
        HostCall::Compute(Computation::EntropyOfBytes),
    ] {
        let calls = [asked(call, &[Given::Global(0), Given::Number(60_000)])];
        let run = run_within(&bytes, b"", &calls, 700);
        assert!(matches!(run.end, RunEnd::LimitReached(_)), "{call:?}");
        assert!(run.work > 600 && run.work <= 700, "{}", run.work);
    }
}
