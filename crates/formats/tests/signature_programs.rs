#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]

#[path = "modules/x86_instruction_form.rs"]
mod x86_instruction_form;

use std::cell::Cell;

use debar_formats::{
    ContentCollected, ExecutableFacts, ObjectOrigin, PagesMoved, ProgramBounds, ProgramBuffer,
    ProgramBuffers, ProgramBuffersInMemory, ProgramFault, ProgramHost, ProgramLimit, ProgramRun,
    RunEnd, RunFailure, ScanTimeCharge, StoreError, TriggerFacts, run_program, run_program_charged,
};
use debar_image::{
    Argument, ArgumentRange, Arithmetic, DivisionOverflow, Fact, FactField, FactRegion, GlobalSpan,
    HookRules, HostAnswers, HostCall, Indicator, NameClasses, NumbersRecognised, Operand,
    OriginAnswers, PointerNumbering, ProgramBody, ProgramFunction, ProgramGlobals,
    ProgramInstruction as I, ProgramKind, ProgramRules, SectionRecord, SettingBits, SettingInForce,
    SettingsAnswer, SignatureProgram, SignatureProgramId, SignaturePrograms, Width, X86Operation,
    build_program_section,
};
use debar_matching::WorkMeter;
use debar_platform::input::{InputError, ObjectBytes};
use x86_instruction_form::form;

const GLOBALS: i32 = 7;
const SETUP: u64 = FACT_ENTRIES + STATE_ZEROED;
const FACT_ENTRIES: u64 = 1;
const STATE_ZEROED: u64 = 1;
const NEEDLE_AT: u32 = 8;

fn rules() -> ProgramRules {
    ProgramRules {
        hooks: HookRules {
            host_answers: host_answers(),
            ..HookRules::default()
        },
        pointers: PointerNumbering {
            globals: GLOBALS,
            first_buffer: 8,
            first_frame: -1,
            frame_step: -1,
            renumbered_on_return: true,
        },
        facts: vec![FactRegion {
            number: 5,
            bytes: 4,
            fields: vec![FactField {
                fact: Fact::ObjectLength,
                offset: 0,
                width: Width::Word,
                count: 1,
                absent: 0,
            }],
        }],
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

const ALWAYS_TOLD: u32 = 0x40;
const TOLD_OF_EVERY_MATCH: u32 = 1;
const TOLD_OF_UNSIGNED_PROGRAMS: u32 = 2;
const RECOGNISED: u32 = 0x1111;
const NOT_RECOGNISED: u32 = 0x2222;
const NUMBER_SOUGHT: u32 = 0xf00d;
const LENGTH_NO_TEXT_HAS: u32 = 0x5000;
const PAIR_SOUGHT: [u32; 2] = [0xf00d_beef, 7];

fn host_answers() -> HostAnswers {
    let recognised = |numbers| NumbersRecognised {
        numbers,
        recognised: RECOGNISED,
        otherwise: NOT_RECOGNISED,
    };
    HostAnswers {
        scan_settings: SettingsAnswer {
            always: 0,
            in_force: vec![SettingBits {
                setting: SettingInForce::EveryMatch,
                bits: TOLD_OF_EVERY_MATCH,
            }],
        },
        database_settings: SettingsAnswer {
            always: ALWAYS_TOLD,
            in_force: vec![SettingBits {
                setting: SettingInForce::UnsignedPrograms,
                bits: TOLD_OF_UNSIGNED_PROGRAMS,
            }],
        },
        origins: OriginAnswers {
            as_given: 5,
            found_inside_another: 6,
            unpacked: 7,
        },
        number: recognised(vec![NUMBER_SOUGHT]),
        number_pair: recognised(PAIR_SOUGHT.to_vec()),
        length_no_text_has: LENGTH_NO_TEXT_HAS,
        host_words: Vec::new(),
    }
}

fn starting_with(bytes: Vec<u8>) -> ProgramGlobals {
    ProgramGlobals {
        length: u32::try_from(bytes.len()).unwrap(),
        spans: vec![GlobalSpan { offset: 0, bytes }],
    }
}

fn pointer_to_global(offset: u32) -> u64 {
    (u64::from(GLOBALS.cast_unsigned()) << 32) | u64::from(offset)
}

struct Program {
    globals: ProgramGlobals,
    frame_bytes: u32,
    constants: Vec<u64>,
    instructions: Vec<I>,
    arguments: Vec<Argument>,
}

impl Program {
    const CONSTANTS_AT: u32 = 16;

    fn constant(index: u32) -> Operand {
        Operand::Frame(index.wrapping_mul(8).wrapping_add(Self::CONSTANTS_AT))
    }

    fn run_over(&self, object: &[u8], work: u64) -> RunEnd {
        self.run_over_object(&object, work)
    }

    fn run_over_object(&self, object: &dyn ObjectBytes, work: u64) -> RunEnd {
        self.outcome_over(object, work).unwrap()
    }

    fn outcome_over(&self, object: &dyn ObjectBytes, work: u64) -> Result<RunEnd, RunFailure> {
        self.outcome_charged_to(object, work, &WorkMeter::unlimited(), 1)
    }

    fn outcome_charged_to(
        &self,
        object: &dyn ObjectBytes,
        work: u64,
        meter: &WorkMeter,
        units_for_program_work: u64,
    ) -> Result<RunEnd, RunFailure> {
        self.run_with(
            object,
            work,
            ScanTimeCharge {
                meter,
                units_for_program_work,
            },
            &ProgramBuffersInMemory::bounded_by(None),
        )
        .map(|run| run.end)
    }

    fn run_with(
        &self,
        object: &dyn ObjectBytes,
        work: u64,
        charge: ScanTimeCharge<'_>,
        buffers: &dyn ProgramBuffers,
    ) -> Result<ProgramRun, RunFailure> {
        self.run_hosted_by(
            object,
            work,
            charge,
            ProgramHost {
                executable: None,
                origin: ObjectOrigin::AsGiven,
                settings: &[],
                buffers,
                content: &mut ContentCollected::default(),
            },
        )
    }

    fn run_hosted_by(
        &self,
        object: &dyn ObjectBytes,
        work: u64,
        charge: ScanTimeCharge<'_>,
        host: ProgramHost<'_>,
    ) -> Result<ProgramRun, RunFailure> {
        let section = build_program_section(
            &rules(),
            &[SignatureProgram {
                identifier: "test".to_owned(),
                kind: ProgramKind::Logical,
                from_signed_container: false,
                triggered: true,
                proven_inert: false,
                body: Some(ProgramBody {
                    globals: self.globals.clone(),
                    functions: vec![ProgramFunction {
                        frame_bytes: self.frame_bytes.max(
                            u32::try_from(self.constants.len())
                                .unwrap()
                                .wrapping_mul(8)
                                .wrapping_add(Self::CONSTANTS_AT),
                        ),
                        constants_at: Self::CONSTANTS_AT,
                        constants: self.constants.clone(),
                        instructions: self.instructions.clone(),
                        arguments: self.arguments.clone(),
                    }],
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
            object,
            TriggerFacts {
                counts: &[],
                first_offsets: &[],
            },
            ProgramBounds {
                work,
                state_bytes: 1 << 20,
            },
            charge,
            host,
        )
    }
}

fn returning(end: RunEnd) -> u32 {
    match end {
        RunEnd::Finished { result, .. } => result,
        other => panic!("the run did not finish: {other:?}"),
    }
}

fn argument(value: Operand, width: Width) -> Argument {
    Argument {
        value,
        width,
        to: 0,
    }
}

fn host_then_return(call: HostCall, arguments: Vec<Argument>, constants: Vec<u64>) -> Program {
    let count = u32::try_from(arguments.len()).unwrap();
    Program {
        globals: starting_with(Vec::new()),
        frame_bytes: 0,
        constants,
        instructions: vec![
            I::Host {
                call,
                width: Width::Word,
                destination: 0,
                arguments: ArgumentRange { first: 0, count },
            },
            I::Return {
                width: Width::Word,
                value: Operand::Frame(0),
            },
        ],
        arguments,
    }
}

const SEARCH_ALLOWANCE: u64 = 1_000_000;

fn find_from(position: i32, object: &[u8], needle: &[u8]) -> u32 {
    returning(find_within(position, object, needle, SEARCH_ALLOWANCE))
}

fn find_within(position: i32, object: &[u8], needle: &[u8], work: u64) -> RunEnd {
    finding(position, needle).run_over(object, work)
}

fn finding(position: i32, needle: &[u8]) -> Program {
    let mut globals = vec![0u8; usize::try_from(NEEDLE_AT).unwrap()];
    globals.extend_from_slice(needle);
    Program {
        globals: starting_with(globals),
        frame_bytes: 0,
        constants: vec![
            u64::from(position.cast_unsigned()),
            0,
            pointer_to_global(NEEDLE_AT),
            u64::try_from(needle.len()).unwrap(),
        ],
        instructions: vec![
            I::Host {
                call: HostCall::SeekObject,
                width: Width::Word,
                destination: 0,
                arguments: ArgumentRange { first: 0, count: 2 },
            },
            I::Host {
                call: HostCall::FindInObject,
                width: Width::Word,
                destination: 0,
                arguments: ArgumentRange { first: 2, count: 2 },
            },
            I::Return {
                width: Width::Word,
                value: Operand::Frame(0),
            },
        ],
        arguments: vec![
            argument(Program::constant(0), Width::Word),
            argument(Program::constant(1), Width::Word),
            argument(Program::constant(2), Width::Double),
            argument(Program::constant(3), Width::Word),
        ],
    }
}

fn least_work_to_finish(run: impl Fn(u64) -> RunEnd) -> u64 {
    (0..SEARCH_ALLOWANCE)
        .find(|work| run(*work) != RunEnd::LimitReached(ProgramLimit::Work))
        .unwrap()
}

#[test]
fn a_search_is_charged_one_unit_for_every_93_bytes_it_searches_whatever_the_needle() {
    let least_for = |object_length: usize, needle: &[u8]| {
        let object = vec![b'x'; object_length];
        least_work_to_finish(|work| find_within(0, &object, needle, work))
    };
    let one_chunk_more = 4_096_u64.div_ceil(93);
    for needle in [b"a".as_slice(), b"abcd", &[b'a'; 1_024]] {
        assert_eq!(
            least_for(8_192, needle) - least_for(4_096, needle),
            one_chunk_more,
            "{}",
            needle.len()
        );
    }
    let needle_copy = |length: u64| length.div_ceil(235) + setting_up_globals_holding(length);
    assert_eq!(
        least_for(8_192, &[b'a'; 1_024]) - least_for(8_192, b"a"),
        needle_copy(1_024) - needle_copy(1)
    );
}

#[test]
fn a_search_that_fails_before_searching_is_still_charged_for_copying_its_needle() {
    let least_for =
        |needle: &[u8]| least_work_to_finish(|work| find_within(0, b"short", needle, work));
    assert_eq!(
        least_for(&[b'a'; 1_024]) - least_for(b"longer"),
        1_024_u64.div_ceil(235) + setting_up_globals_holding(1_024)
            - 6_u64.div_ceil(235)
            - setting_up_globals_holding(6)
    );
}

fn setting_up_globals_holding(needle: u64) -> u64 {
    let globals = u64::from(NEEDLE_AT).saturating_add(needle);
    let fact_bytes = 4;
    globals
        .saturating_add(fact_bytes)
        .div_ceil(293)
        .saturating_add(globals.div_ceil(235))
}

fn object_with(at: usize, bytes: &[u8], length: usize) -> Vec<u8> {
    let mut object = vec![b'.'; length];
    object[at..at.wrapping_add(bytes.len())].copy_from_slice(bytes);
    object
}

#[test]
fn a_search_misses_a_match_that_straddles_a_4096_byte_chunk() {
    let object = object_with(4_094, b"ABCD", 8_192);
    assert_eq!(find_from(0, &object, b"ABCD"), u32::MAX);
}

#[test]
fn a_search_from_another_position_moves_the_chunk_boundary_and_finds_the_match() {
    let object = object_with(4_094, b"ABCD", 8_192);
    assert_eq!(find_from(2, &object, b"ABCD"), 4_094);
}

#[test]
fn a_search_returns_the_absolute_offset_and_skips_matches_before_the_position() {
    let mut object = object_with(4, b"ABCD", 64);
    object[20..24].copy_from_slice(b"ABCD");
    assert_eq!(find_from(8, &object, b"ABCD"), 20);
}

fn number_from(object: &[u8], radix: u64) -> u32 {
    returning(
        host_then_return(
            HostCall::ReadNumber,
            vec![argument(Program::constant(0), Width::Word)],
            vec![radix],
        )
        .run_over(object, 100),
    )
}

#[test]
fn reading_a_number_never_looks_at_the_last_fifteen_bytes() {
    let mut object = vec![b' '; 31];
    object[17..20].copy_from_slice(b"123");
    assert_eq!(number_from(&object, 10), u32::MAX);
}

#[test]
fn reading_a_number_skips_a_minus_sign_like_any_other_byte() {
    let mut object = vec![b' '; 40];
    object[2..5].copy_from_slice(b"-45");
    assert_eq!(number_from(&object, 10), 45);
}

#[test]
fn reading_a_hexadecimal_number_takes_a_leading_0x() {
    let mut object = vec![b' '; 40];
    object[0..4].copy_from_slice(b"0x1F");
    assert_eq!(number_from(&object, 16), 0x1f);
}

#[test]
fn reading_a_number_in_a_radix_other_than_10_or_16_fails() {
    assert_eq!(number_from(&[b'7'; 40], 8), u32::MAX);
}

#[test]
fn a_byte_past_the_end_of_the_object_reads_as_failure() {
    let program = host_then_return(
        HostCall::ObjectByteAt,
        vec![argument(Program::constant(0), Width::Word)],
        vec![4],
    );
    assert_eq!(returning(program.run_over(b"abcd", 100)), u32::MAX);
    assert_eq!(returning(program.run_over(b"abcde", 100)), u32::from(b'e'));
}

#[test]
fn a_division_by_zero_ends_the_run_as_a_fault() {
    let program = Program {
        globals: starting_with(Vec::new()),
        frame_bytes: 0,
        constants: vec![7, 0],
        instructions: vec![
            I::Arithmetic {
                operation: Arithmetic::UnsignedDivide,
                width: Width::Word,
                destination: 0,
                left: Program::constant(0),
                right: Program::constant(1),
            },
            I::Return {
                width: Width::Word,
                value: Operand::Frame(0),
            },
        ],
        arguments: Vec::new(),
    };
    assert_eq!(
        program.run_over(b"", 100),
        RunEnd::Fault(ProgramFault::DivisionByZero)
    );
}

#[test]
fn a_global_block_larger_than_the_program_state_budget_is_that_limit_reached() {
    let program = Program {
        globals: ProgramGlobals {
            length: (1 << 20) + 1,
            spans: Vec::new(),
        },
        frame_bytes: 0,
        constants: Vec::new(),
        instructions: vec![I::ReturnNothing],
        arguments: Vec::new(),
    };
    assert_eq!(
        program.run_over(b"", 1_000),
        RunEnd::LimitReached(ProgramLimit::State)
    );
}

#[test]
fn a_run_that_never_ends_stops_at_its_instruction_allowance() {
    let program = Program {
        globals: starting_with(Vec::new()),
        frame_bytes: 0,
        constants: Vec::new(),
        instructions: vec![I::Jump { to: 0 }],
        arguments: Vec::new(),
    };
    assert_eq!(
        program.run_over(b"", 1_000),
        RunEnd::LimitReached(ProgramLimit::Work)
    );
}

#[test]
fn a_detection_is_named_by_the_text_its_pointer_reaches_when_the_run_ends() {
    let mut globals = vec![0u8; usize::try_from(NEEDLE_AT).unwrap()];
    globals.extend_from_slice(b"Test.Name\0");
    let program = Program {
        globals: starting_with(globals),
        frame_bytes: 0,
        constants: vec![pointer_to_global(NEEDLE_AT), 9],
        instructions: vec![
            I::Host {
                call: HostCall::ReportDetection,
                width: Width::Word,
                destination: 0,
                arguments: ArgumentRange { first: 0, count: 2 },
            },
            I::Return {
                width: Width::Word,
                value: Operand::Frame(0),
            },
        ],
        arguments: vec![
            argument(Program::constant(0), Width::Double),
            argument(Program::constant(1), Width::Word),
        ],
    };
    assert_eq!(
        program.run_over(b"", 100),
        RunEnd::Finished {
            detection: Some(b"Test.Name".to_vec()),
            result: 0,
        }
    );
}

#[test]
fn a_pointer_outside_every_region_ends_the_run_as_a_fault() {
    let program = Program {
        globals: starting_with(Vec::new()),
        frame_bytes: 0,
        constants: vec![pointer_to_global(4_096)],
        instructions: vec![
            I::Load {
                width: Width::Word,
                destination: 0,
                address: Program::constant(0),
            },
            I::Return {
                width: Width::Word,
                value: Operand::Frame(0),
            },
        ],
        arguments: Vec::new(),
    };
    assert_eq!(
        program.run_over(b"", 100),
        RunEnd::Fault(ProgramFault::OutsideRegion)
    );
}

fn store_through_a_frame_variable_holding(address: u64) -> Program {
    Program {
        globals: starting_with(vec![0; 8]),
        frame_bytes: 8,
        constants: vec![address, 0x5a5a_5a5a],
        instructions: vec![
            I::Copy {
                width: Width::Double,
                destination: 0,
                source: Program::constant(0),
            },
            I::Store {
                width: Width::Word,
                value: Program::constant(1),
                address: Operand::Frame(0),
            },
            I::Load {
                width: Width::Word,
                destination: 0,
                address: Program::constant(0),
            },
            I::Return {
                width: Width::Word,
                value: Operand::Frame(0),
            },
        ],
        arguments: Vec::new(),
    }
}

fn composed(region: i32, offset: u32) -> u64 {
    (u64::from(region.cast_unsigned()) << 32) | u64::from(offset)
}

#[test]
fn a_store_through_a_pointer_held_in_a_frame_variable_reaches_only_the_programs_own_state() {
    assert_eq!(
        returning(store_through_a_frame_variable_holding(pointer_to_global(4)).run_over(b"", 100)),
        0x5a5a_5a5a
    );
    for outside in [
        pointer_to_global(5),
        pointer_to_global(8),
        pointer_to_global(u32::MAX),
        composed(1_000, 0),
        composed(-50, 0),
        composed(-1, 32),
        composed(-1, 30),
        composed(i32::MIN, u32::MAX),
        u64::MAX,
    ] {
        assert_eq!(
            store_through_a_frame_variable_holding(outside).run_over(b"", 100),
            RunEnd::Fault(ProgramFault::OutsideRegion),
            "address {outside:#x}"
        );
    }
}

#[test]
fn a_pointer_to_a_frame_variable_taken_before_a_call_still_reaches_it_after_the_call() {
    let caller = ProgramFunction {
        frame_bytes: 40,
        constants_at: 32,
        constants: vec![0x1234],
        instructions: vec![
            I::MemberAddress {
                destination: 16,
                base: Operand::FrameAddress(8),
                offset: 0,
            },
            I::Call {
                function: 1,
                destination: 0,
                arguments: ArgumentRange { first: 0, count: 0 },
            },
            I::Store {
                width: Width::Word,
                value: Operand::Frame(32),
                address: Operand::Frame(16),
            },
            I::Load {
                width: Width::Word,
                destination: 0,
                address: Operand::FrameAddress(8),
            },
            I::Return {
                width: Width::Word,
                value: Operand::Frame(0),
            },
        ],
        arguments: Vec::new(),
    };
    let leaf = ProgramFunction {
        frame_bytes: 8,
        constants_at: 8,
        constants: Vec::new(),
        instructions: vec![I::Return {
            width: Width::Word,
            value: Operand::Zero,
        }],
        arguments: Vec::new(),
    };
    let section = build_program_section(
        &rules(),
        &[SignatureProgram {
            identifier: "test".to_owned(),
            kind: ProgramKind::Logical,
            from_signed_container: false,
            triggered: true,
            proven_inert: false,
            body: Some(ProgramBody {
                globals: starting_with(Vec::new()),
                functions: vec![caller, leaf],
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
    let run = run_program(
        index.rules(),
        code,
        &b"".as_slice(),
        TriggerFacts {
            counts: &[],
            first_offsets: &[],
        },
        ProgramBounds {
            work: 100,
            state_bytes: 1 << 20,
        },
    )
    .unwrap();
    assert_eq!(returning(run.end), 0x1234);
}

#[test]
fn a_pointer_into_the_frame_of_a_call_that_has_returned_ends_the_run_as_a_fault() {
    let caller = ProgramFunction {
        frame_bytes: 16,
        constants_at: 16,
        constants: Vec::new(),
        instructions: vec![
            I::Call {
                function: 1,
                destination: 8,
                arguments: ArgumentRange { first: 0, count: 0 },
            },
            I::Load {
                width: Width::Word,
                destination: 0,
                address: Operand::Frame(8),
            },
            I::Return {
                width: Width::Word,
                value: Operand::Frame(0),
            },
        ],
        arguments: Vec::new(),
    };
    let leaf = ProgramFunction {
        frame_bytes: 16,
        constants_at: 16,
        constants: Vec::new(),
        instructions: vec![
            I::MemberAddress {
                destination: 8,
                base: Operand::FrameAddress(0),
                offset: 0,
            },
            I::Return {
                width: Width::Double,
                value: Operand::Frame(8),
            },
        ],
        arguments: Vec::new(),
    };
    let section = build_program_section(
        &rules(),
        &[SignatureProgram {
            identifier: "test".to_owned(),
            kind: ProgramKind::Logical,
            from_signed_container: false,
            triggered: true,
            proven_inert: false,
            body: Some(ProgramBody {
                globals: starting_with(Vec::new()),
                functions: vec![caller, leaf],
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
    let run = run_program(
        index.rules(),
        code,
        &b"".as_slice(),
        TriggerFacts {
            counts: &[],
            first_offsets: &[],
        },
        ProgramBounds {
            work: 100,
            state_bytes: 1 << 20,
        },
    )
    .unwrap();
    assert_eq!(run.end, RunEnd::Fault(ProgramFault::OutsideRegion));
}

fn run_functions(functions: Vec<ProgramFunction>, globals: Vec<u8>, work: u64) -> ProgramRun {
    run_functions_under(&rules(), functions, globals, work)
}

fn run_functions_under(
    rules: &ProgramRules,
    functions: Vec<ProgramFunction>,
    globals: Vec<u8>,
    work: u64,
) -> ProgramRun {
    run_functions_within(rules, functions, globals, work, 8 << 20)
}

fn run_functions_within(
    rules: &ProgramRules,
    functions: Vec<ProgramFunction>,
    globals: Vec<u8>,
    work: u64,
    state_bytes: u64,
) -> ProgramRun {
    run_functions_charged_to(
        rules,
        functions,
        globals,
        ProgramBounds { work, state_bytes },
        &b"object".as_slice(),
        &WorkMeter::unlimited(),
    )
}

fn run_functions_charged_to(
    rules: &ProgramRules,
    functions: Vec<ProgramFunction>,
    globals: Vec<u8>,
    bounds: ProgramBounds,
    object: &dyn ObjectBytes,
    meter: &WorkMeter,
) -> ProgramRun {
    let section = build_program_section(
        rules,
        &[SignatureProgram {
            identifier: "test".to_owned(),
            kind: ProgramKind::Logical,
            from_signed_container: false,
            triggered: true,
            proven_inert: false,
            body: Some(ProgramBody {
                globals: starting_with(globals),
                functions,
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
        object,
        TriggerFacts {
            counts: &[],
            first_offsets: &[],
        },
        bounds,
        ScanTimeCharge {
            meter,
            units_for_program_work: 1,
        },
        ProgramHost {
            executable: None,
            origin: ObjectOrigin::AsGiven,
            settings: &[],
            buffers: &ProgramBuffersInMemory::bounded_by(None),
            content: &mut ContentCollected::default(),
        },
    )
    .unwrap()
}

fn calling(function: u32) -> ProgramFunction {
    ProgramFunction {
        frame_bytes: 8,
        constants_at: 8,
        constants: Vec::new(),
        instructions: vec![
            I::Call {
                function,
                destination: 0,
                arguments: ArgumentRange { first: 0, count: 0 },
            },
            I::Return {
                width: Width::Word,
                value: Operand::Frame(0),
            },
        ],
        arguments: Vec::new(),
    }
}

fn word_arithmetic(operation: Arithmetic, destination: u32, left: u32, right: u32) -> I {
    I::Arithmetic {
        operation,
        width: Width::Word,
        destination,
        left: Operand::Frame(left),
        right: Operand::Frame(right),
    }
}

fn word_below(destination: u32, left: u32, right: u32) -> I {
    I::Compare {
        comparison: debar_image::Comparison::UnsignedLess,
        width: Width::Word,
        destination,
        left: Operand::Frame(left),
        right: Operand::Frame(right),
    }
}

const DEPTH: u64 = 9_000;
const LOADS: u64 = 100_000;
const LOADED: u32 = 24;
const TO_GLOBALS: Operand = Operand::Frame(32);
const TO_LOADED: Operand = Operand::Frame(56);
const LARGE_FILL_BYTES: u64 = 3_000_000;
const LARGE_FILL_WORK: u64 = LARGE_FILL_BYTES.div_ceil(293);

fn loading_beneath_thousands_of_live_frames_from(address: u64) -> ProgramRun {
    let answering = I::Return {
        width: Width::Word,
        value: Operand::Frame(24),
    };
    loading_beneath_thousands_of_live_frames_then(answering, address)
}

fn loading_beneath_thousands_of_live_frames_then(ending: I, address: u64) -> ProgramRun {
    let functions = functions_loading_beneath_thousands_of_live_frames_then(vec![ending], address);
    run_functions(functions, vec![0; 8], 10_000_000)
}

fn functions_loading_beneath_thousands_of_live_frames_then(
    ending: Vec<I>,
    address: u64,
) -> Vec<ProgramFunction> {
    let (counter, condition, loop_index, scratch) = (0, 8, 16, LOADED);
    let (to_counter, one, depth, to_loaded, loads) = (32, 40, 48, 56, 64);
    let recursing = ProgramFunction {
        frame_bytes: 80,
        constants_at: 32,
        constants: vec![
            pointer_to_global(0),
            1,
            DEPTH,
            address,
            LOADS,
            LARGE_FILL_BYTES,
        ],
        instructions: vec![
            I::Load {
                width: Width::Word,
                destination: counter,
                address: Operand::Frame(to_counter),
            },
            word_arithmetic(Arithmetic::Add, counter, counter, one),
            I::Store {
                width: Width::Word,
                value: Operand::Frame(counter),
                address: Operand::Frame(to_counter),
            },
            word_below(condition, counter, depth),
            I::Branch {
                condition: Operand::Frame(condition),
                if_set: 5,
                if_clear: 7,
            },
            I::Call {
                function: 1,
                destination: scratch,
                arguments: ArgumentRange { first: 0, count: 0 },
            },
            I::Return {
                width: Width::Word,
                value: Operand::Frame(scratch),
            },
            I::Load {
                width: Width::Word,
                destination: scratch,
                address: Operand::Frame(to_loaded),
            },
            word_arithmetic(Arithmetic::Add, loop_index, loop_index, one),
            word_below(condition, loop_index, loads),
            I::Branch {
                condition: Operand::Frame(condition),
                if_set: 7,
                if_clear: 11,
            },
        ]
        .into_iter()
        .chain(ending)
        .collect(),
        arguments: vec![argument(Operand::Zero, Width::Word)],
    };
    vec![calling(1), recursing]
}

#[test]
fn a_fact_load_beneath_thousands_of_live_frames_costs_what_it_costs_at_the_top() {
    let run = loading_beneath_thousands_of_live_frames_from(composed(5, 0));
    assert_eq!(returning(run.end), 6);
    assert!(run.work < LOADS * 5, "{} units", run.work);
}

#[test]
fn a_load_from_a_frame_beneath_thousands_of_live_ones_pays_for_the_search_that_finds_it() {
    let outermost_frame = rules().pointers.first_frame;
    let run = loading_beneath_thousands_of_live_frames_from(composed(outermost_frame, 0));
    assert_eq!(returning(run.end), 0);
    let live_frames = DEPTH + 1;
    assert_eq!(
        run.most_frames_visited_per_lookup,
        64 - live_frames.leading_zeros()
    );
    assert!(run.work >= LOADS * 7, "{} units", run.work);
}

#[test]
fn a_run_that_ends_beneath_its_frames_pays_for_its_last_searches_among_them_too() {
    let outermost_frame = rules().pointers.first_frame;
    let ended_below = |region| {
        let run = loading_beneath_thousands_of_live_frames_then(I::Abort, composed(region, 0));
        assert_eq!(run.end, RunEnd::Fault(ProgramFault::Abort));
        run
    };
    let of_a_frame = ended_below(outermost_frame);
    let for_a_search = u64::from(of_a_frame.most_frames_visited_per_lookup / 4);
    assert_eq!(for_a_search, 3);
    assert_eq!(of_a_frame.work - ended_below(5).work, LOADS * for_a_search);
}

const RETURNING: I = I::Return {
    width: Width::Word,
    value: Operand::Zero,
};

const FILLING_PAST_A_CHARGE_TO_THE_SCAN: I = I::FillMemory {
    address: TO_GLOBALS,
    value: Operand::Zero,
    length: Operand::Frame(72),
    length_width: Width::Word,
};

struct SpentWhenRead<'m> {
    meter: &'m WorkMeter,
    spent: Cell<u64>,
}

impl ObjectBytes for SpentWhenRead<'_> {
    fn length(&self) -> u64 {
        1
    }

    fn read_at(&self, _offset: u64, _into: &mut [u8]) -> Result<(), InputError> {
        self.spent.set(self.meter.spent());
        Ok(())
    }
}

#[test]
fn searches_among_frames_are_paid_for_during_the_run_whatever_charge_reaches_the_scan() {
    const LAST_LOADS: usize = 100;
    let spent_when_read = |region| {
        let loading = I::Load {
            width: Width::Word,
            destination: LOADED,
            address: TO_LOADED,
        };
        let reading = I::Host {
            call: HostCall::ObjectByteAt,
            width: Width::Word,
            destination: LOADED,
            arguments: ArgumentRange { first: 0, count: 1 },
        };
        let ending = [FILLING_PAST_A_CHARGE_TO_THE_SCAN]
            .into_iter()
            .chain(std::iter::repeat_n(loading, LAST_LOADS))
            .chain([
                FILLING_PAST_A_CHARGE_TO_THE_SCAN,
                FILLING_PAST_A_CHARGE_TO_THE_SCAN,
                reading,
                RETURNING,
            ])
            .collect();
        let meter = WorkMeter::unlimited();
        let object = SpentWhenRead {
            meter: &meter,
            spent: Cell::new(0),
        };
        let functions =
            functions_loading_beneath_thousands_of_live_frames_then(ending, composed(region, 0));
        let run = run_functions_charged_to(
            &rules(),
            functions,
            vec![0; usize::try_from(LARGE_FILL_BYTES).unwrap()],
            ProgramBounds {
                work: 10_000_000,
                state_bytes: 8 << 20,
            },
            &object,
            &meter,
        );
        assert_eq!(returning(run.end), 0);
        object.spent.get()
    };
    let for_a_search = 3;
    assert_eq!(
        spent_when_read(rules().pointers.first_frame) - spent_when_read(5),
        (LOADS + u64::try_from(LAST_LOADS).unwrap()) * for_a_search
    );
}

fn stopped_loading_beneath_thousands_of_live_frames(
    ending: Vec<I>,
    region: i32,
    work: u64,
) -> (RunEnd, u64) {
    let meter = WorkMeter::unlimited();
    let run = run_functions_charged_to(
        &rules(),
        functions_loading_beneath_thousands_of_live_frames_then(ending, composed(region, 0)),
        vec![0; usize::try_from(LARGE_FILL_BYTES).unwrap()],
        ProgramBounds {
            work,
            state_bytes: 8 << 20,
        },
        &b"object".as_slice(),
        &meter,
    );
    assert_eq!(run.work, meter.spent());
    (run.end, run.work)
}

#[test]
fn a_run_refused_a_charge_has_done_only_the_work_before_it_and_what_its_searches_owe() {
    let limit = RunEnd::LimitReached(ProgramLimit::Work);
    for region in [5, rules().pointers.first_frame] {
        let ended_by = |ending: &[I], work| {
            stopped_loading_beneath_thousands_of_live_frames(ending.to_vec(), region, work)
        };
        let (_, before) = ended_by(&[I::Abort], 10_000_000);
        let filling = [FILLING_PAST_A_CHARGE_TO_THE_SCAN, I::Abort];
        assert_eq!(
            ended_by(&filling, before + LARGE_FILL_WORK - 1),
            (limit.clone(), before)
        );
    }
}

#[test]
fn a_call_to_the_last_of_thousands_of_functions_costs_what_a_call_to_the_first_costs() {
    const FUNCTIONS: u32 = 2_000;
    const CALLS: u64 = 50_000;
    let (index, condition, one, calls) = (0, 8, 16, 24);
    let looping = ProgramFunction {
        frame_bytes: 32,
        constants_at: 16,
        constants: vec![1, CALLS],
        instructions: vec![
            I::Call {
                function: FUNCTIONS - 1,
                destination: condition,
                arguments: ArgumentRange { first: 0, count: 0 },
            },
            word_arithmetic(Arithmetic::Add, index, index, one),
            word_below(condition, index, calls),
            I::Branch {
                condition: Operand::Frame(condition),
                if_set: 0,
                if_clear: 4,
            },
            I::Return {
                width: Width::Word,
                value: Operand::Frame(index),
            },
        ],
        arguments: Vec::new(),
    };
    let leaf = ProgramFunction {
        frame_bytes: 0,
        constants_at: 0,
        constants: Vec::new(),
        instructions: vec![I::Return {
            width: Width::Word,
            value: Operand::Zero,
        }],
        arguments: Vec::new(),
    };
    let mut functions = vec![looping];
    functions.extend((1..FUNCTIONS).map(|_| leaf.clone()));
    let run = run_functions(functions, Vec::new(), 10_000_000);
    assert_eq!(returning(run.end), u32::try_from(CALLS).unwrap());
    assert_eq!(run.most_functions_visited_per_lookup, 1);
}

#[test]
fn a_frame_number_past_the_range_of_region_numbers_ends_the_run_as_a_fault() {
    let mut rules = rules();
    rules.pointers.first_frame = i32::MIN;
    let leaf = ProgramFunction {
        frame_bytes: 0,
        constants_at: 0,
        constants: Vec::new(),
        instructions: vec![I::ReturnNothing],
        arguments: Vec::new(),
    };
    let run = run_functions_under(&rules, vec![calling(1), leaf], Vec::new(), 100);
    assert_eq!(run.end, RunEnd::Fault(ProgramFault::FrameNumbersExhausted));
}

#[test]
fn a_pointer_to_a_callers_variable_reaches_it_after_returns_from_alternating_depths() {
    let (variable, first_pointer, second_pointer, scratch) = (8, 16, 24, 0);
    let (value, other) = (32, 40);
    let call = |function| I::Call {
        function,
        destination: scratch,
        arguments: ArgumentRange { first: 0, count: 0 },
    };
    let caller = ProgramFunction {
        frame_bytes: 48,
        constants_at: 32,
        constants: vec![0x5a5a, 0x0101],
        instructions: vec![
            I::MemberAddress {
                destination: first_pointer,
                base: Operand::FrameAddress(variable),
                offset: 0,
            },
            call(1),
            I::MemberAddress {
                destination: second_pointer,
                base: Operand::FrameAddress(variable),
                offset: 0,
            },
            call(2),
            call(1),
            call(2),
            call(2),
            call(1),
            I::Store {
                width: Width::Word,
                value: Operand::Frame(other),
                address: Operand::Frame(second_pointer),
            },
            I::Store {
                width: Width::Word,
                value: Operand::Frame(value),
                address: Operand::Frame(first_pointer),
            },
            I::Load {
                width: Width::Word,
                destination: scratch,
                address: Operand::Frame(second_pointer),
            },
            I::Return {
                width: Width::Word,
                value: Operand::Frame(scratch),
            },
        ],
        arguments: Vec::new(),
    };
    let leaf = ProgramFunction {
        frame_bytes: 0,
        constants_at: 0,
        constants: Vec::new(),
        instructions: vec![I::Return {
            width: Width::Word,
            value: Operand::Zero,
        }],
        arguments: Vec::new(),
    };
    let run = run_functions(vec![caller, calling(2), leaf], Vec::new(), 1_000);
    assert_eq!(returning(run.end), 0x5a5a);
}

fn loading_from_a_frame_with_many_numbers(loads: usize, work: u64) -> ProgramRun {
    let (scratch, to_variable, variable) = (0, 8, 16);
    let call = |function| I::Call {
        function,
        destination: scratch,
        arguments: ArgumentRange { first: 0, count: 0 },
    };
    let addressing = I::MemberAddress {
        destination: to_variable,
        base: Operand::FrameAddress(variable),
        offset: 0,
    };
    let load = I::Load {
        width: Width::Word,
        destination: scratch,
        address: Operand::Frame(to_variable),
    };
    let caller = ProgramFunction {
        frame_bytes: 24,
        constants_at: 24,
        constants: Vec::new(),
        instructions: std::iter::once(addressing)
            .chain([call(1), call(2)].repeat(500))
            .chain(std::iter::repeat_n(load, loads))
            .chain([RETURNING])
            .collect(),
        arguments: Vec::new(),
    };
    let meter = WorkMeter::unlimited();
    let run = run_functions_charged_to(
        &rules(),
        vec![caller, calling(2), leaf_returning(Operand::Zero)],
        Vec::new(),
        ProgramBounds {
            work,
            state_bytes: 8 << 20,
        },
        &b"object".as_slice(),
        &meter,
    );
    assert_eq!(run.work, meter.spent());
    run
}

#[test]
fn a_load_from_a_frame_with_many_numbers_pays_for_the_search_among_them() {
    let work_of = |loads| {
        let run = loading_from_a_frame_with_many_numbers(loads, 1_000_000);
        assert_eq!(returning(run.end), 0);
        (run.work, run.most_frames_visited_per_lookup)
    };
    let (work, visited) = work_of(1_000);
    assert!(visited >= 8, "{visited} visited");
    assert_eq!(work - work_of(0).0, 1_000 * u64::from(1 + visited / 4));
}

#[test]
fn a_run_whose_last_searches_meet_its_limit_is_refused_and_has_done_all_the_work_it_may() {
    let whole = loading_from_a_frame_with_many_numbers(1_000, 1_000_000).work;
    let finished = loading_from_a_frame_with_many_numbers(1_000, whole);
    assert_eq!(returning(finished.end), 0);
    for work in [whole - 1, whole - 1_000] {
        let stopped = loading_from_a_frame_with_many_numbers(1_000, work);
        assert_eq!(stopped.end, RunEnd::LimitReached(ProgramLimit::Work));
        assert_eq!(stopped.work, work);
    }
}

struct ObjectOfFourGibibytes {
    longest_read: Cell<usize>,
}

impl ObjectBytes for ObjectOfFourGibibytes {
    fn length(&self) -> u64 {
        4 << 30
    }

    fn read_at(&self, _offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        self.longest_read
            .set(self.longest_read.get().max(into.len()));
        into.fill(0);
        Ok(())
    }
}

#[test]
fn a_read_larger_than_its_frame_variable_faults_before_the_object_is_read() {
    let object = ObjectOfFourGibibytes {
        longest_read: Cell::new(0),
    };
    let reading = |size: u64| {
        host_then_return(
            HostCall::ReadObject,
            vec![
                argument(Operand::FrameAddress(8), Width::Double),
                argument(Program::constant(0), Width::Word),
            ],
            vec![size],
        )
    };
    assert_eq!(returning(reading(8).run_over_object(&object, 100)), 8);
    assert_eq!(object.longest_read.get(), 8);
    assert_eq!(
        reading(0x7fff_ffff).run_over_object(&object, 100),
        RunEnd::Fault(ProgramFault::OutsideRegion)
    );
    assert_eq!(object.longest_read.get(), 8);
}

#[test]
fn a_write_to_a_destination_past_the_frame_ends_the_run_as_a_fault() {
    let program = Program {
        globals: starting_with(Vec::new()),
        frame_bytes: 0,
        constants: Vec::new(),
        instructions: vec![
            I::Constant {
                width: Width::Word,
                destination: Program::CONSTANTS_AT,
                value: 1,
            },
            I::ReturnNothing,
        ],
        arguments: Vec::new(),
    };
    assert_eq!(
        program.run_over(b"", 100),
        RunEnd::Fault(ProgramFault::OutsideRegion)
    );
}

fn one_memory_instruction(instruction: I) -> Program {
    Program {
        globals: starting_with(vec![0; 8_192]),
        frame_bytes: 0,
        constants: vec![pointer_to_global(4_096), pointer_to_global(0), 4_096],
        instructions: vec![instruction, I::ReturnNothing],
        arguments: Vec::new(),
    }
}

#[test]
fn a_memory_instruction_is_charged_for_its_bytes_at_the_rate_measured_for_its_kind() {
    let (to, from, length) = (
        Program::constant(0),
        Program::constant(1),
        Program::constant(2),
    );
    let cases = [
        (
            I::CopyMemory {
                to,
                from,
                length,
                length_width: Width::Word,
            },
            4_096_u64.div_ceil(235),
        ),
        (
            I::FillMemory {
                address: to,
                value: from,
                length,
                length_width: Width::Word,
            },
            4_096_u64.div_ceil(293),
        ),
        (
            I::CompareMemory {
                width: Width::Word,
                destination: 0,
                left: to,
                right: from,
                length,
                length_width: Width::Word,
            },
            4_096_u64.div_ceil(159),
        ),
    ];
    for (instruction, touched) in cases {
        let program = one_memory_instruction(instruction);
        let entry_frame = 1;
        let globals = 8_192_u64;
        let state_setup = FACT_ENTRIES + (globals + 4).div_ceil(293) + globals.div_ceil(235);
        let whole_run = state_setup + entry_frame + 1 + touched + 1;
        assert_eq!(
            program.run_over(b"", whole_run - 1),
            RunEnd::LimitReached(ProgramLimit::Work),
            "{instruction:?}"
        );
        assert!(
            matches!(program.run_over(b"", whole_run), RunEnd::Finished { .. }),
            "{instruction:?}"
        );
    }
}

#[test]
fn a_frame_larger_than_the_state_left_is_that_limit_reached() {
    let large = ProgramFunction {
        frame_bytes: 4_096,
        constants_at: 0,
        constants: Vec::new(),
        instructions: vec![I::ReturnNothing],
        arguments: Vec::new(),
    };
    let run = run_functions_within(&rules(), vec![large.clone()], Vec::new(), 100_000, 4_096);
    assert_eq!(run.end, RunEnd::LimitReached(ProgramLimit::State));
    let run = run_functions_within(&rules(), vec![large], Vec::new(), 100_000, 1 << 20);
    assert!(matches!(run.end, RunEnd::Finished { .. }));
}

#[test]
fn a_number_read_is_charged_one_unit_for_every_three_bytes_it_examines() {
    let mut object = b"42 ".to_vec();
    object.resize(32, b' ');
    let program = host_then_return(
        HostCall::ReadNumber,
        vec![argument(Program::constant(0), Width::Word)],
        vec![10],
    );
    let entry_frame = 1;
    let call = 1;
    let arguments = 1;
    let window = 16_u64.div_ceil(3);
    let parsed = 3_u64.div_ceil(3);
    let whole_run = SETUP + entry_frame + call + arguments + window + parsed + 1;
    assert_eq!(returning(program.run_over(&object, whole_run)), 42);
    assert_eq!(
        program.run_over(&object, whole_run - 1),
        RunEnd::LimitReached(ProgramLimit::Work)
    );
}

#[test]
fn a_read_from_the_object_is_charged_two_units_and_one_for_every_123_bytes_it_moves() {
    let program = host_then_return(
        HostCall::ReadObject,
        vec![
            argument(Operand::FrameAddress(8), Width::Double),
            argument(Program::constant(0), Width::Word),
        ],
        vec![8],
    );
    let entry_frame = 1;
    let (call, arguments, moved, return_) = (3, 2, 8_u64.div_ceil(123), 1);
    let whole_run = SETUP + entry_frame + call + arguments + moved + return_;
    assert_eq!(returning(program.run_over(b"0123456789", whole_run)), 8);
    assert_eq!(
        program.run_over(b"0123456789", whole_run - 1),
        RunEnd::LimitReached(ProgramLimit::Work)
    );
}

#[test]
fn a_copy_between_overlapping_spans_of_one_region_moves_the_bytes_as_they_were() {
    let program = Program {
        globals: starting_with(b"abcdefgh".to_vec()),
        frame_bytes: 0,
        constants: vec![
            pointer_to_global(2),
            pointer_to_global(0),
            6,
            pointer_to_global(4),
        ],
        instructions: vec![
            I::CopyMemory {
                to: Program::constant(0),
                from: Program::constant(1),
                length: Program::constant(2),
                length_width: Width::Word,
            },
            I::Load {
                width: Width::Word,
                destination: 0,
                address: Program::constant(3),
            },
            I::Return {
                width: Width::Word,
                value: Operand::Frame(0),
            },
        ],
        arguments: Vec::new(),
    };
    assert_eq!(
        returning(program.run_over(b"", 1_000)),
        u32::from_le_bytes(*b"cdef")
    );
}

#[test]
fn a_call_is_charged_for_every_argument_it_passes() {
    let passed = |to| Argument {
        value: Operand::Frame(8),
        width: Width::Word,
        to,
    };
    let passing = ProgramFunction {
        frame_bytes: 16,
        constants_at: 8,
        constants: vec![7],
        instructions: vec![
            I::Call {
                function: 1,
                destination: 0,
                arguments: ArgumentRange { first: 0, count: 3 },
            },
            I::Return {
                width: Width::Word,
                value: Operand::Frame(0),
            },
        ],
        arguments: vec![passed(0), passed(4), passed(8)],
    };
    let receiving = ProgramFunction {
        frame_bytes: 16,
        constants_at: 16,
        constants: Vec::new(),
        instructions: vec![I::Return {
            width: Width::Word,
            value: Operand::Frame(8),
        }],
        arguments: Vec::new(),
    };
    let (passing_frame, call, arguments, receiving_frame, returns) = (1, 1, 3, 1, 2);
    let whole_run = SETUP + passing_frame + call + arguments + receiving_frame + returns;
    let run = run_functions(
        vec![passing.clone(), receiving.clone()],
        Vec::new(),
        whole_run,
    );
    assert_eq!(returning(run.end), 7);
    let run = run_functions(vec![passing, receiving], Vec::new(), whole_run - 1);
    assert_eq!(run.end, RunEnd::LimitReached(ProgramLimit::Work));
}

fn leaf_returning(value: Operand) -> ProgramFunction {
    ProgramFunction {
        frame_bytes: 0,
        constants_at: 0,
        constants: Vec::new(),
        instructions: vec![I::Return {
            width: Width::Word,
            value,
        }],
        arguments: Vec::new(),
    }
}

#[test]
fn fact_regions_larger_than_the_state_budget_are_that_limit_reached_before_any_is_held() {
    let mut rules = rules();
    rules.facts.push(FactRegion {
        number: 4,
        bytes: u32::MAX,
        fields: Vec::new(),
    });
    let run = run_functions_under(&rules, vec![leaf_returning(Operand::Zero)], Vec::new(), 100);
    assert_eq!(run.end, RunEnd::LimitReached(ProgramLimit::State));
    assert_eq!(run.most_state_held, 0);

    let reading_the_object_length = ProgramFunction {
        frame_bytes: 16,
        constants_at: 8,
        constants: vec![composed(5, 0)],
        instructions: vec![
            I::Load {
                width: Width::Word,
                destination: 0,
                address: Operand::Frame(8),
            },
            I::Return {
                width: Width::Word,
                value: Operand::Frame(0),
            },
        ],
        arguments: Vec::new(),
    };
    let run = run_functions(vec![reading_the_object_length], Vec::new(), 100);
    assert_eq!(returning(run.end), 6);
}

#[test]
fn filling_the_fact_regions_is_charged_one_unit_per_field_entry() {
    let mut rules = rules();
    rules.facts = vec![FactRegion {
        number: 1,
        bytes: 256,
        fields: vec![FactField {
            fact: Fact::SubsignatureCount,
            offset: 0,
            width: Width::Word,
            count: 64,
            absent: 0,
        }],
    }];
    let (setup, entry_frame, return_) = (64 + STATE_ZEROED, 0, 1);
    let whole_run = setup + entry_frame + return_;
    let leaf = || vec![leaf_returning(Operand::Zero)];
    let run = run_functions_under(&rules, leaf(), Vec::new(), whole_run);
    assert_eq!(returning(run.end), 0);
    let run = run_functions_under(&rules, leaf(), Vec::new(), whole_run - 1);
    assert_eq!(run.end, RunEnd::LimitReached(ProgramLimit::Work));
}

#[test]
fn reading_one_byte_of_the_object_is_charged_one_unit_and_a_miss_nothing() {
    let reading = |offset: u64| {
        host_then_return(
            HostCall::ObjectByteAt,
            vec![argument(Program::constant(0), Width::Word)],
            vec![offset],
        )
    };
    let (entry_frame, call, arguments, return_) = (1, 1, 1, 1);
    let missing = SETUP + entry_frame + call + arguments + return_;
    let read = missing + 1;
    assert_eq!(returning(reading(0).run_over(b"a", read)), u32::from(b'a'));
    assert_eq!(
        reading(0).run_over(b"a", read - 1),
        RunEnd::LimitReached(ProgramLimit::Work)
    );
    assert_eq!(returning(reading(1).run_over(b"a", missing)), u32::MAX);
}

fn decoding_at(position: u64, field: u32) -> Program {
    const RECORD_AT: u32 = 40;
    let word = Width::Word;
    Program {
        globals: starting_with(Vec::new()),
        frame_bytes: RECORD_AT + 64,
        constants: vec![position, 0, 0x5555_5555],
        instructions: vec![
            I::Copy {
                width: word,
                destination: RECORD_AT,
                source: Program::constant(2),
            },
            I::Copy {
                width: word,
                destination: RECORD_AT + 60,
                source: Program::constant(2),
            },
            I::Host {
                call: HostCall::SeekObject,
                width: word,
                destination: 0,
                arguments: ArgumentRange { first: 0, count: 2 },
            },
            I::Host {
                call: HostCall::DecodeInstruction,
                width: word,
                destination: 0,
                arguments: ArgumentRange { first: 2, count: 2 },
            },
            I::Return {
                width: word,
                value: Operand::Frame(field),
            },
        ],
        arguments: vec![
            argument(Program::constant(0), word),
            argument(Program::constant(1), word),
            argument(Operand::FrameAddress(RECORD_AT), Width::Double),
            argument(Program::constant(1), word),
        ],
    }
}

#[test]
fn decoding_an_instruction_answers_where_the_next_one_starts_and_writes_its_record() {
    const ANSWER: u32 = 0;
    const RECORD_START: u32 = 40;
    const RECORD_PADDING: u32 = 40 + 60;
    const LEFT_AS_IT_WAS: u32 = 0x5555_5555;
    let after = |object: &[u8], position, field| {
        returning(decoding_at(position, field).run_over(object, 1_000))
    };
    let push_ebp_then_no_instruction = [0x90, 0x55, 0xd6];
    assert_eq!(after(&push_ebp_then_no_instruction, 1, ANSWER), 2);
    assert_eq!(
        after(&push_ebp_then_no_instruction, 1, RECORD_START),
        u32::from(form().number_of(X86Operation::Push).unwrap())
    );
    assert_eq!(after(&push_ebp_then_no_instruction, 1, RECORD_PADDING), 0);

    let failed = u32::MAX;
    assert_eq!(after(&push_ebp_then_no_instruction, 2, ANSWER), failed);
    assert_eq!(
        after(&push_ebp_then_no_instruction, 2, RECORD_START),
        LEFT_AS_IT_WAS
    );
    assert_eq!(after(&push_ebp_then_no_instruction, 2, RECORD_PADDING), 0);

    assert_eq!(after(&push_ebp_then_no_instruction, 3, ANSWER), failed);
    assert_eq!(
        after(&push_ebp_then_no_instruction, 3, RECORD_PADDING),
        LEFT_AS_IT_WAS
    );
}

#[test]
fn decoding_an_instruction_is_charged_eight_units_and_a_miss_nothing() {
    let decoding = host_then_return(
        HostCall::DecodeInstruction,
        vec![
            argument(Operand::FrameAddress(24), Width::Double),
            argument(Program::constant(0), Width::Word),
        ],
        vec![64; 9],
    );
    let (entry_frame, call, arguments, return_) = (1, 1, 2, 1);
    let missing = SETUP + entry_frame + call + arguments + return_;
    let decoded = missing + 8;
    assert_eq!(returning(decoding.run_over(&[0x90], decoded)), 1);
    assert_eq!(
        decoding.run_over(&[0x90], decoded - 1),
        RunEnd::LimitReached(ProgramLimit::Work)
    );
    assert_eq!(returning(decoding.run_over(&[], missing)), u32::MAX);
}

#[test]
fn a_run_stopped_entering_its_first_frame_reports_the_globals_and_facts_it_held() {
    let large = ProgramFunction {
        frame_bytes: 4_096,
        constants_at: 0,
        constants: Vec::new(),
        instructions: vec![I::ReturnNothing],
        arguments: Vec::new(),
    };
    let (globals, facts) = (8, 4);
    let run = run_functions_within(&rules(), vec![large], vec![0; globals], 100_000, 4_096);
    assert_eq!(run.end, RunEnd::LimitReached(ProgramLimit::State));
    assert_eq!(run.most_state_held, u64::try_from(globals + facts).unwrap());
}

fn signed_word(operation: Arithmetic, left: u64, right: u64) -> RunEnd {
    Program {
        globals: starting_with(Vec::new()),
        frame_bytes: 0,
        constants: vec![left, right],
        instructions: vec![
            I::Arithmetic {
                operation,
                width: Width::Word,
                destination: 0,
                left: Program::constant(0),
                right: Program::constant(1),
            },
            I::Return {
                width: Width::Word,
                value: Operand::Frame(0),
            },
        ],
        arguments: Vec::new(),
    }
    .run_over(b"", 100)
}

#[test]
fn a_signed_word_division_that_overflows_faults_or_wraps_as_its_variant_says() {
    let least = u64::from(i32::MIN.cast_unsigned());
    let minus_one = u64::from(u32::MAX);
    let overflowing = |operation| signed_word(operation, least, minus_one);
    for faulting in [
        Arithmetic::SignedDivide(DivisionOverflow::Faults),
        Arithmetic::SignedRemainder(DivisionOverflow::Faults),
    ] {
        assert_eq!(
            overflowing(faulting),
            RunEnd::Fault(ProgramFault::DivisionOverflow)
        );
    }
    assert_eq!(
        returning(overflowing(Arithmetic::SignedDivide(
            DivisionOverflow::Wraps
        ))),
        0x8000_0000
    );
    assert_eq!(
        returning(overflowing(Arithmetic::SignedRemainder(
            DivisionOverflow::Wraps
        ))),
        0
    );
}

fn sixteen_byte_frame(constants: Vec<u64>, instructions: Vec<I>) -> ProgramFunction {
    ProgramFunction {
        frame_bytes: 16,
        constants_at: 0,
        constants,
        instructions,
        arguments: Vec::new(),
    }
}

#[test]
fn a_value_slot_that_ends_exactly_at_the_end_of_its_frame_is_read_and_written() {
    let double_at_the_end = sixteen_byte_frame(
        vec![5, 7],
        vec![
            I::Arithmetic {
                operation: Arithmetic::Add,
                width: Width::Double,
                destination: 8,
                left: Operand::Frame(0),
                right: Operand::Frame(8),
            },
            I::Return {
                width: Width::Double,
                value: Operand::Frame(8),
            },
        ],
    );
    assert_eq!(
        returning(run_functions(vec![double_at_the_end], Vec::new(), 100).end),
        12
    );
    let word_at_the_end = sixteen_byte_frame(
        vec![5, 7],
        vec![
            I::Copy {
                width: Width::Word,
                destination: 12,
                source: Operand::Frame(0),
            },
            I::Return {
                width: Width::Word,
                value: Operand::Frame(12),
            },
        ],
    );
    assert_eq!(
        returning(run_functions(vec![word_at_the_end], Vec::new(), 100).end),
        5
    );
    let byte_past_the_end = sixteen_byte_frame(
        vec![5, 7],
        vec![
            I::Copy {
                width: Width::Byte,
                destination: 16,
                source: Operand::Frame(0),
            },
            I::ReturnNothing,
        ],
    );
    assert_eq!(
        run_functions(vec![byte_past_the_end], Vec::new(), 100).end,
        RunEnd::Fault(ProgramFault::OutsideRegion)
    );
}

#[test]
fn a_misaligned_value_slot_faults_where_the_instruction_reaches_it() {
    let run_one = |instruction: I| {
        run_functions(
            vec![sixteen_byte_frame(
                vec![6, 0],
                vec![instruction, I::ReturnNothing],
            )],
            Vec::new(),
            100,
        )
        .end
    };
    assert_eq!(
        run_one(I::Copy {
            width: Width::Word,
            destination: 0,
            source: Operand::Frame(2),
        }),
        RunEnd::Fault(ProgramFault::OutsideRegion)
    );
    assert_eq!(
        run_one(word_arithmetic(Arithmetic::Add, 2, 0, 8)),
        RunEnd::Fault(ProgramFault::OutsideRegion)
    );
    assert_eq!(
        run_one(word_arithmetic(Arithmetic::UnsignedDivide, 2, 0, 8)),
        RunEnd::Fault(ProgramFault::DivisionByZero)
    );
    assert_eq!(
        run_one(I::Branch {
            condition: Operand::Frame(16),
            if_set: 1,
            if_clear: 1,
        }),
        RunEnd::Fault(ProgramFault::OutsideRegion)
    );
}

struct MeteredObject<'b> {
    bytes: &'b [u8],
    held_in_memory: bool,
    reads_charged: Cell<u32>,
    reads_allowed: u32,
}

impl<'b> MeteredObject<'b> {
    fn over(bytes: &'b [u8], held_in_memory: bool, reads_allowed: u32) -> Self {
        Self {
            bytes,
            held_in_memory,
            reads_charged: Cell::new(0),
            reads_allowed,
        }
    }
}

impl ObjectBytes for MeteredObject<'_> {
    fn length(&self) -> u64 {
        ObjectBytes::length(self.bytes)
    }

    fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        if self.reads_charged.get() >= self.reads_allowed {
            return Err(InputError::WorkSpent);
        }
        self.reads_charged
            .set(self.reads_charged.get().wrapping_add(1));
        self.bytes.read_at(offset, into)
    }

    fn bytes_in_memory(&self) -> Option<&[u8]> {
        self.held_in_memory.then_some(self.bytes)
    }
}

#[test]
fn a_search_charges_every_chunk_it_reads_whether_or_not_the_object_is_held_in_memory() {
    let object = object_with(5_000, b"-", 6_000);
    let search = finding(0, b"-");
    for held_in_memory in [false, true] {
        let spent = MeteredObject::over(&object, held_in_memory, 0);
        assert!(matches!(
            search.outcome_over(&spent, SEARCH_ALLOWANCE),
            Err(RunFailure::Input(InputError::WorkSpent))
        ));
        let one_chunk = MeteredObject::over(&object, held_in_memory, 1);
        assert!(matches!(
            search.outcome_over(&one_chunk, SEARCH_ALLOWANCE),
            Err(RunFailure::Input(InputError::WorkSpent))
        ));
        let enough = MeteredObject::over(&object, held_in_memory, 2);
        assert_eq!(
            returning(search.outcome_over(&enough, SEARCH_ALLOWANCE).unwrap()),
            5_000
        );
        assert_eq!(enough.reads_charged.get(), 2);
    }
}

#[test]
fn a_call_passing_no_arguments_enters_its_callee_wherever_its_argument_range_starts() {
    let past_the_table = ArgumentRange {
        first: u32::MAX,
        count: 0,
    };
    let calling_with_none = ProgramFunction {
        frame_bytes: 8,
        constants_at: 8,
        constants: Vec::new(),
        instructions: vec![
            I::Call {
                function: 1,
                destination: 0,
                arguments: past_the_table,
            },
            I::Return {
                width: Width::Word,
                value: Operand::Frame(0),
            },
        ],
        arguments: Vec::new(),
    };
    let returning_nine = ProgramFunction {
        frame_bytes: 8,
        constants_at: 0,
        constants: vec![9],
        instructions: vec![I::Return {
            width: Width::Word,
            value: Operand::Frame(0),
        }],
        arguments: Vec::new(),
    };
    assert_eq!(
        returning(run_functions(vec![calling_with_none, returning_nine], Vec::new(), 100).end),
        9
    );
}

#[test]
fn the_byte_order_answer_rewrites_only_the_low_byte_of_its_destination() {
    let program = Program {
        globals: starting_with(Vec::new()),
        frame_bytes: 0,
        constants: vec![0x1234_5678],
        instructions: vec![
            I::Copy {
                width: Width::Word,
                destination: 0,
                source: Program::constant(0),
            },
            I::Constant {
                width: Width::Byte,
                destination: 0,
                value: 0,
            },
            I::Return {
                width: Width::Word,
                value: Operand::Frame(0),
            },
        ],
        arguments: Vec::new(),
    };
    assert_eq!(returning(program.run_over(b"", 100)), 0x1234_5600);
}

#[test]
fn setting_up_a_runs_state_is_charged_as_zeroing_all_of_it_and_copying_its_starting_globals() {
    let globals = 10_000u64;
    let fact_bytes = 4;
    let (fact_entries, entry_frame, return_) = (FACT_ENTRIES, 0, 1);
    let zeroed = (globals + fact_bytes).div_ceil(293);
    let copied = globals.div_ceil(235);
    let whole_run = fact_entries + zeroed + copied + entry_frame + return_;
    let leaf = || vec![leaf_returning(Operand::Zero)];
    let starting = vec![7; usize::try_from(globals).unwrap()];
    let run = run_functions(leaf(), starting.clone(), whole_run);
    assert_eq!(returning(run.end), 0);
    assert_eq!(run.work, whole_run);
    let run = run_functions(leaf(), starting, whole_run - 1);
    assert_eq!(run.end, RunEnd::LimitReached(ProgramLimit::Work));
}

fn finishing_after(instructions: u32) -> Program {
    let mut steps: Vec<I> = (1..=instructions)
        .map(|next| I::Jump { to: next })
        .collect();
    steps.push(I::Return {
        width: Width::Word,
        value: Program::constant(0),
    });
    Program {
        globals: starting_with(Vec::new()),
        frame_bytes: 0,
        constants: vec![7],
        instructions: steps,
        arguments: Vec::new(),
    }
}

#[test]
fn a_run_whose_last_work_lands_exactly_on_the_scan_work_limit_finishes_and_one_unit_past_it_is_refused()
 {
    const RATE: u64 = 3;
    let program = finishing_after(30);
    let work = least_work_to_finish(|work| program.run_over(b"", work));
    let units = work * RATE;
    assert!(matches!(
        program.outcome_charged_to(&b"".as_slice(), work, &WorkMeter::allowing(units), RATE),
        Ok(RunEnd::Finished { result: 7, .. })
    ));
    assert!(matches!(
        program.outcome_charged_to(&b"".as_slice(), work, &WorkMeter::allowing(units - 1), RATE),
        Err(RunFailure::Input(InputError::WorkSpent))
    ));
}

fn searching_memory(
    haystack: &[u8],
    haystack_length: u64,
    needle_at: u32,
    needle_length: u64,
) -> u32 {
    let program = Program {
        globals: starting_with(haystack.to_vec()),
        frame_bytes: 0,
        constants: vec![
            pointer_to_global(0),
            haystack_length,
            pointer_to_global(needle_at),
            needle_length,
        ],
        ..host_then_return(
            HostCall::FindInMemory,
            vec![
                argument(Program::constant(0), Width::Double),
                argument(Program::constant(1), Width::Word),
                argument(Program::constant(2), Width::Double),
                argument(Program::constant(3), Width::Word),
            ],
            Vec::new(),
        )
    };
    returning(program.run_over(b"", SEARCH_ALLOWANCE))
}

#[test]
fn a_search_of_memory_answers_the_first_match_from_its_start_or_failure() {
    let haystack = b"xxABCABDABD";
    assert_eq!(searching_memory(haystack, 11, 8, 3), 5);
    assert_eq!(searching_memory(haystack, 11, 2, 0), u32::MAX);
    assert_eq!(searching_memory(haystack, 2, 8, 3), u32::MAX);
    assert_eq!(searching_memory(haystack, 0, 8, 3), u32::MAX);
    assert_eq!(searching_memory(haystack, 11, 0, 4), 0);
    assert_eq!(searching_memory(haystack, 7, 8, 3), u32::MAX);
    assert_eq!(searching_memory(b"needle", 6, 4, 2), 4);
}

const ICON_NAMES_HELD: u32 = 128;

fn asking_whether_icons_are_alike(
    executable: Option<&ExecutableFacts>,
    lengths: [u64; 2],
) -> ProgramRun {
    asking_about_icons_named_at(
        executable,
        [Program::constant(0), Program::constant(0)],
        lengths,
    )
}

fn asking_about_icons_named_at(
    executable: Option<&ExecutableFacts>,
    names: [Operand; 2],
    lengths: [u64; 2],
) -> ProgramRun {
    let program = Program {
        globals: starting_with(vec![b'n'; usize::try_from(ICON_NAMES_HELD).unwrap()]),
        frame_bytes: 8,
        constants: vec![pointer_to_global(0), lengths[0], lengths[1]],
        ..host_then_return(
            HostCall::CheckIconGroupNames,
            vec![
                argument(names[0], Width::Double),
                argument(Program::constant(1), Width::Word),
                argument(names[1], Width::Double),
                argument(Program::constant(2), Width::Word),
            ],
            Vec::new(),
        )
    };
    program
        .run_hosted_by(
            &b"".as_slice(),
            SEARCH_ALLOWANCE,
            ScanTimeCharge {
                meter: &WorkMeter::unlimited(),
                units_for_program_work: 1,
            },
            ProgramHost {
                executable,
                origin: ObjectOrigin::AsGiven,
                settings: &[],
                buffers: &ProgramBuffersInMemory::bounded_by(None),
                content: &mut ContentCollected::default(),
            },
        )
        .unwrap()
}

#[test]
fn a_name_of_icons_in_a_frame_variable_ends_the_run_however_short_it_is() {
    let entered = ExecutableFacts {
        entry_point: 0x200,
        ..ExecutableFacts::default()
    };
    let in_the_globals = Program::constant(0);
    let in_the_frame = Operand::FrameAddress(8);
    for names in [
        [in_the_frame, in_the_globals],
        [in_the_globals, in_the_frame],
    ] {
        assert_eq!(
            asking_about_icons_named_at(Some(&entered), names, [1, 1]).end,
            RunEnd::Fault(ProgramFault::OutsideRegion),
            "{names:?}"
        );
    }
}

#[test]
fn a_program_asking_whether_icons_are_alike_is_told_no_or_that_it_asked_wrongly() {
    let entered = ExecutableFacts {
        entry_point: 0x200,
        ..ExecutableFacts::default()
    };
    let without_an_entry_point = ExecutableFacts::default();
    let answer =
        |executable, lengths| returning(asking_whether_icons_are_alike(executable, lengths).end);
    for lengths in [[0, 0], [2, 0], [2, 2], [127, 127]] {
        assert_eq!(answer(Some(&entered), lengths), 0, "{lengths:?}");
        assert_eq!(
            answer(Some(&without_an_entry_point), lengths),
            u32::MAX,
            "{lengths:?} of an object with no entry point"
        );
        assert_eq!(
            answer(None, lengths),
            u32::MAX,
            "{lengths:?} of an object that is no executable"
        );
    }
    for lengths in [[128, 0], [0, 128]] {
        assert_eq!(answer(Some(&entered), lengths), u32::MAX, "{lengths:?}");
    }
    for lengths in [[129, 0], [0, 129], [u64::from(u32::MAX), 0]] {
        assert_eq!(
            asking_whether_icons_are_alike(Some(&entered), lengths).end,
            RunEnd::Fault(ProgramFault::OutsideRegion),
            "{lengths:?}"
        );
    }
}

#[test]
fn asking_whether_icons_are_alike_costs_the_same_whatever_the_names() {
    let entered = ExecutableFacts {
        entry_point: 0x200,
        ..ExecutableFacts::default()
    };
    let work = |lengths| asking_whether_icons_are_alike(Some(&entered), lengths).work;
    assert_eq!(work([0, 0]), work([127, 127]));
}

fn asking_with(call: HostCall, constants: &[u64], widths: &[Width]) -> Program {
    Program {
        globals: starting_with(b"text".to_vec()),
        frame_bytes: 0,
        constants: constants.to_vec(),
        ..host_then_return(
            call,
            (0u32..)
                .zip(widths)
                .map(|(index, width)| argument(Program::constant(index), *width))
                .collect(),
            Vec::new(),
        )
    }
}

fn answer_hosted_by(
    program: &Program,
    origin: ObjectOrigin,
    settings: &[SettingInForce],
) -> ProgramRun {
    program
        .run_hosted_by(
            &b"object".as_slice(),
            SEARCH_ALLOWANCE,
            ScanTimeCharge {
                meter: &WorkMeter::unlimited(),
                units_for_program_work: 1,
            },
            ProgramHost {
                executable: None,
                origin,
                settings,
                buffers: &ProgramBuffersInMemory::bounded_by(None),
                content: &mut ContentCollected::default(),
            },
        )
        .unwrap()
}

#[test]
fn numbers_are_recognised_only_when_every_one_is_the_one_sought() {
    let recognising = |call, given: &[u32]| {
        let constants: Vec<u64> = given.iter().map(|number| u64::from(*number)).collect();
        let program = asking_with(call, &constants, &vec![Width::Word; given.len()]);
        returning(program.run_over(b"", SEARCH_ALLOWANCE))
    };
    let [first, second] = PAIR_SOUGHT;
    for (call, given, answer) in [
        (HostCall::RecogniseNumber, vec![NUMBER_SOUGHT], RECOGNISED),
        (HostCall::RecogniseNumber, vec![0], NOT_RECOGNISED),
        (
            HostCall::RecogniseNumber,
            vec![NUMBER_SOUGHT | 0x1_0000],
            NOT_RECOGNISED,
        ),
        (
            HostCall::RecogniseNumberPair,
            vec![first, second],
            RECOGNISED,
        ),
        (
            HostCall::RecogniseNumberPair,
            vec![second, first],
            NOT_RECOGNISED,
        ),
        (
            HostCall::RecogniseNumberPair,
            vec![first, 0],
            NOT_RECOGNISED,
        ),
        (
            HostCall::RecogniseNumberPair,
            vec![0, second],
            NOT_RECOGNISED,
        ),
    ] {
        assert_eq!(recognising(call, &given), answer, "{call:?} {given:?}");
    }
}

#[test]
fn a_program_is_told_the_settings_in_force_by_the_rules_bits() {
    let told = |call, settings: &[SettingInForce]| {
        returning(
            answer_hosted_by(
                &asking_with(call, &[], &[]),
                ObjectOrigin::AsGiven,
                settings,
            )
            .end,
        )
    };
    let every_match = [SettingInForce::EveryMatch];
    let both = [SettingInForce::UnsignedPrograms, SettingInForce::EveryMatch];
    for (call, settings, answer) in [
        (HostCall::DescribeScanSettings, [].as_slice(), 0),
        (
            HostCall::DescribeScanSettings,
            &every_match,
            TOLD_OF_EVERY_MATCH,
        ),
        (HostCall::DescribeScanSettings, &both, TOLD_OF_EVERY_MATCH),
        (
            HostCall::DescribeDatabaseSettings,
            [].as_slice(),
            ALWAYS_TOLD,
        ),
        (
            HostCall::DescribeDatabaseSettings,
            &every_match,
            ALWAYS_TOLD,
        ),
        (
            HostCall::DescribeDatabaseSettings,
            &both,
            ALWAYS_TOLD | TOLD_OF_UNSIGNED_PROGRAMS,
        ),
    ] {
        assert_eq!(told(call, settings), answer, "{call:?} {settings:?}");
    }
}

#[test]
fn telling_a_program_the_settings_is_charged_one_unit_for_every_setting_the_rules_tell_of() {
    let work =
        |call| answer_hosted_by(&asking_with(call, &[], &[]), ObjectOrigin::AsGiven, &[]).work;
    let told_of_no_setting = work(HostCall::DescribeOrigin);
    for call in [
        HostCall::DescribeScanSettings,
        HostCall::DescribeDatabaseSettings,
    ] {
        assert_eq!(work(call), told_of_no_setting + 1, "{call:?}");
    }
}

#[test]
fn a_text_in_a_frame_variable_ends_the_run_from_the_length_no_text_has() {
    let checked = |text, length: u32| {
        Program {
            globals: starting_with(vec![b'x'; usize::try_from(LENGTH_NO_TEXT_HAS + 1).unwrap()]),
            constants: vec![u64::from(length), pointer_to_global(0)],
            ..host_then_return(
                HostCall::CheckTextOfALengthTextsHave,
                vec![
                    argument(text, Width::Double),
                    argument(Program::constant(0), Width::Word),
                ],
                Vec::new(),
            )
        }
        .run_over(b"", SEARCH_ALLOWANCE)
    };
    let in_the_frame = Operand::FrameAddress(0);
    for length in [0, 1, 0x1000, LENGTH_NO_TEXT_HAS - 1] {
        assert_eq!(returning(checked(in_the_frame, length)), 0, "{length:#x}");
    }
    let outside = RunEnd::Fault(ProgramFault::OutsideRegion);
    for length in [
        LENGTH_NO_TEXT_HAS,
        LENGTH_NO_TEXT_HAS + 1,
        0x7fff_ffff,
        0x8000_0000,
        u32::MAX,
    ] {
        assert_eq!(checked(in_the_frame, length), outside, "{length:#x}");
    }
    let in_the_globals = Program::constant(1);
    let held = LENGTH_NO_TEXT_HAS + 1;
    assert_eq!(returning(checked(in_the_globals, held)), 0);
    assert_eq!(checked(in_the_globals, held + 1), outside);
}

#[test]
fn a_program_is_told_how_its_object_came_to_be() {
    let asking = asking_with(HostCall::DescribeOrigin, &[], &[]);
    for (origin, answer) in [
        (ObjectOrigin::AsGiven, 5),
        (ObjectOrigin::FoundInsideAnother, 6),
        (ObjectOrigin::Unpacked, 7),
    ] {
        assert_eq!(
            returning(answer_hosted_by(&asking, origin, &[]).end),
            answer,
            "{origin:?}"
        );
    }
}

#[test]
fn a_call_refused_whatever_its_text_still_faults_on_a_text_outside_the_programs_memory() {
    let refused = |pointer, length| {
        asking_with(
            HostCall::CheckTextAndRefuse,
            &[pointer, length],
            &[Width::Double, Width::Word],
        )
        .run_over(b"", SEARCH_ALLOWANCE)
    };
    for (offset, length) in [(0, 0), (0, 1), (0, 4), (3, 0), (3, 1)] {
        assert_eq!(
            returning(refused(pointer_to_global(offset), length)),
            u32::MAX,
            "{length} bytes at {offset}"
        );
    }
    let minus_one = u64::from(u32::MAX);
    for (pointer, length) in [
        (0, 0),
        (0, 1),
        (pointer_to_global(4), 0),
        (pointer_to_global(3), 2),
        (pointer_to_global(0), 5),
        (pointer_to_global(0), minus_one),
        (pointer_to_global(0), 0x7fff_ffff),
    ] {
        assert_eq!(
            refused(pointer, length),
            RunEnd::Fault(ProgramFault::OutsideRegion),
            "{length} bytes at {pointer:#x}"
        );
    }
    let of_a_frame_variable = Program {
        constants: vec![1],
        ..host_then_return(
            HostCall::CheckTextAndRefuse,
            vec![
                argument(Operand::FrameAddress(0), Width::Double),
                argument(Program::constant(0), Width::Word),
            ],
            Vec::new(),
        )
    };
    assert_eq!(
        of_a_frame_variable.run_over(b"", SEARCH_ALLOWANCE),
        RunEnd::Fault(ProgramFault::OutsideRegion),
        "a frame variable"
    );
}

#[test]
fn bytes_of_a_document_object_are_nowhere_outside_a_document_and_none_of_them_is_a_fault() {
    let asked = |bytes| {
        asking_with(
            HostCall::DocumentObjectBytes,
            &[0, bytes],
            &[Width::Word, Width::Word],
        )
        .run_over(b"", SEARCH_ALLOWANCE)
    };
    for bytes in [1, 0x7fff_ffff, u64::from(u32::MAX)] {
        assert_eq!(returning(asked(bytes)), 0, "{bytes}");
    }
    assert_eq!(asked(0), RunEnd::Fault(ProgramFault::OutsideRegion));
}

struct LargestAccessRecorded {
    buffers: ProgramBuffersInMemory,
    largest: Cell<usize>,
}

impl LargestAccessRecorded {
    fn new() -> Self {
        Self {
            buffers: ProgramBuffersInMemory::bounded_by(None),
            largest: Cell::new(0),
        }
    }

    fn seen(&self, bytes: usize) {
        self.largest.set(self.largest.get().max(bytes));
    }
}

impl ProgramBuffers for LargestAccessRecorded {
    fn allocate(&self, length: u32) -> Result<ProgramBuffer, StoreError> {
        self.buffers.allocate(length)
    }

    fn read(
        &self,
        buffer: ProgramBuffer,
        at: u32,
        into: &mut [u8],
    ) -> Result<PagesMoved, StoreError> {
        self.seen(into.len());
        self.buffers.read(buffer, at, into)
    }

    fn write(
        &self,
        buffer: ProgramBuffer,
        at: u32,
        bytes: &[u8],
    ) -> Result<PagesMoved, StoreError> {
        self.seen(bytes.len());
        self.buffers.write(buffer, at, bytes)
    }

    fn free_from(&self, first: ProgramBuffer) {
        self.buffers.free_from(first);
    }
}

const SEARCH_PIECE: usize = 4096;
const SEARCH_PIECE_LENGTH: u64 = 4096;
const MARKED_AT: u32 = 64;
const OBJECT_SEARCH_BYTES_PER_UNIT: u64 = 93;
const PAGE_BYTES_MADE_PER_UNIT: u64 = 80;
const STORE_BYTES_PER_UNIT: u64 = 159;

fn searching_a_buffer_for_a_buffer(
    haystack_length: u64,
    needle_length: u64,
    needle_marked_at: u64,
    haystack_marked_at: u64,
) -> Program {
    let marking = |pointer: u32, index: u32| {
        [
            I::ElementAddress {
                destination: MARKED_AT,
                base: Operand::Frame(pointer),
                index: Program::constant(index),
                index_width: Width::Double,
                scale: 1,
            },
            I::Store {
                width: Width::Byte,
                value: Program::constant(2),
                address: Operand::Frame(MARKED_AT),
            },
        ]
    };
    let allocating = |destination, constant| I::Host {
        call: HostCall::AllocateBuffer,
        width: Width::Double,
        destination,
        arguments: ArgumentRange {
            first: constant,
            count: 1,
        },
    };
    Program {
        globals: starting_with(Vec::new()),
        frame_bytes: MARKED_AT + 8,
        constants: vec![
            haystack_length,
            needle_length,
            1,
            needle_marked_at,
            haystack_marked_at,
        ],
        instructions: [allocating(0, 0), allocating(8, 1)]
            .into_iter()
            .chain(marking(8, 3))
            .chain(marking(0, 4))
            .chain([
                I::Host {
                    call: HostCall::FindInMemory,
                    width: Width::Word,
                    destination: 0,
                    arguments: ArgumentRange { first: 2, count: 4 },
                },
                I::Return {
                    width: Width::Word,
                    value: Operand::Frame(0),
                },
            ])
            .collect(),
        arguments: vec![
            argument(Program::constant(0), Width::Word),
            argument(Program::constant(1), Width::Word),
            argument(Operand::Frame(0), Width::Double),
            argument(Program::constant(0), Width::Word),
            argument(Operand::Frame(8), Width::Double),
            argument(Program::constant(1), Width::Word),
        ],
    }
}

#[test]
fn a_search_of_memory_works_in_pieces_and_its_work_grows_with_the_haystack_not_the_needle() {
    let haystack_length: u64 = 8 << 20;
    for needle_length in [4u64 << 10, 4 << 20] {
        let program =
            searching_a_buffer_for_a_buffer(haystack_length, needle_length, 0, haystack_length - 1);
        let buffers = LargestAccessRecorded::new();
        let run = program
            .run_with(
                &b"".as_slice(),
                u64::MAX,
                ScanTimeCharge {
                    meter: &WorkMeter::unlimited(),
                    units_for_program_work: 1,
                },
                &buffers,
            )
            .unwrap();
        assert!(
            matches!(
                run.end,
                RunEnd::Finished {
                    result: u32::MAX,
                    ..
                }
            ),
            "{run:?}"
        );
        assert!(
            buffers.largest.get() <= SEARCH_PIECE,
            "{}",
            buffers.largest.get()
        );
        let pieces = haystack_length.div_ceil(SEARCH_PIECE_LENGTH);
        let searched_twice = 2 * haystack_length.div_ceil(OBJECT_SEARCH_BYTES_PER_UNIT) + pieces;
        let read = pieces * (3 + SEARCH_PIECE_LENGTH.div_ceil(STORE_BYTES_PER_UNIT));
        let both_made = (haystack_length + needle_length).div_ceil(PAGE_BYTES_MADE_PER_UNIT);
        assert!(
            run.work <= searched_twice + read + both_made + 1_000,
            "{}",
            run.work
        );
    }
}

#[test]
fn a_search_of_memory_whose_needle_starts_everywhere_charges_each_comparison_and_stops_at_its_limit()
 {
    let needle_length: u64 = 512 << 10;
    let program = searching_a_buffer_for_a_buffer(1 << 20, needle_length, needle_length - 1, 0);
    let buffers = LargestAccessRecorded::new();
    let run = program
        .run_with(
            &b"".as_slice(),
            10_000_000,
            ScanTimeCharge {
                meter: &WorkMeter::unlimited(),
                units_for_program_work: 1,
            },
            &buffers,
        )
        .unwrap();
    assert_eq!(run.end, RunEnd::LimitReached(ProgramLimit::Work));
    assert!(
        buffers.largest.get() <= SEARCH_PIECE,
        "{}",
        buffers.largest.get()
    );
}

#[test]
fn a_search_of_memory_finds_a_match_that_starts_inside_a_candidate_it_rejected() {
    let program = searching_a_buffer_for_a_buffer(4_098, 4_097, 4_096, 4_097);
    assert_eq!(returning(program.run_over(b"", SEARCH_ALLOWANCE)), 1);
}

fn allocating_then_returning_its_region(length: u64) -> u32 {
    let program = Program {
        globals: starting_with(Vec::new()),
        frame_bytes: 24,
        constants: vec![length, 32],
        instructions: vec![
            I::Host {
                call: HostCall::AllocateBuffer,
                width: Width::Double,
                destination: 0,
                arguments: ArgumentRange { first: 0, count: 1 },
            },
            I::Shift {
                shift: debar_image::Shift::RightLogical,
                width: Width::Double,
                widest_amount: 64,
                destination: 8,
                value: Operand::Frame(0),
                amount: Program::constant(1),
            },
            I::Return {
                width: Width::Word,
                value: Operand::Frame(8),
            },
        ],
        arguments: vec![argument(Program::constant(0), Width::Word)],
    };
    returning(program.run_over(b"", SEARCH_ALLOWANCE))
}

#[test]
fn an_allocation_the_format_refuses_answers_a_null_pointer_and_takes_no_region_number() {
    assert_eq!(allocating_then_returning_its_region(16), 8);
    assert_eq!(allocating_then_returning_its_region(0), 0);
    assert_eq!(allocating_then_returning_its_region((1 << 30) + 1), 0);
}

#[test]
fn writing_content_is_paid_for_by_its_length_and_once_more_for_each_write() {
    const COPY_BYTES_PER_UNIT: u64 = 235;
    const HELD: u64 = 100 * COPY_BYTES_PER_UNIT;
    let work_of_writing = |length: u64| {
        let program = Program {
            globals: starting_with(vec![b'w'; usize::try_from(HELD).unwrap()]),
            frame_bytes: 24,
            constants: vec![pointer_to_global(0), length],
            instructions: vec![
                I::Host {
                    call: HostCall::WriteContent,
                    width: Width::Word,
                    destination: 0,
                    arguments: ArgumentRange { first: 0, count: 2 },
                },
                I::Return {
                    width: Width::Word,
                    value: Operand::Frame(0),
                },
            ],
            arguments: vec![
                Argument {
                    value: Program::constant(0),
                    width: Width::Double,
                    to: 0,
                },
                Argument {
                    value: Program::constant(1),
                    width: Width::Word,
                    to: 0,
                },
            ],
        };
        let run = program
            .run_with(
                &b"".as_slice(),
                u64::MAX,
                ScanTimeCharge {
                    meter: &WorkMeter::unlimited(),
                    units_for_program_work: 1,
                },
                &ProgramBuffersInMemory::bounded_by(None),
            )
            .unwrap();
        assert_eq!(u64::from(returning(run.end)), length);
        run.work
    };

    let nothing = work_of_writing(0);
    let one_block = work_of_writing(COPY_BYTES_PER_UNIT);
    assert!(one_block > nothing + 1, "a write costs more than its bytes");
    assert_eq!(work_of_writing(HELD) - one_block, 99);
}

struct ChosenBytes(u64);

impl ChosenBytes {
    fn below(&mut self, bound: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        usize::try_from(self.0.checked_rem(u64::try_from(bound).unwrap()).unwrap()).unwrap()
    }

    fn of(&mut self, alphabet: &[u8], length: usize) -> Vec<u8> {
        (0..length)
            .map(|_| alphabet[self.below(alphabet.len())])
            .collect()
    }
}

fn searching_buffers(haystack: &[u8], needle: &[u8]) -> (Program, Vec<u8>) {
    let host = |call, width, destination, first, count| I::Host {
        call,
        width,
        destination,
        arguments: ArgumentRange { first, count },
    };
    let (word, double) = (Width::Word, Width::Double);
    let (haystack_at, needle_at) = (Operand::Frame(0), Operand::Frame(8));
    let (haystack_length, needle_length) = (Program::constant(0), Program::constant(1));
    let program = Program {
        globals: starting_with(Vec::new()),
        frame_bytes: 0,
        constants: vec![
            u64::try_from(haystack.len()).unwrap(),
            u64::try_from(needle.len()).unwrap(),
            0,
        ],
        instructions: vec![
            host(HostCall::AllocateBuffer, double, 0, 0, 1),
            host(HostCall::AllocateBuffer, double, 8, 1, 1),
            host(HostCall::ReadObject, word, 32, 2, 2),
            host(HostCall::ReadObject, word, 32, 4, 2),
            host(HostCall::FindInMemory, word, 0, 2, 4),
            I::Return {
                width: word,
                value: Operand::Frame(0),
            },
        ],
        arguments: vec![
            argument(haystack_length, word),
            argument(needle_length, word),
            argument(haystack_at, double),
            argument(haystack_length, word),
            argument(needle_at, double),
            argument(needle_length, word),
        ],
    };
    (program, [haystack, needle].concat())
}

fn searching_globals(haystack: &[u8], needle: &[u8]) -> (Program, Vec<u8>) {
    let program = Program {
        globals: starting_with([haystack, needle].concat()),
        frame_bytes: 0,
        constants: vec![
            pointer_to_global(0),
            u64::try_from(haystack.len()).unwrap(),
            pointer_to_global(u32::try_from(haystack.len()).unwrap()),
            u64::try_from(needle.len()).unwrap(),
        ],
        ..host_then_return(
            HostCall::FindInMemory,
            vec![
                argument(Program::constant(0), Width::Double),
                argument(Program::constant(1), Width::Word),
                argument(Program::constant(2), Width::Double),
                argument(Program::constant(3), Width::Word),
            ],
            Vec::new(),
        )
    };
    (program, Vec::new())
}

fn first_place_of(needle: &[u8], haystack: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

#[test]
fn every_search_finds_the_first_place_of_its_needle_however_alike_the_bytes_are() {
    const CHUNK: usize = 4_096;
    let mut chosen = ChosenBytes(0x9e37_79b9_7f4a_7c15);
    let mut found = 0;
    for round in 0..1_500 {
        let alphabet: &[u8] = [
            &b"\0\x01"[..],
            b"ab",
            b"\0\0\0\0\0\0\0\0\0\0\xffz",
            b"aaaaaab",
        ][round % 4];
        let length = [17, 300, 4_095, 4_096, 4_097, 9_000][chosen.below(6)];
        let haystack = chosen.of(alphabet, length);
        let longest = [2, 6, 40, 300, 1_024][chosen.below(5)].min(length);
        let needle_length = 1 + chosen.below(longest);
        let needle = if chosen.below(3) == 0 {
            chosen.of(alphabet, needle_length)
        } else {
            let at = chosen.below(length - needle_length + 1);
            let mut taken = haystack[at..at + needle_length].to_vec();
            if chosen.below(2) == 0 {
                taken[needle_length - 1] ^= 3;
            }
            taken
        };
        let within_a_chunk = haystack
            .chunks(CHUNK)
            .enumerate()
            .take_while(|(_, chunk)| chunk.len() >= needle.len())
            .find_map(|(number, chunk)| Some(number * CHUNK + first_place_of(&needle, chunk)?));
        let answer = |place: Option<usize>| place.map_or(u32::MAX, |at| u32::try_from(at).unwrap());
        found += usize::from(within_a_chunk.is_some());
        assert_eq!(
            find_from(0, &haystack, &needle),
            answer(within_a_chunk),
            "round {round}, the object"
        );
        let anywhere = answer(first_place_of(&needle, &haystack));
        for (place, (program, object)) in [
            ("globals", searching_globals(&haystack, &needle)),
            ("buffers", searching_buffers(&haystack, &needle)),
        ] {
            assert_eq!(
                returning(program.run_over(&object, SEARCH_ALLOWANCE)),
                anywhere,
                "round {round}, the {place}"
            );
        }
    }
    assert!(found > 500, "{found} needles found");
}

#[test]
fn a_search_among_bytes_like_its_needles_is_charged_for_what_it_compares() {
    const LENGTH: usize = 65_536;
    const BYTES_COMPARED_PER_UNIT: u64 = 4;
    const PREPARING_THE_SEARCH: u64 = 3;
    let least = u64::try_from(LENGTH).unwrap() / BYTES_COMPARED_PER_UNIT;
    let work_of = |program: &Program, object: &[u8]| {
        let run = program
            .run_with(
                &object,
                u64::MAX,
                ScanTimeCharge {
                    meter: &WorkMeter::unlimited(),
                    units_for_program_work: 1,
                },
                &ProgramBuffersInMemory::bounded_by(None),
            )
            .unwrap();
        assert_eq!(returning(run.end), u32::MAX);
        run.work
    };
    let haystack = vec![b'Q'; LENGTH];
    for length in [3, 32, 33, 600, 1_024] {
        for (name, marked) in [
            ("first", 0),
            ("in the middle", length / 2),
            ("last", length - 1),
        ] {
            let mut needle = vec![b'Q'; length];
            needle[marked] = b'R';
            let ordinary = vec![b'~'; length];
            for (place, alike, unlike) in [
                (
                    "the object",
                    (finding(0, &needle), haystack.clone()),
                    (finding(0, &ordinary), haystack.clone()),
                ),
                (
                    "globals",
                    searching_globals(&haystack, &needle),
                    searching_globals(&haystack, &ordinary),
                ),
                (
                    "buffers",
                    searching_buffers(&haystack, &needle),
                    searching_buffers(&haystack, &ordinary),
                ),
            ] {
                let (alike, unlike) = (work_of(&alike.0, &alike.1), work_of(&unlike.0, &unlike.1));
                let reads_past_most_starts = length > 32 && marked > 32;
                assert!(
                    alike - unlike <= PREPARING_THE_SEARCH || alike - unlike >= least,
                    "{length} bytes, the odd one {name}, in {place}: {alike} against {unlike}"
                );
                assert!(
                    alike - unlike >= least || !reads_past_most_starts,
                    "{length} bytes, the odd one {name}, in {place}: {alike}"
                );
            }
        }
    }
}

#[test]
fn making_a_buffer_is_charged_for_every_page_it_needs_and_not_for_its_length() {
    let work_of_making = |length: u64| {
        let program = Program {
            globals: starting_with(Vec::new()),
            frame_bytes: 0,
            constants: vec![length],
            instructions: vec![
                I::Host {
                    call: HostCall::AllocateBuffer,
                    width: Width::Double,
                    destination: 0,
                    arguments: ArgumentRange { first: 0, count: 1 },
                },
                I::ReturnNothing,
            ],
            arguments: vec![argument(Program::constant(0), Width::Word)],
        };
        let run = program
            .run_with(
                &b"".as_slice(),
                u64::MAX,
                ScanTimeCharge {
                    meter: &WorkMeter::unlimited(),
                    units_for_program_work: 1,
                },
                &ProgramBuffersInMemory::bounded_by(None),
            )
            .unwrap();
        assert!(matches!(run.end, RunEnd::Finished { .. }), "{run:?}");
        run.work
    };
    assert_eq!(work_of_making(1), work_of_making(4_096));
    assert_eq!(work_of_making(4_097) - work_of_making(4_096), 51);
}

struct PagesMovedByEachAccess {
    buffers: ProgramBuffersInMemory,
    moved: PagesMoved,
}

impl ProgramBuffers for PagesMovedByEachAccess {
    fn allocate(&self, length: u32) -> Result<ProgramBuffer, StoreError> {
        self.buffers.allocate(length)
    }

    fn read(
        &self,
        buffer: ProgramBuffer,
        at: u32,
        into: &mut [u8],
    ) -> Result<PagesMoved, StoreError> {
        self.buffers.read(buffer, at, into).map(|_| self.moved)
    }

    fn write(
        &self,
        buffer: ProgramBuffer,
        at: u32,
        bytes: &[u8],
    ) -> Result<PagesMoved, StoreError> {
        self.buffers.write(buffer, at, bytes).map(|_| self.moved)
    }

    fn free_from(&self, first: ProgramBuffer) {
        self.buffers.free_from(first);
    }
}

#[test]
fn each_page_the_store_seals_or_opens_for_a_program_is_charged_to_it() {
    let program = searching_a_buffer_for_a_buffer(1 << 20, 64, 0, 1_000);
    let work_when_each_access_moves = |sealed, opened| {
        let accesses = PagesMovedByEachAccess {
            buffers: ProgramBuffersInMemory::bounded_by(None),
            moved: PagesMoved { sealed, opened },
        };
        program
            .run_with(
                &b"".as_slice(),
                u64::MAX,
                ScanTimeCharge {
                    meter: &WorkMeter::unlimited(),
                    units_for_program_work: 1,
                },
                &accesses,
            )
            .unwrap()
            .work
    };
    let none = work_when_each_access_moves(0, 0);
    let one_sealed = work_when_each_access_moves(1, 0) - none;
    assert!(one_sealed > 0 && one_sealed.is_multiple_of(256));
    assert_eq!(work_when_each_access_moves(0, 1) - none, one_sealed);
    assert_eq!(work_when_each_access_moves(2, 1) - none, 3 * one_sealed);
}

#[test]
fn moving_and_comparing_bytes_of_a_buffer_costs_more_than_bytes_of_the_globals() {
    const LENGTH: u32 = 1_590;
    const BYTES_REACHED_PER_UNIT: u64 = 159;
    let once_a_buffer = 3 + u64::from(LENGTH) / BYTES_REACHED_PER_UNIT;
    let globals = Program::constant(1);
    let buffer = Operand::Frame(0);
    let length = Program::constant(2);
    let work_of = |instruction: I| {
        let program = Program {
            globals: starting_with(vec![7; usize::try_from(LENGTH).unwrap()]),
            frame_bytes: 0,
            constants: vec![u64::from(LENGTH), pointer_to_global(0), u64::from(LENGTH)],
            instructions: vec![
                I::Host {
                    call: HostCall::AllocateBuffer,
                    width: Width::Double,
                    destination: 0,
                    arguments: ArgumentRange { first: 0, count: 1 },
                },
                instruction,
                I::ReturnNothing,
            ],
            arguments: vec![argument(Program::constant(0), Width::Word)],
        };
        let run = program
            .run_with(
                &b"".as_slice(),
                u64::MAX,
                ScanTimeCharge {
                    meter: &WorkMeter::unlimited(),
                    units_for_program_work: 1,
                },
                &ProgramBuffersInMemory::bounded_by(None),
            )
            .unwrap();
        assert!(matches!(run.end, RunEnd::Finished { .. }), "{run:?}");
        run.work
    };
    let filling = |destination| {
        work_of(I::FillMemory {
            address: destination,
            value: length,
            length,
            length_width: Width::Word,
        })
    };
    let copying = |destination, source| {
        work_of(I::CopyMemory {
            to: destination,
            from: source,
            length,
            length_width: Width::Word,
        })
    };
    let comparing = |left, right| {
        work_of(I::CompareMemory {
            width: Width::Word,
            destination: 8,
            left,
            right,
            length,
            length_width: Width::Word,
        })
    };
    assert_eq!(filling(buffer) - filling(globals), once_a_buffer);
    let works: [&dyn Fn(Operand, Operand) -> u64; 2] = [&copying, &comparing];
    for work in works {
        let of_the_globals = work(globals, globals);
        assert_eq!(work(buffer, globals) - of_the_globals, once_a_buffer);
        assert_eq!(work(globals, buffer) - of_the_globals, once_a_buffer);
        assert_eq!(work(buffer, buffer) - of_the_globals, 2 * once_a_buffer);
    }
}

#[test]
fn a_buffer_changed_by_more_than_a_piece_is_written_as_the_change_leaves_it() {
    const LENGTH: usize = 10_000;
    let read = ChosenBytes(0x9e37_79b9_7f4a_7c15).of(&(0..=u8::MAX).collect::<Vec<_>>(), LENGTH);
    let in_the_buffer = |offset: usize| composed(8, u32::try_from(offset).unwrap());
    let copied = |from: usize, to: usize, length: usize| {
        let mut left = read.clone();
        left.copy_within(from..from + length, to);
        (
            I::CopyMemory {
                to: Program::constant(2),
                from: Program::constant(3),
                length: Program::constant(4),
                length_width: Width::Word,
            },
            [
                in_the_buffer(to),
                in_the_buffer(from),
                u64::try_from(length).unwrap(),
            ],
            left,
        )
    };
    let filled = |at: usize, length: usize| {
        let mut left = read.clone();
        left[at..at + length].fill(7);
        (
            I::FillMemory {
                address: Program::constant(2),
                value: Program::constant(3),
                length: Program::constant(4),
                length_width: Width::Word,
            },
            [in_the_buffer(at), 7, u64::try_from(length).unwrap()],
            left,
        )
    };
    for (change, given, left) in [
        copied(0, 0, LENGTH),
        copied(0, 100, 9_000),
        copied(100, 0, 9_000),
        copied(0, 5_000, 5_000),
        filled(10, 9_000),
    ] {
        let program = Program {
            globals: starting_with(Vec::new()),
            frame_bytes: 0,
            constants: [
                &[u64::try_from(LENGTH).unwrap(), in_the_buffer(0)][..],
                &given,
            ]
            .concat(),
            instructions: vec![
                I::Host {
                    call: HostCall::AllocateBuffer,
                    width: Width::Double,
                    destination: 0,
                    arguments: ArgumentRange { first: 1, count: 1 },
                },
                I::Host {
                    call: HostCall::ReadObject,
                    width: Width::Word,
                    destination: 0,
                    arguments: ArgumentRange { first: 0, count: 2 },
                },
                change,
                I::Host {
                    call: HostCall::WriteContent,
                    width: Width::Word,
                    destination: 0,
                    arguments: ArgumentRange { first: 0, count: 2 },
                },
                I::ReturnNothing,
            ],
            arguments: vec![
                argument(Program::constant(1), Width::Double),
                argument(Program::constant(0), Width::Word),
            ],
        };
        let mut content = ContentCollected::default();
        let run = program
            .run_hosted_by(
                &read.as_slice(),
                SEARCH_ALLOWANCE,
                ScanTimeCharge {
                    meter: &WorkMeter::unlimited(),
                    units_for_program_work: 1,
                },
                ProgramHost {
                    executable: None,
                    origin: ObjectOrigin::AsGiven,
                    settings: &[],
                    buffers: &ProgramBuffersInMemory::bounded_by(None),
                    content: &mut content,
                },
            )
            .unwrap();
        assert!(matches!(run.end, RunEnd::Finished { .. }), "{run:?}");
        assert!(content.written == left, "{change:?} with {given:x?}");
    }
}

fn found_in_memory(haystack: &[u8], needle: &[u8]) -> [u32; 2] {
    [
        searching_globals(haystack, needle),
        searching_buffers(haystack, needle),
    ]
    .map(|(program, object)| returning(program.run_over(&object, SEARCH_ALLOWANCE)))
}

#[test]
fn a_search_of_memory_finds_a_needle_at_the_first_start_of_each_piece() {
    let needle = b"needle";
    for at in [4_095, 4_096, 4_097, 8_191, 8_192, 8_193, 12_288] {
        let haystack = object_with(at, needle, at + 100);
        assert_eq!(
            found_in_memory(&haystack, needle),
            [u32::try_from(at).unwrap(); 2]
        );
    }
}

#[test]
fn a_search_among_bytes_like_its_needles_finds_it_wherever_it_starts_to_read_them_all() {
    let needle = b"QQz";
    for at in 0..600 {
        let mut haystack = vec![b'Q'; 4_096];
        haystack[at + 2] = b'z';
        assert_eq!(
            found_in_memory(&haystack, needle),
            [u32::try_from(at).unwrap(); 2]
        );
    }
}

#[test]
fn a_search_goes_on_right_after_a_start_whose_first_4096_bytes_alone_are_the_needles() {
    const LENGTH: u64 = 12_000;
    for needle_length in [4_097, 5_000] {
        for at in [0, 1, 2, 2_999, 3_000, 4_100] {
            let marked = needle_length - 1;
            let program =
                searching_a_buffer_for_a_buffer(LENGTH, needle_length, marked, at + marked);
            assert_eq!(
                u64::from(returning(program.run_over(b"", u64::MAX))),
                at,
                "{needle_length}"
            );
        }
    }
}

fn work_of_the_search_in((program, object): &(Program, Vec<u8>)) -> u64 {
    let work_of = |program: &Program| {
        let run = program
            .run_with(
                &object.as_slice(),
                u64::MAX,
                ScanTimeCharge {
                    meter: &WorkMeter::unlimited(),
                    units_for_program_work: 1,
                },
                &ProgramBuffersInMemory::bounded_by(None),
            )
            .unwrap();
        assert!(matches!(run.end, RunEnd::Finished { .. }), "{run:?}");
        run.work
    };
    let without_it = Program {
        globals: program.globals.clone(),
        frame_bytes: program.frame_bytes,
        constants: program.constants.clone(),
        instructions: program
            .instructions
            .iter()
            .filter(|instruction| {
                !matches!(
                    instruction,
                    I::Host {
                        call: HostCall::FindInMemory | HostCall::FindInObject,
                        ..
                    }
                )
            })
            .copied()
            .collect(),
        arguments: program.arguments.clone(),
    };
    work_of(program).checked_sub(work_of(&without_it)).unwrap()
}

const THROUGH_BUFFERS: u64 = 2;

fn reaching(bytes: usize) -> u64 {
    let bytes = u64::try_from(bytes).unwrap();
    bytes.div_ceil(STORE_BYTES_PER_UNIT).saturating_add(3)
}

#[test]
fn a_search_is_charged_for_its_start_its_misses_and_the_bytes_it_reads_through() {
    const PAIR_PREPARED: u64 = 3;
    const A_COMPARISON_OF_1024_BYTES: u64 = 6;
    const A_COMPARISON_OF_400_BYTES: u64 = 2;
    let starting_a_rare_byte_every = |apart: usize, wrong: &[u8]| {
        let mut haystack = vec![b'a'; 4_096];
        for start in (0..4_000).step_by(apart) {
            haystack[start..start + wrong.len()].copy_from_slice(wrong);
        }
        haystack
    };
    let alike = vec![b'Q'; 4_096];
    let alike_but_for_its_end = |length: usize| [&vec![b'Q'; length - 1][..], b"z"].concat();
    for (case, haystack, needle, misses) in [
        ("no start", vec![0; 20], b"ab".to_vec(), 0),
        (
            "one miss in a short haystack",
            b"ax..................".to_vec(),
            b"ab".to_vec(),
            PAIR_PREPARED,
        ),
        (
            "one miss of a needle that is long to compare",
            [b"\xf7", &[b'a'; 499][..]].concat(),
            [b"\xf7", &[b'a'; 398][..], b"b"].concat(),
            A_COMPARISON_OF_400_BYTES,
        ),
        (
            "as many misses of a byte as its bytes pay for",
            starting_a_rare_byte_every(300, b"\xf7a"),
            b"\xf7b".to_vec(),
            0,
        ),
        (
            "more misses of a byte than its bytes pay for",
            starting_a_rare_byte_every(200, b"\xf7a"),
            b"\xf7b".to_vec(),
            PAIR_PREPARED,
        ),
        (
            "five more misses of a pair than its bytes pay for",
            starting_a_rare_byte_every(135, b"\xf7ac"),
            b"\xf7ab".to_vec(),
            PAIR_PREPARED + 5 * 2,
        ),
        (
            "a miss at every start",
            alike.clone(),
            alike_but_for_its_end(3),
            PAIR_PREPARED + 453 * 2 + (4_096_u64 - 478).div_ceil(4) + 2,
        ),
        (
            "a miss at every start, long to compare",
            alike,
            alike_but_for_its_end(1_024),
            PAIR_PREPARED
                + (17 + 8 + 118) * A_COMPARISON_OF_1024_BYTES
                + 118 * 2
                + (4_096_u64 - 143).div_ceil(4)
                + 512,
        ),
    ] {
        let prepared = u64::from(haystack.len() < SEARCH_PIECE);
        let searched = u64::try_from(haystack.len())
            .unwrap()
            .div_ceil(OBJECT_SEARCH_BYTES_PER_UNIT);
        let copied = u64::try_from(needle.len()).unwrap().div_ceil(235);
        for (place, program, started) in [
            ("globals", searching_globals(&haystack, &needle), 1 + 4),
            (
                "the object",
                (finding(0, &needle), haystack.clone()),
                1 + 2 + copied,
            ),
            (
                "buffers",
                searching_buffers(&haystack, &needle),
                1 + 4
                    + THROUGH_BUFFERS
                    + copied
                    + reaching(needle.len())
                    + reaching(haystack.len()),
            ),
        ] {
            assert_eq!(
                work_of_the_search_in(&program),
                started + prepared + searched + misses,
                "{case}, in {place}"
            );
        }
    }
}

#[test]
fn a_search_of_buffers_is_charged_for_what_it_compares_past_a_needles_first_4096_bytes() {
    let past_a_piece = (
        searching_a_buffer_for_a_buffer(5_010, 5_000, 0, 0),
        Vec::new(),
    );
    let compared_past_its_first_4096_bytes = (2 * (5_000_u64 - 4_096)).div_ceil(159);
    assert_eq!(
        work_of_the_search_in(&past_a_piece),
        1 + 4
            + THROUGH_BUFFERS
            + 4_096_u64.div_ceil(235)
            + 2 * reaching(4_096)
            + 2 * reaching(5_000 - 4_096)
            + 4_096_u64.div_ceil(OBJECT_SEARCH_BYTES_PER_UNIT)
            + 4_096 / 159
            + compared_past_its_first_4096_bytes
    );
}
