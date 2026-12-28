#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::panic, clippy::arithmetic_side_effects)]

#[path = "modules/document_in_memory.rs"]
mod document_in_memory;

use debar_formats::{
    ContentCollected, DocumentHookPoint, DocumentPhase, GlobalsBetweenRuns, ProgramBounds,
    ProgramBuffersInMemory, ProgramFault, ProgramHost, ProgramLimit, ProgramRun, RunEnd, RunsOn,
    ScanTimeCharge, TriggerFacts, WhereAProgramRuns, run_program_charged,
};
use debar_image::{
    Argument, ArgumentRange, Arithmetic, GlobalSpan, HookRules, HostCall, Indicator, NameClasses,
    Operand, PointerNumbering, ProgramBody, ProgramFunction, ProgramGlobals,
    ProgramInstruction as I, ProgramKind, ProgramRules, SectionRecord, SignatureProgram,
    SignatureProgramId, SignaturePrograms, Width, X86InstructionRecord, build_program_section,
};
use debar_matching::WorkMeter;
use document_in_memory::DocumentInMemory;

const GLOBALS: u32 = 7;
const LENGTH: u32 = 4_096;
const STARTS_AS: u8 = 5;
const WORD_AT: u32 = 8;
const CONSTANTS_AT: u32 = 64;
const OBJECT: &[u8] = b"bytes of the object";
const HOLDING_A_PROGRAM: u64 = 64;
const WORK: u64 = 10_000;
const STATE: u64 = 1 << 16;

fn rules() -> ProgramRules {
    ProgramRules {
        hooks: HookRules::default(),
        pointers: PointerNumbering {
            globals: GLOBALS.cast_signed(),
            first_buffer: 8,
            first_frame: -1,
            frame_step: -1,
            renumbered_on_return: true,
        },
        facts: Vec::new(),
        section_record: SectionRecord::default(),
        instruction_record: X86InstructionRecord::default(),
        largest_buffer: 1 << 30,
        most_active_frames: 16,
        largest_frame: 65_535,
        name_classes: NameClasses {
            by_prefix: Vec::new(),
            otherwise: Indicator::Strong,
        },
    }
}

fn global(offset: u32) -> u64 {
    (u64::from(GLOBALS) << 32) | u64::from(offset)
}

const fn constant(index: u32) -> Operand {
    Operand::Frame(CONSTANTS_AT + index * 8)
}

struct Steps {
    constants: Vec<u64>,
    instructions: Vec<I>,
    arguments: Vec<Argument>,
}

impl Steps {
    fn new(constants: &[u64], instructions: &[I]) -> Self {
        Self {
            constants: constants.to_vec(),
            instructions: instructions.to_vec(),
            arguments: Vec::new(),
        }
    }

    fn passing(mut self, arguments: &[(Operand, Width)]) -> Self {
        self.arguments = arguments
            .iter()
            .map(|(value, width)| Argument {
                value: *value,
                width: *width,
                to: 0,
            })
            .collect();
        self
    }

    fn run(&self, globals: &GlobalsBetweenRuns) -> ProgramRun {
        self.run_within(WORK, STATE, globals)
    }

    fn run_within(&self, work: u64, state: u64, globals: &GlobalsBetweenRuns) -> ProgramRun {
        let program = SignatureProgram {
            identifier: "test".to_owned(),
            kind: ProgramKind::Pdf,
            from_signed_container: false,
            triggered: false,
            proven_inert: false,
            body: Some(ProgramBody {
                globals: ProgramGlobals {
                    length: LENGTH,
                    spans: vec![GlobalSpan {
                        offset: WORD_AT,
                        bytes: vec![STARTS_AS],
                    }],
                },
                functions: vec![ProgramFunction {
                    frame_bytes: CONSTANTS_AT + u32::try_from(self.constants.len()).unwrap() * 8,
                    constants_at: CONSTANTS_AT,
                    constants: self.constants.clone(),
                    instructions: self.instructions.clone(),
                    arguments: self.arguments.clone(),
                }],
            }),
        };
        let section = build_program_section(&rules(), &[program]).unwrap();
        let programs = SignaturePrograms::read(&section).unwrap();
        let index = programs.index().unwrap();
        let program = index.program(SignatureProgramId(0)).unwrap();
        run_program_charged(
            index.rules(),
            program.code.as_ref().unwrap(),
            &OBJECT,
            TriggerFacts {
                counts: &[],
                first_offsets: &[],
            },
            ProgramBounds {
                work,
                state_bytes: state,
            },
            ScanTimeCharge {
                meter: &WorkMeter::unlimited(),
                units_for_program_work: 1,
            },
            ProgramHost {
                place: &WhereAProgramRuns {
                    runs_on: RunsOn::ADocument(
                        DocumentHookPoint {
                            phase: DocumentPhase::ItsObjectsAreFound,
                            document: &DocumentInMemory::holding([]),
                        },
                        globals,
                    ),
                    ..WhereAProgramRuns::ANYWHERE
                },
                buffers: &ProgramBuffersInMemory::bounded_by(None),
                content: &mut ContentCollected::default(),
            },
        )
        .unwrap()
    }
}

const LOADS_THE_WORD: I = I::Load {
    width: Width::Word,
    destination: 0,
    address: constant(0),
};
const ADDS_ONE: I = I::Arithmetic {
    operation: Arithmetic::Add,
    width: Width::Word,
    destination: 0,
    left: Operand::Frame(0),
    right: constant(1),
};
const STORES_THE_WORD: I = I::Store {
    width: Width::Word,
    value: Operand::Frame(0),
    address: constant(0),
};
const GIVES_THE_WORD: I = I::Return {
    width: Width::Word,
    value: Operand::Frame(0),
};

fn counting_then(last: I) -> Steps {
    Steps::new(
        &[global(WORD_AT), 1],
        &[LOADS_THE_WORD, ADDS_ONE, STORES_THE_WORD, last],
    )
}

fn reading() -> Steps {
    Steps::new(&[global(WORD_AT)], &[LOADS_THE_WORD, GIVES_THE_WORD])
}

fn returned(run: &ProgramRun) -> u32 {
    match run.end {
        RunEnd::Finished { result, .. } => result,
        ref other => panic!("the run did not finish: {other:?}"),
    }
}

#[test]
fn what_a_run_stored_is_there_for_the_next_and_each_documents_globals_start_as_the_programs_do() {
    let starts_as = u32::from(STARTS_AS);
    for _ in 0..2 {
        let globals = GlobalsBetweenRuns::default();
        for run in 1..=3 {
            let counted = counting_then(GIVES_THE_WORD).run(&globals);
            assert_eq!(returned(&counted), starts_as + run);
        }
        assert_eq!(returned(&reading().run(&globals)), starts_as + 3);
    }
}

#[test]
fn what_a_run_stored_before_it_failed_or_was_stopped_stays() {
    let globals = GlobalsBetweenRuns::default();
    let failed = counting_then(I::Abort).run(&globals);
    assert!(matches!(failed.end, RunEnd::Fault(ProgramFault::Abort)));
    let stopped = counting_then(I::Jump { to: 3 }).run(&globals);
    assert!(matches!(
        stopped.end,
        RunEnd::LimitReached(ProgramLimit::Work)
    ));
    assert_eq!(returned(&reading().run(&globals)), u32::from(STARTS_AS) + 2);
}

#[test]
fn every_way_of_writing_globals_lasts_and_only_what_was_written_is_held() {
    let filled = Steps::new(
        &[global(100), 0x61, 10],
        &[
            I::FillMemory {
                address: constant(0),
                value: constant(1),
                length: constant(2),
                length_width: Width::Word,
            },
            I::ReturnNothing,
        ],
    );
    let copied = Steps::new(
        &[global(100), global(WORD_AT), 10],
        &[
            I::CopyMemory {
                to: constant(0),
                from: constant(1),
                length: constant(2),
                length_width: Width::Word,
            },
            I::ReturnNothing,
        ],
    );
    let read_from_the_object = Steps::new(
        &[global(100), 10],
        &[
            I::Host {
                call: HostCall::ReadObject,
                width: Width::Word,
                destination: 0,
                arguments: ArgumentRange { first: 0, count: 2 },
            },
            I::ReturnNothing,
        ],
    )
    .passing(&[(constant(0), Width::Double), (constant(1), Width::Word)]);
    let first_byte_written = Steps::new(
        &[global(100)],
        &[
            I::Load {
                width: Width::Byte,
                destination: 0,
                address: constant(0),
            },
            GIVES_THE_WORD,
        ],
    );
    for (writing, first) in [
        (filled, b'a'),
        (copied, STARTS_AS),
        (read_from_the_object, b'b'),
    ] {
        let globals = GlobalsBetweenRuns::default();
        writing.run(&globals);
        assert_eq!(globals.held_bytes(), 10 + HOLDING_A_PROGRAM);
        assert_eq!(
            returned(&first_byte_written.run(&globals)),
            u32::from(first)
        );
        assert_eq!(globals.held_bytes(), 10 + HOLDING_A_PROGRAM);
    }
    let globals = GlobalsBetweenRuns::default();
    reading().run(&globals);
    assert_eq!(globals.held_bytes(), 0);
    counting_then(I::ReturnNothing).run(&globals);
    assert_eq!(globals.held_bytes(), 4 + HOLDING_A_PROGRAM);
}

#[test]
fn a_store_into_a_local_holds_nothing_and_the_globals_are_as_they_were() {
    let local = (u64::from((-1i32).cast_unsigned()) << 32) | u64::from(WORD_AT);
    let storing_into_a_local = Steps::new(
        &[local, 0x77],
        &[
            I::Store {
                width: Width::Word,
                value: constant(1),
                address: constant(0),
            },
            LOADS_THE_WORD,
            GIVES_THE_WORD,
        ],
    );
    let globals = GlobalsBetweenRuns::default();
    assert_eq!(returned(&storing_into_a_local.run(&globals)), 0x77);
    assert_eq!(globals.held_bytes(), 0);
    counting_then(I::ReturnNothing).run(&globals);
    storing_into_a_local.run(&globals);
    assert_eq!(globals.held_bytes(), 4 + HOLDING_A_PROGRAM);
    assert_eq!(returned(&reading().run(&globals)), u32::from(STARTS_AS) + 1);
}

fn filling_all(byte: u64) -> Steps {
    Steps::new(
        &[global(0), byte, u64::from(LENGTH)],
        &[
            I::FillMemory {
                address: constant(0),
                value: constant(1),
                length: constant(2),
                length_width: Width::Word,
            },
            I::ReturnNothing,
        ],
    )
}

#[test]
fn a_run_that_would_hold_more_between_runs_than_its_state_allows_stops_before_it_stores() {
    let of_the_run = filling_all(1).run(&GlobalsBetweenRuns::default());
    let needed = of_the_run.most_state_held + u64::from(LENGTH) + HOLDING_A_PROGRAM;
    let globals = GlobalsBetweenRuns::default();
    counting_then(I::ReturnNothing).run(&globals);
    let more_needed = needed - globals.held_bytes();
    let refused = filling_all(1).run_within(WORK, more_needed - 1, &globals);
    assert!(matches!(
        refused.end,
        RunEnd::LimitReached(ProgramLimit::State)
    ));
    assert_eq!(globals.held_bytes(), 4 + HOLDING_A_PROGRAM);
    assert_eq!(returned(&reading().run(&globals)), u32::from(STARTS_AS) + 1);
    let whole = filling_all(1).run_within(WORK, more_needed, &globals);
    assert!(matches!(whole.end, RunEnd::Finished { .. }));
    assert_eq!(globals.held_bytes(), u64::from(LENGTH) + HOLDING_A_PROGRAM);
    assert_eq!(returned(&reading().run(&globals)), 0x0101_0101);
}

#[test]
fn bringing_globals_in_and_holding_them_is_charged_by_their_length_and_nothing_else_costs_more() {
    let work = |steps: &Steps, globals: &GlobalsBetweenRuns| steps.run(globals).work;
    let nothing_held = GlobalsBetweenRuns::default();
    let read = work(&reading(), &nothing_held);
    let counted = work(
        &counting_then(I::ReturnNothing),
        &GlobalsBetweenRuns::default(),
    );
    let filled = GlobalsBetweenRuns::default();
    filling_all(0).run(&filled);
    let copied = u64::from(LENGTH).div_ceil(235);
    assert_eq!(work(&reading(), &nothing_held), read);
    assert_eq!(work(&reading(), &filled), read + copied);
    assert_eq!(
        work(&counting_then(I::ReturnNothing), &filled),
        counted - 1 + 2 * copied
    );
}

#[test]
fn a_pointer_a_run_stored_reaches_nothing_but_what_the_later_run_has_under_that_number() {
    let storing_the_address_of_a_buffer = Steps::new(
        &[global(WORD_AT), 8, 0x77],
        &[
            I::Host {
                call: HostCall::AllocateBuffer,
                width: Width::Double,
                destination: 0,
                arguments: ArgumentRange { first: 0, count: 1 },
            },
            I::Store {
                width: Width::Word,
                value: constant(2),
                address: Operand::Frame(0),
            },
            I::Store {
                width: Width::Double,
                value: Operand::Frame(0),
                address: constant(0),
            },
            I::ReturnNothing,
        ],
    )
    .passing(&[(constant(1), Width::Word)]);
    let first_frame = u64::from((-1i32).cast_unsigned()) << 32;
    let storing_the_address_of_a_local = Steps::new(
        &[global(WORD_AT), first_frame + 40, 0x77],
        &[
            I::Store {
                width: Width::Word,
                value: constant(2),
                address: constant(1),
            },
            I::Store {
                width: Width::Double,
                value: constant(1),
                address: constant(0),
            },
            I::ReturnNothing,
        ],
    );
    let going_through_it = [
        I::Load {
            width: Width::Double,
            destination: 8,
            address: constant(0),
        },
        I::Load {
            width: Width::Word,
            destination: 0,
            address: Operand::Frame(8),
        },
        GIVES_THE_WORD,
    ];
    let with_nothing_of_its_own = Steps::new(&[global(WORD_AT)], &going_through_it);
    let with_a_buffer_of_its_own = Steps::new(
        &[global(WORD_AT), 8, 0x55],
        &[
            [
                I::Host {
                    call: HostCall::AllocateBuffer,
                    width: Width::Double,
                    destination: 16,
                    arguments: ArgumentRange { first: 0, count: 1 },
                },
                I::Store {
                    width: Width::Word,
                    value: constant(2),
                    address: Operand::Frame(16),
                },
            ]
            .as_slice(),
            &going_through_it,
        ]
        .concat(),
    )
    .passing(&[(constant(1), Width::Word)]);

    let globals = GlobalsBetweenRuns::default();
    storing_the_address_of_a_buffer.run(&globals);
    assert!(matches!(
        with_nothing_of_its_own.run(&globals).end,
        RunEnd::Fault(ProgramFault::OutsideRegion)
    ));
    assert_eq!(returned(&with_a_buffer_of_its_own.run(&globals)), 0x55);

    let globals = GlobalsBetweenRuns::default();
    storing_the_address_of_a_local.run(&globals);
    assert_eq!(returned(&with_nothing_of_its_own.run(&globals)), 0);
}
