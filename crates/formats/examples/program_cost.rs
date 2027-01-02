#![forbid(unsafe_code)]

#[path = "../tests/modules/document_in_memory.rs"]
mod document_in_memory;
#[path = "../tests/modules/x86_instruction_form.rs"]
mod x86_instruction_form;

use std::process::ExitCode;

use debar_formats::{
    ContentCollected, DocumentHookPoint, DocumentPhase, GlobalsBetweenRuns, ProgramBounds,
    ProgramBuffersInMemory, ProgramHost, RunsOn, SUBSIGNATURE_FACTS, ScanTimeCharge, TriggerFacts,
    WhereAProgramRuns, run_program_charged,
};
use debar_image::{
    Argument, ArgumentRange, Arithmetic, Comparison, ContentKinds, ContentScannedAs, DocumentCall,
    Fact, FactField, FactRegion, GlobalSpan, HookRules, HostCall, Indicator, NameClasses, Operand,
    PointerNumbering, ProgramBody, ProgramFunction, ProgramGlobals,
    ProgramInstruction as Instruction, ProgramKind, ProgramRules, SectionRecord, SignatureProgram,
    SignatureProgramId, SignaturePrograms, Width, build_program_section,
};
use debar_matching::WorkMeter;
use debar_platform::command_line::arguments;
use debar_platform::standard_streams::{say_if_anyone_listens, standard_output};
use document_in_memory::DocumentInMemory;
use x86_instruction_form::form;

const GLOBALS: i32 = 7;
const FACTS: i32 = 5;
const CONTENT_KINDS_FROM: u32 = 500;
const CONTENT_KINDS_UP_TO: u32 = 588;
const STATE_BYTES: u64 = 1 << 20;
const OBJECT_BYTES: usize = 1_109;
const LARGE_OBJECT_BYTES: usize = 1 << 16;
const LONGEST_ADDRESS_INSTRUCTION: [u8; 12] = [
    0x64, 0x66, 0x81, 0x84, 0x8b, 0x10, 0x20, 0x30, 0x40, 0x01, 0x02, 0x90,
];
const NEEDLE_AT: usize = 1_000;
const SEARCHED_UP_TO: u64 = 1_152;
const LARGEST_FRAME: u32 = 65_535;
const MOST_ACTIVE_FRAMES: u32 = 10_001;
const SET_UP_STATE_BYTES: u32 = 1_048_000;
const BUFFER_BYTES: u64 = 1 << 16;
const LARGE_DOCUMENT_OBJECT_BYTES: u64 = 1 << 15;
const DOCUMENT_OBJECT_SOUGHT: u32 = 7;
const EXECUTABLE_FACTS_BYTES: u32 = 648;

fn main() -> ExitCode {
    let given: Vec<String> = arguments()
        .into_iter()
        .map(|argument| argument.to_string_lossy().into_owned())
        .collect();
    let [kind, work] = given.as_slice() else {
        say_if_anyone_listens(
            "usage: program_cost KIND WORK\n  Runs a signature program that repeats one kind of program work until it has done\n  WORK units, and prints the units it did. KIND is instructions (add, copy,\n  compare, branch), calls, object-bytes, search,\n  instruction-decoding, input-switching, content-kinds, written-bytes,\n  document-object-search, document-object-size, document-object-bytes,\n  document-object-pages,\n  document-hook-points, which repeats runs that do nothing at a point of a document, or\n  state-zeroing or state-copying, which repeat runs that only set up 1 MB of globals,\n  zeroed or copied in from the image.",
        );
        return ExitCode::from(2);
    };
    let Ok(work) = work.parse::<u64>() else {
        say_if_anyone_listens(&format!("program_cost: {work} is not a count of units"));
        return ExitCode::from(2);
    };
    let printed = run(kind, work)
        .and_then(|done| Ok(standard_output().write(&format!("{kind} work {done}\n"))?));
    match printed {
        Ok(()) => ExitCode::SUCCESS,
        Err(reason) => {
            say_if_anyone_listens(&format!("program_cost: {reason}"));
            ExitCode::FAILURE
        }
    }
}

fn program_repeating(kind: &str) -> Result<SignatureProgram, Box<dyn std::error::Error>> {
    Ok(match kind {
        "instructions" => instruction_loop(),
        "calls" => call_loop(),
        "object-bytes" => object_byte_loop(),
        "search" => search_loop(),
        "instruction-decoding" => instruction_decoding_loop(),
        "input-switching" => input_switching_loop(),
        "content-kinds" => content_kind_loop(),
        "written-bytes" => written_byte_loop(),
        "document-object-search" => document_call_loop(
            HostCall::OnTheDocument(DocumentCall::FindObject),
            vec![u64::from(DOCUMENT_OBJECT_SOUGHT)],
        ),
        "document-object-size" => {
            document_call_loop(HostCall::OnTheDocument(DocumentCall::ObjectSize), vec![0])
        }
        "document-object-bytes" => document_call_loop(
            HostCall::OnTheDocument(DocumentCall::ObjectBytes),
            vec![0, 1],
        ),
        "document-object-pages" => document_call_loop(
            HostCall::OnTheDocument(DocumentCall::ObjectBytes),
            vec![0, LARGE_DOCUMENT_OBJECT_BYTES],
        ),
        "document-hook-points" => doing_nothing(),
        "state-zeroing" => setting_up_state(false),
        "state-copying" => setting_up_state(true),
        other => return Err(format!("no kind of program work named {other}").into()),
    })
}

fn run(kind: &str, work: u64) -> Result<u64, Box<dyn std::error::Error>> {
    let program = program_repeating(kind)?;
    let section = build_program_section(&rules_for(kind), &[program])
        .map_err(|refused| format!("the program was not built: {refused:?}"))?;
    let programs =
        SignaturePrograms::read(&section).map_err(|_| "the program section does not read back")?;
    let index = programs
        .index()
        .map_err(|_| "the program section does not index")?;
    let code = index
        .program(SignatureProgramId(0))
        .and_then(|program| program.code.as_ref())
        .ok_or("the program has no code")?;
    let large = kind == "document-object-pages";
    let mut object = vec![
        b'A';
        if large {
            LARGE_OBJECT_BYTES
        } else {
            OBJECT_BYTES
        }
    ];
    if kind == "instruction-decoding" {
        object.splice(
            ..LONGEST_ADDRESS_INSTRUCTION.len(),
            LONGEST_ADDRESS_INSTRUCTION,
        );
    }
    if let Some(byte) = object.get_mut(NEEDLE_AT) {
        *byte = b'-';
    }
    let counts = [1u32; SUBSIGNATURE_FACTS];
    let offsets = [Some(0u32); SUBSIGNATURE_FACTS];
    let document = if large {
        document_of_one_large_object()
    } else {
        document()
    };
    let globals = GlobalsBetweenRuns::default();
    let place = WhereAProgramRuns {
        runs_on: if kind.starts_with("document") {
            RunsOn::ADocument(
                DocumentHookPoint {
                    phase: DocumentPhase::ItsObjectsAreFound,
                    document: &document,
                },
                &globals,
            )
        } else {
            RunsOn::AnyObject
        },
        ..WhereAProgramRuns::ANYWHERE
    };
    let buffers = ProgramBuffersInMemory::bounded_by(Some(BUFFER_BYTES));
    let meter = WorkMeter::unlimited();
    let mut done = 0u64;
    while done < work {
        let mut content = ContentCollected::default();
        let run = run_program_charged(
            index.rules(),
            code,
            &object.as_slice(),
            TriggerFacts {
                counts: &counts,
                first_offsets: &offsets,
            },
            ProgramBounds {
                work: work.saturating_sub(done),
                state_bytes: STATE_BYTES,
            },
            ScanTimeCharge {
                meter: &meter,
                units_for_program_work: 1,
            },
            ProgramHost {
                place: &place,
                buffers: &buffers,
                content: &mut content,
            },
        )?;
        if run.work == 0 {
            break;
        }
        done = done.saturating_add(run.work);
    }
    Ok(done)
}

fn rules() -> ProgramRules {
    ProgramRules {
        hooks: HookRules {
            content_kinds: ContentKinds {
                by_ascending_number: (CONTENT_KINDS_FROM..CONTENT_KINDS_UP_TO)
                    .map(|number| (number, ContentScannedAs::WhatItIsRecognisedAs))
                    .collect(),
                last_number: CONTENT_KINDS_UP_TO,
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
        section_record: SectionRecord::default(),
        instruction_record: form(),
        largest_buffer: 1 << 30,
        most_active_frames: MOST_ACTIVE_FRAMES,
        largest_frame: LARGEST_FRAME,
        name_classes: NameClasses {
            by_prefix: Vec::new(),
            otherwise: Indicator::Strong,
        },
    }
}

fn rules_for(kind: &str) -> ProgramRules {
    let mut rules = rules();
    if kind == "document-hook-points" {
        rules.facts.extend(facts_beside_the_length());
    }
    rules
}

fn facts_beside_the_length() -> [FactRegion; 3] {
    let words = |fact, offset, count| FactField {
        fact,
        offset,
        width: Width::Word,
        count,
        absent: 0,
    };
    let slots = u32::try_from(SUBSIGNATURE_FACTS).unwrap_or(0);
    let of_every_subsignature = |number, fact| FactRegion {
        number,
        bytes: slots.saturating_mul(4),
        fields: vec![words(fact, 0, slots)],
    };
    [
        of_every_subsignature(1, Fact::SubsignatureCount),
        of_every_subsignature(6, Fact::SubsignatureFirstOffset),
        FactRegion {
            number: 4,
            bytes: EXECUTABLE_FACTS_BYTES,
            fields: [
                (Fact::ExecutableFileHeader, 12, 6),
                (Fact::ExecutableOptionalHeader, 36, 24),
                (Fact::ExecutableDataDirectories, 132, 32),
                (Fact::ExecutableOptionalHeader, 264, 24),
                (Fact::ExecutableDataDirectories, 376, 32),
                (Fact::ExecutableDataDirectories, 504, 32),
                (Fact::ExecutableNewHeaderAt, 632, 1),
                (Fact::ExecutableOverlayStart, 636, 1),
                (Fact::ExecutableOverlayLength, 640, 1),
            ]
            .map(|(fact, offset, count)| words(fact, offset, count))
            .to_vec(),
        },
    ]
}

fn document() -> DocumentInMemory {
    let mut document = DocumentInMemory::holding([(DOCUMENT_OBJECT_SOUGHT, 16, 0), (8, 512, 0)]);
    document.length_from_its_header = 1_024;
    document
}

fn document_of_one_large_object() -> DocumentInMemory {
    let mut document = DocumentInMemory::holding([(DOCUMENT_OBJECT_SOUGHT, 16, 0)]);
    document.length_from_its_header = 1 << 16;
    document
}

fn doing_nothing() -> SignatureProgram {
    program(
        no_globals(),
        vec![ProgramFunction {
            frame_bytes: 0,
            constants_at: 0,
            constants: Vec::new(),
            instructions: vec![Instruction::ReturnNothing],
            arguments: Vec::new(),
        }],
    )
}

fn document_call_loop(call: HostCall, constants: Vec<u64>) -> SignatureProgram {
    let arguments: Vec<Argument> = (0u32..)
        .step_by(8)
        .skip(2)
        .zip(&constants)
        .map(|(at, _)| word_argument(Operand::Frame(at), 0))
        .collect();
    program(
        no_globals(),
        vec![ProgramFunction {
            frame_bytes: 32,
            constants_at: 16,
            constants,
            instructions: vec![
                Instruction::Host {
                    call,
                    width: Width::Double,
                    destination: 0,
                    arguments: ArgumentRange {
                        first: 0,
                        count: u32::try_from(arguments.len()).unwrap_or(0),
                    },
                },
                Instruction::Jump { to: 0 },
            ],
            arguments,
        }],
    )
}

fn program(globals: ProgramGlobals, functions: Vec<ProgramFunction>) -> SignatureProgram {
    SignatureProgram {
        identifier: "program-cost".to_owned(),
        kind: ProgramKind::Logical,
        from_signed_container: false,
        triggered: true,
        proven_inert: false,
        body: Some(ProgramBody { globals, functions }),
    }
}

fn setting_up_state(copied: bool) -> SignatureProgram {
    let spans = if copied {
        vec![GlobalSpan {
            offset: 0,
            bytes: vec![1; usize::try_from(SET_UP_STATE_BYTES).unwrap_or(0)],
        }]
    } else {
        Vec::new()
    };
    program(
        ProgramGlobals {
            length: SET_UP_STATE_BYTES,
            spans,
        },
        vec![ProgramFunction {
            frame_bytes: 0,
            constants_at: 0,
            constants: Vec::new(),
            instructions: vec![Instruction::ReturnNothing],
            arguments: Vec::new(),
        }],
    )
}

fn no_globals() -> ProgramGlobals {
    ProgramGlobals {
        length: 0,
        spans: Vec::new(),
    }
}

fn word_argument(value: Operand, to: u32) -> Argument {
    Argument {
        value,
        width: Width::Word,
        to,
    }
}

fn instruction_loop() -> SignatureProgram {
    let word = Width::Word;
    program(
        no_globals(),
        vec![ProgramFunction {
            frame_bytes: 32,
            constants_at: 16,
            constants: vec![1, u64::from(u32::MAX)],
            instructions: vec![
                Instruction::Arithmetic {
                    operation: Arithmetic::Add,
                    width: word,
                    destination: 4,
                    left: Operand::Frame(0),
                    right: Operand::Frame(16),
                },
                Instruction::Copy {
                    width: word,
                    destination: 0,
                    source: Operand::Frame(4),
                },
                Instruction::Compare {
                    comparison: Comparison::UnsignedLess,
                    width: word,
                    destination: 8,
                    left: Operand::Frame(0),
                    right: Operand::Frame(24),
                },
                Instruction::Branch {
                    condition: Operand::Frame(8),
                    if_set: 0,
                    if_clear: 4,
                },
                Instruction::Return {
                    width: word,
                    value: Operand::Frame(0),
                },
            ],
            arguments: Vec::new(),
        }],
    )
}

fn call_loop() -> SignatureProgram {
    let word = Width::Word;
    let looping = ProgramFunction {
        frame_bytes: 32,
        constants_at: 16,
        constants: vec![1, u64::from(u32::MAX)],
        instructions: vec![
            Instruction::Call {
                function: 1,
                destination: 4,
                arguments: ArgumentRange { first: 0, count: 2 },
            },
            Instruction::Arithmetic {
                operation: Arithmetic::Add,
                width: word,
                destination: 0,
                left: Operand::Frame(0),
                right: Operand::Frame(16),
            },
            Instruction::Compare {
                comparison: Comparison::UnsignedLess,
                width: word,
                destination: 8,
                left: Operand::Frame(0),
                right: Operand::Frame(24),
            },
            Instruction::Branch {
                condition: Operand::Frame(8),
                if_set: 0,
                if_clear: 4,
            },
            Instruction::Return {
                width: word,
                value: Operand::Frame(4),
            },
        ],
        arguments: vec![
            word_argument(Operand::Frame(0), 0),
            word_argument(Operand::Frame(16), 4),
        ],
    };
    let called = ProgramFunction {
        frame_bytes: 16,
        constants_at: 16,
        constants: Vec::new(),
        instructions: vec![
            Instruction::Arithmetic {
                operation: Arithmetic::Add,
                width: word,
                destination: 8,
                left: Operand::Frame(0),
                right: Operand::Frame(4),
            },
            Instruction::Return {
                width: word,
                value: Operand::Frame(8),
            },
        ],
        arguments: Vec::new(),
    };
    program(no_globals(), vec![looping, called])
}

fn object_byte_loop() -> SignatureProgram {
    let word = Width::Word;
    program(
        no_globals(),
        vec![ProgramFunction {
            frame_bytes: 32,
            constants_at: 16,
            constants: vec![1, 1_023],
            instructions: vec![
                Instruction::Host {
                    call: HostCall::ObjectByteAt,
                    width: word,
                    destination: 4,
                    arguments: ArgumentRange { first: 0, count: 1 },
                },
                Instruction::Arithmetic {
                    operation: Arithmetic::Add,
                    width: word,
                    destination: 0,
                    left: Operand::Frame(0),
                    right: Operand::Frame(16),
                },
                Instruction::Arithmetic {
                    operation: Arithmetic::And,
                    width: word,
                    destination: 0,
                    left: Operand::Frame(0),
                    right: Operand::Frame(24),
                },
                Instruction::Jump { to: 0 },
            ],
            arguments: vec![word_argument(Operand::Frame(0), 0)],
        }],
    )
}

fn asking_again_and_again(once: &[HostCall], then: &[(HostCall, u32)]) -> SignatureProgram {
    const FIRST_VALUE: u32 = 2;
    let word = Width::Word;
    let host = |call, first, count| Instruction::Host {
        call,
        width: word,
        destination: 0,
        arguments: ArgumentRange { first, count },
    };
    let mut constants = vec![u64::from(GLOBALS.cast_unsigned()) << 32, 1_024];
    let mut arguments = vec![
        Argument {
            value: Operand::Frame(16),
            width: Width::Double,
            to: 0,
        },
        word_argument(Operand::Frame(24), 0),
    ];
    let mut instructions: Vec<Instruction> = once.iter().map(|call| host(*call, 0, 2)).collect();
    let again = u32::try_from(instructions.len()).unwrap_or(0);
    for ((call, value), at) in then.iter().zip(FIRST_VALUE..) {
        constants.push(u64::from(*value));
        let held = Operand::Frame(at.saturating_mul(8).saturating_add(16));
        arguments.push(word_argument(held, 0));
        instructions.push(host(*call, at, 1));
    }
    instructions.push(Instruction::Jump { to: again });
    let held = u32::try_from(constants.len()).unwrap_or(0);
    program(
        ProgramGlobals {
            length: 1_024,
            spans: Vec::new(),
        },
        vec![ProgramFunction {
            frame_bytes: held.saturating_mul(8).saturating_add(16),
            constants_at: 16,
            constants,
            instructions,
            arguments,
        }],
    )
}

fn input_switching_loop() -> SignatureProgram {
    asking_again_and_again(
        &[HostCall::WriteContent],
        &[(HostCall::SwitchInput, 1), (HostCall::SwitchInput, 0)],
    )
}

fn content_kind_loop() -> SignatureProgram {
    asking_again_and_again(
        &[],
        &[
            (HostCall::ChooseContentKind, 500),
            (HostCall::ChooseContentKind, 587),
        ],
    )
}

fn written_byte_loop() -> SignatureProgram {
    asking_again_and_again(
        &[HostCall::WriteContent],
        &[
            (HostCall::SwitchInput, 1),
            (HostCall::ObjectByteAt, 7),
            (HostCall::ObjectByteAt, 500),
            (HostCall::ObjectByteAt, 1_000),
        ],
    )
}

fn instruction_decoding_loop() -> SignatureProgram {
    let word = Width::Word;
    program(
        no_globals(),
        vec![ProgramFunction {
            frame_bytes: 96,
            constants_at: 80,
            constants: vec![0, 64],
            instructions: vec![
                Instruction::Host {
                    call: HostCall::DecodeInstruction,
                    width: word,
                    destination: 0,
                    arguments: ArgumentRange { first: 0, count: 2 },
                },
                Instruction::Jump { to: 0 },
            ],
            arguments: vec![
                Argument {
                    value: Operand::FrameAddress(8),
                    width: Width::Double,
                    to: 0,
                },
                word_argument(Operand::Frame(88), 0),
            ],
        }],
    )
}

fn search_loop() -> SignatureProgram {
    let word = Width::Word;
    let needle = u64::from(GLOBALS.cast_unsigned()) << 32;
    program(
        ProgramGlobals {
            length: 8,
            spans: vec![GlobalSpan {
                offset: 0,
                bytes: b"-".to_vec(),
            }],
        },
        vec![ProgramFunction {
            frame_bytes: 40,
            constants_at: 16,
            constants: vec![needle, 1, SEARCHED_UP_TO],
            instructions: vec![
                Instruction::Host {
                    call: HostCall::FindInObjectWithin,
                    width: word,
                    destination: 0,
                    arguments: ArgumentRange { first: 0, count: 3 },
                },
                Instruction::Jump { to: 0 },
            ],
            arguments: vec![
                Argument {
                    value: Operand::Frame(16),
                    width: Width::Double,
                    to: 0,
                },
                word_argument(Operand::Frame(24), 8),
                word_argument(Operand::Frame(32), 12),
            ],
        }],
    )
}
