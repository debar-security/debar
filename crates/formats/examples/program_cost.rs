#![forbid(unsafe_code)]

#[path = "../tests/modules/x86_instruction_form.rs"]
mod x86_instruction_form;

use std::process::ExitCode;

use debar_formats::{ProgramBounds, SUBSIGNATURE_FACTS, TriggerFacts, run_program};
use debar_image::{
    Argument, ArgumentRange, Arithmetic, Comparison, Computation, ContentKinds, ContentScannedAs,
    Fact, FactField, FactRegion, GlobalSpan, HookRules, HostAnswers, HostCall, HostWord, Indicator,
    NameClasses, Operand, PointerNumbering, ProgramBody, ProgramFunction, ProgramGlobals,
    ProgramInstruction as Instruction, ProgramKind, ProgramRules, SectionRecord, SignatureProgram,
    SignatureProgramId, SignaturePrograms, Width, build_program_section,
};
use debar_platform::command_line::arguments;
use debar_platform::standard_streams::{say_if_anyone_listens, standard_output};
use x86_instruction_form::form;

const GLOBALS: i32 = 7;
const FACTS: i32 = 5;
const CONTENT_KINDS_FROM: u32 = 500;
const CONTENT_KINDS_UP_TO: u32 = 588;
const STATE_BYTES: u64 = 1 << 20;
const OBJECT_BYTES: usize = 1_109;
const LONGEST_ADDRESS_INSTRUCTION: [u8; 12] = [
    0x64, 0x66, 0x81, 0x84, 0x8b, 0x10, 0x20, 0x30, 0x40, 0x01, 0x02, 0x90,
];
const NEEDLE_AT: usize = 1_000;
const SEARCHED_UP_TO: u64 = 1_152;
const LARGEST_FRAME: u32 = 65_535;
const MOST_ACTIVE_FRAMES: u32 = 10_001;
const LOADS_BENEATH_FRAMES: u64 = 9_900;
const SET_UP_STATE_BYTES: u32 = 1_048_000;

fn main() -> ExitCode {
    let given: Vec<String> = arguments()
        .into_iter()
        .map(|argument| argument.to_string_lossy().into_owned())
        .collect();
    let [kind, work] = given.as_slice() else {
        say_if_anyone_listens(
            "usage: program_cost KIND WORK\n  Runs a signature program that repeats one kind of program work until it has done\n  WORK units, and prints the units it did. KIND is instructions (add, copy,\n  compare, branch), calls, loads (through a\n  pointer), loads-beneath-frames (the same with 9,900 frames active), object-bytes, search,\n  instruction-decoding, input-switching, content-kinds, written-bytes, or\n  state-zeroing or state-copying, which repeat runs that only set up 1 MB of globals,\n  zeroed or copied in from the image.",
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

fn run(kind: &str, work: u64) -> Result<u64, Box<dyn std::error::Error>> {
    let program = program_repeating(kind)?;
    let section = build_program_section(&rules(), &[program])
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
    let mut object = vec![b'A'; OBJECT_BYTES];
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
    let mut done = 0u64;
    while done < work {
        let run = run_program(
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
        )?;
        if run.work == 0 {
            break;
        }
        done = done.saturating_add(run.work);
    }
    Ok(done)
}

fn program_repeating(kind: &str) -> Result<SignatureProgram, String> {
    let (kind, memory) = match kind.strip_suffix("-in-a-buffer") {
        Some(kind) => (kind, Memory::Buffer),
        None => (kind, Memory::Globals),
    };
    Ok(match kind {
        "instructions" => instruction_loop(),
        "calls" => call_loop(),
        "loads" => load_loop(1),
        "loads-beneath-frames" => load_loop(LOADS_BENEATH_FRAMES),
        "object-bytes" => object_byte_loop(),
        "search" => search_loop(),
        "instruction-decoding" => instruction_decoding_loop(),
        "input-switching" => input_switching_loop(),
        "content-kinds" => content_kind_loop(),
        "written-bytes" => written_byte_loop(),
        "logarithm" => computing(
            HostCall::Compute(Computation::BinaryLogarithm),
            &[4_294_967_293, 3],
        ),
        "exponential" => computing(
            HostCall::Compute(Computation::ScaledExponential),
            &[21_474_836, 1_000_003, 7],
        ),
        "power" => computing(
            HostCall::Compute(Computation::ScaledPower),
            &[0x7fff_ffff, 33, 7],
        ),
        "sine" => computing(
            HostCall::Compute(Computation::ScaledSine),
            &[0x7fff_ffff, 1, 0x7fff_ffff],
        ),
        "cosine" => computing(
            HostCall::Compute(Computation::ScaledCosine),
            &[0x7fff_ffff, 1, 0x7fff_ffff],
        ),
        "entropy-of-one-byte" => over_text(
            memory,
            HostCall::Compute(Computation::EntropyOfBytes),
            b"a".to_vec(),
        ),
        "entropy-of-one-value" => over_text(
            memory,
            HostCall::Compute(Computation::EntropyOfBytes),
            vec![b'a'; 60_000],
        ),
        "entropy-of-every-value" => over_text(
            memory,
            HostCall::Compute(Computation::EntropyOfBytes),
            (0..=u8::MAX).collect(),
        ),
        "entropy-of-every-count" => over_text(
            memory,
            HostCall::Compute(Computation::EntropyOfBytes),
            every_value_its_own_times(),
        ),
        "version-parts" => over_text(
            memory,
            HostCall::Compute(Computation::CompareVersions),
            vec![b'.'; 60_000],
        ),
        "version-numbers" => over_text(
            memory,
            HostCall::Compute(Computation::CompareVersions),
            vec![b'7'; 60_000],
        ),
        "version-short-numbers" => over_text(
            memory,
            HostCall::Compute(Computation::CompareVersions),
            b"7.".repeat(30_000),
        ),
        "number-text" => over_text(
            memory,
            HostCall::Compute(Computation::NumberATextStartsWith),
            vec![b' '; 60_000],
        ),
        "buffer-refill" => over_text(
            memory,
            HostCall::Compute(Computation::RefillBuffer),
            vec![b'a'; 16],
        ),
        "host-check" => computing(
            HostCall::Compute(Computation::HostIsDescribedBy),
            &[u64::from(u32::MAX); 3],
        ),
        "digits" => computing(
            HostCall::Compute(Computation::ByteTwoDigitsSpell),
            &[0x66, 0x66],
        ),
        "state-zeroing" => setting_up_state(false),
        "state-copying" => setting_up_state(true),
        other => return Err(format!("no kind of program work named {other}")),
    })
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
            host_description: vec![0; 12],
            host_answers: HostAnswers {
                host_words: [0, 4, 8]
                    .into_iter()
                    .map(|offset| HostWord {
                        offset,
                        fields: vec![0xff00_0000, 0x00f0_0000, 0x000f_0000, 0xff00, 0xff],
                    })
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

fn load_loop(frames: u64) -> SignatureProgram {
    let word = Width::Word;
    let first = ProgramFunction {
        frame_bytes: 40,
        constants_at: 24,
        constants: vec![frames],
        instructions: vec![
            Instruction::MemberAddress {
                destination: 0,
                base: Operand::FrameAddress(16),
                offset: 0,
            },
            Instruction::Call {
                function: 1,
                destination: 8,
                arguments: ArgumentRange { first: 0, count: 2 },
            },
            Instruction::ReturnNothing,
        ],
        arguments: vec![
            Argument {
                value: Operand::Frame(0),
                width: Width::Double,
                to: 0,
            },
            word_argument(Operand::Frame(24), 8),
        ],
    };
    let descending = ProgramFunction {
        frame_bytes: 40,
        constants_at: 32,
        constants: vec![1],
        instructions: vec![
            Instruction::Arithmetic {
                operation: Arithmetic::Subtract,
                width: word,
                destination: 16,
                left: Operand::Frame(8),
                right: Operand::Frame(32),
            },
            Instruction::Compare {
                comparison: Comparison::Equal,
                width: word,
                destination: 20,
                left: Operand::Frame(16),
                right: Operand::Zero,
            },
            Instruction::Branch {
                condition: Operand::Frame(20),
                if_set: 3,
                if_clear: 5,
            },
            Instruction::Load {
                width: word,
                destination: 24,
                address: Operand::Frame(0),
            },
            Instruction::Jump { to: 3 },
            Instruction::Call {
                function: 1,
                destination: 24,
                arguments: ArgumentRange { first: 0, count: 2 },
            },
            Instruction::ReturnNothing,
        ],
        arguments: vec![
            Argument {
                value: Operand::Frame(0),
                width: Width::Double,
                to: 0,
            },
            word_argument(Operand::Frame(16), 8),
        ],
    };
    program(no_globals(), vec![first, descending])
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

fn every_value_its_own_times() -> Vec<u8> {
    (0..=u8::MAX)
        .flat_map(|value| (0..=value).map(move |_| value))
        .collect()
}

fn computing(call: HostCall, numbers: &[u64]) -> SignatureProgram {
    host_call_loop(Vec::new(), call, numbers, &vec![Width::Word; numbers.len()])
}

fn over_text(memory: Memory, call: HostCall, text: Vec<u8>) -> SignatureProgram {
    let length = u64::try_from(text.len()).unwrap_or(0);
    let start = u64::from(GLOBALS.cast_unsigned()) << 32;
    let (pointer, word) = (Width::Double, Width::Word);
    match call {
        HostCall::Compute(Computation::CompareVersions) => host_call_loop_over(
            memory,
            text,
            call,
            &[start, length, start, length],
            &[pointer, word, pointer, word],
        ),
        HostCall::Compute(Computation::RefillBuffer) => host_call_loop_over(
            memory,
            text,
            call,
            &[start, length, length, length.saturating_sub(1), 0],
            &[pointer, word, word, word, word],
        ),
        _ => host_call_loop_over(memory, text, call, &[start, length], &[pointer, word]),
    }
}

fn host_call_loop(
    text: Vec<u8>,
    call: HostCall,
    given: &[u64],
    widths: &[Width],
) -> SignatureProgram {
    host_call_loop_over(Memory::Globals, text, call, given, widths)
}

#[derive(Clone, Copy)]
enum Memory {
    Globals,
    Buffer,
}

fn host_call_loop_over(
    memory: Memory,
    text: Vec<u8>,
    call: HostCall,
    given: &[u64],
    widths: &[Width],
) -> SignatureProgram {
    let count = u32::try_from(widths.len()).unwrap_or(0);
    let constant = |index: u32| Operand::Frame(index.saturating_mul(8).saturating_add(8));
    let (text_length, buffer_at) = (constant(count), count.saturating_mul(8).saturating_add(16));
    let mut constants = given.to_vec();
    constants.push(u64::try_from(text.len()).unwrap_or(0));
    let mut arguments: Vec<Argument> = (0u32..)
        .zip(widths)
        .map(|(index, width)| Argument {
            value: match (memory, width) {
                (Memory::Buffer, Width::Double) => Operand::Frame(buffer_at),
                _ => constant(index),
            },
            width: *width,
            to: 0,
        })
        .collect();
    arguments.push(word_argument(text_length, 0));
    let globals = ProgramGlobals {
        length: u32::try_from(text.len()).unwrap_or(0),
        spans: vec![GlobalSpan {
            offset: 0,
            bytes: text,
        }],
    };
    let mut instructions = match memory {
        Memory::Globals => Vec::new(),
        Memory::Buffer => vec![
            Instruction::Host {
                call: HostCall::AllocateBuffer,
                width: Width::Double,
                destination: buffer_at,
                arguments: ArgumentRange {
                    first: count,
                    count: 1,
                },
            },
            Instruction::CopyMemory {
                to: Operand::Frame(buffer_at),
                from: constant(0),
                length: text_length,
                length_width: Width::Word,
            },
        ],
    };
    let to = u32::try_from(instructions.len()).unwrap_or(0);
    if call == HostCall::Compute(Computation::RefillBuffer) {
        instructions.push(Instruction::Host {
            call: HostCall::SeekObject,
            width: Width::Word,
            destination: 0,
            arguments: ArgumentRange { first: 3, count: 2 },
        });
    }
    instructions.extend([
        Instruction::Host {
            call,
            width: Width::Word,
            destination: 0,
            arguments: ArgumentRange { first: 0, count },
        },
        Instruction::Jump { to },
    ]);
    program(
        globals,
        vec![ProgramFunction {
            frame_bytes: buffer_at.saturating_add(8),
            constants_at: 8,
            constants,
            instructions,
            arguments,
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
