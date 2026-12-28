#![forbid(unsafe_code)]
#![no_main]

#[path = "../tests/modules/x86_instruction_form.rs"]
mod x86_instruction_form;

use debar_formats::{DecoderMemory, ScriptsOfARun, 
    ContentCollected, ExecutableFacts, ExecutableHeaders, ExecutableSectionFacts, ObjectOrigin,
    ProgramBounds, ProgramBuffers, ProgramBuffersInMemory, ProgramHost, ScanTimeCharge,
    TriggerFacts, run_program_charged,
};
use debar_image::{
    Argument, ArgumentRange, Arithmetic, Comparison, ContentKinds, ContentScannedAs,
    DivisionOverflow, Fact, FactField, FactRegion, GlobalSpan, HookRules, HostAnswers, HostCall,
    Indicator, NameClasses, NumbersRecognised, ObjectKind, Operand, OriginAnswers, PipeCall,
    PointerNumbering, ProgramBody, ProgramFunction, ProgramGlobals, ProgramInstruction,
    ProgramKind, ProgramRules, ScriptCall, SectionRecord, SettingBits, SettingInForce, SettingsAnswer, Shift,
    SignatureProgram, SignatureProgramId, SignaturePrograms, TableCall, Width,
    build_program_section,
};
use debar_matching::WorkMeter;
use x86_instruction_form::form;

const FRAME_BYTES: u32 = 96;
const CONSTANTS_AT: u32 = 64;
const MOST_WORK: u64 = 20_000;
const STATE_BYTES: u64 = 1 << 16;
const BUFFER_BYTES: u64 = 1 << 20;
const WIDTHS: [Width; 5] = [
    Width::Bit,
    Width::Byte,
    Width::Half,
    Width::Word,
    Width::Double,
];
const ARITHMETIC: [Arithmetic; 12] = [
    Arithmetic::Add,
    Arithmetic::Subtract,
    Arithmetic::Multiply,
    Arithmetic::UnsignedDivide,
    Arithmetic::UnsignedRemainder,
    Arithmetic::SignedDivide(DivisionOverflow::Wraps),
    Arithmetic::SignedDivide(DivisionOverflow::Faults),
    Arithmetic::SignedRemainder(DivisionOverflow::Wraps),
    Arithmetic::SignedRemainder(DivisionOverflow::Faults),
    Arithmetic::And,
    Arithmetic::Or,
    Arithmetic::Xor,
];
const COMPARISONS: [Comparison; 4] = [
    Comparison::Equal,
    Comparison::UnsignedLess,
    Comparison::SignedLess,
    Comparison::SignedGreaterOrEqual,
];
const SHIFTS: [Shift; 3] = [Shift::Left, Shift::RightLogical, Shift::RightArithmetic];
const HOST_CALLS: [HostCall; 51] = [
    HostCall::ReadObject,
    HostCall::SeekObject,
    HostCall::FindInObject,
    HostCall::FindInObjectWithin,
    HostCall::ObjectByteAt,
    HostCall::ReadNumber,
    HostCall::ReportDetection,
    HostCall::CheckText,
    HostCall::CheckTextNotEmpty,
    HostCall::AllocateBuffer,
    HostCall::FindInMemory,
    HostCall::ExecutableSection,
    HostCall::DecodeInstruction,
    HostCall::WriteContent,
    HostCall::HandBackContent,
    HostCall::ExecutableOffsetOfAnAddress,
    HostCall::DescribeHost,
    HostCall::CheckIconGroupNames,
    HostCall::CheckTextAndRefuse,
    HostCall::CheckTextOfALengthTextsHave,
    HostCall::RecogniseNumber,
    HostCall::RecogniseNumberPair,
    HostCall::DescribeScanSettings,
    HostCall::DescribeDatabaseSettings,
    HostCall::DescribeOrigin,
    HostCall::DocumentObjectBytes,
    HostCall::ChooseContentKind,
    HostCall::SwitchInput,
    HostCall::OnSetsAndMaps(TableCall::MakeNumberSet),
    HostCall::OnSetsAndMaps(TableCall::AddToNumberSet),
    HostCall::OnSetsAndMaps(TableCall::RemoveFromNumberSet),
    HostCall::OnSetsAndMaps(TableCall::NumberSetHolds),
    HostCall::OnSetsAndMaps(TableCall::NumberSetIsEmpty),
    HostCall::OnSetsAndMaps(TableCall::FinishNumberSet),
    HostCall::OnSetsAndMaps(TableCall::MakeKeyMap),
    HostCall::OnSetsAndMaps(TableCall::AddKey),
    HostCall::OnSetsAndMaps(TableCall::SetValueLastAdded),
    HostCall::OnSetsAndMaps(TableCall::RemoveKey),
    HostCall::OnSetsAndMaps(TableCall::FindKey),
    HostCall::OnSetsAndMaps(TableCall::LengthOfValueFound),
    HostCall::OnSetsAndMaps(TableCall::ValueFound),
    HostCall::OnSetsAndMaps(TableCall::FinishKeyMap),
    HostCall::OnPipes(PipeCall::MakePipe),
    HostCall::OnPipes(PipeCall::MakePipeOverInput),
    HostCall::OnPipes(PipeCall::UnreadBytes),
    HostCall::OnPipes(PipeCall::PointToUnread),
    HostCall::OnPipes(PipeCall::BytesWereRead),
    HostCall::OnPipes(PipeCall::RoomToWrite),
    HostCall::OnPipes(PipeCall::PointToRoom),
    HostCall::OnPipes(PipeCall::BytesWereWritten),
    HostCall::OnPipes(PipeCall::FinishPipe),
];

const TABLES_GLOBALS: i32 = 7;
const TABLES_ANSWER_AT: u32 = 32;
const TABLES_CONSTANTS_AT: u32 = 40;
const MOST_STEPS: usize = 120;
const TABLE_CALLS: [TableCall; 14] = [
    TableCall::MakeNumberSet,
    TableCall::AddToNumberSet,
    TableCall::RemoveFromNumberSet,
    TableCall::NumberSetHolds,
    TableCall::NumberSetIsEmpty,
    TableCall::FinishNumberSet,
    TableCall::MakeKeyMap,
    TableCall::AddKey,
    TableCall::SetValueLastAdded,
    TableCall::RemoveKey,
    TableCall::FindKey,
    TableCall::LengthOfValueFound,
    TableCall::ValueFound,
    TableCall::FinishKeyMap,
];

const PIPES_OBJECT_BYTES: usize = 9_000;
const MOST_SCRIPT_STEPS: u8 = 40;
const SCRIPT_BYTES_HELD: u64 = 256 << 10;
const DECODED_BYTES_OF_A_SCRIPT: u64 = 64 << 10;

#[derive(Clone, Copy)]
enum ScriptStep {
    OnPipes(PipeCall),
    OnScripts(ScriptCall),
    Fills,
}

const SCRIPT_STEPS: [ScriptStep; 10] = [
    ScriptStep::OnPipes(PipeCall::MakePipe),
    ScriptStep::OnPipes(PipeCall::MakePipeOverInput),
    ScriptStep::OnPipes(PipeCall::PointToRoom),
    ScriptStep::Fills,
    ScriptStep::OnPipes(PipeCall::BytesWereWritten),
    ScriptStep::OnPipes(PipeCall::FinishPipe),
    ScriptStep::OnScripts(ScriptCall::BeginScript),
    ScriptStep::OnScripts(ScriptCall::ReadScript),
    ScriptStep::OnScripts(ScriptCall::ReadScript),
    ScriptStep::OnScripts(ScriptCall::FinishScript),
];
const PIPE_CALLS: [PipeCall; 9] = [
    PipeCall::MakePipe,
    PipeCall::MakePipeOverInput,
    PipeCall::UnreadBytes,
    PipeCall::PointToUnread,
    PipeCall::BytesWereRead,
    PipeCall::RoomToWrite,
    PipeCall::PointToRoom,
    PipeCall::BytesWereWritten,
    PipeCall::FinishPipe,
];

struct Bytes<'b>(&'b [u8]);

impl Bytes<'_> {
    fn byte(&mut self) -> u8 {
        let Some((first, rest)) = self.0.split_first() else {
            return 0;
        };
        self.0 = rest;
        *first
    }

    fn pick<T: Copy>(&mut self, from: &[T]) -> Option<T> {
        let count = from.len().max(1);
        from.get(usize::from(self.byte()).checked_rem(count).unwrap_or(0))
            .copied()
    }

    fn word(&mut self) -> u64 {
        u64::from_le_bytes([
            self.byte(),
            self.byte(),
            self.byte(),
            self.byte(),
            self.byte(),
            self.byte(),
            self.byte(),
            self.byte(),
        ])
    }

    fn index(&mut self, count: u32) -> u32 {
        u32::from(self.byte()).checked_rem(count).unwrap_or(0)
    }

    fn slot(&mut self) -> u32 {
        u32::from(self.byte() % 12) * 8
    }

    fn operand(&mut self) -> Operand {
        match self.byte() % 4 {
            0 => Operand::FrameAddress(self.slot()),
            1 => Operand::Global(u32::from(self.byte() % 64)),
            2 => Operand::Zero,
            _ => Operand::Frame(self.slot()),
        }
    }
}

fn instruction(
    bytes: &mut Bytes<'_>,
    count: u32,
    arguments: &mut Vec<Argument>,
) -> Option<ProgramInstruction> {
    let width = bytes.pick(&WIDTHS)?;
    let destination = bytes.slot();
    Some(match bytes.byte() % 16 {
        0 => ProgramInstruction::Arithmetic {
            operation: bytes.pick(&ARITHMETIC)?,
            width,
            destination,
            left: bytes.operand(),
            right: bytes.operand(),
        },
        1 => ProgramInstruction::Shift {
            shift: bytes.pick(&SHIFTS)?,
            width,
            widest_amount: bytes.byte() % 66,
            destination,
            value: bytes.operand(),
            amount: bytes.operand(),
        },
        2 => ProgramInstruction::Compare {
            comparison: bytes.pick(&COMPARISONS)?,
            width,
            destination,
            left: bytes.operand(),
            right: bytes.operand(),
        },
        3 => ProgramInstruction::Select {
            width,
            destination,
            condition: bytes.operand(),
            if_set: bytes.operand(),
            if_clear: bytes.operand(),
        },
        4 => ProgramInstruction::SignExtend {
            from: bytes.pick(&WIDTHS)?,
            sign_bit: bytes.byte() % 65,
            to: width,
            destination,
            source: bytes.operand(),
        },
        5 => ProgramInstruction::ElementAddress {
            destination,
            base: bytes.operand(),
            index: bytes.operand(),
            index_width: Width::Word,
            scale: u32::from(bytes.byte()),
        },
        6 => ProgramInstruction::Load {
            width,
            destination,
            address: bytes.operand(),
        },
        7 => ProgramInstruction::Store {
            width,
            value: bytes.operand(),
            address: bytes.operand(),
        },
        8 => ProgramInstruction::CopyMemory {
            to: bytes.operand(),
            from: bytes.operand(),
            length: bytes.operand(),
            length_width: Width::Word,
        },
        9 => ProgramInstruction::CompareMemory {
            width: Width::Word,
            destination,
            left: bytes.operand(),
            right: bytes.operand(),
            length: bytes.operand(),
            length_width: Width::Word,
        },
        10 => ProgramInstruction::Branch {
            condition: bytes.operand(),
            if_set: bytes.index(count),
            if_clear: bytes.index(count),
        },
        11 => host_call(bytes, destination, arguments)?,
        12 => ProgramInstruction::Call {
            function: u32::from(bytes.byte() % 2),
            destination,
            arguments: ArgumentRange { first: 0, count: 0 },
        },
        13 => ProgramInstruction::Return {
            width,
            value: bytes.operand(),
        },
        14 => ProgramInstruction::FillMemory {
            address: bytes.operand(),
            value: bytes.operand(),
            length: bytes.operand(),
            length_width: Width::Double,
        },
        _ => ProgramInstruction::Jump {
            to: bytes.index(count),
        },
    })
}

fn host_call(
    bytes: &mut Bytes<'_>,
    destination: u32,
    arguments: &mut Vec<Argument>,
) -> Option<ProgramInstruction> {
    let first = u32::try_from(arguments.len()).ok()?;
    for _ in 0..4 {
        arguments.push(Argument {
            value: bytes.operand(),
            width: bytes.pick(&[Width::Word, Width::Double])?,
            to: 0,
        });
    }
    Some(ProgramInstruction::Host {
        call: bytes.pick(&HOST_CALLS)?,
        width: bytes.pick(&[Width::Word, Width::Double])?,
        destination,
        arguments: ArgumentRange { first, count: 4 },
    })
}

fn host_answers() -> HostAnswers {
    let settings = SettingsAnswer {
        always: 1,
        in_force: vec![SettingBits {
            setting: SettingInForce::EveryMatch,
            bits: 2,
        }],
    };
    HostAnswers {
        scan_settings: settings.clone(),
        database_settings: settings,
        origins: OriginAnswers {
            as_given: 0,
            found_inside_another: 1,
            unpacked: 2,
        },
        number: NumbersRecognised {
            numbers: vec![0],
            recognised: 1,
            otherwise: 2,
        },
        number_pair: NumbersRecognised {
            numbers: vec![0, 0],
            recognised: 1,
            otherwise: 2,
        },
        length_no_text_has: 0x100,
    }
}

fn function(bytes: &mut Bytes<'_>) -> Option<ProgramFunction> {
    let count = u32::from(bytes.byte() % 24).saturating_add(1);
    let mut arguments = Vec::new();
    let mut instructions = Vec::new();
    for _ in 0..count {
        instructions.push(instruction(bytes, count, &mut arguments)?);
    }
    let constants = (0..4).map(|_| bytes.word()).collect();
    Some(ProgramFunction {
        frame_bytes: FRAME_BYTES,
        constants_at: CONSTANTS_AT,
        constants,
        instructions,
        arguments,
    })
}

fn rules() -> ProgramRules {
    ProgramRules {
        hooks: HookRules {
            host_answers: host_answers(),
            content_kinds: ContentKinds {
                by_ascending_number: vec![
                    (0, ContentScannedAs::WhatItIsRecognisedAs),
                    (1, ContentScannedAs::Nothing),
                    (2, ContentScannedAs::Given(ObjectKind::Elf)),
                ],
                last_number: 3,
            },
            ..HookRules::default()
        },
        pointers: PointerNumbering {
            globals: 7,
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
        instruction_record: form(),
        section_record: SectionRecord {
            bytes: 12,
            fields: [
                Fact::SectionVirtualAddress,
                Fact::SectionStart,
                Fact::SectionLength,
            ]
            .into_iter()
            .zip([0, 4, 8])
            .map(|(fact, offset)| FactField {
                fact,
                offset,
                width: Width::Word,
                count: 1,
                absent: 0,
            })
            .collect(),
        },
        largest_buffer: 1 << 30,
        most_active_frames: 64,
        largest_frame: 4_096,
        name_classes: NameClasses {
            by_prefix: Vec::new(),
            otherwise: Indicator::Strong,
        },
    }
}

fn fuzzed(data: &[u8]) {
    any_instructions(data);
    sets_and_maps_in_turn(data);
    pipes_in_turn(data);
    scripts_in_turn(data);
}

fn any_instructions(data: &[u8]) {
    let mut bytes = Bytes(data);
    let globals = ProgramGlobals {
        length: 64_u32.saturating_add(u32::from(bytes.byte())),
        spans: vec![GlobalSpan {
            offset: u32::from(bytes.byte() % 8),
            bytes: (0..56).map(|_| bytes.byte()).collect(),
        }],
    };
    let (Some(first), Some(second)) = (function(&mut bytes), function(&mut bytes)) else {
        return;
    };
    let program = SignatureProgram {
        identifier: "fuzz".to_owned(),
        kind: ProgramKind::Logical,
        from_signed_container: false,
        triggered: true,
        proven_inert: false,
        body: Some(ProgramBody {
            globals,
            functions: vec![first, second],
        }),
    };
    run_on(&program, bytes.0);
}

fn passed(constants: &mut Vec<u64>, value: u64, width: Width) -> Argument {
    let at = u32::try_from(constants.len()).unwrap_or(0);
    constants.push(value);
    Argument {
        value: Operand::Frame(TABLES_CONSTANTS_AT.saturating_add(at.saturating_mul(8))),
        width,
        to: 0,
    }
}

fn sets_and_maps_in_turn(data: &[u8]) {
    let mut bytes = Bytes(data);
    let globals = u64::from(TABLES_GLOBALS.cast_unsigned()) << 32;
    let mut constants = Vec::new();
    let mut arguments = Vec::new();
    let mut instructions = Vec::new();
    for _ in 0..MOST_STEPS {
        if bytes.0.is_empty() {
            break;
        }
        let first = u32::try_from(arguments.len()).unwrap_or(0);
        let table = u64::from(bytes.byte() % 3);
        let length = u64::from(bytes.pick(&[0u16, 1, 2, 4, 40, 200, 300]).unwrap_or(0));
        let offset = u64::from(bytes.byte() % 16);
        let slot = u32::from(bytes.byte() % 4).saturating_mul(8);
        let Some(call) = bytes.pick(&TABLE_CALLS) else {
            return;
        };
        let mut destination = TABLES_ANSWER_AT;
        match call {
            TableCall::MakeNumberSet => {}
            TableCall::MakeKeyMap => {
                let of_values = u64::from(bytes.pick(&[0u16, 4, 40, 300]).unwrap_or(0));
                arguments.push(passed(&mut constants, length, Width::Word));
                arguments.push(passed(&mut constants, of_values, Width::Word));
            }
            TableCall::AddKey
            | TableCall::SetValueLastAdded
            | TableCall::RemoveKey
            | TableCall::FindKey => {
                let mut given = passed(&mut constants, globals | offset, Width::Double);
                if offset == 0 {
                    given.value = Operand::Frame(slot);
                }
                arguments.push(given);
                arguments.push(passed(&mut constants, length, Width::Word));
                arguments.push(passed(&mut constants, table, Width::Word));
            }
            _ => {
                let asked = if call == TableCall::ValueFound {
                    length
                } else {
                    offset.wrapping_mul(u64::from(bytes.byte()))
                };
                arguments.push(passed(&mut constants, table, Width::Word));
                arguments.push(passed(&mut constants, asked, Width::Word));
                if call == TableCall::ValueFound {
                    destination = slot;
                }
            }
        }
        let count = u32::try_from(arguments.len())
            .unwrap_or(0)
            .saturating_sub(first);
        instructions.push(ProgramInstruction::Host {
            call: HostCall::OnSetsAndMaps(call),
            width: Width::Double,
            destination,
            arguments: ArgumentRange { first, count },
        });
    }
    instructions.push(ProgramInstruction::ReturnNothing);
    let constant_bytes = u32::try_from(constants.len())
        .unwrap_or(0)
        .saturating_mul(8);
    let program = SignatureProgram {
        identifier: "fuzz-sets-and-maps".to_owned(),
        kind: ProgramKind::Logical,
        from_signed_container: false,
        triggered: true,
        proven_inert: false,
        body: Some(ProgramBody {
            globals: ProgramGlobals {
                length: 512,
                spans: vec![GlobalSpan {
                    offset: 0,
                    bytes: b"\0ab\0ba\0\0abab\0a\0b".repeat(8),
                }],
            },
            functions: vec![ProgramFunction {
                frame_bytes: TABLES_CONSTANTS_AT.saturating_add(constant_bytes),
                constants_at: TABLES_CONSTANTS_AT,
                constants,
                instructions,
                arguments,
            }],
        }),
    };
    run_on(&program, b"");
}

fn pipes_in_turn(data: &[u8]) {
    let mut bytes = Bytes(data);
    let mut constants = Vec::new();
    let mut arguments = Vec::new();
    let mut instructions = Vec::new();
    for _ in 0..MOST_STEPS {
        if bytes.0.is_empty() {
            break;
        }
        let slot = u32::from(bytes.byte() % 4).saturating_mul(8);
        let through_a_pointer = bytes.byte() % 8;
        if through_a_pointer == 0 {
            instructions.push(ProgramInstruction::Load {
                width: Width::Word,
                destination: TABLES_ANSWER_AT,
                address: Operand::Frame(slot),
            });
            continue;
        }
        if through_a_pointer == 1 {
            instructions.push(ProgramInstruction::Store {
                width: Width::Word,
                value: Operand::Frame(TABLES_ANSWER_AT),
                address: Operand::Frame(slot),
            });
            continue;
        }
        let Some(call) = bytes.pick(&PIPE_CALLS) else {
            return;
        };
        let pipe = u64::from(bytes.byte() % 4);
        let length = u64::from(
            bytes
                .pick(&[0u32, 1, 4, 5, 300, 4_096, 5_000, 8_192, 9_000, 400_000])
                .unwrap_or(0),
        );
        let given = match call {
            PipeCall::MakePipe | PipeCall::MakePipeOverInput => [length, 0],
            _ => [pipe, length],
        };
        let first = u32::try_from(arguments.len()).unwrap_or(0);
        for value in given {
            arguments.push(passed(&mut constants, value, Width::Word));
        }
        instructions.push(ProgramInstruction::Host {
            call: HostCall::OnPipes(call),
            width: Width::Double,
            destination: match call {
                PipeCall::PointToUnread | PipeCall::PointToRoom => slot,
                _ => TABLES_ANSWER_AT,
            },
            arguments: ArgumentRange { first, count: 2 },
        });
    }
    instructions.push(ProgramInstruction::ReturnNothing);
    let constant_bytes = u32::try_from(constants.len())
        .unwrap_or(0)
        .saturating_mul(8);
    let program = SignatureProgram {
        identifier: "fuzz-pipes".to_owned(),
        kind: ProgramKind::Logical,
        from_signed_container: false,
        triggered: true,
        proven_inert: false,
        body: Some(ProgramBody {
            globals: ProgramGlobals {
                length: 0,
                spans: Vec::new(),
            },
            functions: vec![ProgramFunction {
                frame_bytes: TABLES_CONSTANTS_AT.saturating_add(constant_bytes),
                constants_at: TABLES_CONSTANTS_AT,
                constants,
                instructions,
                arguments,
            }],
        }),
    };
    run_on(&program, &[b'A'; PIPES_OBJECT_BYTES]);
}

fn scripts_in_turn(data: &[u8]) {
    let mut bytes = Bytes(data);
    let mut constants = Vec::new();
    let mut arguments = Vec::new();
    let mut instructions = Vec::new();
    for _ in 0..bytes.byte() % MOST_SCRIPT_STEPS {
        let number = u64::from(bytes.byte() % 4);
        let length = u64::from(bytes.pick(&[1u32, 7, 300, 4_096, 4_097, 9_000]).unwrap_or(0));
        let Some(step) = bytes.pick(&SCRIPT_STEPS) else {
            return;
        };
        let (call, given) = match step {
            ScriptStep::OnPipes(call @ (PipeCall::MakePipe | PipeCall::MakePipeOverInput)) => {
                (HostCall::OnPipes(call), vec![(length, Width::Word)])
            }
            ScriptStep::OnPipes(call) => (
                HostCall::OnPipes(call),
                vec![(number, Width::Word), (length, Width::Word)],
            ),
            ScriptStep::OnScripts(call) => (HostCall::OnScripts(call), vec![(number, Width::Word)]),
            ScriptStep::Fills => (HostCall::ReadObject, vec![(length, Width::Word)]),
        };
        let first = u32::try_from(arguments.len()).unwrap_or(0);
        let count = u32::try_from(given.len()).unwrap_or(0);
        if matches!(step, ScriptStep::Fills) {
            arguments.push(Argument {
                value: Operand::Frame(0),
                width: Width::Double,
                to: 0,
            });
        }
        for (value, width) in given {
            arguments.push(passed(&mut constants, value, width));
        }
        instructions.push(ProgramInstruction::Host {
            call,
            width: Width::Double,
            destination: match step {
                ScriptStep::OnPipes(PipeCall::PointToRoom) => 0,
                _ => TABLES_ANSWER_AT,
            },
            arguments: ArgumentRange {
                first,
                count: count.saturating_add(u32::from(matches!(step, ScriptStep::Fills))),
            },
        });
    }
    instructions.push(ProgramInstruction::ReturnNothing);
    let constant_bytes = u32::try_from(constants.len())
        .unwrap_or(0)
        .saturating_mul(8);
    let program = SignatureProgram {
        identifier: "fuzz-scripts".to_owned(),
        kind: ProgramKind::Logical,
        from_signed_container: false,
        triggered: true,
        proven_inert: false,
        body: Some(ProgramBody {
            globals: ProgramGlobals {
                length: 0,
                spans: Vec::new(),
            },
            functions: vec![ProgramFunction {
                frame_bytes: TABLES_CONSTANTS_AT.saturating_add(constant_bytes),
                constants_at: TABLES_CONSTANTS_AT,
                constants,
                instructions,
                arguments,
            }],
        }),
    };
    run_on(&program, bytes.0);
}

fn run_on(program: &SignatureProgram, object: &[u8]) {
    let Ok(section) = build_program_section(&rules(), std::slice::from_ref(program)) else {
        return;
    };
    let Ok(programs) = SignaturePrograms::read(&section) else {
        return;
    };
    let Ok(index) = programs.index() else {
        return;
    };
    let Some(code) = index
        .program(SignatureProgramId(0))
        .and_then(|program| program.code.as_ref())
    else {
        return;
    };
    let counts = [1u32; 4];
    let offsets = [Some(0u32), None, Some(7), None];
    let executable = ExecutableFacts {
        entry_point: 0x40,
        section_count: 2,
        header_bytes: 0x200,
        header_offset: 0,
        headers: Some(ExecutableHeaders::default()),
        sections: vec![
            ExecutableSectionFacts {
                virtual_address: 0x1000,
                start: 0x200,
                length: 0x100,
                ..ExecutableSectionFacts::default()
            };
            2
        ],
    };
    let buffers = ProgramBuffersInMemory::bounded_by(Some(BUFFER_BYTES));
    let meter = WorkMeter::unlimited();
    let mut content = ContentCollected::default();
    if let Ok(run) = run_program_charged(
        index.rules(),
        code,
        &object,
        TriggerFacts {
            counts: &counts,
            first_offsets: &offsets,
        },
        ProgramBounds {
            work: MOST_WORK,
            state_bytes: STATE_BYTES,
        },
        ScanTimeCharge {
            meter: &meter,
            units_for_program_work: 1,
        },
        ProgramHost {
            executable: Some(&executable),
            origin: ObjectOrigin::Unpacked,
            settings: &[SettingInForce::EveryMatch, SettingInForce::UnsignedPrograms],
            buffers: &buffers,
            content: &mut content,
            decoder_memory: DecoderMemory::of_its_own(SCRIPT_BYTES_HELD),
            scripts: ScriptsOfARun {
                most_held: None,
                most_decoded_bytes_of_one: Some(DECODED_BYTES_OF_A_SCRIPT),
            },
        },
    ) {
        assert!(run.work <= MOST_WORK);
        assert!(run.most_state_held <= STATE_BYTES);
        assert!(content.scripts.is_empty() || content.scripts.starts_with(b"<script>"));
        assert!(
            buffers
                .allocate(u32::try_from(BUFFER_BYTES).unwrap_or(u32::MAX))
                .is_ok()
        );
    }
}

#[allow(clippy::disallowed_types)]
mod entry {
    libfuzzer_sys::fuzz_target!(|data: &[u8]| super::fuzzed(data));
}
