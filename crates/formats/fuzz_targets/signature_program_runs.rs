#![forbid(unsafe_code)]
#![no_main]

#[path = "../tests/modules/x86_instruction_form.rs"]
mod x86_instruction_form;

use debar_formats::{
    ContentCollected, ExecutableFacts, ExecutableHeaders, ExecutableSectionFacts, ObjectOrigin,
    ProgramBounds, ProgramBuffersInMemory, ProgramHost, ScanTimeCharge, TriggerFacts,
    run_program_charged,
};
use debar_image::{
    Argument, ArgumentRange, Arithmetic, Comparison, Computation, ContentKinds, ContentScannedAs,
    DivisionOverflow, Fact, FactField, FactRegion, GlobalSpan, HookRules, HostAnswers, HostCall,
    HostWord, Indicator, NameClasses, NumbersRecognised, ObjectKind, Operand, OriginAnswers,
    PointerNumbering, ProgramBody, ProgramFunction, ProgramGlobals, ProgramInstruction,
    ProgramKind, ProgramRules, SectionRecord, SettingBits, SettingInForce, SettingsAnswer, Shift,
    SignatureProgram, SignatureProgramId, SignaturePrograms, Width, build_program_section,
};
use debar_matching::WorkMeter;
use x86_instruction_form::form;

const FRAME_BYTES: u32 = 96;
const CONSTANTS_AT: u32 = 64;
const POINTER_TO_THE_GLOBALS_AT: u32 = CONSTANTS_AT;
const GLOBALS: i32 = 7;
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
const HOST_CALLS: [HostCall; 28] = [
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
];

const COMPUTATIONS: [Computation; 11] = [
    Computation::RefillBuffer,
    Computation::ByteTwoDigitsSpell,
    Computation::NumberATextStartsWith,
    Computation::BinaryLogarithm,
    Computation::ScaledPower,
    Computation::ScaledExponential,
    Computation::ScaledSine,
    Computation::ScaledCosine,
    Computation::EntropyOfBytes,
    Computation::CompareVersions,
    Computation::HostIsDescribedBy,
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
    Some(match bytes.byte() % 17 {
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
        15 => computation(bytes, destination, arguments)?,
        _ => ProgramInstruction::Jump {
            to: bytes.index(count),
        },
    })
}

fn computation(
    bytes: &mut Bytes<'_>,
    destination: u32,
    arguments: &mut Vec<Argument>,
) -> Option<ProgramInstruction> {
    let first = u32::try_from(arguments.len()).ok()?;
    let called = bytes.pick(&COMPUTATIONS)?;
    let widths: &[Width] = match called {
        Computation::CompareVersions => &[Width::Double, Width::Word, Width::Double, Width::Word],
        Computation::EntropyOfBytes | Computation::NumberATextStartsWith => {
            &[Width::Double, Width::Word]
        }
        Computation::RefillBuffer => &[
            Width::Double,
            Width::Word,
            Width::Word,
            Width::Word,
            Width::Word,
        ],
        Computation::BinaryLogarithm
        | Computation::ByteTwoDigitsSpell
        | Computation::ScaledPower
        | Computation::ScaledExponential
        | Computation::ScaledSine
        | Computation::ScaledCosine
        | Computation::HostIsDescribedBy => &[Width::Word; 3],
    };
    for width in widths {
        let value = match (width, bytes.byte() % 2) {
            (Width::Double, 0) => Operand::Frame(POINTER_TO_THE_GLOBALS_AT),
            (Width::Double, _) => Operand::FrameAddress(bytes.slot()),
            _ => Operand::Frame(bytes.slot()),
        };
        arguments.push(Argument {
            value,
            width: *width,
            to: 0,
        });
    }
    Some(ProgramInstruction::Host {
        call: HostCall::Compute(called),
        width: Width::Word,
        destination,
        arguments: ArgumentRange {
            first,
            count: u32::try_from(widths.len()).ok()?,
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
        host_words: [0, 4, 6]
            .into_iter()
            .map(|offset| HostWord {
                offset,
                fields: vec![0xff00, 0xff],
            })
            .collect(),
    }
}

fn function(bytes: &mut Bytes<'_>) -> Option<ProgramFunction> {
    let count = u32::from(bytes.byte() % 24).saturating_add(1);
    let mut arguments = Vec::new();
    let mut instructions = Vec::new();
    for _ in 0..count {
        instructions.push(instruction(bytes, count, &mut arguments)?);
    }
    let into_the_globals =
        (u64::from(GLOBALS.cast_unsigned()) << 32) | u64::from(bytes.byte() % 65);
    let constants = [into_the_globals, bytes.word(), bytes.word(), bytes.word()].to_vec();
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
            host_description: vec![0; 8],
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
    let Ok(section) = build_program_section(&rules(), &[program]) else {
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
    let object = bytes.0;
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
        },
    ) {
        assert!(run.work <= MOST_WORK);
        assert!(run.most_state_held <= STATE_BYTES);
    }
}

#[allow(clippy::disallowed_types)]
mod entry {
    libfuzzer_sys::fuzz_target!(|data: &[u8]| super::fuzzed(data));
}
