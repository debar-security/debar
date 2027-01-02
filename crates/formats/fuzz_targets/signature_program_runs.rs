#![forbid(unsafe_code)]
#![no_main]

#[path = "../tests/modules/document_in_memory.rs"]
mod document_in_memory;
#[path = "../tests/modules/x86_instruction_form.rs"]
mod x86_instruction_form;

use debar_formats::{
    ContentCollected, DocumentHookPoint, DocumentPhase, ExecutableFacts, ExecutableHeaders,
    ExecutableSectionFacts, GlobalsBetweenRuns, ObjectOrigin, ProgramBounds,
    ProgramBuffersInMemory, ProgramHost, RunsOn, ScanTimeCharge, TriggerFacts, WhereAProgramRuns,
    run_program_charged,
};
use debar_image::{
    Argument, ArgumentRange, Arithmetic, Comparison, ContentKinds, ContentScannedAs,
    DivisionOverflow, DocumentCall, DocumentPhaseAnswers, Fact, FactField, FactRegion, GlobalSpan,
    HookRules, HostAnswers, HostCall, Indicator, NameClasses, NumbersRecognised, ObjectKind,
    Operand, OriginAnswers, PointerNumbering, ProgramBody, ProgramFunction, ProgramGlobals,
    ProgramInstruction, ProgramKind, ProgramRules, SectionRecord, SettingBits, SettingInForce,
    SettingsAnswer, Shift, SignatureProgram, SignatureProgramId, SignaturePrograms, Width,
    build_program_section,
};
use debar_matching::WorkMeter;
use document_in_memory::DocumentInMemory;
use x86_instruction_form::form;

const FRAME_BYTES: u32 = 96;
const CONSTANTS_AT: u32 = 64;
const RUNS_OF_A_PROGRAM: usize = 3;
const MOST_GLOBALS_BYTES: u64 = 512;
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
const HOST_CALLS: [HostCall; 39] = [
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
    HostCall::OnTheDocument(DocumentCall::ObjectBytes),
    HostCall::ChooseContentKind,
    HostCall::SwitchInput,
    HostCall::OnTheDocument(DocumentCall::ObjectCount),
    HostCall::OnTheDocument(DocumentCall::Flags),
    HostCall::OnTheDocument(DocumentCall::SetFlags),
    HostCall::OnTheDocument(DocumentCall::FindObject),
    HostCall::OnTheDocument(DocumentCall::ObjectSize),
    HostCall::OnTheDocument(DocumentCall::ObjectId),
    HostCall::OnTheDocument(DocumentCall::ObjectFlags),
    HostCall::OnTheDocument(DocumentCall::SetObjectFlags),
    HostCall::OnTheDocument(DocumentCall::ObjectStart),
    HostCall::OnTheDocument(DocumentCall::Phase),
    HostCall::OnTheDocument(DocumentCall::ExtractedObject),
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
        document_phases: DocumentPhaseAnswers {
            before_its_objects_are_found: 1,
            its_objects_are_found: 2,
            an_object_is_extracted: 3,
            its_extraction_ended: 4,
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

fn document_at_a_point(bytes: &mut Bytes<'_>) -> Option<(DocumentPhase, DocumentInMemory)> {
    let phase = bytes.pick(&[
        None,
        Some(DocumentPhase::BeforeItsObjectsAreFound),
        Some(DocumentPhase::ItsObjectsAreFound),
        Some(DocumentPhase::AnObjectIsExtracted),
        Some(DocumentPhase::ItsExtractionEnded),
    ])??;
    let number = |bytes: &mut Bytes<'_>| {
        let small = u32::from(bytes.byte());
        if small < 128 {
            small
        } else {
            u32::try_from(bytes.word() & u64::from(u32::MAX)).unwrap_or(u32::MAX)
        }
    };
    let objects: Vec<_> = (0..bytes.byte() % 6)
        .map(|_| (number(bytes), number(bytes), number(bytes)))
        .collect();
    let mut document = DocumentInMemory::holding(objects);
    document.header_at = number(bytes);
    document.length_from_its_header = number(bytes);
    document.flags.set(number(bytes));
    Some((phase, document))
}

fn an_executable_of_two_sections() -> ExecutableFacts {
    ExecutableFacts {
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
    let document = document_at_a_point(&mut bytes);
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
    let executable = an_executable_of_two_sections();
    let between_runs = GlobalsBetweenRuns::default();
    for _ in 0..RUNS_OF_A_PROGRAM {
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
                place: &WhereAProgramRuns {
                    runs_on: document.as_ref().map_or(
                        RunsOn::AnExecutable(&executable),
                        |(phase, document)| {
                            RunsOn::ADocument(
                                DocumentHookPoint {
                                    phase: *phase,
                                    document,
                                },
                                &between_runs,
                            )
                        },
                    ),
                    origin: ObjectOrigin::Unpacked,
                    settings: &[SettingInForce::EveryMatch, SettingInForce::UnsignedPrograms],
                },
                buffers: &buffers,
                content: &mut content,
            },
        ) {
            assert!(run.work <= MOST_WORK.saturating_add(MOST_GLOBALS_BYTES));
            assert!(run.most_state_held <= STATE_BYTES);
        }
        assert!(between_runs.held_bytes() <= STATE_BYTES);
    }
}

#[allow(clippy::disallowed_types)]
mod entry {
    libfuzzer_sys::fuzz_target!(|data: &[u8]| super::fuzzed(data));
}
