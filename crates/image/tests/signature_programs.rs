#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use std::collections::BTreeSet;

use debar_image::{
    Argument, ArgumentRange, Arithmetic, Comparison, ContentKinds, ContentScannedAs,
    DetectsOnlyWith, DivisionOverflow, DocumentCall, DocumentPhaseAnswers, Fact, FactField,
    FactRegion, GlobalSpan, HandBackAnswers, HookRules, HostAnswers, HostCall, Image, ImageBuilder,
    ImageError, Indicator, LARGEST_SECTION_RECORD, MOST_OPERAND_OFFSET, NameClasses,
    NumbersRecognised, ObjectKind, Operand, OriginAnswers, PointerNumbering, PrefixClass,
    ProgramBody, ProgramFunction, ProgramGlobals, ProgramInstruction, ProgramKind, ProgramRules,
    ProgramsNotBuilt, SectionRecord, SettingBits, SettingInForce, SettingsAnswer, Shift,
    SignatureProgram, SignatureProgramId, SignaturePrograms, Width, X86_OPERATIONS,
    X86InstructionRecord, build_program_section,
};

const KIND_NUMBER: u32 = 0x5a5a_5a5a;

fn rules() -> ProgramRules {
    ProgramRules {
        hooks: HookRules {
            result_that_stops: Some(5),
            hand_back_answers: HandBackAnswers {
                scanned: 1,
                too_deep: 2,
                passed_over: 3,
                passed_over_from: 4,
            },
            host_description: b"a host".to_vec(),
            content_kinds: ContentKinds {
                by_ascending_number: vec![
                    (0, ContentScannedAs::WhatItIsRecognisedAs),
                    (KIND_NUMBER, ContentScannedAs::Given(ObjectKind::Elf)),
                    (KIND_NUMBER + 2, ContentScannedAs::Nothing),
                ],
                last_number: KIND_NUMBER + 3,
            },
            name_classes: name_classes(),
            host_answers: host_answers(),
        },
        pointers: PointerNumbering {
            globals: 7,
            first_buffer: 8,
            first_frame: -1,
            frame_step: -1,
            renumbered_on_return: true,
        },
        facts: vec![FactRegion {
            number: 6,
            bytes: 256,
            fields: vec![FactField {
                fact: Fact::SubsignatureFirstOffset,
                offset: 0,
                width: Width::Word,
                count: 64,
                absent: 0xffff_fffe,
            }],
        }],
        section_record: SectionRecord::default(),
        instruction_record: X86InstructionRecord::default(),
        largest_buffer: 1 << 30,
        most_active_frames: 10_001,
        largest_frame: 65_535,
        name_classes: name_classes(),
    }
}

fn host_answers() -> HostAnswers {
    let every_setting = [
        SettingInForce::EveryMatch,
        SettingInForce::HeuristicPrecedence,
        SettingInForce::AlertsOnLimits,
        SettingInForce::ObjectsOpened,
        SettingInForce::PotentiallyUnwanted,
        SettingInForce::UnwantedCategoriesChosen,
        SettingInForce::UnwantedCategoriesLeftOut,
        SettingInForce::UnsignedPrograms,
    ];
    HostAnswers {
        scan_settings: SettingsAnswer {
            always: 0x100,
            in_force: every_setting
                .into_iter()
                .zip(0u32..)
                .map(|(setting, place)| SettingBits {
                    setting,
                    bits: 1 << place,
                })
                .collect(),
        },
        database_settings: SettingsAnswer {
            always: 0x240a,
            in_force: Vec::new(),
        },
        origins: OriginAnswers {
            as_given: 5,
            found_inside_another: 6,
            unpacked: 7,
        },
        document_phases: DocumentPhaseAnswers {
            before_its_objects_are_found: 12,
            its_objects_are_found: 13,
            an_object_is_extracted: 14,
            its_extraction_ended: 15,
        },
        number: NumbersRecognised {
            numbers: vec![0xf00d],
            recognised: 8,
            otherwise: 9,
        },
        number_pair: NumbersRecognised {
            numbers: vec![0xf00d_beef, 1],
            recognised: 10,
            otherwise: 11,
        },
        length_no_text_has: 12,
    }
}

fn name_classes() -> NameClasses {
    let class = |prefix: &str, indicator| PrefixClass {
        prefix: prefix.as_bytes().to_vec(),
        indicator,
    };
    NameClasses {
        by_prefix: vec![
            class("PUA.", Indicator::PotentiallyUnwanted),
            class("Heuristics.", Indicator::PotentiallyUnwanted),
            class("BC.Heuristics.", Indicator::PotentiallyUnwanted),
            class("Weak.", Indicator::Weak),
        ],
        otherwise: Indicator::Strong,
    }
}

struct Seeded(u64);

impl Seeded {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, count: u64) -> u32 {
        u32::try_from(self.next().checked_rem(count).unwrap()).unwrap()
    }

    fn pick<T: Copy>(&mut self, from: &[T]) -> T {
        from[usize::try_from(
            self.next()
                .checked_rem(u64::try_from(from.len()).unwrap())
                .unwrap(),
        )
        .unwrap()]
    }

    fn operand(&mut self) -> Operand {
        let offset = self.below(u64::from(MOST_OPERAND_OFFSET) + 1);
        match self.below(4) {
            0 => Operand::Frame(offset),
            1 => Operand::FrameAddress(offset),
            2 => Operand::Global(offset),
            _ => Operand::Zero,
        }
    }

    fn word(&mut self) -> u32 {
        u32::try_from(self.next() & u64::from(u32::MAX)).unwrap()
    }

    fn byte(&mut self) -> u8 {
        self.word().to_le_bytes()[0]
    }

    fn width(&mut self) -> Width {
        self.pick(&WIDTHS)
    }

    fn argument_range(&mut self) -> ArgumentRange {
        ArgumentRange {
            first: self.word(),
            count: self.word(),
        }
    }
}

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
const COMPARISONS: [Comparison; 10] = [
    Comparison::Equal,
    Comparison::NotEqual,
    Comparison::UnsignedGreater,
    Comparison::UnsignedGreaterOrEqual,
    Comparison::UnsignedLess,
    Comparison::UnsignedLessOrEqual,
    Comparison::SignedGreater,
    Comparison::SignedGreaterOrEqual,
    Comparison::SignedLess,
    Comparison::SignedLessOrEqual,
];
const HOST_CALLS: [HostCall; 10] = [
    HostCall::ReadObject,
    HostCall::SeekObject,
    HostCall::FindInObject,
    HostCall::FindInObjectWithin,
    HostCall::ObjectByteAt,
    HostCall::ReadNumber,
    HostCall::ReportDetection,
    HostCall::CheckText,
    HostCall::CheckTextOfALengthTextsHave,
    HostCall::CheckTextNotEmpty,
];

const INSTRUCTION_KINDS: [fn(&mut Seeded) -> ProgramInstruction; 23] = [
    arithmetic,
    shift,
    compare,
    select,
    copy,
    resize,
    sign_extend,
    constant,
    byte_swap,
    element_address,
    member_address,
    load,
    store,
    fill_memory,
    copy_memory,
    compare_memory,
    branch,
    jump,
    call,
    host,
    return_value,
    |_| ProgramInstruction::ReturnNothing,
    |_| ProgramInstruction::Abort,
];

fn instruction(seed: &mut Seeded) -> ProgramInstruction {
    seed.pick(&INSTRUCTION_KINDS)(seed)
}

fn arithmetic(seed: &mut Seeded) -> ProgramInstruction {
    ProgramInstruction::Arithmetic {
        operation: seed.pick(&ARITHMETIC),
        width: seed.width(),
        destination: seed.word(),
        left: seed.operand(),
        right: seed.operand(),
    }
}

fn shift(seed: &mut Seeded) -> ProgramInstruction {
    ProgramInstruction::Shift {
        shift: seed.pick(&[Shift::Left, Shift::RightLogical, Shift::RightArithmetic]),
        width: seed.width(),
        widest_amount: seed.byte(),
        destination: seed.word(),
        value: seed.operand(),
        amount: seed.operand(),
    }
}

fn compare(seed: &mut Seeded) -> ProgramInstruction {
    ProgramInstruction::Compare {
        comparison: seed.pick(&COMPARISONS),
        width: seed.width(),
        destination: seed.word(),
        left: seed.operand(),
        right: seed.operand(),
    }
}

fn select(seed: &mut Seeded) -> ProgramInstruction {
    ProgramInstruction::Select {
        width: seed.width(),
        destination: seed.word(),
        condition: seed.operand(),
        if_set: seed.operand(),
        if_clear: seed.operand(),
    }
}

fn copy(seed: &mut Seeded) -> ProgramInstruction {
    ProgramInstruction::Copy {
        width: seed.width(),
        destination: seed.word(),
        source: seed.operand(),
    }
}

fn resize(seed: &mut Seeded) -> ProgramInstruction {
    ProgramInstruction::Resize {
        from: seed.width(),
        to: seed.width(),
        destination: seed.word(),
        source: seed.operand(),
    }
}

fn sign_extend(seed: &mut Seeded) -> ProgramInstruction {
    ProgramInstruction::SignExtend {
        from: seed.width(),
        sign_bit: seed.byte(),
        to: seed.width(),
        destination: seed.word(),
        source: seed.operand(),
    }
}

fn constant(seed: &mut Seeded) -> ProgramInstruction {
    ProgramInstruction::Constant {
        width: seed.width(),
        destination: seed.word(),
        value: seed.word(),
    }
}

fn byte_swap(seed: &mut Seeded) -> ProgramInstruction {
    ProgramInstruction::ByteSwap {
        width: seed.width(),
        destination: seed.word(),
        source: seed.operand(),
    }
}

fn element_address(seed: &mut Seeded) -> ProgramInstruction {
    ProgramInstruction::ElementAddress {
        destination: seed.word(),
        base: seed.operand(),
        index: seed.operand(),
        index_width: seed.width(),
        scale: seed.word(),
    }
}

fn member_address(seed: &mut Seeded) -> ProgramInstruction {
    ProgramInstruction::MemberAddress {
        destination: seed.word(),
        base: seed.operand(),
        offset: seed.word(),
    }
}

fn load(seed: &mut Seeded) -> ProgramInstruction {
    ProgramInstruction::Load {
        width: seed.width(),
        destination: seed.word(),
        address: seed.operand(),
    }
}

fn store(seed: &mut Seeded) -> ProgramInstruction {
    ProgramInstruction::Store {
        width: seed.width(),
        value: seed.operand(),
        address: seed.operand(),
    }
}

fn fill_memory(seed: &mut Seeded) -> ProgramInstruction {
    ProgramInstruction::FillMemory {
        address: seed.operand(),
        value: seed.operand(),
        length: seed.operand(),
        length_width: seed.width(),
    }
}

fn copy_memory(seed: &mut Seeded) -> ProgramInstruction {
    ProgramInstruction::CopyMemory {
        to: seed.operand(),
        from: seed.operand(),
        length: seed.operand(),
        length_width: seed.width(),
    }
}

fn compare_memory(seed: &mut Seeded) -> ProgramInstruction {
    ProgramInstruction::CompareMemory {
        width: seed.width(),
        destination: seed.word(),
        left: seed.operand(),
        right: seed.operand(),
        length: seed.operand(),
        length_width: seed.width(),
    }
}

fn branch(seed: &mut Seeded) -> ProgramInstruction {
    ProgramInstruction::Branch {
        condition: seed.operand(),
        if_set: seed.word(),
        if_clear: seed.word(),
    }
}

fn jump(seed: &mut Seeded) -> ProgramInstruction {
    ProgramInstruction::Jump { to: seed.word() }
}

fn call(seed: &mut Seeded) -> ProgramInstruction {
    ProgramInstruction::Call {
        function: seed.word(),
        destination: seed.word(),
        arguments: seed.argument_range(),
    }
}

fn host(seed: &mut Seeded) -> ProgramInstruction {
    ProgramInstruction::Host {
        call: seed.pick(&HOST_CALLS),
        width: seed.width(),
        destination: seed.word(),
        arguments: seed.argument_range(),
    }
}

fn return_value(seed: &mut Seeded) -> ProgramInstruction {
    ProgramInstruction::Return {
        width: seed.width(),
        value: seed.operand(),
    }
}

fn globals(seed: &mut Seeded) -> ProgramGlobals {
    let length = seed.below(1 << 31);
    let spans = (0..seed.below(4))
        .map(|_| {
            let bytes: Vec<u8> = (0..seed.below(16)).map(|_| seed.byte()).collect();
            let room = length.saturating_sub(u32::try_from(bytes.len()).unwrap());
            GlobalSpan {
                offset: seed.below(u64::from(room).checked_add(1).unwrap()),
                bytes,
            }
        })
        .filter(|span| {
            span.offset
                .checked_add(u32::try_from(span.bytes.len()).unwrap())
                .is_some_and(|end| end <= length)
        })
        .collect();
    ProgramGlobals { length, spans }
}

fn program(seed: &mut Seeded) -> SignatureProgram {
    let functions = (0..seed.below(4))
        .map(|_| ProgramFunction {
            frame_bytes: seed.word(),
            constants_at: seed.word(),
            constants: (0..seed.below(5)).map(|_| seed.next()).collect(),
            instructions: (0..seed.below(40)).map(|_| instruction(seed)).collect(),
            arguments: (0..seed.below(6))
                .map(|_| Argument {
                    value: seed.operand(),
                    width: seed.width(),
                    to: seed.word(),
                })
                .collect(),
        })
        .collect();
    SignatureProgram {
        identifier: format!("{}.cbc", seed.word()),
        kind: seed.pick(&ProgramKind::ALL),
        from_signed_container: seed.below(2) == 1,
        triggered: seed.below(2) == 1,
        proven_inert: seed.below(2) == 1,
        body: (seed.below(4) != 0).then(|| ProgramBody {
            globals: globals(seed),
            functions,
        }),
    }
}

fn read_back(programs: &[SignatureProgram]) -> Vec<SignatureProgram> {
    let section = build_program_section(&rules(), programs).unwrap();
    let read = SignaturePrograms::read(&section).unwrap();
    assert_eq!(read.rules(), &rules());
    read.programs()
        .map(|record| {
            let record = record.unwrap();
            SignatureProgram {
                identifier: record.identifier.to_owned(),
                kind: record.kind,
                from_signed_container: record.from_signed_container,
                triggered: record.triggered,
                proven_inert: record.proven_inert,
                body: record.body.map(|body| ProgramBody {
                    globals: ProgramGlobals {
                        length: body.globals.length,
                        spans: body
                            .globals
                            .spans()
                            .map(|span| {
                                let (offset, bytes) = span.unwrap();
                                GlobalSpan {
                                    offset,
                                    bytes: bytes.to_vec(),
                                }
                            })
                            .collect(),
                    },
                    functions: body
                        .functions()
                        .map(|function| {
                            let function = function.unwrap();
                            let count = u32::try_from(function.instruction_count()).unwrap();
                            ProgramFunction {
                                frame_bytes: function.frame_bytes,
                                constants_at: function.constants_at,
                                constants: function.constants().collect(),
                                instructions: (0..count)
                                    .map(|index| function.instruction(index).unwrap())
                                    .collect(),
                                arguments: (0..function.argument_count())
                                    .map(|index| function.argument(index).unwrap())
                                    .collect(),
                            }
                        })
                        .collect(),
                }),
            }
        })
        .collect()
}

#[test]
fn every_program_the_builder_accepts_reads_back_exactly() {
    let mut seed = Seeded(0x9e37_79b9_7f4a_7c15);
    for _ in 0..200 {
        let programs: Vec<SignatureProgram> =
            (0..seed.below(5)).map(|_| program(&mut seed)).collect();
        assert_eq!(read_back(&programs), programs);
    }
}

fn returning_operand(operand: Operand) -> SignatureProgram {
    SignatureProgram {
        identifier: "edge.cbc".to_owned(),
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
                frame_bytes: 8,
                constants_at: 8,
                constants: Vec::new(),
                instructions: vec![ProgramInstruction::Return {
                    width: Width::Word,
                    value: operand,
                }],
                arguments: Vec::new(),
            }],
        }),
    }
}

#[test]
fn the_largest_operand_offset_reads_back_and_the_next_is_refused() {
    let largest = vec![returning_operand(Operand::Global(MOST_OPERAND_OFFSET))];
    assert_eq!(read_back(&largest), largest);
    assert_eq!(
        build_program_section(
            &rules(),
            &[returning_operand(Operand::Global(MOST_OPERAND_OFFSET + 1))]
        ),
        Err(ProgramsNotBuilt::OperandBeyondForm)
    );
}

#[test]
fn a_global_span_reaching_past_the_globals_is_refused() {
    let mut fits = returning_operand(Operand::Zero);
    if let Some(body) = &mut fits.body {
        body.globals = ProgramGlobals {
            length: 8,
            spans: vec![GlobalSpan {
                offset: 4,
                bytes: vec![1; 4],
            }],
        };
    }
    assert_eq!(read_back(std::slice::from_ref(&fits)), vec![fits.clone()]);
    let mut past = fits;
    if let Some(body) = &mut past.body {
        body.globals.spans[0].offset = 5;
    }
    assert_eq!(
        build_program_section(&rules(), &[past]),
        Err(ProgramsNotBuilt::GlobalSpanBeyondGlobals)
    );
}

fn two_function_section() -> (Vec<u8>, usize) {
    let mut program = returning_operand(Operand::Zero);
    let body = program.body.as_mut().unwrap();
    body.functions.push(body.functions[0].clone());
    let section = build_program_section(&rules(), &[program]).unwrap();
    let rules_record =
        usize::try_from(u32::from_le_bytes(section[4..8].try_into().unwrap())).unwrap();
    let program_record = rules_record.checked_add(12).unwrap();
    let identifier = "edge.cbc".len().checked_add(4).unwrap();
    let kind_and_flags = 5;
    let globals_length = 4;
    let empty_span_table = 8;
    let function_count = 4;
    let first_function = program_record
        .checked_add(identifier)
        .and_then(|at| at.checked_add(kind_and_flags + globals_length))
        .and_then(|at| at.checked_add(empty_span_table + function_count))
        .unwrap();
    (section, first_function)
}

#[test]
fn a_function_whose_length_runs_past_its_program_ends_the_walk_of_its_functions() {
    let (section, first_function) = two_function_section();
    let length_at =
        |at: usize| u32::from_le_bytes(section[at..at.wrapping_add(4)].try_into().unwrap());
    let first_length = length_at(first_function);
    let second_function = first_function
        .wrapping_add(4)
        .wrapping_add(usize::try_from(first_length).unwrap());
    assert_eq!(length_at(second_function), first_length);
    assert_eq!(
        second_function
            .wrapping_add(4)
            .wrapping_add(usize::try_from(first_length).unwrap()),
        section.len()
    );
    let read = SignaturePrograms::read(&section).unwrap();
    let body = read.programs().next().unwrap().unwrap().body.unwrap();
    assert!(body.function(1).is_ok());

    let (mut damaged, first_function) = two_function_section();
    damaged[first_function..first_function.wrapping_add(4)]
        .copy_from_slice(&u32::MAX.to_le_bytes());
    let read = SignaturePrograms::read(&damaged).unwrap();
    assert!(read.programs().next().unwrap().is_err());
}

#[test]
fn a_program_record_with_bytes_after_its_last_function_is_refused() {
    let (section, _) = two_function_section();
    let rules_record =
        usize::try_from(u32::from_le_bytes(section[4..8].try_into().unwrap())).unwrap();
    let length_at = rules_record.wrapping_add(8);
    let mut damaged = section.clone();
    let length = u32::from_le_bytes(
        damaged[length_at..length_at.wrapping_add(4)]
            .try_into()
            .unwrap(),
    );
    damaged[length_at..length_at.wrapping_add(4)]
        .copy_from_slice(&length.wrapping_add(1).to_le_bytes());
    damaged.push(0);
    let read = SignaturePrograms::read(&damaged).unwrap();
    assert!(read.programs().next().unwrap().is_err());
    let read = SignaturePrograms::read(&section).unwrap();
    assert!(read.programs().next().unwrap().is_ok());
}

#[test]
fn an_image_of_the_previous_layout_is_refused_as_an_unsupported_layout() {
    let mut builder = ImageBuilder::new();
    builder.set_program_rules(rules());
    builder
        .add_signature_program(returning_operand(Operand::Zero))
        .unwrap();
    let mut image = builder.finish().unwrap();
    image[8..12].copy_from_slice(&10u32.to_le_bytes());
    assert!(matches!(
        Image::open(&image),
        Err(ImageError::UnsupportedLayout { found: 10 })
    ));
}

#[test]
fn frame_numbers_that_could_meet_another_region_are_refused() {
    let numbered = |change: fn(&mut ProgramRules)| {
        let mut rules = rules();
        change(&mut rules);
        build_program_section(&rules, &[returning_operand(Operand::Zero)])
    };
    assert!(numbered(|_| ()).is_ok());
    let changes: [fn(&mut ProgramRules); 7] = [
        |rules| rules.pointers.frame_step = 0,
        |rules| rules.pointers.frame_step = 1,
        |rules| rules.pointers.first_frame = 0,
        |rules| rules.pointers.first_frame = 7,
        |rules| rules.pointers.globals = -7,
        |rules| rules.pointers.first_buffer = 0,
        |rules| rules.facts[0].number = -6,
    ];
    for change in changes {
        assert_eq!(
            numbered(change),
            Err(ProgramsNotBuilt::RegionNumbersOverlap)
        );
    }
    let mut section = numbered(|_| ()).unwrap();
    let frame_step = 20;
    assert_eq!(
        i32::from_le_bytes(section[frame_step..frame_step + 4].try_into().unwrap()),
        -1
    );
    section[frame_step..frame_step + 4].copy_from_slice(&0i32.to_le_bytes());
    assert!(SignaturePrograms::read(&section).is_err());
}

#[test]
fn a_fact_field_reaching_past_its_region_is_refused() {
    let mut fits = rules();
    fits.facts[0].fields[0].count = 64;
    assert!(build_program_section(&fits, &[returning_operand(Operand::Zero)]).is_ok());
    let mut past = rules();
    past.facts[0].fields[0].count = 65;
    assert_eq!(
        build_program_section(&past, &[returning_operand(Operand::Zero)]),
        Err(ProgramsNotBuilt::FactFieldBeyondRegion)
    );
    let mut endless = rules();
    endless.facts[0].fields[0].count = u32::MAX;
    assert_eq!(
        build_program_section(&endless, &[returning_operand(Operand::Zero)]),
        Err(ProgramsNotBuilt::FactFieldBeyondRegion)
    );
}

#[test]
fn a_section_record_larger_than_the_largest_a_program_may_be_handed_is_refused() {
    let mut largest = rules();
    largest.section_record.bytes = u32::try_from(LARGEST_SECTION_RECORD).unwrap();
    assert!(build_program_section(&largest, &[returning_operand(Operand::Zero)]).is_ok());
    let mut larger = rules();
    larger.section_record.bytes = u32::try_from(LARGEST_SECTION_RECORD + 1).unwrap();
    assert_eq!(
        build_program_section(&larger, &[returning_operand(Operand::Zero)]),
        Err(ProgramsNotBuilt::SectionRecordTooLarge)
    );
}

#[test]
fn an_instruction_record_that_leaves_an_operation_out_or_reaches_past_its_bytes_is_refused() {
    let described = |change: fn(&mut X86InstructionRecord)| {
        let mut rules = rules();
        rules.instruction_record = X86InstructionRecord {
            bytes: 8,
            operation_numbers: vec![0; X86_OPERATIONS],
            ..X86InstructionRecord::default()
        };
        change(&mut rules.instruction_record);
        build_program_section(&rules, &[returning_operand(Operand::Zero)])
    };
    let whole = described(|_| {}).unwrap();
    let read = SignaturePrograms::read(&whole).unwrap();
    assert_eq!(
        read.index()
            .unwrap()
            .rules()
            .instruction_record
            .operation_numbers
            .len(),
        X86_OPERATIONS
    );
    let changes: [fn(&mut X86InstructionRecord); 5] = [
        |record| {
            record.operation_numbers.pop();
        },
        |record| record.operation_numbers.clear(),
        |record| record.bytes = 7,
        |record| record.operand_places.displacement = 5,
        |record| record.bytes = 65,
    ];
    for change in changes {
        assert_eq!(
            described(change),
            Err(ProgramsNotBuilt::InstructionRecordIncomplete)
        );
    }
}

#[test]
fn region_numbers_that_could_name_two_regions_are_refused() {
    let numbered = |change: fn(&mut ProgramRules)| {
        let mut rules = rules();
        change(&mut rules);
        build_program_section(&rules, &[returning_operand(Operand::Zero)])
    };
    let changes: [fn(&mut ProgramRules); 3] = [
        |rules| rules.facts[0].number = rules.pointers.globals,
        |rules| {
            let mut twin = rules.facts[0].clone();
            twin.fields.clear();
            rules.facts.push(twin);
        },
        |rules| rules.facts[0].number = rules.pointers.first_buffer,
    ];
    for change in changes {
        assert_eq!(
            numbered(change),
            Err(ProgramsNotBuilt::RegionNumbersOverlap)
        );
    }
}

#[test]
fn an_index_reaches_every_program_and_function_directly() {
    let (section, _) = two_function_section();
    let read = SignaturePrograms::read(&section).unwrap();
    let index = read.index().unwrap();
    assert_eq!(index.rules(), &rules());
    let program = index.program(SignatureProgramId(0)).unwrap();
    assert_eq!(program.identifier, "edge.cbc");
    let code = program.code.as_ref().unwrap();
    assert_eq!(code.function_count(), 2);
    assert!(code.function(1).is_some());
    assert!(code.function(2).is_none());
    assert!(index.program(SignatureProgramId(1)).is_none());
}

#[test]
fn a_section_holding_a_function_that_does_not_decode_is_not_indexed() {
    let (mut damaged, first_function) = two_function_section();
    let constants_length = first_function + 4 + 8;
    damaged[constants_length..constants_length + 4].copy_from_slice(&1u32.to_le_bytes());
    let read = SignaturePrograms::read(&damaged).unwrap();
    assert!(read.programs().next().unwrap().is_ok());
    assert!(read.index().is_err());
}

fn section_with_a_marked_instruction_and_argument() -> (Vec<u8>, usize, usize) {
    let mut program = returning_operand(Operand::Zero);
    let function = &mut program.body.as_mut().unwrap().functions[0];
    function.instructions.insert(
        0,
        ProgramInstruction::Constant {
            width: Width::Word,
            destination: 0,
            value: 0x5eed_c0de,
        },
    );
    function.arguments.push(Argument {
        value: Operand::Zero,
        width: Width::Word,
        to: 0x0dd_a7e5,
    });
    let section = build_program_section(&rules(), &[program]).unwrap();
    let marked = |marker: u32| {
        section
            .windows(4)
            .position(|window| window == marker.to_le_bytes())
            .unwrap()
    };
    let instruction_width = marked(0x5eed_c0de).checked_sub(6).unwrap();
    let argument_width = marked(0x0dd_a7e5).checked_sub(4).unwrap();
    (section, instruction_width, argument_width)
}

#[test]
fn an_instruction_or_argument_that_does_not_decode_is_refused_where_it_is_read() {
    let (section, instruction_width, argument_width) =
        section_with_a_marked_instruction_and_argument();
    let decodes = |bytes: &[u8]| {
        let read = SignaturePrograms::read(bytes).unwrap();
        let index = read.index().unwrap();
        let function = *index
            .program(SignatureProgramId(0))
            .unwrap()
            .code
            .as_ref()
            .unwrap()
            .function(0)
            .unwrap();
        (
            function.instruction(0).is_ok(),
            function.instruction(1).is_ok(),
            function.argument(0).is_ok(),
        )
    };
    assert_eq!(decodes(&section), (true, true, true));
    let mut damaged_instruction = section.clone();
    damaged_instruction[instruction_width] = u8::MAX;
    assert_eq!(decodes(&damaged_instruction), (false, true, true));
    let mut damaged_argument = section.clone();
    damaged_argument[argument_width] = u8::MAX;
    assert_eq!(decodes(&damaged_argument), (true, true, false));
}

fn image_holding(program: SignatureProgram) -> Vec<u8> {
    let mut builder = ImageBuilder::new();
    builder.set_program_rules(rules());
    builder.add_signature_program(program).unwrap();
    builder.finish().unwrap()
}

#[test]
fn only_a_program_from_an_unsigned_file_needs_unsigned_programs_turned_on() {
    for (from_signed_container, needed) in [
        (true, BTreeSet::new()),
        (false, BTreeSet::from([DetectsOnlyWith::UnsignedPrograms])),
    ] {
        let image = image_holding(SignatureProgram {
            from_signed_container,
            ..returning_operand(Operand::Zero)
        });
        let opened = Image::open(&image).unwrap();
        assert_eq!(opened.holds_a_signature(), Ok(true));
        assert_eq!(opened.needed_by_every_signature(), Ok(needed));
    }
}

#[test]
fn an_opened_image_holds_its_programs_indexed() {
    let image = image_holding(returning_operand(Operand::Zero));
    let opened = Image::open(&image).unwrap();
    let index = opened.program_index().unwrap();
    assert_eq!(index.rules(), &rules());
    let program = index.program(SignatureProgramId(0)).unwrap();
    assert_eq!(program.identifier, "edge.cbc");
    assert!(program.code.as_ref().unwrap().function(0).is_some());
}

#[test]
fn an_image_whose_program_framing_is_damaged_is_refused_when_opened() {
    let mut program = returning_operand(Operand::Zero);
    let body = program.body.as_mut().unwrap();
    body.functions.push(body.functions[0].clone());
    let mut image = image_holding(program);
    let (section, first_function) = two_function_section();
    let section_at = image
        .windows(section.len())
        .position(|window| window == section.as_slice())
        .unwrap();
    let constants_length = section_at + first_function + 4 + 8;
    image[constants_length..constants_length + 4].copy_from_slice(&1u32.to_le_bytes());
    assert!(matches!(
        Image::open(&image),
        Err(ImageError::CarriedSectionMalformed(_))
    ));
}

#[test]
fn the_index_lists_each_triggerless_hook_program_not_proven_inert() {
    let program = |identifier: &str, kind, triggered, proven_inert| SignatureProgram {
        identifier: identifier.to_owned(),
        kind,
        from_signed_container: true,
        triggered,
        proven_inert,
        body: None,
    };
    let mut builder = ImageBuilder::new();
    builder.set_program_rules(rules());
    for added in [
        program("triggerless-pdf-hook.cbc", ProgramKind::Pdf, false, false),
        program("inert-pdf-hook.cbc", ProgramKind::Pdf, false, true),
        program("triggered-pdf-hook.cbc", ProgramKind::Pdf, true, false),
        program("logical.cbc", ProgramKind::Logical, true, false),
        program("startup.cbc", ProgramKind::Startup, false, false),
        program(
            "triggerless-every-object-hook.cbc",
            ProgramKind::BeforeClassification,
            false,
            false,
        ),
    ] {
        builder.add_signature_program(added).unwrap();
    }
    let image = builder.finish().unwrap();
    let opened = Image::open(&image).unwrap();
    let index = opened.program_index().unwrap();
    let listed: Vec<&str> = index
        .triggerless_hooks_not_proven_inert()
        .map(|program| program.identifier)
        .collect();
    assert_eq!(
        listed,
        [
            "triggerless-pdf-hook.cbc",
            "triggerless-every-object-hook.cbc"
        ]
    );
    assert!(index.program(SignatureProgramId(1)).unwrap().proven_inert);
}

#[test]
fn an_image_with_no_programs_has_no_program_index() {
    let image = ImageBuilder::new().finish().unwrap();
    assert!(Image::open(&image).unwrap().program_index().is_none());
}

#[test]
fn a_name_chosen_while_a_program_runs_is_classed_by_the_rule_the_section_carries() {
    let section = build_program_section(&rules(), &[returning_operand(Operand::Zero)]).unwrap();
    let read = SignaturePrograms::read(&section).unwrap();
    assert_eq!(read.rules(), &rules());
    let classes = &read.rules().name_classes;
    let expected: [(&[u8], Indicator); 7] = [
        (b"BC.Heuristics.X", Indicator::PotentiallyUnwanted),
        (b"PUA.X", Indicator::PotentiallyUnwanted),
        (b"Heuristics.X", Indicator::PotentiallyUnwanted),
        (b"Weak.X", Indicator::Weak),
        (b"BC.Legacy.Exploit.X", Indicator::Strong),
        (b"PUA", Indicator::Strong),
        (b"", Indicator::Strong),
    ];
    for (name, indicator) in expected {
        assert_eq!(classes.class_of(name), indicator);
    }
}

#[test]
fn an_earlier_prefix_decides_a_name_two_prefixes_begin() {
    let classes = NameClasses {
        by_prefix: vec![
            PrefixClass {
                prefix: b"BC.".to_vec(),
                indicator: Indicator::Weak,
            },
            PrefixClass {
                prefix: b"BC.Heuristics.".to_vec(),
                indicator: Indicator::PotentiallyUnwanted,
            },
        ],
        otherwise: Indicator::Strong,
    };
    assert_eq!(classes.class_of(b"BC.Heuristics.X"), Indicator::Weak);
}

#[test]
fn a_name_class_rule_with_an_empty_prefix_is_not_built() {
    let mut empty = rules();
    empty.name_classes.by_prefix[1].prefix.clear();
    let mut empty_at_a_hook_point = rules();
    empty_at_a_hook_point.hooks.name_classes.by_prefix[1]
        .prefix
        .clear();
    for empty in [empty, empty_at_a_hook_point] {
        assert_eq!(
            build_program_section(&empty, &[returning_operand(Operand::Zero)]),
            Err(ProgramsNotBuilt::EmptyNamePrefix)
        );
    }
}

#[test]
fn a_kind_a_program_chooses_is_the_one_its_number_names_or_the_kind_without_a_name() {
    let section = build_program_section(&rules(), &[returning_operand(Operand::Zero)]).unwrap();
    let programs = SignaturePrograms::read(&section).unwrap();
    let kinds = &programs.rules().hooks.content_kinds;
    let without_a_name = Some(ContentScannedAs::Given(ObjectKind::WithoutAName));
    for (number, scanned_as) in [
        (0, Some(ContentScannedAs::WhatItIsRecognisedAs)),
        (1, without_a_name),
        (KIND_NUMBER, Some(ContentScannedAs::Given(ObjectKind::Elf))),
        (KIND_NUMBER + 1, without_a_name),
        (KIND_NUMBER + 2, Some(ContentScannedAs::Nothing)),
        (KIND_NUMBER + 3, without_a_name),
        (KIND_NUMBER + 4, None),
    ] {
        assert_eq!(kinds.numbered(number), scanned_as, "{number}");
    }
}

#[test]
fn kinds_a_program_chooses_are_refused_out_of_order_or_unknown() {
    let program = returning_operand(Operand::Zero);
    for (first, second) in [(2, 1), (1, 1)] {
        let mut unordered = rules();
        unordered.hooks.content_kinds.by_ascending_number = vec![
            (first, ContentScannedAs::Nothing),
            (second, ContentScannedAs::Nothing),
        ];
        assert_eq!(
            build_program_section(&unordered, std::slice::from_ref(&program)),
            Err(ProgramsNotBuilt::ContentKindsOutOfOrder)
        );
    }
    let section = build_program_section(&rules(), &[program]).unwrap();
    let number = section
        .windows(4)
        .position(|window| window == KIND_NUMBER.to_le_bytes())
        .unwrap();
    let mut out_of_order = section.clone();
    out_of_order[number..number + 4].copy_from_slice(&0u32.to_le_bytes());
    assert!(SignaturePrograms::read(&out_of_order).is_err());
    let mut unknown = section.clone();
    unknown[number + 4..number + 6].copy_from_slice(&0xfffe_u16.to_le_bytes());
    assert!(SignaturePrograms::read(&unknown).is_err());
}

#[test]
fn a_section_whose_name_class_rule_is_malformed_is_refused() {
    let section = build_program_section(&rules(), &[returning_operand(Operand::Zero)]).unwrap();
    let weak = section
        .windows(b"Weak.".len())
        .position(|window| window == b"Weak.")
        .unwrap();
    let weak_class = weak + b"Weak.".len();
    let otherwise_class = weak_class + 1;
    for class_byte in [weak_class, otherwise_class] {
        for unknown in [0u8, 4, 0xff] {
            let mut damaged = section.clone();
            damaged[class_byte] = unknown;
            assert!(SignaturePrograms::read(&damaged).is_err());
        }
    }
    let mut emptied = section.clone();
    emptied.drain(weak..weak_class);
    emptied[weak - 4..weak].copy_from_slice(&0u32.to_le_bytes());
    let rules_record = u32::from_le_bytes(emptied[4..8].try_into().unwrap());
    let shortened = rules_record - u32::try_from(b"Weak.".len()).unwrap();
    emptied[4..8].copy_from_slice(&shortened.to_le_bytes());
    assert!(SignaturePrograms::read(&emptied).is_err());
}

const MOST: u32 = u32::MAX;

const EVERY_OPERAND_KIND: [Operand; 4] = [
    Operand::Frame(MOST_OPERAND_OFFSET),
    Operand::FrameAddress(MOST_OPERAND_OFFSET),
    Operand::Global(MOST_OPERAND_OFFSET),
    Operand::Zero,
];

const EVERY_ARITHMETIC: [Arithmetic; 12] = [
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

const EVERY_COMPARISON: [Comparison; 10] = [
    Comparison::Equal,
    Comparison::NotEqual,
    Comparison::UnsignedGreater,
    Comparison::UnsignedGreaterOrEqual,
    Comparison::UnsignedLess,
    Comparison::UnsignedLessOrEqual,
    Comparison::SignedGreater,
    Comparison::SignedGreaterOrEqual,
    Comparison::SignedLess,
    Comparison::SignedLessOrEqual,
];

const EVERY_HOST_CALL: [HostCall; 21] = [
    HostCall::ReadObject,
    HostCall::SeekObject,
    HostCall::FindInObject,
    HostCall::FindInObjectWithin,
    HostCall::ObjectByteAt,
    HostCall::ReadNumber,
    HostCall::ReportDetection,
    HostCall::CheckText,
    HostCall::CheckTextOfALengthTextsHave,
    HostCall::CheckTextNotEmpty,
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

const WIDEST_ARGUMENTS: ArgumentRange = ArgumentRange {
    first: MOST,
    count: MOST,
};

fn every_instruction_the_builder_encodes() -> Vec<ProgramInstruction> {
    let mut every = Vec::new();
    for width in Width::ALL {
        for operand in EVERY_OPERAND_KIND {
            every.extend(calculations_over(width, operand));
            every.extend(value_moves_over(width, operand));
            every.extend(memory_accesses_over(width, operand));
            every.extend(control_over(width, operand));
            for second_width in Width::ALL {
                every.extend(instructions_of_two_widths(width, second_width, operand));
            }
        }
    }
    every.extend([
        ProgramInstruction::Jump { to: MOST },
        ProgramInstruction::Call {
            function: MOST,
            destination: MOST,
            arguments: WIDEST_ARGUMENTS,
        },
        ProgramInstruction::ReturnNothing,
        ProgramInstruction::Abort,
    ]);
    every
}

fn calculations_over(width: Width, operand: Operand) -> Vec<ProgramInstruction> {
    let arithmetic = EVERY_ARITHMETIC
        .into_iter()
        .map(|operation| ProgramInstruction::Arithmetic {
            operation,
            width,
            destination: MOST,
            left: operand,
            right: operand,
        });
    let shifts = [Shift::Left, Shift::RightLogical, Shift::RightArithmetic]
        .into_iter()
        .map(|shift| ProgramInstruction::Shift {
            shift,
            width,
            widest_amount: u8::MAX,
            destination: MOST,
            value: operand,
            amount: operand,
        });
    let comparisons = EVERY_COMPARISON
        .into_iter()
        .map(|comparison| ProgramInstruction::Compare {
            comparison,
            width,
            destination: MOST,
            left: operand,
            right: operand,
        });
    let select = ProgramInstruction::Select {
        width,
        destination: MOST,
        condition: operand,
        if_set: operand,
        if_clear: operand,
    };
    arithmetic
        .chain(shifts)
        .chain(comparisons)
        .chain([select])
        .collect()
}

fn value_moves_over(width: Width, operand: Operand) -> [ProgramInstruction; 3] {
    [
        ProgramInstruction::Copy {
            width,
            destination: MOST,
            source: operand,
        },
        ProgramInstruction::Constant {
            width,
            destination: MOST,
            value: MOST,
        },
        ProgramInstruction::ByteSwap {
            width,
            destination: MOST,
            source: operand,
        },
    ]
}

fn instructions_of_two_widths(
    width: Width,
    second_width: Width,
    operand: Operand,
) -> [ProgramInstruction; 3] {
    [
        ProgramInstruction::Resize {
            from: width,
            to: second_width,
            destination: MOST,
            source: operand,
        },
        ProgramInstruction::SignExtend {
            from: width,
            sign_bit: u8::MAX,
            to: second_width,
            destination: MOST,
            source: operand,
        },
        ProgramInstruction::CompareMemory {
            width,
            destination: MOST,
            left: operand,
            right: operand,
            length: operand,
            length_width: second_width,
        },
    ]
}

fn memory_accesses_over(width: Width, operand: Operand) -> [ProgramInstruction; 6] {
    [
        ProgramInstruction::ElementAddress {
            destination: MOST,
            base: operand,
            index: operand,
            index_width: width,
            scale: MOST,
        },
        ProgramInstruction::MemberAddress {
            destination: MOST,
            base: operand,
            offset: MOST,
        },
        ProgramInstruction::Load {
            width,
            destination: MOST,
            address: operand,
        },
        ProgramInstruction::Store {
            width,
            value: operand,
            address: operand,
        },
        ProgramInstruction::FillMemory {
            address: operand,
            value: operand,
            length: operand,
            length_width: width,
        },
        ProgramInstruction::CopyMemory {
            to: operand,
            from: operand,
            length: operand,
            length_width: width,
        },
    ]
}

fn control_over(width: Width, operand: Operand) -> Vec<ProgramInstruction> {
    let host_calls = EVERY_HOST_CALL
        .into_iter()
        .map(|call| ProgramInstruction::Host {
            call,
            width,
            destination: MOST,
            arguments: WIDEST_ARGUMENTS,
        });
    host_calls
        .chain([
            ProgramInstruction::Branch {
                condition: operand,
                if_set: MOST,
                if_clear: MOST,
            },
            ProgramInstruction::Return {
                width,
                value: operand,
            },
        ])
        .collect()
}

#[test]
fn every_instruction_and_argument_the_builder_encodes_reads_back_from_an_opened_image() {
    let mut program = returning_operand(Operand::Zero);
    let function = &mut program.body.as_mut().unwrap().functions[0];
    function.instructions = every_instruction_the_builder_encodes();
    function.arguments = Width::ALL
        .into_iter()
        .map(|width| Argument {
            value: Operand::Global(MOST_OPERAND_OFFSET),
            width,
            to: u32::MAX,
        })
        .collect();
    let opened_image = image_holding(program);
    let opened = Image::open(&opened_image).unwrap();
    let code = opened
        .program_index()
        .unwrap()
        .program(SignatureProgramId(0))
        .unwrap()
        .code
        .as_ref()
        .unwrap();
    let function = code.function(0).unwrap();
    let read_back: Vec<ProgramInstruction> = (0..function.instruction_count())
        .map(|index| function.instruction(u32::try_from(index).unwrap()).unwrap())
        .collect();
    assert_eq!(read_back, every_instruction_the_builder_encodes());
    let arguments: Vec<Width> = (0..function.argument_count())
        .map(|index| function.argument(index).unwrap().width)
        .collect();
    assert_eq!(arguments, Width::ALL);
}

#[test]
fn only_a_value_instruction_whose_frame_slots_lie_aligned_within_its_frame_is_marked_fitting() {
    let copy = |destination, source| ProgramInstruction::Copy {
        width: Width::Word,
        destination,
        source: Operand::Frame(source),
    };
    let mut program = returning_operand(Operand::Zero);
    let function = &mut program.body.as_mut().unwrap().functions[0];
    function.frame_bytes = 16;
    function.constants_at = 16;
    function.instructions = vec![
        copy(12, 0),
        copy(16, 0),
        copy(0, 13),
        copy(2, 0),
        ProgramInstruction::Load {
            width: Width::Word,
            destination: 0,
            address: Operand::Frame(8),
        },
    ];
    let section = build_program_section(&rules(), &[program]).unwrap();
    let read = SignaturePrograms::read(&section).unwrap();
    let index = read.index().unwrap();
    let function = *index
        .program(SignatureProgramId(0))
        .unwrap()
        .code
        .as_ref()
        .unwrap()
        .function(0)
        .unwrap();
    let fitting: Vec<bool> = (0..5)
        .map(|at| function.record(at).unwrap().fits_its_frame())
        .collect();
    assert_eq!(fitting, [true, false, false, false, false]);
}

#[test]
fn each_hook_is_reached_by_exactly_the_kinds_its_format_calls_it_for() {
    use ObjectKind::{Elf, MachO, MachOUniversal, Pdf, WindowsExecutable};
    for (program, reached_by) in [
        (ProgramKind::Logical, vec![]),
        (ProgramKind::Startup, vec![]),
        (ProgramKind::ExecutableUnpacker, vec![WindowsExecutable]),
        (ProgramKind::EveryExecutable, vec![WindowsExecutable]),
        (ProgramKind::Pdf, vec![Pdf]),
        (ProgramKind::ElfUnpacker, vec![Elf]),
        (ProgramKind::MachOUnpacker, vec![MachO, MachOUniversal]),
        (ProgramKind::BeforeClassification, ObjectKind::ALL.to_vec()),
    ] {
        let reaching: Vec<ObjectKind> = ObjectKind::ALL
            .into_iter()
            .filter(|kind| program.hooks_into(*kind))
            .collect();
        assert_eq!(reaching, reached_by, "{program:?}");
    }
}
