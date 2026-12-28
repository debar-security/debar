use std::fmt;

use debar_image::{
    Argument, ArgumentRange, Arithmetic, Comparison, Computation, DivisionOverflow, Fact,
    FactField, FactRegion, GlobalSpan, HandBackAnswers, HookRules, HostAnswers, HostCall, HostWord,
    MOST_OPERAND_OFFSET, NumbersRecognised, Operand, OriginAnswers, PipeCall, PointerNumbering,
    ProgramBody, ProgramFunction, ProgramGlobals, ProgramInstruction as Lowered, ProgramKind,
    ProgramRules, SectionRecord, SettingBits, SettingInForce, SettingsAnswer, Shift, StreamCall,
    TableCall, Width,
};

use crate::disassembled_instructions::disassembled_instruction_record;
use crate::name_classes::{name_classes_at_a_hook_point, reported_name_classes};
use crate::parsed_program::{
    ProgramFunction as ParsedFunction, ProgramGlobal, ProgramInstruction, ProgramOperand,
    ProgramOperation, ProgramType,
};
use crate::program_interface::{
    FIRST_DEFINED_TYPE, INTERFACE_FUNCTIONS, INTERFACE_TYPES, InterfaceTypeKind,
    is_an_interface_pointer,
};
use crate::program_text::{BeyondThisDebar, ParsedProgram};
use crate::type_names::kinds_a_program_may_give_its_content;

const BUILT_IN_POINTERS: u16 = 65;
const POINTER_BYTES: u32 = 8;
const STRUCT_ALIGNMENT: u32 = 8;
const CONSTANT_BYTES: u32 = 8;
const FRAME_ALIGNMENT: u32 = 8;
const ENGINE_GLOBALS: u64 = 0x8000;
const FUNCTIONALITY_LEVEL_ANSWER: u32 = 234;
const DYNAMIC_CONFIGURATION_LEVEL_ANSWER: u32 = FUNCTIONALITY_LEVEL_ANSWER;
pub(crate) const LITTLE_ENDIAN_ANSWER: u32 = 0;
const BYTE_ORDER_ANSWER_WIDTH: Width = Width::Byte;
const QUIET_ANSWER: u32 = 0;
const NO_METADATA_COLLECTED: u32 = 0;
const NOT_COMPILED_TO_NATIVE_CODE: u32 = 0;
const REFUSED: u32 = u32::MAX;
const OUTSIDE_EVERY_PDF_PHASE: u32 = 0;
const SIZE_OF_NO_PDF_OBJECT: u32 = 0;
const HOST_RESULT_WIDTH: Width = Width::Word;
const HOST_POINTER_RESULT_WIDTH: Width = Width::Double;
const MEMORY_COMPARISON_WIDTH: Width = Width::Word;

const GLOBALS_REGION: i32 = 7;
const FIRST_BUFFER_REGION: i32 = 8;
const FIRST_FRAME_REGION: i32 = -1;
const FRAME_REGION_STEP: i32 = -1;
const TRIGGER_COUNTS_REGION: i32 = 1;
const HOOK_KIND_REGION: i32 = 2;
const EXECUTABLE_FACTS_REGION: i32 = 4;
const OBJECT_SIZE_REGION: i32 = 5;
const TRIGGER_OFFSETS_REGION: i32 = 6;
const SUBSIGNATURE_SLOTS: u32 = 64;
const NEVER_MATCHED: u64 = 0xffff_fffe;
const MOST_ACTIVE_FRAMES: u32 = 10_001;
const LARGEST_FRAME: u32 = 65_535;
const LARGEST_BUFFER: u32 = 134_217_725;
const LENGTH_NO_TEXT_HAS: u32 = 0x0180_0000;
const EXECUTABLE_FACTS_BYTES: u32 = 648;
const SECTION_RECORD_BYTES: u32 = 36;
const HOOK_POINTS_REACHED: [ProgramKind; 4] = [
    ProgramKind::EveryExecutable,
    ProgramKind::ExecutableUnpacker,
    ProgramKind::ElfUnpacker,
    ProgramKind::MachOUnpacker,
];
const RESULT_THAT_STOPS: u32 = 0xc_ea5e;
const HAND_BACK_ANSWERS: HandBackAnswers = HandBackAnswers {
    scanned: 0,
    too_deep: 23,
    passed_over: 12,
    passed_over_from: 6,
};
const HOST_DESCRIPTION_BYTES: usize = 492;
const HOST_DESCRIPTION: [(usize, &[u8]); 13] = [
    (0, &0x0a21_eaea_u32.to_le_bytes()),
    (4, &0x0800_0000_u32.to_le_bytes()),
    (8, &0x000e_0200_u32.to_le_bytes()),
    (12, &0x000e_0200_u32.to_le_bytes()),
    (20, &FUNCTIONALITY_LEVEL_ANSWER.to_le_bytes()),
    (24, &DYNAMIC_CONFIGURATION_LEVEL_ANSWER.to_le_bytes()),
    (28, b"1.5.4"),
    (223, b"Linux"),
    (418, b"x86_64"),
    (484, &[8]),
    (485, &[2]),
    (486, &[0x0a]),
    (488, &[1]),
];

const PLATFORM_WORDS: [(u32, &[u32]); 3] = [
    (
        0,
        &[0xff00_0000, 0x00f0_0000, 0x000f_0000, 0x0000_ff00, 0xff],
    ),
    (
        4,
        &[0xf000_0000, 0x0f00_0000, 0x00ff_0000, 0x0000_ff00, 0xff],
    ),
    (8, &[0xff00_0000, 0x00ff_0000, 0x0000_ff00, 0xff]),
];

const SCAN_OPTIONS: [(SettingInForce, u32); 4] = [
    (SettingInForce::EveryMatch, 0x0020_0000),
    (SettingInForce::HeuristicPrecedence, 0x0008_0000),
    (SettingInForce::AlertsOnLimits, 0x0000_0100),
    (SettingInForce::ObjectsOpened, 0x0340_6237),
];
const DATABASE_OPTIONS_ALWAYS_GIVEN: u32 = 0x240a;
const DATABASE_OPTIONS: [(SettingInForce, u32); 4] = [
    (SettingInForce::PotentiallyUnwanted, 0x0010),
    (SettingInForce::UnwantedCategoriesChosen, 0x0100),
    (SettingInForce::UnwantedCategoriesLeftOut, 0x0200),
    (SettingInForce::UnsignedPrograms, 0x8000),
];
const RELIABILITY: OriginAnswers = OriginAnswers {
    as_given: 0,
    found_inside_another: 1,
    unpacked: 2,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ProgramNeed {
    HookPoint(ProgramKind),
    HostCall(&'static str),
    Operation(&'static str),
    LayoutBeyondForm,
    TriggerForm,
    BeyondThisDebar(BeyondThisDebar),
}

impl fmt::Display for ProgramNeed {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::HookPoint(kind) => write!(formatter, "running programs {}", when_it_runs(*kind)),
            Self::HostCall(name) => write!(formatter, "the call {name}"),
            Self::Operation(name) => write!(formatter, "support for {name}"),
            Self::LayoutBeyondForm => {
                write!(formatter, "so large a layout of data")
            }
            Self::TriggerForm => write!(formatter, "a trigger of this form"),
            Self::BeyondThisDebar(beyond) => write!(formatter, "{beyond}"),
        }
    }
}

const fn when_it_runs(kind: ProgramKind) -> &'static str {
    match kind {
        ProgramKind::Logical => "without a trigger",
        ProgramKind::ExecutableUnpacker => "on packed Windows executables",
        ProgramKind::Pdf => "on PDF documents",
        ProgramKind::EveryExecutable => "on Windows executables",
        ProgramKind::BeforeClassification => "on every file before its kind is known",
        ProgramKind::ElfUnpacker => "on ELF executables",
        ProgramKind::MachOUnpacker => "on Mach-O executables",
        ProgramKind::Startup => "when the databases are loaded",
    }
}

pub enum Lowering {
    Runnable(ProgramBody),
    NotYetRunnable(Vec<ProgramNeed>),
}

#[must_use]
pub fn program_rules() -> ProgramRules {
    let per_subsignature = |fact, absent| FactField {
        fact,
        offset: 0,
        width: Width::Word,
        count: SUBSIGNATURE_SLOTS,
        absent,
    };
    ProgramRules {
        pointers: PointerNumbering {
            globals: GLOBALS_REGION,
            first_buffer: FIRST_BUFFER_REGION,
            first_frame: FIRST_FRAME_REGION,
            frame_step: FRAME_REGION_STEP,
            renumbered_on_return: true,
        },
        facts: vec![
            FactRegion {
                number: TRIGGER_COUNTS_REGION,
                bytes: SUBSIGNATURE_SLOTS.saturating_mul(4),
                fields: vec![per_subsignature(Fact::SubsignatureCount, 0)],
            },
            FactRegion {
                number: HOOK_KIND_REGION,
                bytes: 2,
                fields: Vec::new(),
            },
            FactRegion {
                number: EXECUTABLE_FACTS_REGION,
                bytes: EXECUTABLE_FACTS_BYTES,
                fields: [
                    (Fact::ExecutableHeaderOffset, 0, Width::Word),
                    (Fact::ExecutableEntryPoint, 4, Width::Word),
                    (Fact::ExecutableSectionCount, 8, Width::Half),
                    (Fact::ExecutableHeaderBytes, 644, Width::Word),
                ]
                .into_iter()
                .map(|(fact, offset, width)| one_fact(fact, offset, width))
                .chain(facts_of_a_hook_point())
                .collect(),
            },
            FactRegion {
                number: OBJECT_SIZE_REGION,
                bytes: 4,
                fields: vec![FactField {
                    fact: Fact::ObjectLength,
                    offset: 0,
                    width: Width::Word,
                    count: 1,
                    absent: 0,
                }],
            },
            FactRegion {
                number: TRIGGER_OFFSETS_REGION,
                bytes: SUBSIGNATURE_SLOTS.saturating_mul(4),
                fields: vec![per_subsignature(
                    Fact::SubsignatureFirstOffset,
                    NEVER_MATCHED,
                )],
            },
        ],
        section_record: section_record(),
        instruction_record: disassembled_instruction_record(),
        largest_buffer: LARGEST_BUFFER,
        most_active_frames: MOST_ACTIVE_FRAMES,
        largest_frame: LARGEST_FRAME,
        name_classes: reported_name_classes(),
        hooks: HookRules {
            result_that_stops: Some(RESULT_THAT_STOPS),
            hand_back_answers: HAND_BACK_ANSWERS,
            host_description: host_description(),
            host_answers: HostAnswers {
                scan_settings: settings_answer(0, SCAN_OPTIONS),
                database_settings: settings_answer(DATABASE_OPTIONS_ALWAYS_GIVEN, DATABASE_OPTIONS),
                origins: RELIABILITY,
                number: NumbersRecognised {
                    numbers: vec![0xf00d],
                    recognised: 0xd00f,
                    otherwise: 0x5555,
                },
                number_pair: NumbersRecognised {
                    numbers: vec![0xf00d_beef, 0xbeef_f00d],
                    recognised: 0x1234_5678,
                    otherwise: 0x55,
                },
                length_no_text_has: LENGTH_NO_TEXT_HAS,
                host_words: PLATFORM_WORDS
                    .into_iter()
                    .map(|(offset, fields)| HostWord {
                        offset,
                        fields: fields.to_vec(),
                    })
                    .collect(),
            },
            content_kinds: kinds_a_program_may_give_its_content(),
            name_classes: name_classes_at_a_hook_point(),
        },
    }
}

fn settings_answer(
    always: u32,
    options: impl IntoIterator<Item = (SettingInForce, u32)>,
) -> SettingsAnswer {
    SettingsAnswer {
        always,
        in_force: options
            .into_iter()
            .map(|(setting, bits)| SettingBits { setting, bits })
            .collect(),
    }
}

fn facts_of_a_hook_point() -> impl Iterator<Item = FactField> {
    [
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
    .into_iter()
    .map(|(fact, offset, count)| FactField {
        count,
        ..one_fact(fact, offset, Width::Word)
    })
}

fn host_description() -> Vec<u8> {
    let mut description = vec![0u8; HOST_DESCRIPTION_BYTES];
    for (at, field) in HOST_DESCRIPTION {
        for (place, byte) in description.iter_mut().skip(at).zip(field) {
            *place = *byte;
        }
    }
    description
}

const fn one_fact(fact: Fact, offset: u32, width: Width) -> FactField {
    FactField {
        fact,
        offset,
        width,
        count: 1,
        absent: 0,
    }
}

fn section_record() -> SectionRecord {
    SectionRecord {
        bytes: SECTION_RECORD_BYTES,
        fields: [
            Fact::SectionVirtualAddress,
            Fact::SectionVirtualSize,
            Fact::SectionStart,
            Fact::SectionLength,
            Fact::SectionCharacteristics,
            Fact::SectionDeclaredVirtualAddress,
            Fact::SectionDeclaredVirtualSize,
            Fact::SectionDeclaredStart,
            Fact::SectionDeclaredLength,
        ]
        .into_iter()
        .zip((0u32..).step_by(4))
        .map(|(fact, offset)| one_fact(fact, offset, Width::Word))
        .collect(),
    }
}

#[must_use]
pub fn lower(program: &ParsedProgram<'_>, triggered: bool) -> Lowering {
    let types = Types::new(&program.types);
    let mut needs = Vec::new();
    let has_what_starts_it = match program.kind {
        ProgramKind::Logical => triggered,
        kind => HOOK_POINTS_REACHED.contains(&kind),
    };
    if !has_what_starts_it {
        needs.push(ProgramNeed::HookPoint(program.kind));
    }
    for api in &program.apis {
        if let Some(name) = missing_host_call(*api, program.kind) {
            needs.push(ProgramNeed::HostCall(name));
        }
    }
    if program.functions.is_empty() {
        needs.push(ProgramNeed::Operation(
            "a program with no function to enter",
        ));
    }
    let Ok(globals) = GlobalLayout::of(&types, &program.globals) else {
        needs.push(ProgramNeed::LayoutBeyondForm);
        return Lowering::NotYetRunnable(needs);
    };
    let lowered = lower_functions(&types, &globals, program.kind, &program.functions);
    match lowered {
        Ok(functions) if needs.is_empty() => Lowering::Runnable(ProgramBody {
            globals: globals.starting,
            functions,
        }),
        Ok(_) => Lowering::NotYetRunnable(needs),
        Err(need) => {
            needs.push(need);
            needs.sort_unstable();
            needs.dedup();
            Lowering::NotYetRunnable(needs)
        }
    }
}

enum CallMapping {
    Host(HostCall),
    Answer(u32),
    AnswerInTheModeDebarRuns(u32),
}

const HOST_CALLS: [(&str, CallMapping); 92] = [
    ("read", CallMapping::Host(HostCall::ReadObject)),
    ("seek", CallMapping::Host(HostCall::SeekObject)),
    ("file_find", CallMapping::Host(HostCall::FindInObject)),
    (
        "file_find_limit",
        CallMapping::Host(HostCall::FindInObjectWithin),
    ),
    ("file_byteat", CallMapping::Host(HostCall::ObjectByteAt)),
    ("read_number", CallMapping::Host(HostCall::ReadNumber)),
    ("setvirusname", CallMapping::Host(HostCall::ReportDetection)),
    (
        "engine_functionality_level",
        CallMapping::Answer(FUNCTIONALITY_LEVEL_ANSWER),
    ),
    (
        "engine_dconf_level",
        CallMapping::Answer(DYNAMIC_CONFIGURATION_LEVEL_ANSWER),
    ),
    ("bytecode_rt_error", CallMapping::Answer(QUIET_ANSWER)),
    ("debug_print_str", CallMapping::Host(HostCall::CheckText)),
    (
        "debug_print_str_start",
        CallMapping::Host(HostCall::CheckTextNotEmpty),
    ),
    (
        "debug_print_str_nonl",
        CallMapping::Host(HostCall::CheckTextNotEmpty),
    ),
    (
        "debug_print_uint",
        CallMapping::AnswerInTheModeDebarRuns(QUIET_ANSWER),
    ),
    ("malloc", CallMapping::Host(HostCall::AllocateBuffer)),
    ("memstr", CallMapping::Host(HostCall::FindInMemory)),
    (
        "get_pe_section",
        CallMapping::Host(HostCall::ExecutableSection),
    ),
    ("disasm_x86", CallMapping::Host(HostCall::DecodeInstruction)),
    ("write", CallMapping::Host(HostCall::WriteContent)),
    ("extract_new", CallMapping::Host(HostCall::HandBackContent)),
    (
        "pe_rawaddr",
        CallMapping::Host(HostCall::ExecutableOffsetOfAnAddress),
    ),
    ("get_environment", CallMapping::Host(HostCall::DescribeHost)),
    (
        "matchicon",
        CallMapping::Host(HostCall::CheckIconGroupNames),
    ),
    (
        "engine_scan_options",
        CallMapping::Host(HostCall::DescribeScanSettings),
    ),
    (
        "engine_db_options",
        CallMapping::Host(HostCall::DescribeDatabaseSettings),
    ),
    (
        "engine_scan_options_ex",
        CallMapping::Host(HostCall::CheckTextOfALengthTextsHave),
    ),
    (
        "get_file_reliability",
        CallMapping::Host(HostCall::DescribeOrigin),
    ),
    ("test1", CallMapping::Host(HostCall::RecogniseNumberPair)),
    ("test2", CallMapping::Host(HostCall::RecogniseNumber)),
    ("trace_directory", CallMapping::Host(HostCall::CheckText)),
    ("trace_scope", CallMapping::Host(HostCall::CheckText)),
    ("trace_source", CallMapping::Host(HostCall::CheckText)),
    ("trace_op", CallMapping::Host(HostCall::CheckText)),
    ("trace_value", CallMapping::Host(HostCall::CheckText)),
    ("trace_ptr", CallMapping::Host(HostCall::CheckText)),
    (
        "disable_bytecode_if",
        CallMapping::Host(HostCall::CheckTextAndRefuse),
    ),
    (
        "disable_jit_if",
        CallMapping::Host(HostCall::CheckTextAndRefuse),
    ),
    (
        "json_get_object",
        CallMapping::Host(HostCall::CheckTextAndRefuse),
    ),
    (
        "json_get_string",
        CallMapping::Host(HostCall::CheckTextAndRefuse),
    ),
    (
        "running_on_jit",
        CallMapping::AnswerInTheModeDebarRuns(NOT_COMPILED_TO_NATIVE_CODE),
    ),
    (
        "json_is_active",
        CallMapping::AnswerInTheModeDebarRuns(NO_METADATA_COLLECTED),
    ),
    (
        "json_get_type",
        CallMapping::AnswerInTheModeDebarRuns(REFUSED),
    ),
    (
        "json_get_array_length",
        CallMapping::AnswerInTheModeDebarRuns(REFUSED),
    ),
    (
        "json_get_array_idx",
        CallMapping::AnswerInTheModeDebarRuns(REFUSED),
    ),
    (
        "json_get_string_length",
        CallMapping::AnswerInTheModeDebarRuns(REFUSED),
    ),
    (
        "json_get_boolean",
        CallMapping::AnswerInTheModeDebarRuns(REFUSED),
    ),
    (
        "json_get_int",
        CallMapping::AnswerInTheModeDebarRuns(REFUSED),
    ),
    (
        "extract_set_container",
        CallMapping::Host(HostCall::ChooseContentKind),
    ),
    ("input_switch", CallMapping::Host(HostCall::SwitchInput)),
    (
        "fill_buffer",
        CallMapping::Host(HostCall::Compute(Computation::RefillBuffer)),
    ),
    (
        "hex2ui",
        CallMapping::Host(HostCall::Compute(Computation::ByteTwoDigitsSpell)),
    ),
    (
        "atoi",
        CallMapping::Host(HostCall::Compute(Computation::NumberATextStartsWith)),
    ),
    (
        "ilog2",
        CallMapping::Host(HostCall::Compute(Computation::BinaryLogarithm)),
    ),
    (
        "ipow",
        CallMapping::Host(HostCall::Compute(Computation::ScaledPower)),
    ),
    (
        "iexp",
        CallMapping::Host(HostCall::Compute(Computation::ScaledExponential)),
    ),
    (
        "isin",
        CallMapping::Host(HostCall::Compute(Computation::ScaledSine)),
    ),
    (
        "icos",
        CallMapping::Host(HostCall::Compute(Computation::ScaledCosine)),
    ),
    (
        "entropy_buffer",
        CallMapping::Host(HostCall::Compute(Computation::EntropyOfBytes)),
    ),
    (
        "version_compare",
        CallMapping::Host(HostCall::Compute(Computation::CompareVersions)),
    ),
    (
        "check_platform",
        CallMapping::Host(HostCall::Compute(Computation::HostIsDescribedBy)),
    ),
    (
        "hashset_new",
        CallMapping::Host(HostCall::OnSetsAndMaps(TableCall::MakeNumberSet)),
    ),
    (
        "hashset_add",
        CallMapping::Host(HostCall::OnSetsAndMaps(TableCall::AddToNumberSet)),
    ),
    (
        "hashset_remove",
        CallMapping::Host(HostCall::OnSetsAndMaps(TableCall::RemoveFromNumberSet)),
    ),
    (
        "hashset_contains",
        CallMapping::Host(HostCall::OnSetsAndMaps(TableCall::NumberSetHolds)),
    ),
    (
        "hashset_empty",
        CallMapping::Host(HostCall::OnSetsAndMaps(TableCall::NumberSetIsEmpty)),
    ),
    (
        "hashset_done",
        CallMapping::Host(HostCall::OnSetsAndMaps(TableCall::FinishNumberSet)),
    ),
    (
        "map_new",
        CallMapping::Host(HostCall::OnSetsAndMaps(TableCall::MakeKeyMap)),
    ),
    (
        "map_addkey",
        CallMapping::Host(HostCall::OnSetsAndMaps(TableCall::AddKey)),
    ),
    (
        "map_setvalue",
        CallMapping::Host(HostCall::OnSetsAndMaps(TableCall::SetValueLastAdded)),
    ),
    (
        "map_remove",
        CallMapping::Host(HostCall::OnSetsAndMaps(TableCall::RemoveKey)),
    ),
    (
        "map_find",
        CallMapping::Host(HostCall::OnSetsAndMaps(TableCall::FindKey)),
    ),
    (
        "map_getvaluesize",
        CallMapping::Host(HostCall::OnSetsAndMaps(TableCall::LengthOfValueFound)),
    ),
    (
        "map_getvalue",
        CallMapping::Host(HostCall::OnSetsAndMaps(TableCall::ValueFound)),
    ),
    (
        "map_done",
        CallMapping::Host(HostCall::OnSetsAndMaps(TableCall::FinishKeyMap)),
    ),
    (
        "buffer_pipe_new",
        CallMapping::Host(HostCall::OnPipes(PipeCall::MakePipe)),
    ),
    (
        "buffer_pipe_new_fromfile",
        CallMapping::Host(HostCall::OnPipes(PipeCall::MakePipeOverInput)),
    ),
    (
        "buffer_pipe_read_avail",
        CallMapping::Host(HostCall::OnPipes(PipeCall::UnreadBytes)),
    ),
    (
        "buffer_pipe_read_get",
        CallMapping::Host(HostCall::OnPipes(PipeCall::PointToUnread)),
    ),
    (
        "buffer_pipe_read_stopped",
        CallMapping::Host(HostCall::OnPipes(PipeCall::BytesWereRead)),
    ),
    (
        "buffer_pipe_write_avail",
        CallMapping::Host(HostCall::OnPipes(PipeCall::RoomToWrite)),
    ),
    (
        "buffer_pipe_write_get",
        CallMapping::Host(HostCall::OnPipes(PipeCall::PointToRoom)),
    ),
    (
        "buffer_pipe_write_stopped",
        CallMapping::Host(HostCall::OnPipes(PipeCall::BytesWereWritten)),
    ),
    (
        "buffer_pipe_done",
        CallMapping::Host(HostCall::OnPipes(PipeCall::FinishPipe)),
    ),
    (
        "inflate_init",
        CallMapping::Host(HostCall::OnStreams(StreamCall::OpenInflate)),
    ),
    (
        "inflate_process",
        CallMapping::Host(HostCall::OnStreams(StreamCall::DecodeInflate)),
    ),
    (
        "inflate_done",
        CallMapping::Host(HostCall::OnStreams(StreamCall::CloseInflate)),
    ),
    (
        "lzma_init",
        CallMapping::Host(HostCall::OnStreams(StreamCall::OpenLzma)),
    ),
    (
        "lzma_process",
        CallMapping::Host(HostCall::OnStreams(StreamCall::DecodeLzma)),
    ),
    (
        "lzma_done",
        CallMapping::Host(HostCall::OnStreams(StreamCall::CloseLzma)),
    ),
    (
        "bzip2_init",
        CallMapping::Host(HostCall::OnStreams(StreamCall::OpenBzip2)),
    ),
    (
        "bzip2_process",
        CallMapping::Host(HostCall::OnStreams(StreamCall::DecodeBzip2)),
    ),
    (
        "bzip2_done",
        CallMapping::Host(HostCall::OnStreams(StreamCall::CloseBzip2)),
    ),
];

const PDF_CALLS_OUTSIDE_A_PDF_HOOK: [(&str, CallMapping); 12] = [
    ("pdf_get_obj_num", CallMapping::Answer(REFUSED)),
    ("pdf_get_flags", CallMapping::Answer(REFUSED)),
    ("pdf_set_flags", CallMapping::Answer(REFUSED)),
    ("pdf_lookupobj", CallMapping::Answer(REFUSED)),
    ("pdf_getobjid", CallMapping::Answer(REFUSED)),
    ("pdf_getobjflags", CallMapping::Answer(REFUSED)),
    ("pdf_setobjflags", CallMapping::Answer(REFUSED)),
    ("pdf_get_offset", CallMapping::Answer(REFUSED)),
    ("pdf_get_dumpedobjid", CallMapping::Answer(REFUSED)),
    ("pdf_getobjsize", CallMapping::Answer(SIZE_OF_NO_PDF_OBJECT)),
    (
        "pdf_get_phase",
        CallMapping::Answer(OUTSIDE_EVERY_PDF_PHASE),
    ),
    (
        "pdf_getobj",
        CallMapping::Host(HostCall::DocumentObjectBytes),
    ),
];

pub(crate) fn interface_function(api: u16) -> Option<(&'static str, u16)> {
    INTERFACE_FUNCTIONS
        .get(usize::from(api.checked_sub(1)?))
        .copied()
}

fn mapping_in(
    table: &'static [(&'static str, CallMapping)],
    name: &str,
) -> Option<&'static CallMapping> {
    table
        .iter()
        .find(|(known, _)| *known == name)
        .map(|(_, mapping)| mapping)
}

fn mapping_of(name: &str, called_by: ProgramKind) -> Option<&'static CallMapping> {
    mapping_in(&HOST_CALLS, name).or_else(|| {
        (called_by != ProgramKind::Pdf)
            .then(|| mapping_in(&PDF_CALLS_OUTSIDE_A_PDF_HOOK, name))
            .flatten()
    })
}

pub(crate) fn answer_in_every_mode(name: &str) -> Option<u32> {
    match mapping_in(&HOST_CALLS, name)? {
        CallMapping::Answer(value) => Some(*value),
        CallMapping::AnswerInTheModeDebarRuns(_) | CallMapping::Host(_) => None,
    }
}

fn missing_host_call(api: u16, called_by: ProgramKind) -> Option<&'static str> {
    let (name, _) = interface_function(api)?;
    mapping_of(name, called_by).is_none().then_some(name)
}

#[derive(Clone, Copy)]
enum Shape<'t> {
    Pointer(u16),
    Function,
    Members(&'t [u16]),
    Array { length: u32, element: u16 },
}

#[derive(Clone, Copy)]
struct Layout {
    size: u32,
    alignment: u32,
}

const fn integer_layout(bytes: u32) -> Layout {
    Layout {
        size: bytes,
        alignment: bytes,
    }
}

fn integer_type_layout(id: u16) -> Option<Layout> {
    match id {
        0 => Some(Layout {
            size: 0,
            alignment: 1,
        }),
        1..=8 => Some(integer_layout(1)),
        9..=16 => Some(integer_layout(2)),
        17..=32 => Some(integer_layout(4)),
        33..=64 => Some(integer_layout(8)),
        _ => None,
    }
}

#[derive(Clone, Copy)]
enum LayoutState {
    Unvisited,
    InProgress,
    Known(Result<Layout, ProgramNeed>),
}

enum Visit {
    Enter(usize),
    Leave(usize),
}

pub(crate) struct Types<'t> {
    defined: &'t [ProgramType],
    layouts: Vec<LayoutState>,
    member_offsets: Vec<Vec<u32>>,
}

impl<'t> Types<'t> {
    pub(crate) fn new(defined: &'t [ProgramType]) -> Self {
        let mut types = Self {
            defined,
            layouts: vec![LayoutState::Unvisited; defined.len()],
            member_offsets: vec![Vec::new(); defined.len()],
        };
        for index in 0..defined.len() {
            types.lay_out_from(index);
        }
        types
    }

    fn defined_index(id: u16) -> Option<usize> {
        id.checked_sub(FIRST_DEFINED_TYPE).map(usize::from)
    }

    fn defined_id(index: usize) -> Option<u16> {
        u16::try_from(index)
            .ok()
            .and_then(|index| FIRST_DEFINED_TYPE.checked_add(index))
    }

    fn shape(&self, id: u16) -> Option<Shape<'t>> {
        if id < BUILT_IN_POINTERS {
            return None;
        }
        let Some(index) = Self::defined_index(id) else {
            let pointee = 8u16.checked_shl(u32::from(id.saturating_sub(BUILT_IN_POINTERS)))?;
            return Some(Shape::Pointer(pointee));
        };
        Some(match self.defined.get(index)? {
            ProgramType::Pointer(pointee) => Shape::Pointer(*pointee),
            ProgramType::Function { .. } => Shape::Function,
            ProgramType::PackedStruct(members) | ProgramType::Struct(members) => {
                Shape::Members(members)
            }
            ProgramType::Array { length, element } => Shape::Array {
                length: *length,
                element: *element,
            },
        })
    }

    fn held_within(&self, index: usize) -> &'t [u16] {
        match self.defined.get(index) {
            Some(ProgramType::PackedStruct(members) | ProgramType::Struct(members)) => members,
            Some(ProgramType::Array { element, .. }) => std::slice::from_ref(element),
            Some(ProgramType::Pointer(_) | ProgramType::Function { .. }) | None => &[],
        }
    }

    fn lay_out_from(&mut self, root: usize) {
        let mut pending = vec![Visit::Enter(root)];
        while let Some(visit) = pending.pop() {
            match visit {
                Visit::Enter(index) => {
                    let Some(state) = self.layouts.get_mut(index) else {
                        continue;
                    };
                    if !matches!(state, LayoutState::Unvisited) {
                        continue;
                    }
                    *state = LayoutState::InProgress;
                    pending.push(Visit::Leave(index));
                    pending.extend(
                        self.held_within(index)
                            .iter()
                            .filter_map(|held| Self::defined_index(*held))
                            .map(Visit::Enter),
                    );
                }
                Visit::Leave(index) => {
                    let layout = self.laid_out(index);
                    if let Some(state) = self.layouts.get_mut(index) {
                        *state = LayoutState::Known(layout);
                    }
                }
            }
        }
    }

    fn laid_out(&mut self, index: usize) -> Result<Layout, ProgramNeed> {
        let id = Self::defined_id(index).ok_or(ProgramNeed::LayoutBeyondForm)?;
        Ok(match self.shape(id).ok_or(ProgramNeed::LayoutBeyondForm)? {
            Shape::Pointer(_) | Shape::Function => integer_layout(POINTER_BYTES),
            Shape::Members(members) => {
                let mut offsets = Vec::with_capacity(members.len());
                let mut size = 0u32;
                for member in members {
                    offsets.push(size);
                    size = size
                        .checked_add(self.layout(*member)?.size)
                        .ok_or(ProgramNeed::LayoutBeyondForm)?;
                }
                if let Some(slot) = self.member_offsets.get_mut(index) {
                    *slot = offsets;
                }
                Layout {
                    size,
                    alignment: STRUCT_ALIGNMENT,
                }
            }
            Shape::Array { length, element } => {
                let element = self.layout(element)?;
                Layout {
                    size: element
                        .size
                        .checked_mul(length)
                        .ok_or(ProgramNeed::LayoutBeyondForm)?,
                    alignment: element.alignment,
                }
            }
        })
    }

    fn layout(&self, id: u16) -> Result<Layout, ProgramNeed> {
        if let Some(layout) = integer_type_layout(id) {
            return Ok(layout);
        }
        match Self::defined_index(id) {
            None => self
                .shape(id)
                .map(|_| integer_layout(POINTER_BYTES))
                .ok_or(ProgramNeed::LayoutBeyondForm),
            Some(index) => match self.layouts.get(index) {
                Some(LayoutState::Known(layout)) => *layout,
                Some(LayoutState::Unvisited | LayoutState::InProgress) | None => {
                    Err(ProgramNeed::LayoutBeyondForm)
                }
            },
        }
    }

    pub(crate) fn size(&self, id: u16) -> Result<u32, ProgramNeed> {
        self.layout(id).map(|layout| layout.size)
    }

    fn member_offset(&self, structure: u16, member: u64) -> Result<u32, ProgramNeed> {
        self.layout(structure)?;
        let offsets = Self::defined_index(structure)
            .and_then(|index| self.member_offsets.get(index))
            .ok_or(ProgramNeed::LayoutBeyondForm)?;
        usize::try_from(member)
            .ok()
            .and_then(|member| offsets.get(member))
            .copied()
            .ok_or(ProgramNeed::LayoutBeyondForm)
    }

    fn is_structure(&self, id: u16) -> bool {
        matches!(self.shape(id), Some(Shape::Members(_)))
    }

    fn is_pointer(&self, id: u16) -> bool {
        matches!(self.shape(id), Some(Shape::Pointer(_)))
    }

    fn pointee(&self, id: u32) -> Option<u16> {
        match self.shape(u16::try_from(id).ok()?)? {
            Shape::Pointer(pointee) => Some(pointee),
            _ => None,
        }
    }

    fn transfer_width(&self, id: u16) -> Result<Width, ProgramNeed> {
        match self.size(id)? {
            1 => Ok(Width::Byte),
            2 => Ok(Width::Half),
            4 => Ok(Width::Word),
            8 => Ok(Width::Double),
            _ => Err(ProgramNeed::Operation(
                "a call passing a structure or array",
            )),
        }
    }
}

fn aligned(offset: u32, alignment: u32) -> Result<u32, ProgramNeed> {
    let alignment = alignment.max(1);
    offset
        .checked_next_multiple_of(alignment)
        .ok_or(ProgramNeed::LayoutBeyondForm)
}

fn source_class(type_id: u16) -> Width {
    if type_id > 64 {
        Width::Bit
    } else {
        width_class(type_id)
    }
}

fn division_overflow(width: Width) -> DivisionOverflow {
    if width == Width::Double {
        DivisionOverflow::Faults
    } else {
        DivisionOverflow::Wraps
    }
}

pub(crate) fn width_class(type_id: u16) -> Width {
    match type_id {
        2..=8 => Width::Byte,
        9..=16 => Width::Half,
        17..=32 => Width::Word,
        33..=65 => Width::Double,
        _ => Width::Bit,
    }
}

struct GlobalLayout {
    offsets: Vec<u32>,
    starting: ProgramGlobals,
}

fn composed_pointer(region: i32, offset: u32) -> u64 {
    (u64::from(region.cast_unsigned()) << 32) | u64::from(offset)
}

impl GlobalLayout {
    fn of(types: &Types<'_>, globals: &[ProgramGlobal]) -> Result<Self, ProgramNeed> {
        let mut offsets = Vec::new();
        let mut end = 0u32;
        for global in globals {
            let layout = types.layout(global.type_id)?;
            let offset = aligned(end, layout.alignment)?;
            end = offset
                .checked_add(layout.size)
                .ok_or(ProgramNeed::LayoutBeyondForm)?;
            offsets.push(offset);
        }
        let mut layout = Self {
            offsets,
            starting: ProgramGlobals {
                length: end,
                spans: Vec::new(),
            },
        };
        for (global, offset) in globals.iter().zip(layout.offsets.clone()) {
            layout.initialise(types, globals.len(), global, offset)?;
        }
        Ok(layout)
    }

    fn pointer_target(&self, global_count: usize, global: &ProgramGlobal) -> Option<(i32, u32)> {
        let Some((offset, target)) = global.initial.first().zip(global.initial.get(1)) else {
            return Some((GLOBALS_REGION, 0));
        };
        let offset = u32::try_from(*offset & u64::from(u32::MAX)).ok()?;
        if *target >= ENGINE_GLOBALS {
            let region = i32::try_from(target.wrapping_sub(ENGINE_GLOBALS).wrapping_add(1)).ok()?;
            return Some((region, offset));
        }
        let index = usize::try_from(*target).ok()?;
        if index > global_count {
            return None;
        }
        let at = self.offsets.get(index)?;
        Some((GLOBALS_REGION, at.wrapping_add(offset)))
    }

    fn initialise(
        &mut self,
        types: &Types<'_>,
        global_count: usize,
        global: &ProgramGlobal,
        offset: u32,
    ) -> Result<(), ProgramNeed> {
        if global.type_id >= BUILT_IN_POINTERS && types.is_pointer(global.type_id) {
            let value = self
                .pointer_target(global_count, global)
                .map_or(0, |(region, at)| composed_pointer(region, at));
            return self.write(offset, value.to_le_bytes().to_vec());
        }
        let Some(Shape::Array { element, .. }) = types.shape(global.type_id) else {
            return Ok(());
        };
        let element_bytes = match element {
            1..=8 => 1usize,
            9..=16 => 2,
            17..=32 => 4,
            33..=64 => 8,
            _ => return Ok(()),
        };
        if global.initial.is_empty() {
            return Ok(());
        }
        let elements = global
            .initial
            .iter()
            .flat_map(|component| component.to_le_bytes().into_iter().take(element_bytes))
            .collect();
        self.write(offset, elements)
    }

    fn write(&mut self, offset: u32, bytes: Vec<u8>) -> Result<(), ProgramNeed> {
        let end = u32::try_from(bytes.len())
            .ok()
            .and_then(|length| offset.checked_add(length))
            .ok_or(ProgramNeed::LayoutBeyondForm)?;
        if end > self.starting.length {
            return Err(ProgramNeed::LayoutBeyondForm);
        }
        self.starting.spans.push(GlobalSpan { offset, bytes });
        Ok(())
    }

    fn operand(&self, index: u32) -> Result<Operand, ProgramNeed> {
        let offset = *self
            .offsets
            .get(usize::try_from(index).map_err(|_| ProgramNeed::LayoutBeyondForm)?)
            .ok_or(ProgramNeed::LayoutBeyondForm)?;
        if offset == 0 {
            return Ok(Operand::Zero);
        }
        within_form(offset).map(Operand::Global)
    }
}

fn within_form(offset: u32) -> Result<u32, ProgramNeed> {
    if offset > MOST_OPERAND_OFFSET {
        return Err(ProgramNeed::LayoutBeyondForm);
    }
    Ok(offset)
}

pub(crate) struct FrameLayout {
    value_offsets: Vec<u32>,
    constant_count: usize,
    constants_at: u32,
    frame_bytes: u32,
}

impl FrameLayout {
    pub(crate) fn of(types: &Types<'_>, function: &ParsedFunction) -> Result<Self, ProgramNeed> {
        let mut value_offsets = Vec::new();
        let mut end = 0u32;
        for value in &function.values {
            let layout = types.layout(value.type_id)?;
            let offset = aligned(end, layout.alignment)?;
            end = offset
                .checked_add(layout.size)
                .ok_or(ProgramNeed::LayoutBeyondForm)?;
            value_offsets.push(offset);
        }
        let constants_at = aligned(end, FRAME_ALIGNMENT)?;
        let constant_bytes = u32::try_from(function.constants.len())
            .ok()
            .and_then(|count| count.checked_mul(CONSTANT_BYTES))
            .ok_or(ProgramNeed::LayoutBeyondForm)?;
        let frame_bytes = constants_at
            .checked_add(constant_bytes)
            .ok_or(ProgramNeed::LayoutBeyondForm)?;
        within_form(frame_bytes)?;
        Ok(Self {
            value_offsets,
            constant_count: function.constants.len(),
            constants_at,
            frame_bytes,
        })
    }

    pub(crate) fn slot(&self, id: u32) -> Result<u32, ProgramNeed> {
        let id = usize::try_from(id).map_err(|_| ProgramNeed::LayoutBeyondForm)?;
        if let Some(offset) = self.value_offsets.get(id) {
            return Ok(*offset);
        }
        let constant = id
            .checked_sub(self.value_offsets.len())
            .filter(|index| *index < self.constant_count)
            .and_then(|index| u32::try_from(index).ok())
            .ok_or(ProgramNeed::LayoutBeyondForm)?;
        constant
            .checked_mul(CONSTANT_BYTES)
            .and_then(|offset| offset.checked_add(self.constants_at))
            .ok_or(ProgramNeed::LayoutBeyondForm)
    }
}

fn lower_functions(
    types: &Types<'_>,
    globals: &GlobalLayout,
    kind: ProgramKind,
    functions: &[ParsedFunction],
) -> Result<Vec<ProgramFunction>, ProgramNeed> {
    let frames = functions
        .iter()
        .map(|function| FrameLayout::of(types, function))
        .collect::<Result<Vec<_>, _>>()?;
    functions
        .iter()
        .zip(&frames)
        .map(|(function, frame)| {
            FunctionLowering {
                types,
                globals,
                kind,
                functions,
                frames: &frames,
                function,
                frame,
                block_starts: block_starts(function)?,
                arguments: Vec::new(),
            }
            .lower()
        })
        .collect()
}

fn block_starts(function: &ParsedFunction) -> Result<Vec<u32>, ProgramNeed> {
    let mut starts = Vec::new();
    let mut at = 0u32;
    for block in &function.blocks {
        starts.push(at);
        at = u32::try_from(block.len())
            .ok()
            .and_then(|length| at.checked_add(length))
            .ok_or(ProgramNeed::LayoutBeyondForm)?;
    }
    Ok(starts)
}

struct FunctionLowering<'l> {
    types: &'l Types<'l>,
    globals: &'l GlobalLayout,
    kind: ProgramKind,
    functions: &'l [ParsedFunction],
    frames: &'l [FrameLayout],
    function: &'l ParsedFunction,
    frame: &'l FrameLayout,
    block_starts: Vec<u32>,
    arguments: Vec<Argument>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum StackValueStandsFor {
    ItsContents,
    ItsAddress,
}

fn what_a_stack_value_stands_for(
    operation: ProgramOperation,
    position: usize,
) -> StackValueStandsFor {
    use ProgramOperation as Op;
    let address = match operation {
        Op::Load | Op::ElementPointerFromStart | Op::PointerToInteger64 => position == 0,
        Op::MemorySet
        | Op::MemoryCopy
        | Op::MemoryMove
        | Op::MemoryCompare
        | Op::PointerDifference32 => position < 2,
        Op::CallFunction | Op::CallApi => true,
        Op::Add
        | Op::Subtract
        | Op::Multiply
        | Op::UnsignedDivide
        | Op::SignedDivide
        | Op::UnsignedRemainder
        | Op::SignedRemainder
        | Op::ShiftLeft
        | Op::LogicalShiftRight
        | Op::ArithmeticShiftRight
        | Op::And
        | Op::Or
        | Op::Xor
        | Op::Truncate
        | Op::SignExtend
        | Op::ZeroExtend
        | Op::Branch
        | Op::Jump
        | Op::Return
        | Op::ReturnVoid
        | Op::CompareEqual
        | Op::CompareNotEqual
        | Op::CompareUnsignedGreater
        | Op::CompareUnsignedGreaterOrEqual
        | Op::CompareUnsignedLess
        | Op::CompareUnsignedLessOrEqual
        | Op::CompareSignedGreater
        | Op::CompareSignedGreaterOrEqual
        | Op::CompareSignedLessOrEqual
        | Op::CompareSignedLess
        | Op::Select
        | Op::Copy
        | Op::ElementPointer
        | Op::ElementPointerNested
        | Op::Store
        | Op::IsBigEndian
        | Op::Abort
        | Op::ByteSwap16
        | Op::ByteSwap32
        | Op::ByteSwap64 => false,
    };
    if address {
        StackValueStandsFor::ItsAddress
    } else {
        StackValueStandsFor::ItsContents
    }
}

impl FunctionLowering<'_> {
    fn lower(mut self) -> Result<ProgramFunction, ProgramNeed> {
        let mut instructions = Vec::new();
        for instruction in self.function.blocks.iter().flatten() {
            instructions.push(self.instruction(instruction)?);
        }
        Ok(ProgramFunction {
            frame_bytes: self.frame.frame_bytes,
            constants_at: self.frame.constants_at,
            constants: self
                .function
                .constants
                .iter()
                .map(|constant| constant.value)
                .collect(),
            instructions,
            arguments: self.arguments,
        })
    }

    fn value_type(&self, operand: ProgramOperand) -> Option<u16> {
        match operand {
            ProgramOperand::Value(id) => self
                .function
                .values
                .get(usize::try_from(id).ok()?)
                .map(|value| value.type_id),
            ProgramOperand::Constant(_) | ProgramOperand::Global(_) => None,
        }
    }

    fn operand(
        &self,
        operand: ProgramOperand,
        stands_for: StackValueStandsFor,
    ) -> Result<Operand, ProgramNeed> {
        match operand {
            ProgramOperand::Value(id) => {
                let offset = within_form(self.frame.slot(id)?)?;
                let alloca = self
                    .function
                    .values
                    .get(usize::try_from(id).map_err(|_| ProgramNeed::LayoutBeyondForm)?)
                    .is_some_and(|value| value.stack_allocated);
                Ok(if alloca && stands_for == StackValueStandsFor::ItsAddress {
                    Operand::FrameAddress(offset)
                } else {
                    Operand::Frame(offset)
                })
            }
            ProgramOperand::Constant(index) => {
                let offset = index
                    .checked_mul(CONSTANT_BYTES)
                    .and_then(|offset| offset.checked_add(self.frame.constants_at))
                    .ok_or(ProgramNeed::LayoutBeyondForm)?;
                within_form(offset).map(Operand::Frame)
            }
            ProgramOperand::Global(index) => self.globals.operand(index),
        }
    }

    fn nth(&self, instruction: &ProgramInstruction, index: usize) -> Result<Operand, ProgramNeed> {
        let operand = *instruction
            .operands
            .get(index)
            .ok_or(ProgramNeed::LayoutBeyondForm)?;
        self.operand(
            operand,
            what_a_stack_value_stands_for(instruction.operation, index),
        )
    }

    fn destination(&self, instruction: &ProgramInstruction) -> Result<u32, ProgramNeed> {
        within_form(self.frame.slot(instruction.destination)?)
    }

    fn block(&self, instruction: &ProgramInstruction, index: usize) -> Result<u32, ProgramNeed> {
        let block = instruction
            .blocks
            .get(index)
            .ok_or(ProgramNeed::LayoutBeyondForm)?;
        self.block_starts
            .get(usize::from(*block))
            .copied()
            .ok_or(ProgramNeed::LayoutBeyondForm)
    }

    fn instruction(&mut self, instruction: &ProgramInstruction) -> Result<Lowered, ProgramNeed> {
        use ProgramOperation as Op;
        let overflow = division_overflow(width_class(instruction.result_type));
        match instruction.operation {
            Op::Add => self.arithmetic(instruction, Arithmetic::Add),
            Op::Subtract => self.arithmetic(instruction, Arithmetic::Subtract),
            Op::Multiply => self.arithmetic(instruction, Arithmetic::Multiply),
            Op::UnsignedDivide => self.arithmetic(instruction, Arithmetic::UnsignedDivide),
            Op::SignedDivide => self.arithmetic(instruction, Arithmetic::SignedDivide(overflow)),
            Op::UnsignedRemainder => self.arithmetic(instruction, Arithmetic::UnsignedRemainder),
            Op::SignedRemainder => {
                self.arithmetic(instruction, Arithmetic::SignedRemainder(overflow))
            }
            Op::And => self.arithmetic(instruction, Arithmetic::And),
            Op::Or => self.arithmetic(instruction, Arithmetic::Or),
            Op::Xor => self.arithmetic(instruction, Arithmetic::Xor),
            Op::ShiftLeft => self.shift(instruction, Shift::Left),
            Op::LogicalShiftRight => self.shift(instruction, Shift::RightLogical),
            Op::ArithmeticShiftRight => self.shift(instruction, Shift::RightArithmetic),
            Op::CompareEqual => self.compare(instruction, Comparison::Equal),
            Op::CompareNotEqual => self.compare(instruction, Comparison::NotEqual),
            Op::CompareUnsignedGreater => self.compare(instruction, Comparison::UnsignedGreater),
            Op::CompareUnsignedGreaterOrEqual => {
                self.compare(instruction, Comparison::UnsignedGreaterOrEqual)
            }
            Op::CompareUnsignedLess => self.compare(instruction, Comparison::UnsignedLess),
            Op::CompareUnsignedLessOrEqual => {
                self.compare(instruction, Comparison::UnsignedLessOrEqual)
            }
            Op::CompareSignedGreater => self.compare(instruction, Comparison::SignedGreater),
            Op::CompareSignedGreaterOrEqual => {
                self.compare(instruction, Comparison::SignedGreaterOrEqual)
            }
            Op::CompareSignedLessOrEqual => {
                self.compare(instruction, Comparison::SignedLessOrEqual)
            }
            Op::CompareSignedLess => self.compare(instruction, Comparison::SignedLess),
            Op::Select => self.select(instruction),
            Op::Truncate | Op::ZeroExtend => self.resize(instruction),
            Op::SignExtend => self.sign_extend(instruction),
            Op::Copy => self.copy(instruction),
            Op::IsBigEndian => self.byte_order_answer(instruction),
            Op::ByteSwap16 => self.byte_swap(instruction, Width::Half),
            Op::ByteSwap32 => self.byte_swap(instruction, Width::Word),
            Op::ByteSwap64 => self.byte_swap(instruction, Width::Double),
            Op::ElementPointer => self.element_pointer(instruction),
            Op::ElementPointerFromStart => self.element_pointer_from_start(instruction),
            Op::Load => self.load(instruction),
            Op::Store => self.store(instruction),
            Op::MemorySet => self.fill_memory(instruction),
            Op::MemoryCopy => self.copy_memory(instruction),
            Op::MemoryCompare => self.compare_memory(instruction),
            Op::Branch => self.branch(instruction),
            Op::Jump => self.jump(instruction),
            Op::Return => self.return_value(instruction),
            Op::ReturnVoid => Ok(Lowered::ReturnNothing),
            Op::Abort => Ok(Lowered::Abort),
            Op::CallFunction => self.call(instruction),
            Op::CallApi => self.host_call(instruction, HOST_RESULT_WIDTH),
            Op::MemoryMove => Err(ProgramNeed::Operation("memory move")),
            Op::PointerDifference32 => Err(ProgramNeed::Operation("pointer difference")),
            Op::PointerToInteger64 => Ok(Lowered::MemberAddress {
                destination: self.destination(instruction)?,
                base: self.nth(instruction, 0)?,
                offset: 0,
            }),
            Op::ElementPointerNested => Err(ProgramNeed::Operation("nested element pointer")),
        }
    }

    fn arithmetic(
        &self,
        instruction: &ProgramInstruction,
        operation: Arithmetic,
    ) -> Result<Lowered, ProgramNeed> {
        Ok(Lowered::Arithmetic {
            operation,
            width: width_class(instruction.result_type),
            destination: self.destination(instruction)?,
            left: self.nth(instruction, 0)?,
            right: self.nth(instruction, 1)?,
        })
    }

    fn shift(
        &self,
        instruction: &ProgramInstruction,
        shift: Shift,
    ) -> Result<Lowered, ProgramNeed> {
        Ok(Lowered::Shift {
            shift,
            width: width_class(instruction.result_type),
            widest_amount: u8::try_from(instruction.result_type)
                .map_err(|_| ProgramNeed::LayoutBeyondForm)?,
            destination: self.destination(instruction)?,
            value: self.nth(instruction, 0)?,
            amount: self.nth(instruction, 1)?,
        })
    }

    fn compare(
        &self,
        instruction: &ProgramInstruction,
        comparison: Comparison,
    ) -> Result<Lowered, ProgramNeed> {
        Ok(Lowered::Compare {
            comparison,
            width: width_class(instruction.result_type),
            destination: self.destination(instruction)?,
            left: self.nth(instruction, 0)?,
            right: self.nth(instruction, 1)?,
        })
    }

    fn select(&self, instruction: &ProgramInstruction) -> Result<Lowered, ProgramNeed> {
        Ok(Lowered::Select {
            width: width_class(instruction.result_type),
            destination: self.destination(instruction)?,
            condition: self.nth(instruction, 0)?,
            if_set: self.nth(instruction, 1)?,
            if_clear: self.nth(instruction, 2)?,
        })
    }

    fn source_type(&self, instruction: &ProgramInstruction) -> Result<u16, ProgramNeed> {
        instruction
            .operands
            .first()
            .and_then(|operand| self.value_type(*operand))
            .ok_or(ProgramNeed::LayoutBeyondForm)
    }

    fn resize(&self, instruction: &ProgramInstruction) -> Result<Lowered, ProgramNeed> {
        let source = self.source_type(instruction)?;
        Ok(Lowered::Resize {
            from: source_class(source),
            to: width_class(instruction.result_type),
            destination: self.destination(instruction)?,
            source: self.nth(instruction, 0)?,
        })
    }

    fn sign_extend(&self, instruction: &ProgramInstruction) -> Result<Lowered, ProgramNeed> {
        let source = self.source_type(instruction)?;
        Ok(Lowered::SignExtend {
            from: source_class(source),
            sign_bit: u8::try_from(source).map_err(|_| ProgramNeed::LayoutBeyondForm)?,
            to: width_class(instruction.result_type),
            destination: self.destination(instruction)?,
            source: self.nth(instruction, 0)?,
        })
    }

    fn copy(&self, instruction: &ProgramInstruction) -> Result<Lowered, ProgramNeed> {
        let target = *instruction
            .operands
            .get(1)
            .ok_or(ProgramNeed::LayoutBeyondForm)?;
        let ProgramOperand::Value(target) = target else {
            return Err(ProgramNeed::Operation("a copy into a constant or global"));
        };
        let declared = self
            .value_type(ProgramOperand::Value(target))
            .ok_or(ProgramNeed::LayoutBeyondForm)?;
        Ok(Lowered::Copy {
            width: width_class(declared),
            destination: within_form(self.frame.slot(target)?)?,
            source: self.nth(instruction, 0)?,
        })
    }

    fn byte_order_answer(&self, instruction: &ProgramInstruction) -> Result<Lowered, ProgramNeed> {
        Ok(Lowered::Constant {
            width: BYTE_ORDER_ANSWER_WIDTH,
            destination: self.destination(instruction)?,
            value: LITTLE_ENDIAN_ANSWER,
        })
    }

    fn pointee(&self, instruction: &ProgramInstruction) -> Result<u16, ProgramNeed> {
        instruction
            .type_operand
            .and_then(|id| self.types.pointee(id))
            .ok_or(ProgramNeed::LayoutBeyondForm)
    }

    fn element_pointer(&self, instruction: &ProgramInstruction) -> Result<Lowered, ProgramNeed> {
        let pointee = self.pointee(instruction)?;
        Ok(Lowered::ElementAddress {
            destination: self.destination(instruction)?,
            base: self.nth(instruction, 0)?,
            index: self.nth(instruction, 1)?,
            index_width: Width::Word,
            scale: self.types.size(pointee)?,
        })
    }

    fn element_pointer_from_start(
        &self,
        instruction: &ProgramInstruction,
    ) -> Result<Lowered, ProgramNeed> {
        let pointee = self.pointee(instruction)?;
        if !self.types.is_structure(pointee) {
            return Ok(Lowered::ElementAddress {
                destination: self.destination(instruction)?,
                base: self.nth(instruction, 0)?,
                index: self.nth(instruction, 1)?,
                index_width: Width::Word,
                scale: 1,
            });
        }
        let Some(ProgramOperand::Constant(index)) = instruction.operands.get(1) else {
            return Err(ProgramNeed::LayoutBeyondForm);
        };
        let member = self
            .function
            .constants
            .get(usize::try_from(*index).map_err(|_| ProgramNeed::LayoutBeyondForm)?)
            .ok_or(ProgramNeed::LayoutBeyondForm)?
            .value;
        Ok(Lowered::MemberAddress {
            destination: self.destination(instruction)?,
            base: self.nth(instruction, 0)?,
            offset: self.types.member_offset(pointee, member)?,
        })
    }

    fn load(&self, instruction: &ProgramInstruction) -> Result<Lowered, ProgramNeed> {
        Ok(Lowered::Load {
            width: width_class(instruction.result_type),
            destination: self.destination(instruction)?,
            address: self.nth(instruction, 0)?,
        })
    }

    fn store(&self, instruction: &ProgramInstruction) -> Result<Lowered, ProgramNeed> {
        let width = instruction
            .operands
            .first()
            .and_then(|operand| self.value_type(*operand))
            .map_or(width_class(instruction.result_type), width_class);
        Ok(Lowered::Store {
            width,
            value: self.nth(instruction, 0)?,
            address: self.nth(instruction, 1)?,
        })
    }

    fn fill_memory(&self, instruction: &ProgramInstruction) -> Result<Lowered, ProgramNeed> {
        Ok(Lowered::FillMemory {
            address: self.nth(instruction, 0)?,
            value: self.nth(instruction, 1)?,
            length: self.nth(instruction, 2)?,
            length_width: Width::Double,
        })
    }

    fn copy_memory(&self, instruction: &ProgramInstruction) -> Result<Lowered, ProgramNeed> {
        Ok(Lowered::CopyMemory {
            to: self.nth(instruction, 0)?,
            from: self.nth(instruction, 1)?,
            length: self.nth(instruction, 2)?,
            length_width: Width::Word,
        })
    }

    fn compare_memory(&self, instruction: &ProgramInstruction) -> Result<Lowered, ProgramNeed> {
        Ok(Lowered::CompareMemory {
            width: MEMORY_COMPARISON_WIDTH,
            destination: self.destination(instruction)?,
            left: self.nth(instruction, 0)?,
            right: self.nth(instruction, 1)?,
            length: self.nth(instruction, 2)?,
            length_width: Width::Word,
        })
    }

    fn branch(&self, instruction: &ProgramInstruction) -> Result<Lowered, ProgramNeed> {
        Ok(Lowered::Branch {
            condition: self.nth(instruction, 0)?,
            if_set: self.block(instruction, 0)?,
            if_clear: self.block(instruction, 1)?,
        })
    }

    fn jump(&self, instruction: &ProgramInstruction) -> Result<Lowered, ProgramNeed> {
        Ok(Lowered::Jump {
            to: self.block(instruction, 0)?,
        })
    }

    fn return_value(&self, instruction: &ProgramInstruction) -> Result<Lowered, ProgramNeed> {
        Ok(Lowered::Return {
            width: width_class(instruction.result_type),
            value: self.nth(instruction, 0)?,
        })
    }

    fn byte_swap(
        &self,
        instruction: &ProgramInstruction,
        width: Width,
    ) -> Result<Lowered, ProgramNeed> {
        Ok(Lowered::ByteSwap {
            width,
            destination: self.destination(instruction)?,
            source: self.nth(instruction, 0)?,
        })
    }

    fn push_arguments(
        &mut self,
        arguments: impl IntoIterator<Item = Argument>,
    ) -> Result<ArgumentRange, ProgramNeed> {
        let first =
            u32::try_from(self.arguments.len()).map_err(|_| ProgramNeed::LayoutBeyondForm)?;
        self.arguments.extend(arguments);
        let count = u32::try_from(self.arguments.len())
            .ok()
            .and_then(|end| end.checked_sub(first))
            .ok_or(ProgramNeed::LayoutBeyondForm)?;
        Ok(ArgumentRange { first, count })
    }

    fn call(&mut self, instruction: &ProgramInstruction) -> Result<Lowered, ProgramNeed> {
        let callee = instruction.callee.ok_or(ProgramNeed::LayoutBeyondForm)?;
        let index = usize::try_from(callee).map_err(|_| ProgramNeed::LayoutBeyondForm)?;
        let target = self
            .functions
            .get(index)
            .ok_or(ProgramNeed::LayoutBeyondForm)?;
        let target_frame = self
            .frames
            .get(index)
            .ok_or(ProgramNeed::LayoutBeyondForm)?;
        let mut arguments = Vec::new();
        for (position, operand) in instruction.operands.iter().enumerate() {
            let passes_storage = match operand {
                ProgramOperand::Global(_) => true,
                ProgramOperand::Value(id) => self
                    .function
                    .values
                    .get(usize::try_from(*id).map_err(|_| ProgramNeed::LayoutBeyondForm)?)
                    .is_some_and(|value| value.stack_allocated),
                ProgramOperand::Constant(_) => false,
            };
            if passes_storage {
                return Err(ProgramNeed::Operation(
                    "a call passing a global or a frame variable",
                ));
            }
            let parameter = target
                .values
                .get(position)
                .ok_or(ProgramNeed::LayoutBeyondForm)?;
            let width = self.types.transfer_width(parameter.type_id)?;
            arguments.push(Argument {
                value: self.operand(
                    *operand,
                    what_a_stack_value_stands_for(instruction.operation, position),
                )?,
                width,
                to: *target_frame
                    .value_offsets
                    .get(position)
                    .ok_or(ProgramNeed::LayoutBeyondForm)?,
            });
        }
        let arguments = self.push_arguments(arguments)?;
        Ok(Lowered::Call {
            function: callee,
            destination: self.destination(instruction)?,
            arguments,
        })
    }

    fn host_call(
        &mut self,
        instruction: &ProgramInstruction,
        width: Width,
    ) -> Result<Lowered, ProgramNeed> {
        let api = instruction
            .callee
            .and_then(|callee| u16::try_from(callee).ok())
            .and_then(|callee| callee.checked_add(1))
            .ok_or(ProgramNeed::LayoutBeyondForm)?;
        let (name, prototype) = interface_function(api).ok_or(ProgramNeed::LayoutBeyondForm)?;
        let destination = self.destination(instruction)?;
        let call = match mapping_of(name, self.kind).ok_or(ProgramNeed::HostCall(name))? {
            CallMapping::Answer(value) | CallMapping::AnswerInTheModeDebarRuns(value) => {
                return Ok(Lowered::Constant {
                    width,
                    destination,
                    value: *value,
                });
            }
            CallMapping::Host(call) => *call,
        };
        let signature = INTERFACE_TYPES
            .get(usize::from(prototype))
            .filter(|interface| interface.kind == InterfaceTypeKind::Function)
            .ok_or(ProgramNeed::LayoutBeyondForm)?;
        let parameters = signature.contained.get(1..).unwrap_or_default();
        let width = match signature.contained.first() {
            Some(returned) if is_an_interface_pointer(*returned) => HOST_POINTER_RESULT_WIDTH,
            Some(_) | None => width,
        };
        if parameters.len() != instruction.operands.len() {
            return Err(ProgramNeed::Operation("a host call with other arguments"));
        }
        let mut arguments = Vec::new();
        for (position, (operand, parameter)) in
            instruction.operands.iter().zip(parameters).enumerate()
        {
            arguments.push(Argument {
                value: self.operand(
                    *operand,
                    what_a_stack_value_stands_for(instruction.operation, position),
                )?,
                width: width_class(*parameter),
                to: 0,
            });
        }
        let arguments = self.push_arguments(arguments)?;
        Ok(Lowered::Host {
            call,
            width,
            destination,
            arguments,
        })
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::panic, clippy::indexing_slicing)]

    use super::{
        HOOK_POINTS_REACHED, INTERFACE_TYPES, Lowering, PDF_CALLS_OUTSIDE_A_PDF_HOOK, ProgramNeed,
        answer_in_every_mode, interface_function, lower, mapping_of, program_rules,
    };
    use crate::parsed_program::{
        ProgramConstant, ProgramFunction, ProgramGlobal, ProgramInstruction, ProgramOperand,
        ProgramOperation, ProgramType, ProgramValue,
    };
    use crate::program_interface::INTERFACE_FUNCTIONS;
    use crate::program_text::ParsedProgram;
    use debar_image::{
        Computation, ContentScannedAs, HostCall, Indicator, NumbersRecognised, ObjectKind, Operand,
        OriginAnswers, PipeCall, ProgramBody, ProgramInstruction as Lowered, ProgramKind,
        SettingInForce, SettingsAnswer, StreamCall, TableCall, Width,
    };

    const I8: u16 = 8;
    const I32: u16 = 32;
    const POINTER_TO_I16: u16 = 66;
    const FIRST_DEFINED: u16 = 69;

    #[test]
    fn a_program_ends_a_reading_with_one_result_and_is_told_when_its_content_lies_too_deep() {
        let hooks = program_rules().hooks;

        assert_eq!(hooks.result_that_stops, Some(0xc_ea5e));
        assert_eq!(hooks.hand_back_answers.scanned, 0);
        assert_eq!(hooks.hand_back_answers.too_deep, 23);
        assert_eq!(hooks.hand_back_answers.passed_over, 12);
        assert_eq!(hooks.hand_back_answers.passed_over_from, 6);
    }

    #[test]
    fn a_program_is_told_the_numbers_the_signature_format_has_for_origins_and_for_its_two_tests() {
        let answers = program_rules().hooks.host_answers;
        assert_eq!(
            answers.origins,
            OriginAnswers {
                as_given: 0,
                found_inside_another: 1,
                unpacked: 2,
            }
        );
        assert_eq!(
            answers.number,
            NumbersRecognised {
                numbers: vec![0xf00d],
                recognised: 0xd00f,
                otherwise: 0x5555,
            },
            "test2"
        );
        assert_eq!(
            answers.number_pair,
            NumbersRecognised {
                numbers: vec![0xf00d_beef, 0xbeef_f00d],
                recognised: 0x1234_5678,
                otherwise: 0x55,
            },
            "test1"
        );
    }

    #[test]
    fn an_option_name_in_a_variable_may_be_any_length_short_of_24_mebibytes() {
        assert_eq!(
            program_rules().hooks.host_answers.length_no_text_has,
            0x0180_0000
        );
    }

    #[test]
    fn a_program_is_told_the_words_the_signature_format_has_for_a_scans_settings() {
        let told = |answer: &SettingsAnswer, settings: &[SettingInForce]| {
            answer
                .in_force
                .iter()
                .filter(|told| settings.contains(&told.setting))
                .fold(answer.always, |word, told| word | told.bits)
        };
        let answers = program_rules().hooks.host_answers;
        let opened = SettingInForce::ObjectsOpened;
        for (settings, scan, database) in [
            (vec![], 0, 0x240a),
            (vec![opened], 0x0340_6237, 0x240a),
            (
                vec![opened, SettingInForce::EveryMatch],
                0x0360_6237,
                0x240a,
            ),
            (vec![SettingInForce::EveryMatch], 0x0020_0000, 0x240a),
            (
                vec![opened, SettingInForce::HeuristicPrecedence],
                0x0348_6237,
                0x240a,
            ),
            (
                vec![opened, SettingInForce::AlertsOnLimits],
                0x0340_6337,
                0x240a,
            ),
            (
                vec![opened, SettingInForce::UnsignedPrograms],
                0x0340_6237,
                0xa40a,
            ),
            (
                vec![opened, SettingInForce::PotentiallyUnwanted],
                0x0340_6237,
                0x241a,
            ),
            (
                vec![
                    SettingInForce::PotentiallyUnwanted,
                    SettingInForce::UnwantedCategoriesChosen,
                ],
                0,
                0x251a,
            ),
            (
                vec![
                    SettingInForce::PotentiallyUnwanted,
                    SettingInForce::UnwantedCategoriesLeftOut,
                ],
                0,
                0x261a,
            ),
        ] {
            assert_eq!(
                told(&answers.scan_settings, &settings),
                scan,
                "{settings:?}"
            );
            assert_eq!(
                told(&answers.database_settings, &settings),
                database,
                "{settings:?}"
            );
        }
    }

    fn value(type_id: u16, stack_allocated: bool) -> ProgramValue {
        ProgramValue {
            type_id,
            stack_allocated,
        }
    }

    fn operation(
        operation: ProgramOperation,
        result_type: u16,
        destination: u32,
        operands: Vec<ProgramOperand>,
    ) -> ProgramInstruction {
        ProgramInstruction {
            operation,
            result_type,
            destination,
            operands,
            blocks: Vec::new(),
            callee: None,
            type_operand: None,
        }
    }

    fn runnable(program: &ParsedProgram<'_>) -> ProgramBody {
        match lower(program, true) {
            Lowering::Runnable(body) => body,
            Lowering::NotYetRunnable(needs) => panic!("not runnable: {needs:?}"),
        }
    }

    fn returning(
        values: Vec<ProgramValue>,
        instructions: Vec<ProgramInstruction>,
    ) -> ProgramFunction {
        let mut block = instructions;
        block.push(ProgramInstruction {
            operation: ProgramOperation::Return,
            result_type: I32,
            destination: 0,
            operands: vec![ProgramOperand::Constant(0)],
            blocks: Vec::new(),
            callee: None,
            type_operand: None,
        });
        ProgramFunction {
            argument_count: 0,
            return_type: I32,
            values,
            constants: vec![ProgramConstant { value: 0, bits: 32 }],
            blocks: vec![block],
        }
    }

    fn program(
        types: Vec<ProgramType>,
        globals: Vec<ProgramGlobal>,
        functions: Vec<ProgramFunction>,
    ) -> ParsedProgram<'static> {
        ParsedProgram {
            kind: ProgramKind::Logical,
            trigger: Some(b"Test;Target:0;0;41"),
            apis: Vec::new(),
            types,
            globals,
            functions,
        }
    }

    #[test]
    fn an_allocation_writes_its_whole_pointer_and_a_search_a_word() {
        const POINTER: u16 = 65;
        const MALLOC: u32 = 17;
        const MEMSTR: u32 = 50;
        let call = |callee, result_type, destination, operands| ProgramInstruction {
            callee: Some(callee),
            ..operation(
                ProgramOperation::CallApi,
                result_type,
                destination,
                operands,
            )
        };
        let function = returning(
            vec![value(POINTER, false), value(I32, false)],
            vec![
                call(MALLOC, POINTER, 0, vec![ProgramOperand::Constant(0)]),
                call(
                    MEMSTR,
                    I32,
                    1,
                    vec![
                        ProgramOperand::Value(0),
                        ProgramOperand::Constant(0),
                        ProgramOperand::Value(0),
                        ProgramOperand::Constant(0),
                    ],
                ),
            ],
        );
        let body = runnable(&program(Vec::new(), Vec::new(), vec![function]));
        let widths: Vec<Width> = body.functions[0]
            .instructions
            .iter()
            .filter_map(|instruction| match instruction {
                Lowered::Host { width, .. } => Some(*width),
                _ => None,
            })
            .collect();
        assert_eq!(widths, [Width::Double, Width::Word]);
    }

    #[test]
    fn a_program_needs_by_name_exactly_the_calls_that_are_not_built_yet() {
        for (number, (name, _)) in (1u16..).zip(INTERFACE_FUNCTIONS) {
            let mut using_the_call = program(
                Vec::new(),
                Vec::new(),
                vec![returning(Vec::new(), Vec::new())],
            );
            using_the_call.apis = vec![number];
            match lower(&using_the_call, true) {
                Lowering::Runnable(_) => {
                    assert!(mapping_of(name, using_the_call.kind).is_some(), "{name}");
                }
                Lowering::NotYetRunnable(needs) => {
                    assert!(mapping_of(name, using_the_call.kind).is_none(), "{name}");
                    assert_eq!(needs, [ProgramNeed::HostCall(name)]);
                    assert_eq!(needs[0].to_string(), format!("the call {name}"));
                }
            }
        }
    }

    #[test]
    fn a_program_needs_by_name_exactly_the_places_that_are_not_built_yet() {
        for kind in [
            ProgramKind::ExecutableUnpacker,
            ProgramKind::Pdf,
            ProgramKind::EveryExecutable,
            ProgramKind::BeforeClassification,
            ProgramKind::ElfUnpacker,
            ProgramKind::MachOUnpacker,
            ProgramKind::Startup,
        ] {
            let mut attached = program(
                Vec::new(),
                Vec::new(),
                vec![returning(Vec::new(), Vec::new())],
            );
            attached.kind = kind;
            match lower(&attached, false) {
                Lowering::Runnable(_) => assert!(HOOK_POINTS_REACHED.contains(&kind), "{kind:?}"),
                Lowering::NotYetRunnable(needs) => {
                    assert!(!HOOK_POINTS_REACHED.contains(&kind), "{kind:?}");
                    assert_eq!(needs, [ProgramNeed::HookPoint(kind)]);
                }
            }
        }
    }

    #[test]
    fn a_program_with_no_function_to_enter_is_not_runnable() {
        let Lowering::NotYetRunnable(needs) =
            lower(&program(Vec::new(), Vec::new(), Vec::new()), true)
        else {
            panic!("a program with no function was lowered as runnable");
        };
        assert!(needs.contains(&ProgramNeed::Operation(
            "a program with no function to enter"
        )));
        assert!(matches!(
            lower(
                &program(
                    Vec::new(),
                    Vec::new(),
                    vec![returning(Vec::new(), Vec::new())]
                ),
                true
            ),
            Lowering::Runnable(_)
        ));
    }

    #[test]
    fn a_global_holding_a_region_number_or_pointing_at_the_executable_facts_keeps_its_program_runnable()
     {
        let integers = program(
            vec![ProgramType::Array {
                length: 2,
                element: I32,
            }],
            vec![ProgramGlobal {
                type_id: 69,
                initial: vec![0, 0x8003],
            }],
            vec![returning(Vec::new(), Vec::new())],
        );
        assert!(matches!(lower(&integers, true), Lowering::Runnable(_)));
        let pointer = program(
            vec![ProgramType::Pointer(8)],
            vec![ProgramGlobal {
                type_id: 69,
                initial: vec![0, 0x8003],
            }],
            vec![returning(Vec::new(), Vec::new())],
        );
        assert!(matches!(lower(&pointer, true), Lowering::Runnable(_)));
    }

    #[test]
    fn a_pointer_argument_is_passed_whole() {
        for pointer in [65, POINTER_TO_I16] {
            let leaf = ProgramFunction {
                argument_count: 1,
                ..returning(
                    vec![ProgramValue {
                        type_id: pointer,
                        stack_allocated: false,
                    }],
                    Vec::new(),
                )
            };
            let caller = returning(
                vec![
                    ProgramValue {
                        type_id: pointer,
                        stack_allocated: false,
                    },
                    ProgramValue {
                        type_id: I32,
                        stack_allocated: false,
                    },
                ],
                vec![ProgramInstruction {
                    operation: ProgramOperation::CallFunction,
                    result_type: I32,
                    destination: 1,
                    operands: vec![ProgramOperand::Value(0)],
                    blocks: Vec::new(),
                    callee: Some(1),
                    type_operand: None,
                }],
            );
            let Lowering::Runnable(body) =
                lower(&program(Vec::new(), Vec::new(), vec![caller, leaf]), true)
            else {
                panic!("a call passing a pointer was not lowered");
            };
            let entry = &body.functions[0];
            assert!(matches!(entry.instructions[0], Lowered::Call { .. }));
            assert_eq!(
                entry.arguments[0].width,
                Width::Double,
                "pointer type {pointer}"
            );
        }
    }

    #[test]
    fn a_program_asking_whether_icons_are_alike_is_runnable() {
        const MATCHICON: u16 = 89;
        let null_pointer = ProgramOperand::Constant(0);
        let asking = ProgramInstruction {
            callee: Some(u32::from(MATCHICON - 1)),
            ..operation(
                ProgramOperation::CallApi,
                I32,
                0,
                vec![null_pointer, null_pointer, null_pointer, null_pointer],
            )
        };
        let asking = ParsedProgram {
            apis: vec![MATCHICON],
            ..program(
                Vec::new(),
                Vec::new(),
                vec![returning(vec![value(I32, false)], vec![asking])],
            )
        };
        let entry = &runnable(&asking).functions[0];
        assert!(matches!(
            entry.instructions[0],
            Lowered::Host {
                call: HostCall::CheckIconGroupNames,
                width: Width::Word,
                ..
            }
        ));
        let widths: Vec<Width> = entry
            .arguments
            .iter()
            .map(|argument| argument.width)
            .collect();
        assert_eq!(
            widths,
            [Width::Double, Width::Word, Width::Double, Width::Word]
        );
    }

    fn calling(name: &str, kind: ProgramKind) -> ParsedProgram<'static> {
        let place = INTERFACE_FUNCTIONS
            .iter()
            .position(|(known, _)| *known == name)
            .unwrap();
        let callee = u16::try_from(place).unwrap();
        let api = callee.checked_add(1).unwrap();
        let (_, prototype) = interface_function(api).unwrap();
        let [result, parameters @ ..] = INTERFACE_TYPES[usize::from(prototype)].contained else {
            panic!("{name} has no prototype");
        };
        ParsedProgram {
            kind,
            apis: vec![api],
            ..program(
                Vec::new(),
                Vec::new(),
                vec![returning(
                    vec![value(*result, false)],
                    vec![ProgramInstruction {
                        callee: Some(u32::from(callee)),
                        ..operation(
                            ProgramOperation::CallApi,
                            *result,
                            0,
                            vec![ProgramOperand::Constant(0); parameters.len()],
                        )
                    }],
                )],
            )
        }
    }

    fn first_instruction(name: &str) -> Lowered {
        runnable(&calling(name, ProgramKind::Logical)).functions[0].instructions[0]
    }

    #[test]
    fn a_call_with_one_answer_in_the_mode_debar_runs_in_is_lowered_to_that_answer() {
        const MINUS_ONE: u32 = u32::MAX;
        for (name, answer) in [
            ("running_on_jit", 0),
            ("json_is_active", 0),
            ("json_get_type", MINUS_ONE),
            ("json_get_array_length", MINUS_ONE),
            ("json_get_array_idx", MINUS_ONE),
            ("json_get_string_length", MINUS_ONE),
            ("json_get_boolean", MINUS_ONE),
            ("json_get_int", MINUS_ONE),
            ("pdf_get_obj_num", MINUS_ONE),
            ("pdf_get_flags", MINUS_ONE),
            ("pdf_set_flags", MINUS_ONE),
            ("pdf_lookupobj", MINUS_ONE),
            ("pdf_getobjsize", 0),
            ("pdf_getobjid", MINUS_ONE),
            ("pdf_getobjflags", MINUS_ONE),
            ("pdf_setobjflags", MINUS_ONE),
            ("pdf_get_offset", MINUS_ONE),
            ("pdf_get_phase", 0),
            ("pdf_get_dumpedobjid", MINUS_ONE),
        ] {
            let lowered = first_instruction(name);
            assert!(
                matches!(lowered, Lowered::Constant { value, .. } if value == answer),
                "{name}: {lowered:?}"
            );
            assert_eq!(answer_in_every_mode(name), None, "{name}");
        }
    }

    #[test]
    fn a_call_whose_answer_depends_on_the_run_is_lowered_to_the_call_that_answers_it() {
        for (name, answers) in [
            ("engine_scan_options", HostCall::DescribeScanSettings),
            ("engine_db_options", HostCall::DescribeDatabaseSettings),
            (
                "engine_scan_options_ex",
                HostCall::CheckTextOfALengthTextsHave,
            ),
            ("get_file_reliability", HostCall::DescribeOrigin),
            ("test1", HostCall::RecogniseNumberPair),
            ("test2", HostCall::RecogniseNumber),
            ("trace_directory", HostCall::CheckText),
            ("trace_scope", HostCall::CheckText),
            ("trace_source", HostCall::CheckText),
            ("trace_op", HostCall::CheckText),
            ("trace_value", HostCall::CheckText),
            ("trace_ptr", HostCall::CheckText),
            ("disable_bytecode_if", HostCall::CheckTextAndRefuse),
            ("disable_jit_if", HostCall::CheckTextAndRefuse),
            ("json_get_object", HostCall::CheckTextAndRefuse),
            ("json_get_string", HostCall::CheckTextAndRefuse),
            ("pdf_getobj", HostCall::DocumentObjectBytes),
            ("fill_buffer", HostCall::Compute(Computation::RefillBuffer)),
            ("hex2ui", HostCall::Compute(Computation::ByteTwoDigitsSpell)),
            (
                "atoi",
                HostCall::Compute(Computation::NumberATextStartsWith),
            ),
            ("ilog2", HostCall::Compute(Computation::BinaryLogarithm)),
            ("ipow", HostCall::Compute(Computation::ScaledPower)),
            ("iexp", HostCall::Compute(Computation::ScaledExponential)),
            ("isin", HostCall::Compute(Computation::ScaledSine)),
            ("icos", HostCall::Compute(Computation::ScaledCosine)),
            (
                "entropy_buffer",
                HostCall::Compute(Computation::EntropyOfBytes),
            ),
            (
                "version_compare",
                HostCall::Compute(Computation::CompareVersions),
            ),
            (
                "check_platform",
                HostCall::Compute(Computation::HostIsDescribedBy),
            ),
        ] {
            let lowered = first_instruction(name);
            let expected = if name == "pdf_getobj" {
                Width::Double
            } else {
                Width::Word
            };
            assert!(
                matches!(lowered, Lowered::Host { call, width, .. } if call == answers && width == expected),
                "{name}: {lowered:?}"
            );
        }
    }

    #[test]
    fn a_pdf_program_asking_about_its_document_is_not_yet_runnable() {
        for (name, _) in &PDF_CALLS_OUTSIDE_A_PDF_HOOK {
            let Lowering::NotYetRunnable(needs) = lower(&calling(name, ProgramKind::Pdf), true)
            else {
                panic!("{name} was lowered in a PDF program");
            };
            assert!(needs.contains(&ProgramNeed::HostCall(name)), "{name}");
        }
    }

    #[test]
    fn a_program_choosing_what_its_content_is_and_reading_it_back_is_runnable() {
        const EXTRACT_SET_CONTAINER: u16 = 70;
        const INPUT_SWITCH: u16 = 71;
        for (api, host_call) in [
            (EXTRACT_SET_CONTAINER, HostCall::ChooseContentKind),
            (INPUT_SWITCH, HostCall::SwitchInput),
        ] {
            let asking = ProgramInstruction {
                callee: Some(u32::from(api - 1)),
                ..operation(
                    ProgramOperation::CallApi,
                    I32,
                    0,
                    vec![ProgramOperand::Constant(0)],
                )
            };
            let asking = ParsedProgram {
                apis: vec![api],
                ..program(
                    Vec::new(),
                    Vec::new(),
                    vec![returning(vec![value(I32, false)], vec![asking])],
                )
            };
            let entry = &runnable(&asking).functions[0];
            assert!(
                matches!(
                    entry.instructions[0],
                    Lowered::Host { call, width: Width::Word, .. } if call == host_call
                ),
                "{host_call:?}: {:?}",
                entry.instructions[0]
            );
            assert_eq!(entry.arguments[0].width, Width::Word, "{host_call:?}");
        }
    }

    #[test]
    fn a_program_calling_on_pipes_is_runnable() {
        for (name, asked, width) in [
            ("buffer_pipe_new", PipeCall::MakePipe, Width::Word),
            (
                "buffer_pipe_new_fromfile",
                PipeCall::MakePipeOverInput,
                Width::Word,
            ),
            ("buffer_pipe_read_avail", PipeCall::UnreadBytes, Width::Word),
            (
                "buffer_pipe_read_get",
                PipeCall::PointToUnread,
                Width::Double,
            ),
            (
                "buffer_pipe_read_stopped",
                PipeCall::BytesWereRead,
                Width::Word,
            ),
            (
                "buffer_pipe_write_avail",
                PipeCall::RoomToWrite,
                Width::Word,
            ),
            (
                "buffer_pipe_write_get",
                PipeCall::PointToRoom,
                Width::Double,
            ),
            (
                "buffer_pipe_write_stopped",
                PipeCall::BytesWereWritten,
                Width::Word,
            ),
            ("buffer_pipe_done", PipeCall::FinishPipe, Width::Word),
        ] {
            let lowered = first_instruction(name);
            assert!(
                matches!(
                    lowered,
                    Lowered::Host { call, width: given, .. }
                        if call == HostCall::OnPipes(asked) && given == width
                ),
                "{name}: {lowered:?}"
            );
        }
    }

    #[test]
    fn a_program_decoding_from_one_pipe_into_another_is_runnable() {
        for (name, asked) in [
            ("inflate_init", StreamCall::OpenInflate),
            ("inflate_process", StreamCall::DecodeInflate),
            ("inflate_done", StreamCall::CloseInflate),
            ("lzma_init", StreamCall::OpenLzma),
            ("lzma_process", StreamCall::DecodeLzma),
            ("lzma_done", StreamCall::CloseLzma),
            ("bzip2_init", StreamCall::OpenBzip2),
            ("bzip2_process", StreamCall::DecodeBzip2),
            ("bzip2_done", StreamCall::CloseBzip2),
        ] {
            let lowered = first_instruction(name);
            assert!(
                matches!(
                    lowered,
                    Lowered::Host { call, width: Width::Word, .. }
                        if call == HostCall::OnStreams(asked)
                ),
                "{name}: {lowered:?}"
            );
        }
    }

    #[test]
    fn a_program_calling_on_sets_and_maps_is_runnable() {
        for (name, asked) in [
            ("hashset_new", TableCall::MakeNumberSet),
            ("hashset_add", TableCall::AddToNumberSet),
            ("hashset_remove", TableCall::RemoveFromNumberSet),
            ("hashset_contains", TableCall::NumberSetHolds),
            ("hashset_empty", TableCall::NumberSetIsEmpty),
            ("hashset_done", TableCall::FinishNumberSet),
            ("map_new", TableCall::MakeKeyMap),
            ("map_addkey", TableCall::AddKey),
            ("map_setvalue", TableCall::SetValueLastAdded),
            ("map_remove", TableCall::RemoveKey),
            ("map_find", TableCall::FindKey),
            ("map_getvaluesize", TableCall::LengthOfValueFound),
            ("map_getvalue", TableCall::ValueFound),
            ("map_done", TableCall::FinishKeyMap),
        ] {
            let expected = if name == "map_getvalue" {
                Width::Double
            } else {
                Width::Word
            };
            let lowered = first_instruction(name);
            assert!(
                matches!(
                    lowered,
                    Lowered::Host { call, width, .. }
                        if call == HostCall::OnSetsAndMaps(asked) && width == expected
                ),
                "{name}: {lowered:?}"
            );
        }
    }

    #[test]
    fn a_program_names_every_kind_of_the_format_by_its_number() {
        let kinds = program_rules().hooks.content_kinds;
        for (number, scanned_as) in [
            (0, Some(ContentScannedAs::WhatItIsRecognisedAs)),
            (1, Some(ContentScannedAs::Given(ObjectKind::Untyped))),
            (499, Some(ContentScannedAs::Given(ObjectKind::Untyped))),
            (500, Some(ContentScannedAs::Given(ObjectKind::Text))),
            (505, Some(ContentScannedAs::Nothing)),
            (507, Some(ContentScannedAs::Given(ObjectKind::Elf))),
            (558, Some(ContentScannedAs::Given(ObjectKind::AnyPartition))),
            (587, Some(ContentScannedAs::Given(ObjectKind::Ignored))),
            (588, None),
            (u32::MAX, None),
        ] {
            assert_eq!(kinds.numbered(number), scanned_as, "{number}");
        }
        assert!(
            (500..=587).all(|number| kinds
                .by_ascending_number
                .binary_search_by_key(&number, |(number, _)| *number)
                .is_ok()),
            "every number of the format's kinds is in the table"
        );
    }

    #[test]
    fn a_name_that_starts_as_a_heuristic_is_unwanted_at_a_hook_point_with_or_without_a_dot() {
        let rules = program_rules();
        for (name, elsewhere, at_a_hook_point) in [
            (
                &b"BC.Heuristics.X"[..],
                Indicator::PotentiallyUnwanted,
                Indicator::PotentiallyUnwanted,
            ),
            (
                b"BC.HeuristicsX",
                Indicator::Strong,
                Indicator::PotentiallyUnwanted,
            ),
            (b"HeuristicsX", Indicator::Strong, Indicator::Strong),
            (b"BC.Heuristic", Indicator::Strong, Indicator::Strong),
        ] {
            assert_eq!(rules.name_classes.class_of(name), elsewhere);
            assert_eq!(rules.hooks.name_classes.class_of(name), at_a_hook_point);
        }
    }

    #[test]
    fn structures_sharing_their_members_are_laid_out_once_each() {
        let mut types = vec![ProgramType::Struct(vec![I32, I32])];
        for previous in 69u16..69 + 60 {
            types.push(ProgramType::Struct(vec![previous, previous]));
        }
        let shared = program(
            types,
            vec![ProgramGlobal {
                type_id: 69 + 60,
                initial: Vec::new(),
            }],
            vec![returning(Vec::new(), Vec::new())],
        );
        assert!(matches!(
            lower(&shared, true),
            Lowering::NotYetRunnable(needs) if needs.contains(&ProgramNeed::LayoutBeyondForm)
        ));
    }

    #[test]
    fn a_stack_value_stands_for_its_address_only_where_the_reference_reads_one() {
        let slot = ProgramOperand::Value(0);
        let pointer = ProgramOperand::Value(1);
        let body = runnable(&program(
            Vec::new(),
            Vec::new(),
            vec![returning(
                vec![value(I32, true), value(65, false), value(I32, false)],
                vec![
                    operation(ProgramOperation::Store, I32, 0, vec![slot, slot]),
                    operation(ProgramOperation::Load, I32, 2, vec![slot]),
                    operation(ProgramOperation::MemorySet, 0, 0, vec![pointer, slot, slot]),
                ],
            )],
        ));
        let instructions = &body.functions[0].instructions;
        assert!(matches!(
            instructions[0],
            Lowered::Store {
                value: Operand::Frame(0),
                address: Operand::Frame(0),
                ..
            }
        ));
        assert!(matches!(
            instructions[1],
            Lowered::Load {
                address: Operand::FrameAddress(0),
                ..
            }
        ));
        assert!(matches!(
            instructions[2],
            Lowered::FillMemory {
                value: Operand::FrameAddress(0),
                length: Operand::Frame(0),
                ..
            }
        ));
    }

    #[test]
    fn a_copy_of_a_type_above_65_runs_in_the_one_bit_class() {
        let body = runnable(&program(
            Vec::new(),
            Vec::new(),
            vec![returning(
                vec![value(POINTER_TO_I16, false), value(POINTER_TO_I16, false)],
                vec![operation(
                    ProgramOperation::Copy,
                    0,
                    0,
                    vec![ProgramOperand::Value(0), ProgramOperand::Value(1)],
                )],
            )],
        ));
        assert!(matches!(
            body.functions[0].instructions[0],
            Lowered::Copy {
                width: Width::Bit,
                ..
            }
        ));
    }

    #[test]
    fn a_shallow_type_stays_lowerable_behind_a_long_chain_of_types_holding_it() {
        let links = 60_000u16;
        let mut types: Vec<ProgramType> = (1..links)
            .map(|next| ProgramType::Struct(vec![FIRST_DEFINED + next]))
            .collect();
        types.push(ProgramType::Struct(vec![I32]));
        let used = FIRST_DEFINED + links - 6;
        let body = runnable(&program(
            types,
            vec![ProgramGlobal {
                type_id: used,
                initial: Vec::new(),
            }],
            vec![returning(Vec::new(), Vec::new())],
        ));
        assert_eq!(body.globals.length, 4);
    }

    #[test]
    fn a_global_block_is_carried_as_its_length_and_its_initialised_bytes() {
        let body = runnable(&program(
            vec![
                ProgramType::Array {
                    length: (1 << 20) + 1,
                    element: I8,
                },
                ProgramType::Array {
                    length: 2,
                    element: I32,
                },
            ],
            vec![
                ProgramGlobal {
                    type_id: FIRST_DEFINED,
                    initial: Vec::new(),
                },
                ProgramGlobal {
                    type_id: FIRST_DEFINED + 1,
                    initial: vec![0x0102_0304, 5],
                },
            ],
            vec![returning(Vec::new(), Vec::new())],
        ));
        let initialised_at = 1_048_580;
        assert_eq!(body.globals.length, initialised_at + 8);
        assert_eq!(body.globals.spans.len(), 1);
        assert_eq!(body.globals.spans[0].offset, initialised_at);
        assert_eq!(body.globals.spans[0].bytes, [4, 3, 2, 1, 5, 0, 0, 0]);
    }

    #[test]
    fn a_destination_past_every_slot_of_its_function_is_never_lowered() {
        let function = |instructions: Vec<ProgramInstruction>| ProgramFunction {
            argument_count: 0,
            return_type: 0,
            values: Vec::new(),
            constants: Vec::new(),
            blocks: vec![instructions],
        };
        let return_nothing = operation(ProgramOperation::ReturnVoid, 0, 0, Vec::new());
        let answer = operation(ProgramOperation::IsBigEndian, I8, 0, Vec::new());
        runnable(&program(
            Vec::new(),
            Vec::new(),
            vec![function(vec![return_nothing.clone()])],
        ));
        assert!(matches!(
            lower(
                &program(
                    Vec::new(),
                    Vec::new(),
                    vec![function(vec![answer, return_nothing])]
                ),
                true
            ),
            Lowering::NotYetRunnable(needs) if needs.contains(&ProgramNeed::LayoutBeyondForm)
        ));
    }

    #[test]
    fn a_store_naming_a_stack_value_writes_through_the_pointer_its_slot_holds() {
        let slot = ProgramOperand::Value(1);
        let body = runnable(&program(
            Vec::new(),
            Vec::new(),
            vec![returning(
                vec![value(I32, false), value(65, true)],
                vec![operation(
                    ProgramOperation::Store,
                    I32,
                    0,
                    vec![ProgramOperand::Value(0), slot],
                )],
            )],
        ));
        let pointer_slot = 8;
        assert!(matches!(
            body.functions[0].instructions[0],
            Lowered::Store {
                address: Operand::Frame(offset),
                ..
            } if offset == pointer_slot
        ));
    }

    #[test]
    fn the_byte_order_answer_is_written_as_one_byte_whatever_the_instruction_type() {
        let destination = 0;
        let body = runnable(&program(
            Vec::new(),
            Vec::new(),
            vec![returning(
                vec![value(I32, false)],
                vec![operation(
                    ProgramOperation::IsBigEndian,
                    I32,
                    destination,
                    Vec::new(),
                )],
            )],
        ));
        assert_eq!(
            body.functions[0].instructions[0],
            Lowered::Constant {
                width: Width::Byte,
                destination: 0,
                value: 0,
            }
        );
    }
}
