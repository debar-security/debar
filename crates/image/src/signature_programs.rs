use zerocopy::little_endian::U32;
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

use crate::model::{Indicator, SignatureProgramId};
use crate::names::{indicator_code, indicator_from_code};
use crate::object_kind::ObjectKind;
use crate::record_codec::{
    FieldReader, RecordFields, RecordMalformed, RecordTooLarge, RecordWriter, Records,
};
use crate::x86_instruction_records::X86InstructionRecord;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ProgramKind {
    Logical,
    ExecutableUnpacker,
    Pdf,
    EveryExecutable,
    BeforeClassification,
    ElfUnpacker,
    MachOUnpacker,
    Startup,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HookObjects {
    OfKinds(&'static [ObjectKind]),
    Every,
    None,
}

impl ProgramKind {
    #[must_use]
    pub const fn hook_objects(self) -> HookObjects {
        match self {
            Self::ExecutableUnpacker | Self::EveryExecutable => {
                HookObjects::OfKinds(&[ObjectKind::WindowsExecutable])
            }
            Self::Pdf => HookObjects::OfKinds(&[ObjectKind::Pdf]),
            Self::ElfUnpacker => HookObjects::OfKinds(&[ObjectKind::Elf]),
            Self::MachOUnpacker => {
                HookObjects::OfKinds(&[ObjectKind::MachO, ObjectKind::MachOUniversal])
            }
            Self::BeforeClassification => HookObjects::Every,
            Self::Logical | Self::Startup => HookObjects::None,
        }
    }

    #[must_use]
    pub fn hooks_into(self, kind: ObjectKind) -> bool {
        match self.hook_objects() {
            HookObjects::Every => true,
            HookObjects::OfKinds(kinds) => kinds.contains(&kind),
            HookObjects::None => false,
        }
    }

    pub const ALL: [Self; 8] = [
        Self::Logical,
        Self::ExecutableUnpacker,
        Self::Pdf,
        Self::EveryExecutable,
        Self::BeforeClassification,
        Self::ElfUnpacker,
        Self::MachOUnpacker,
        Self::Startup,
    ];
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Width {
    Bit,
    Byte,
    Half,
    Word,
    Double,
}

impl Width {
    pub const ALL: [Self; 5] = [Self::Bit, Self::Byte, Self::Half, Self::Word, Self::Double];

    #[must_use]
    pub const fn bytes(self) -> u32 {
        match self {
            Self::Bit | Self::Byte => 1,
            Self::Half => 2,
            Self::Word => 4,
            Self::Double => 8,
        }
    }
}

pub const MOST_OPERAND_OFFSET: u32 = (1 << 30) - 1;
pub const LARGEST_SECTION_RECORD: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Operand {
    Frame(u32),
    FrameAddress(u32),
    Global(u32),
    Zero,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DivisionOverflow {
    Wraps,
    Faults,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Arithmetic {
    Add,
    Subtract,
    Multiply,
    UnsignedDivide,
    UnsignedRemainder,
    SignedDivide(DivisionOverflow),
    SignedRemainder(DivisionOverflow),
    And,
    Or,
    Xor,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Shift {
    Left,
    RightLogical,
    RightArithmetic,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Comparison {
    Equal,
    NotEqual,
    UnsignedGreater,
    UnsignedGreaterOrEqual,
    UnsignedLess,
    UnsignedLessOrEqual,
    SignedGreater,
    SignedGreaterOrEqual,
    SignedLess,
    SignedLessOrEqual,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostCall {
    ReadObject,
    SeekObject,
    FindInObject,
    FindInObjectWithin,
    ObjectByteAt,
    ReadNumber,
    ReportDetection,
    CheckText,
    CheckTextNotEmpty,
    AllocateBuffer,
    FindInMemory,
    ExecutableSection,
    DecodeInstruction,
    WriteContent,
    HandBackContent,
    ExecutableOffsetOfAnAddress,
    DescribeHost,
    CheckIconGroupNames,
    CheckTextAndRefuse,
    CheckTextOfALengthTextsHave,
    RecogniseNumber,
    RecogniseNumberPair,
    DescribeScanSettings,
    DescribeDatabaseSettings,
    DescribeOrigin,
    DocumentObjectBytes,
    ChooseContentKind,
    SwitchInput,
    Compute(Computation),
    OnSetsAndMaps(TableCall),
    OnPipes(PipeCall),
    OnStreams(StreamCall),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Computation {
    RefillBuffer,
    ByteTwoDigitsSpell,
    NumberATextStartsWith,
    BinaryLogarithm,
    ScaledPower,
    ScaledExponential,
    ScaledSine,
    ScaledCosine,
    EntropyOfBytes,
    CompareVersions,
    HostIsDescribedBy,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TableCall {
    MakeNumberSet,
    AddToNumberSet,
    RemoveFromNumberSet,
    NumberSetHolds,
    NumberSetIsEmpty,
    FinishNumberSet,
    MakeKeyMap,
    AddKey,
    SetValueLastAdded,
    RemoveKey,
    FindKey,
    LengthOfValueFound,
    ValueFound,
    FinishKeyMap,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PipeCall {
    MakePipe,
    MakePipeOverInput,
    UnreadBytes,
    PointToUnread,
    BytesWereRead,
    RoomToWrite,
    PointToRoom,
    BytesWereWritten,
    FinishPipe,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamCall {
    OpenInflate,
    DecodeInflate,
    CloseInflate,
    OpenLzma,
    DecodeLzma,
    CloseLzma,
    OpenBzip2,
    DecodeBzip2,
    CloseBzip2,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArgumentRange {
    pub first: u32,
    pub count: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Argument {
    pub value: Operand,
    pub width: Width,
    pub to: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Instruction {
    Arithmetic {
        operation: Arithmetic,
        width: Width,
        destination: u32,
        left: Operand,
        right: Operand,
    },
    Shift {
        shift: Shift,
        width: Width,
        widest_amount: u8,
        destination: u32,
        value: Operand,
        amount: Operand,
    },
    Compare {
        comparison: Comparison,
        width: Width,
        destination: u32,
        left: Operand,
        right: Operand,
    },
    Select {
        width: Width,
        destination: u32,
        condition: Operand,
        if_set: Operand,
        if_clear: Operand,
    },
    Copy {
        width: Width,
        destination: u32,
        source: Operand,
    },
    Resize {
        from: Width,
        to: Width,
        destination: u32,
        source: Operand,
    },
    SignExtend {
        from: Width,
        sign_bit: u8,
        to: Width,
        destination: u32,
        source: Operand,
    },
    Constant {
        width: Width,
        destination: u32,
        value: u32,
    },
    ByteSwap {
        width: Width,
        destination: u32,
        source: Operand,
    },
    ElementAddress {
        destination: u32,
        base: Operand,
        index: Operand,
        index_width: Width,
        scale: u32,
    },
    MemberAddress {
        destination: u32,
        base: Operand,
        offset: u32,
    },
    Load {
        width: Width,
        destination: u32,
        address: Operand,
    },
    Store {
        width: Width,
        value: Operand,
        address: Operand,
    },
    FillMemory {
        address: Operand,
        value: Operand,
        length: Operand,
        length_width: Width,
    },
    CopyMemory {
        to: Operand,
        from: Operand,
        length: Operand,
        length_width: Width,
    },
    CompareMemory {
        width: Width,
        destination: u32,
        left: Operand,
        right: Operand,
        length: Operand,
        length_width: Width,
    },
    Branch {
        condition: Operand,
        if_set: u32,
        if_clear: u32,
    },
    Jump {
        to: u32,
    },
    Call {
        function: u32,
        destination: u32,
        arguments: ArgumentRange,
    },
    Host {
        call: HostCall,
        width: Width,
        destination: u32,
        arguments: ArgumentRange,
    },
    Return {
        width: Width,
        value: Operand,
    },
    ReturnNothing,
    Abort,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProgramFunction {
    pub frame_bytes: u32,
    pub constants_at: u32,
    pub constants: Vec<u64>,
    pub instructions: Vec<Instruction>,
    pub arguments: Vec<Argument>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GlobalSpan {
    pub offset: u32,
    pub bytes: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProgramGlobals {
    pub length: u32,
    pub spans: Vec<GlobalSpan>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProgramBody {
    pub globals: ProgramGlobals,
    pub functions: Vec<ProgramFunction>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignatureProgram {
    pub identifier: String,
    pub kind: ProgramKind,
    pub from_signed_container: bool,
    pub triggered: bool,
    pub proven_inert: bool,
    pub body: Option<ProgramBody>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fact {
    SubsignatureCount,
    SubsignatureFirstOffset,
    ObjectLength,
    ExecutableEntryPoint,
    ExecutableSectionCount,
    ExecutableHeaderBytes,
    ExecutableHeaderOffset,
    SectionVirtualAddress,
    SectionVirtualSize,
    SectionStart,
    SectionLength,
    SectionCharacteristics,
    SectionDeclaredVirtualAddress,
    SectionDeclaredVirtualSize,
    SectionDeclaredStart,
    SectionDeclaredLength,
    ExecutableFileHeader,
    ExecutableOptionalHeader,
    ExecutableDataDirectories,
    ExecutableNewHeaderAt,
    ExecutableOverlayStart,
    ExecutableOverlayLength,
}

impl Fact {
    #[must_use]
    pub const fn is_known_only_at_a_hook_point(self) -> bool {
        matches!(
            self,
            Self::ExecutableFileHeader
                | Self::ExecutableOptionalHeader
                | Self::ExecutableDataDirectories
                | Self::ExecutableNewHeaderAt
                | Self::ExecutableOverlayStart
                | Self::ExecutableOverlayLength
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FactField {
    pub fact: Fact,
    pub offset: u32,
    pub width: Width,
    pub count: u32,
    pub absent: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FactRegion {
    pub number: i32,
    pub bytes: u32,
    pub fields: Vec<FactField>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SectionRecord {
    pub bytes: u32,
    pub fields: Vec<FactField>,
}

impl SectionRecord {
    fn is_within_the_largest(&self) -> bool {
        usize::try_from(self.bytes).is_ok_and(|bytes| bytes <= LARGEST_SECTION_RECORD)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PointerNumbering {
    pub globals: i32,
    pub first_buffer: i32,
    pub first_frame: i32,
    pub frame_step: i32,
    pub renumbered_on_return: bool,
}

pub const DEFAULT_PROGRAM_PROOF_DATABASE_STEPS: u64 = 1 << 26;
const PROGRAMS_WHOSE_PROOFS_SPEND_A_DATABASES_STEPS: u64 = 1 << 6;
const INSTRUCTIONS_WHOSE_PROOFS_SPEND_A_DATABASES_STEPS: u64 = 1 << 18;
const DATABASE_STEPS_FOR_A_KNOWN_VALUE: u64 = 1 << 10;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProgramProofBounds {
    pub steps_per_database: u64,
}

impl ProgramProofBounds {
    pub const DEFAULT: Self = Self {
        steps_per_database: DEFAULT_PROGRAM_PROOF_DATABASE_STEPS,
    };

    #[must_use]
    pub fn steps_for_one_program(self) -> u64 {
        self.share(PROGRAMS_WHOSE_PROOFS_SPEND_A_DATABASES_STEPS)
    }

    #[must_use]
    pub fn steps_for_one_instruction(self) -> u64 {
        self.share(INSTRUCTIONS_WHOSE_PROOFS_SPEND_A_DATABASES_STEPS)
    }

    #[must_use]
    pub fn known_values(self) -> u64 {
        self.share(DATABASE_STEPS_FOR_A_KNOWN_VALUE)
    }

    fn share(self, of: u64) -> u64 {
        self.steps_per_database.checked_div(of).unwrap_or(0).max(1)
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct HandBackAnswers {
    pub scanned: u32,
    pub too_deep: u32,
    pub passed_over: u32,
    pub passed_over_from: u32,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ContentScannedAs {
    #[default]
    WhatItIsRecognisedAs,
    Given(ObjectKind),
    Nothing,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ContentKinds {
    pub by_ascending_number: Vec<(u32, ContentScannedAs)>,
    pub last_number: u32,
}

impl ContentKinds {
    #[must_use]
    pub fn numbered(&self, number: u32) -> Option<ContentScannedAs> {
        if number > self.last_number {
            return None;
        }
        let of_a_kind_without_a_name = ContentScannedAs::Given(ObjectKind::Untyped);
        Some(
            self.by_ascending_number
                .binary_search_by_key(&number, |(number, _)| *number)
                .ok()
                .and_then(|at| self.by_ascending_number.get(at))
                .map_or(of_a_kind_without_a_name, |(_, scanned_as)| *scanned_as),
        )
    }

    fn numbers_ascend(&self) -> bool {
        self.by_ascending_number
            .is_sorted_by(|(one, _), (next, _)| one < next)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SettingInForce {
    EveryMatch,
    HeuristicPrecedence,
    AlertsOnLimits,
    ObjectsOpened,
    PotentiallyUnwanted,
    UnwantedCategoriesChosen,
    UnwantedCategoriesLeftOut,
    UnsignedPrograms,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SettingBits {
    pub setting: SettingInForce,
    pub bits: u32,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SettingsAnswer {
    pub always: u32,
    pub in_force: Vec<SettingBits>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct OriginAnswers {
    pub as_given: u32,
    pub found_inside_another: u32,
    pub unpacked: u32,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NumbersRecognised {
    pub numbers: Vec<u32>,
    pub recognised: u32,
    pub otherwise: u32,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HostWord {
    pub offset: u32,
    pub fields: Vec<u32>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HostAnswers {
    pub scan_settings: SettingsAnswer,
    pub database_settings: SettingsAnswer,
    pub origins: OriginAnswers,
    pub number: NumbersRecognised,
    pub number_pair: NumbersRecognised,
    pub length_no_text_has: u32,
    pub host_words: Vec<HostWord>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HookRules {
    pub result_that_stops: Option<u32>,
    pub hand_back_answers: HandBackAnswers,
    pub host_description: Vec<u8>,
    pub host_answers: HostAnswers,
    pub content_kinds: ContentKinds,
    pub name_classes: NameClasses,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProgramRules {
    pub pointers: PointerNumbering,
    pub facts: Vec<FactRegion>,
    pub section_record: SectionRecord,
    pub instruction_record: X86InstructionRecord,
    pub largest_buffer: u32,
    pub most_active_frames: u32,
    pub largest_frame: u32,
    pub name_classes: NameClasses,
    pub hooks: HookRules,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrefixClass {
    pub prefix: Vec<u8>,
    pub indicator: Indicator,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NameClasses {
    pub by_prefix: Vec<PrefixClass>,
    pub otherwise: Indicator,
}

impl Default for NameClasses {
    fn default() -> Self {
        Self {
            by_prefix: Vec::new(),
            otherwise: Indicator::Strong,
        }
    }
}

impl NameClasses {
    #[must_use]
    pub fn class_of(&self, name: &[u8]) -> Indicator {
        self.by_prefix
            .iter()
            .find(|class| name.starts_with(&class.prefix))
            .map_or(self.otherwise, |class| class.indicator)
    }

    fn prefixes_are_named(&self) -> bool {
        self.by_prefix.iter().all(|class| !class.prefix.is_empty())
    }
}

const OP_ARITHMETIC: u8 = 1;
const OP_SHIFT: u8 = 2;
const OP_COMPARE: u8 = 3;
const OP_SELECT: u8 = 4;
const OP_COPY: u8 = 5;
const OP_RESIZE: u8 = 6;
const OP_SIGN_EXTEND: u8 = 7;
const OP_CONSTANT: u8 = 8;
const OP_BYTE_SWAP: u8 = 9;
const OP_ELEMENT_ADDRESS: u8 = 10;
const OP_MEMBER_ADDRESS: u8 = 11;
const OP_LOAD: u8 = 12;
const OP_STORE: u8 = 13;
const OP_FILL_MEMORY: u8 = 14;
const OP_COPY_MEMORY: u8 = 15;
const OP_COMPARE_MEMORY: u8 = 16;
const OP_BRANCH: u8 = 17;
const OP_JUMP: u8 = 18;
const OP_CALL: u8 = 19;
const OP_HOST: u8 = 20;
const OP_RETURN: u8 = 21;
const OP_RETURN_NOTHING: u8 = 22;
const OP_ABORT: u8 = 23;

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
const SHIFTS: [Shift; 3] = [Shift::Left, Shift::RightLogical, Shift::RightArithmetic];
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
const HOST_CALLS: [HostCall; 71] = [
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
    HostCall::Compute(Computation::RefillBuffer),
    HostCall::Compute(Computation::ByteTwoDigitsSpell),
    HostCall::Compute(Computation::NumberATextStartsWith),
    HostCall::Compute(Computation::BinaryLogarithm),
    HostCall::Compute(Computation::ScaledPower),
    HostCall::Compute(Computation::ScaledExponential),
    HostCall::Compute(Computation::ScaledSine),
    HostCall::Compute(Computation::ScaledCosine),
    HostCall::Compute(Computation::EntropyOfBytes),
    HostCall::Compute(Computation::CompareVersions),
    HostCall::Compute(Computation::HostIsDescribedBy),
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
    HostCall::OnStreams(StreamCall::OpenInflate),
    HostCall::OnStreams(StreamCall::DecodeInflate),
    HostCall::OnStreams(StreamCall::CloseInflate),
    HostCall::OnStreams(StreamCall::OpenLzma),
    HostCall::OnStreams(StreamCall::DecodeLzma),
    HostCall::OnStreams(StreamCall::CloseLzma),
    HostCall::OnStreams(StreamCall::OpenBzip2),
    HostCall::OnStreams(StreamCall::DecodeBzip2),
    HostCall::OnStreams(StreamCall::CloseBzip2),
];
const SETTINGS_IN_FORCE: [SettingInForce; 8] = [
    SettingInForce::EveryMatch,
    SettingInForce::HeuristicPrecedence,
    SettingInForce::AlertsOnLimits,
    SettingInForce::ObjectsOpened,
    SettingInForce::PotentiallyUnwanted,
    SettingInForce::UnwantedCategoriesChosen,
    SettingInForce::UnwantedCategoriesLeftOut,
    SettingInForce::UnsignedPrograms,
];
const FACTS: [Fact; 22] = [
    Fact::SubsignatureCount,
    Fact::SubsignatureFirstOffset,
    Fact::ObjectLength,
    Fact::ExecutableEntryPoint,
    Fact::ExecutableSectionCount,
    Fact::ExecutableHeaderBytes,
    Fact::ExecutableHeaderOffset,
    Fact::SectionVirtualAddress,
    Fact::SectionVirtualSize,
    Fact::SectionStart,
    Fact::SectionLength,
    Fact::SectionCharacteristics,
    Fact::SectionDeclaredVirtualAddress,
    Fact::SectionDeclaredVirtualSize,
    Fact::SectionDeclaredStart,
    Fact::SectionDeclaredLength,
    Fact::ExecutableFileHeader,
    Fact::ExecutableOptionalHeader,
    Fact::ExecutableDataDirectories,
    Fact::ExecutableNewHeaderAt,
    Fact::ExecutableOverlayStart,
    Fact::ExecutableOverlayLength,
];
const KINDS: [ProgramKind; 8] = ProgramKind::ALL;

const OPERAND_FRAME: u32 = 0;
const OPERAND_FRAME_ADDRESS: u32 = 1 << 30;
const OPERAND_GLOBAL: u32 = 2 << 30;
const OPERAND_ZERO: u32 = 3 << 30;
const OPERAND_TAG: u32 = 3 << 30;
const FITS_ITS_FRAME: u32 = 1;

#[derive(FromBytes, IntoBytes, KnownLayout, Immutable, Unaligned, Clone, Copy, Default)]
#[repr(C)]
struct InstructionEntry {
    op: u8,
    variant: u8,
    width: u8,
    extra: u8,
    destination: U32,
    a: U32,
    b: U32,
    c: U32,
    marks: U32,
}

#[derive(FromBytes, IntoBytes, KnownLayout, Immutable, Unaligned, Clone, Copy)]
#[repr(C)]
struct ArgumentEntry {
    value: U32,
    width: u8,
    reserved: [u8; 3],
    to: U32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProgramsMalformed;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProgramsNotBuilt {
    TooLarge,
    OperandBeyondForm,
    GlobalSpanBeyondGlobals,
    RegionNumbersOverlap,
    FactFieldBeyondRegion,
    SectionRecordTooLarge,
    InstructionRecordIncomplete,
    EmptyNamePrefix,
    ContentKindsOutOfOrder,
}

impl From<RecordTooLarge> for ProgramsNotBuilt {
    fn from(_: RecordTooLarge) -> Self {
        Self::TooLarge
    }
}

impl From<RecordMalformed> for ProgramsMalformed {
    fn from(_: RecordMalformed) -> Self {
        Self
    }
}

fn position<T: PartialEq>(table: &[T], wanted: &T) -> u8 {
    table
        .iter()
        .position(|known| known == wanted)
        .and_then(|index| u8::try_from(index).ok())
        .unwrap_or(u8::MAX)
}

#[inline]
fn decoded<T: Copy>(table: &[T], code: u8) -> Result<T, ProgramsMalformed> {
    table
        .get(usize::from(code))
        .copied()
        .ok_or(ProgramsMalformed)
}

fn width_code(width: Width) -> u8 {
    position(&Width::ALL, &width)
}

#[inline]
fn width_of(code: u8) -> Result<Width, ProgramsMalformed> {
    decoded(&Width::ALL, code)
}

fn operand_code(operand: Operand) -> Result<u32, ProgramsNotBuilt> {
    let (tag, offset) = match operand {
        Operand::Frame(offset) => (OPERAND_FRAME, offset),
        Operand::FrameAddress(offset) => (OPERAND_FRAME_ADDRESS, offset),
        Operand::Global(offset) => (OPERAND_GLOBAL, offset),
        Operand::Zero => (OPERAND_ZERO, 0),
    };
    if offset > MOST_OPERAND_OFFSET {
        return Err(ProgramsNotBuilt::OperandBeyondForm);
    }
    Ok(tag | offset)
}

#[inline]
fn operand_of(code: U32) -> Operand {
    let code = code.get();
    let offset = code & MOST_OPERAND_OFFSET;
    match code & OPERAND_TAG {
        OPERAND_FRAME => Operand::Frame(offset),
        OPERAND_FRAME_ADDRESS => Operand::FrameAddress(offset),
        OPERAND_GLOBAL => Operand::Global(offset),
        _ => Operand::Zero,
    }
}

fn encode(
    instruction: &Instruction,
    frame_bytes: u32,
) -> Result<InstructionEntry, ProgramsNotBuilt> {
    let [a, b, c] = slots(instruction)?;
    let marks = if fits_its_frame(instruction, frame_bytes) {
        FITS_ITS_FRAME
    } else {
        0
    };
    Ok(InstructionEntry {
        op: op_code(instruction),
        variant: variant_code(instruction),
        width: width_field(instruction),
        extra: extra_field(instruction),
        destination: U32::new(destination_of(instruction)),
        a,
        b,
        c,
        marks: U32::new(marks),
    })
}

fn op_code(instruction: &Instruction) -> u8 {
    match instruction {
        Instruction::Arithmetic { .. } => OP_ARITHMETIC,
        Instruction::Shift { .. } => OP_SHIFT,
        Instruction::Compare { .. } => OP_COMPARE,
        Instruction::Select { .. } => OP_SELECT,
        Instruction::Copy { .. } => OP_COPY,
        Instruction::Resize { .. } => OP_RESIZE,
        Instruction::SignExtend { .. } => OP_SIGN_EXTEND,
        Instruction::Constant { .. } => OP_CONSTANT,
        Instruction::ByteSwap { .. } => OP_BYTE_SWAP,
        Instruction::ElementAddress { .. } => OP_ELEMENT_ADDRESS,
        Instruction::MemberAddress { .. } => OP_MEMBER_ADDRESS,
        Instruction::Load { .. } => OP_LOAD,
        Instruction::Store { .. } => OP_STORE,
        Instruction::FillMemory { .. } => OP_FILL_MEMORY,
        Instruction::CopyMemory { .. } => OP_COPY_MEMORY,
        Instruction::CompareMemory { .. } => OP_COMPARE_MEMORY,
        Instruction::Branch { .. } => OP_BRANCH,
        Instruction::Jump { .. } => OP_JUMP,
        Instruction::Call { .. } => OP_CALL,
        Instruction::Host { .. } => OP_HOST,
        Instruction::Return { .. } => OP_RETURN,
        Instruction::ReturnNothing => OP_RETURN_NOTHING,
        Instruction::Abort => OP_ABORT,
    }
}

fn variant_code(instruction: &Instruction) -> u8 {
    match instruction {
        Instruction::Arithmetic { operation, .. } => position(&ARITHMETIC, operation),
        Instruction::Shift { shift, .. } => position(&SHIFTS, shift),
        Instruction::Compare { comparison, .. } => position(&COMPARISONS, comparison),
        Instruction::SignExtend { sign_bit, .. } => *sign_bit,
        Instruction::Host { call, .. } => position(&HOST_CALLS, call),
        Instruction::Select { .. }
        | Instruction::Copy { .. }
        | Instruction::Resize { .. }
        | Instruction::Constant { .. }
        | Instruction::ByteSwap { .. }
        | Instruction::ElementAddress { .. }
        | Instruction::MemberAddress { .. }
        | Instruction::Load { .. }
        | Instruction::Store { .. }
        | Instruction::FillMemory { .. }
        | Instruction::CopyMemory { .. }
        | Instruction::CompareMemory { .. }
        | Instruction::Branch { .. }
        | Instruction::Jump { .. }
        | Instruction::Call { .. }
        | Instruction::Return { .. }
        | Instruction::ReturnNothing
        | Instruction::Abort => 0,
    }
}

fn width_field(instruction: &Instruction) -> u8 {
    match instruction {
        Instruction::Arithmetic { width, .. }
        | Instruction::Shift { width, .. }
        | Instruction::Compare { width, .. }
        | Instruction::Select { width, .. }
        | Instruction::Copy { width, .. }
        | Instruction::Constant { width, .. }
        | Instruction::ByteSwap { width, .. }
        | Instruction::Load { width, .. }
        | Instruction::Store { width, .. }
        | Instruction::CompareMemory { width, .. }
        | Instruction::Host { width, .. }
        | Instruction::Return { width, .. }
        | Instruction::Resize { to: width, .. }
        | Instruction::SignExtend { to: width, .. }
        | Instruction::ElementAddress {
            index_width: width, ..
        }
        | Instruction::FillMemory {
            length_width: width,
            ..
        }
        | Instruction::CopyMemory {
            length_width: width,
            ..
        } => width_code(*width),
        Instruction::MemberAddress { .. }
        | Instruction::Branch { .. }
        | Instruction::Jump { .. }
        | Instruction::Call { .. }
        | Instruction::ReturnNothing
        | Instruction::Abort => 0,
    }
}

fn extra_field(instruction: &Instruction) -> u8 {
    match instruction {
        Instruction::Shift { widest_amount, .. } => *widest_amount,
        Instruction::Resize { from, .. } | Instruction::SignExtend { from, .. } => {
            width_code(*from)
        }
        Instruction::CompareMemory { length_width, .. } => width_code(*length_width),
        Instruction::Arithmetic { .. }
        | Instruction::Compare { .. }
        | Instruction::Select { .. }
        | Instruction::Copy { .. }
        | Instruction::Constant { .. }
        | Instruction::ByteSwap { .. }
        | Instruction::ElementAddress { .. }
        | Instruction::MemberAddress { .. }
        | Instruction::Load { .. }
        | Instruction::Store { .. }
        | Instruction::FillMemory { .. }
        | Instruction::CopyMemory { .. }
        | Instruction::Branch { .. }
        | Instruction::Jump { .. }
        | Instruction::Call { .. }
        | Instruction::Host { .. }
        | Instruction::Return { .. }
        | Instruction::ReturnNothing
        | Instruction::Abort => 0,
    }
}

fn destination_of(instruction: &Instruction) -> u32 {
    match instruction {
        Instruction::Arithmetic { destination, .. }
        | Instruction::Shift { destination, .. }
        | Instruction::Compare { destination, .. }
        | Instruction::Select { destination, .. }
        | Instruction::Copy { destination, .. }
        | Instruction::Resize { destination, .. }
        | Instruction::SignExtend { destination, .. }
        | Instruction::Constant { destination, .. }
        | Instruction::ByteSwap { destination, .. }
        | Instruction::ElementAddress { destination, .. }
        | Instruction::MemberAddress { destination, .. }
        | Instruction::Load { destination, .. }
        | Instruction::CompareMemory { destination, .. }
        | Instruction::Call { destination, .. }
        | Instruction::Host { destination, .. } => *destination,
        Instruction::Store { .. }
        | Instruction::FillMemory { .. }
        | Instruction::CopyMemory { .. }
        | Instruction::Branch { .. }
        | Instruction::Jump { .. }
        | Instruction::Return { .. }
        | Instruction::ReturnNothing
        | Instruction::Abort => 0,
    }
}

fn coded(operand: Operand) -> Result<U32, ProgramsNotBuilt> {
    operand_code(operand).map(U32::new)
}

const EMPTY: U32 = U32::ZERO;

fn slots(instruction: &Instruction) -> Result<[U32; 3], ProgramsNotBuilt> {
    Ok(match *instruction {
        Instruction::Arithmetic { left, right, .. }
        | Instruction::Compare { left, right, .. }
        | Instruction::Shift {
            value: left,
            amount: right,
            ..
        }
        | Instruction::Store {
            value: left,
            address: right,
            ..
        } => [coded(left)?, coded(right)?, EMPTY],
        Instruction::Copy { source, .. }
        | Instruction::Resize { source, .. }
        | Instruction::SignExtend { source, .. }
        | Instruction::ByteSwap { source, .. }
        | Instruction::Load {
            address: source, ..
        }
        | Instruction::Return { value: source, .. } => [coded(source)?, EMPTY, EMPTY],
        Instruction::Select {
            condition: first,
            if_set: second,
            if_clear: third,
            ..
        }
        | Instruction::FillMemory {
            address: first,
            value: second,
            length: third,
            ..
        }
        | Instruction::CopyMemory {
            to: first,
            from: second,
            length: third,
            ..
        }
        | Instruction::CompareMemory {
            left: first,
            right: second,
            length: third,
            ..
        } => [coded(first)?, coded(second)?, coded(third)?],
        Instruction::ElementAddress {
            base, index, scale, ..
        } => [coded(base)?, coded(index)?, U32::new(scale)],
        Instruction::MemberAddress { base, offset, .. } => [coded(base)?, U32::new(offset), EMPTY],
        Instruction::Branch {
            condition,
            if_set,
            if_clear,
        } => [coded(condition)?, U32::new(if_set), U32::new(if_clear)],
        Instruction::Constant { value: word, .. } | Instruction::Jump { to: word } => {
            [U32::new(word), EMPTY, EMPTY]
        }
        Instruction::Call {
            function,
            arguments,
            ..
        } => [
            U32::new(function),
            U32::new(arguments.first),
            U32::new(arguments.count),
        ],
        Instruction::Host { arguments, .. } => {
            [EMPTY, U32::new(arguments.first), U32::new(arguments.count)]
        }
        Instruction::ReturnNothing | Instruction::Abort => [EMPTY; 3],
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InstructionKind {
    Arithmetic,
    Shift,
    Compare,
    Select,
    Copy,
    Resize,
    SignExtend,
    Constant,
    ByteSwap,
    ElementAddress,
    MemberAddress,
    Load,
    Store,
    FillMemory,
    CopyMemory,
    CompareMemory,
    Branch,
    Jump,
    Call,
    Host,
    Return,
    ReturnNothing,
    Abort,
}

const KINDS_FROM_OP_ONE: [InstructionKind; 23] = [
    InstructionKind::Arithmetic,
    InstructionKind::Shift,
    InstructionKind::Compare,
    InstructionKind::Select,
    InstructionKind::Copy,
    InstructionKind::Resize,
    InstructionKind::SignExtend,
    InstructionKind::Constant,
    InstructionKind::ByteSwap,
    InstructionKind::ElementAddress,
    InstructionKind::MemberAddress,
    InstructionKind::Load,
    InstructionKind::Store,
    InstructionKind::FillMemory,
    InstructionKind::CopyMemory,
    InstructionKind::CompareMemory,
    InstructionKind::Branch,
    InstructionKind::Jump,
    InstructionKind::Call,
    InstructionKind::Host,
    InstructionKind::Return,
    InstructionKind::ReturnNothing,
    InstructionKind::Abort,
];

#[derive(Clone, Copy)]
pub struct InstructionRecord<'f> {
    entry: &'f InstructionEntry,
}

impl InstructionRecord<'_> {
    #[inline]
    #[must_use]
    pub fn kind(&self) -> Option<InstructionKind> {
        let index = self.entry.op.checked_sub(1)?;
        KINDS_FROM_OP_ONE.get(usize::from(index)).copied()
    }

    #[inline]
    #[must_use]
    pub fn fits_its_frame(&self) -> bool {
        self.entry.marks.get() & FITS_ITS_FRAME != 0
    }

    #[inline]
    #[must_use]
    pub fn width(&self) -> Option<Width> {
        Width::ALL.get(usize::from(self.entry.width)).copied()
    }

    #[inline]
    #[must_use]
    pub fn second_width(&self) -> Option<Width> {
        Width::ALL.get(usize::from(self.entry.extra)).copied()
    }

    #[inline]
    #[must_use]
    pub fn widest_shift(&self) -> u8 {
        self.entry.extra
    }

    #[inline]
    #[must_use]
    pub fn sign_bit(&self) -> u8 {
        self.entry.variant
    }

    #[inline]
    #[must_use]
    pub fn arithmetic(&self) -> Option<Arithmetic> {
        ARITHMETIC.get(usize::from(self.entry.variant)).copied()
    }

    #[inline]
    #[must_use]
    pub fn shift(&self) -> Option<Shift> {
        SHIFTS.get(usize::from(self.entry.variant)).copied()
    }

    #[inline]
    #[must_use]
    pub fn comparison(&self) -> Option<Comparison> {
        COMPARISONS.get(usize::from(self.entry.variant)).copied()
    }

    #[inline]
    #[must_use]
    pub fn host_call(&self) -> Option<HostCall> {
        HOST_CALLS.get(usize::from(self.entry.variant)).copied()
    }

    #[inline]
    #[must_use]
    pub fn destination(&self) -> u32 {
        self.entry.destination.get()
    }

    #[inline]
    #[must_use]
    pub fn first(&self) -> Operand {
        operand_of(self.entry.a)
    }

    #[inline]
    #[must_use]
    pub fn second(&self) -> Operand {
        operand_of(self.entry.b)
    }

    #[inline]
    #[must_use]
    pub fn third(&self) -> Operand {
        operand_of(self.entry.c)
    }

    #[inline]
    #[must_use]
    pub fn first_word(&self) -> u32 {
        self.entry.a.get()
    }

    #[inline]
    #[must_use]
    pub fn second_word(&self) -> u32 {
        self.entry.b.get()
    }

    #[inline]
    #[must_use]
    pub fn third_word(&self) -> u32 {
        self.entry.c.get()
    }

    #[inline]
    #[must_use]
    pub fn arguments(&self) -> ArgumentRange {
        ArgumentRange {
            first: self.entry.b.get(),
            count: self.entry.c.get(),
        }
    }

    pub fn instruction(&self) -> Result<Instruction, ProgramsMalformed> {
        match self.kind().ok_or(ProgramsMalformed)? {
            InstructionKind::Arithmetic => self.calculation(Calculation::Arithmetic),
            InstructionKind::Shift => self.calculation(Calculation::Shift),
            InstructionKind::Compare => self.calculation(Calculation::Compare),
            InstructionKind::Select => self.calculation(Calculation::Select),
            InstructionKind::Copy => self.value_move(ValueMove::Copy),
            InstructionKind::Resize => self.value_move(ValueMove::Resize),
            InstructionKind::SignExtend => self.value_move(ValueMove::SignExtend),
            InstructionKind::Constant => self.value_move(ValueMove::Constant),
            InstructionKind::ByteSwap => self.value_move(ValueMove::ByteSwap),
            InstructionKind::ElementAddress => self.memory_access(MemoryAccess::ElementAddress),
            InstructionKind::MemberAddress => self.memory_access(MemoryAccess::MemberAddress),
            InstructionKind::Load => self.memory_access(MemoryAccess::Load),
            InstructionKind::Store => self.memory_access(MemoryAccess::Store),
            InstructionKind::FillMemory => self.memory_access(MemoryAccess::FillMemory),
            InstructionKind::CopyMemory => self.memory_access(MemoryAccess::CopyMemory),
            InstructionKind::CompareMemory => self.memory_access(MemoryAccess::CompareMemory),
            InstructionKind::Branch => self.control(Control::Branch),
            InstructionKind::Jump => self.control(Control::Jump),
            InstructionKind::Call => self.control(Control::Call),
            InstructionKind::Host => self.control(Control::Host),
            InstructionKind::Return => self.control(Control::Return),
            InstructionKind::ReturnNothing => self.control(Control::ReturnNothing),
            InstructionKind::Abort => self.control(Control::Abort),
        }
    }

    fn checked_width(self) -> Result<Width, ProgramsMalformed> {
        self.width().ok_or(ProgramsMalformed)
    }

    fn checked_second_width(self) -> Result<Width, ProgramsMalformed> {
        self.second_width().ok_or(ProgramsMalformed)
    }

    fn calculation(self, calculation: Calculation) -> Result<Instruction, ProgramsMalformed> {
        let width = self.checked_width()?;
        let destination = self.destination();
        Ok(match calculation {
            Calculation::Arithmetic => Instruction::Arithmetic {
                operation: self.arithmetic().ok_or(ProgramsMalformed)?,
                width,
                destination,
                left: self.first(),
                right: self.second(),
            },
            Calculation::Shift => Instruction::Shift {
                shift: self.shift().ok_or(ProgramsMalformed)?,
                width,
                widest_amount: self.widest_shift(),
                destination,
                value: self.first(),
                amount: self.second(),
            },
            Calculation::Compare => Instruction::Compare {
                comparison: self.comparison().ok_or(ProgramsMalformed)?,
                width,
                destination,
                left: self.first(),
                right: self.second(),
            },
            Calculation::Select => Instruction::Select {
                width,
                destination,
                condition: self.first(),
                if_set: self.second(),
                if_clear: self.third(),
            },
        })
    }

    fn value_move(self, value_move: ValueMove) -> Result<Instruction, ProgramsMalformed> {
        let width = self.checked_width()?;
        let destination = self.destination();
        let source = self.first();
        Ok(match value_move {
            ValueMove::Copy => Instruction::Copy {
                width,
                destination,
                source,
            },
            ValueMove::Resize => Instruction::Resize {
                from: self.checked_second_width()?,
                to: width,
                destination,
                source,
            },
            ValueMove::SignExtend => Instruction::SignExtend {
                from: self.checked_second_width()?,
                sign_bit: self.sign_bit(),
                to: width,
                destination,
                source,
            },
            ValueMove::Constant => Instruction::Constant {
                width,
                destination,
                value: self.first_word(),
            },
            ValueMove::ByteSwap => Instruction::ByteSwap {
                width,
                destination,
                source,
            },
        })
    }

    fn memory_access(self, access: MemoryAccess) -> Result<Instruction, ProgramsMalformed> {
        let destination = self.destination();
        Ok(match access {
            MemoryAccess::ElementAddress => Instruction::ElementAddress {
                destination,
                base: self.first(),
                index: self.second(),
                index_width: self.checked_width()?,
                scale: self.third_word(),
            },
            MemoryAccess::MemberAddress => Instruction::MemberAddress {
                destination,
                base: self.first(),
                offset: self.second_word(),
            },
            MemoryAccess::Load => Instruction::Load {
                width: self.checked_width()?,
                destination,
                address: self.first(),
            },
            MemoryAccess::Store => Instruction::Store {
                width: self.checked_width()?,
                value: self.first(),
                address: self.second(),
            },
            MemoryAccess::FillMemory => Instruction::FillMemory {
                address: self.first(),
                value: self.second(),
                length: self.third(),
                length_width: self.checked_width()?,
            },
            MemoryAccess::CopyMemory => Instruction::CopyMemory {
                to: self.first(),
                from: self.second(),
                length: self.third(),
                length_width: self.checked_width()?,
            },
            MemoryAccess::CompareMemory => Instruction::CompareMemory {
                width: self.checked_width()?,
                destination,
                left: self.first(),
                right: self.second(),
                length: self.third(),
                length_width: self.checked_second_width()?,
            },
        })
    }

    fn control(self, control: Control) -> Result<Instruction, ProgramsMalformed> {
        let destination = self.destination();
        Ok(match control {
            Control::Branch => Instruction::Branch {
                condition: self.first(),
                if_set: self.second_word(),
                if_clear: self.third_word(),
            },
            Control::Jump => Instruction::Jump {
                to: self.first_word(),
            },
            Control::Call => Instruction::Call {
                function: self.first_word(),
                destination,
                arguments: self.arguments(),
            },
            Control::Host => Instruction::Host {
                call: self.host_call().ok_or(ProgramsMalformed)?,
                width: self.checked_width()?,
                destination,
                arguments: self.arguments(),
            },
            Control::Return => Instruction::Return {
                width: self.checked_width()?,
                value: self.first(),
            },
            Control::ReturnNothing => Instruction::ReturnNothing,
            Control::Abort => Instruction::Abort,
        })
    }
}

#[derive(Clone, Copy)]
enum Calculation {
    Arithmetic,
    Shift,
    Compare,
    Select,
}

#[derive(Clone, Copy)]
enum ValueMove {
    Copy,
    Resize,
    SignExtend,
    Constant,
    ByteSwap,
}

#[derive(Clone, Copy)]
enum MemoryAccess {
    ElementAddress,
    MemberAddress,
    Load,
    Store,
    FillMemory,
    CopyMemory,
    CompareMemory,
}

#[derive(Clone, Copy)]
enum Control {
    Branch,
    Jump,
    Call,
    Host,
    Return,
    ReturnNothing,
    Abort,
}

fn put_rules(fields: &mut RecordFields, rules: &ProgramRules) -> Result<(), RecordTooLarge> {
    let pointers = rules.pointers;
    fields
        .u32(pointers.globals.cast_unsigned())
        .u32(pointers.first_buffer.cast_unsigned())
        .u32(pointers.first_frame.cast_unsigned())
        .u32(pointers.frame_step.cast_unsigned())
        .flag(pointers.renumbered_on_return)
        .u32(rules.most_active_frames)
        .u32(rules.largest_frame)
        .u32(rules.largest_buffer)
        .count_of(rules.facts.len())?;
    for region in &rules.facts {
        fields.u32(region.number.cast_unsigned()).u32(region.bytes);
        put_fact_fields(fields, &region.fields)?;
    }
    fields.u32(rules.section_record.bytes);
    put_fact_fields(fields, &rules.section_record.fields)?;
    let instruction = &rules.instruction_record;
    fields
        .u32(instruction.bytes)
        .count_of(instruction.operation_numbers.len())?;
    for number in &instruction.operation_numbers {
        fields.u16(*number);
    }
    for value in instruction.numbers_and_places() {
        fields.byte(value);
    }
    put_name_classes(fields, &rules.name_classes)?;
    let answers = &rules.hooks.hand_back_answers;
    fields
        .flag(rules.hooks.result_that_stops.is_some())
        .u32(rules.hooks.result_that_stops.unwrap_or(0))
        .u32(answers.scanned)
        .u32(answers.too_deep)
        .u32(answers.passed_over)
        .u32(answers.passed_over_from)
        .bytes(&rules.hooks.host_description)?;
    let kinds = &rules.hooks.content_kinds;
    fields
        .u32(kinds.last_number)
        .count_of(kinds.by_ascending_number.len())?;
    for (number, scanned_as) in &kinds.by_ascending_number {
        fields.u32(*number).u16(scanned_as_code(*scanned_as));
    }
    put_name_classes(fields, &rules.hooks.name_classes)?;
    put_host_answers(fields, &rules.hooks.host_answers)
}

const SCANNED_AS_RECOGNISED: u16 = 0;
const SCANNED_AS_NOTHING: u16 = u16::MAX;

fn scanned_as_code(scanned_as: ContentScannedAs) -> u16 {
    match scanned_as {
        ContentScannedAs::WhatItIsRecognisedAs => SCANNED_AS_RECOGNISED,
        ContentScannedAs::Given(kind) => kind.code(),
        ContentScannedAs::Nothing => SCANNED_AS_NOTHING,
    }
}

fn scanned_as_from_code(code: u16) -> Result<ContentScannedAs, ProgramsMalformed> {
    match code {
        SCANNED_AS_RECOGNISED => Ok(ContentScannedAs::WhatItIsRecognisedAs),
        SCANNED_AS_NOTHING => Ok(ContentScannedAs::Nothing),
        code => ObjectKind::from_code(code)
            .map(ContentScannedAs::Given)
            .ok_or(ProgramsMalformed),
    }
}

fn put_name_classes(
    fields: &mut RecordFields,
    classes: &NameClasses,
) -> Result<(), RecordTooLarge> {
    fields.count_of(classes.by_prefix.len())?;
    for class in &classes.by_prefix {
        fields
            .bytes(&class.prefix)?
            .byte(indicator_code(class.indicator));
    }
    fields.byte(indicator_code(classes.otherwise));
    Ok(())
}

fn put_host_answers(
    fields: &mut RecordFields,
    answers: &HostAnswers,
) -> Result<(), RecordTooLarge> {
    for settings in [&answers.scan_settings, &answers.database_settings] {
        fields
            .u32(settings.always)
            .count_of(settings.in_force.len())?;
        for in_force in &settings.in_force {
            fields
                .byte(position(&SETTINGS_IN_FORCE, &in_force.setting))
                .u32(in_force.bits);
        }
    }
    fields
        .u32(answers.origins.as_given)
        .u32(answers.origins.found_inside_another)
        .u32(answers.origins.unpacked);
    for test in [&answers.number, &answers.number_pair] {
        fields.count_of(test.numbers.len())?;
        for number in &test.numbers {
            fields.u32(*number);
        }
        fields.u32(test.recognised).u32(test.otherwise);
    }
    fields.u32(answers.length_no_text_has);
    fields.count_of(answers.host_words.len())?;
    for word in &answers.host_words {
        fields.u32(word.offset).count_of(word.fields.len())?;
        for field in &word.fields {
            fields.u32(*field);
        }
    }
    Ok(())
}

fn put_fact_fields(
    fields: &mut RecordFields,
    fact_fields: &[FactField],
) -> Result<(), RecordTooLarge> {
    fields.count_of(fact_fields.len())?;
    for field in fact_fields {
        fields
            .byte(position(&FACTS, &field.fact))
            .u32(field.offset)
            .byte(width_code(field.width))
            .u32(field.count)
            .u64(field.absent);
    }
    Ok(())
}

fn put_function(
    fields: &mut RecordFields,
    function: &ProgramFunction,
) -> Result<(), ProgramsNotBuilt> {
    let instructions = function
        .instructions
        .iter()
        .map(|instruction| encode(instruction, function.frame_bytes))
        .collect::<Result<Vec<InstructionEntry>, _>>()?;
    let arguments = function
        .arguments
        .iter()
        .map(|argument| {
            Ok(ArgumentEntry {
                value: U32::new(operand_code(argument.value)?),
                width: width_code(argument.width),
                reserved: [0; 3],
                to: U32::new(argument.to),
            })
        })
        .collect::<Result<Vec<ArgumentEntry>, ProgramsNotBuilt>>()?;
    let constants: Vec<u8> = function
        .constants
        .iter()
        .flat_map(|constant| constant.to_le_bytes())
        .collect();
    fields
        .u32(function.frame_bytes)
        .u32(function.constants_at)
        .bytes(&constants)?
        .bytes(instructions.as_bytes())?
        .bytes(arguments.as_bytes())?;
    Ok(())
}

pub fn build(
    rules: &ProgramRules,
    programs: &[SignatureProgram],
) -> Result<Vec<u8>, ProgramsNotBuilt> {
    let mut writer = RecordWriter::default();
    let mut header = RecordFields::default();
    if !numbering_is_apart(rules) {
        return Err(ProgramsNotBuilt::RegionNumbersOverlap);
    }
    if !rules.section_record.is_within_the_largest() {
        return Err(ProgramsNotBuilt::SectionRecordTooLarge);
    }
    if !rules
        .instruction_record
        .describes_every_operation_within_its_bytes()
    {
        return Err(ProgramsNotBuilt::InstructionRecordIncomplete);
    }
    if !fields_fit_their_regions(rules) {
        return Err(ProgramsNotBuilt::FactFieldBeyondRegion);
    }
    if !rules.name_classes.prefixes_are_named() || !rules.hooks.name_classes.prefixes_are_named() {
        return Err(ProgramsNotBuilt::EmptyNamePrefix);
    }
    if !rules.hooks.content_kinds.numbers_ascend() {
        return Err(ProgramsNotBuilt::ContentKindsOutOfOrder);
    }
    put_rules(&mut header, rules)?;
    writer.record(&header)?;
    for program in programs {
        let mut fields = RecordFields::default();
        fields
            .bytes(program.identifier.as_bytes())?
            .byte(position(&KINDS, &program.kind))
            .flag(program.from_signed_container)
            .flag(program.triggered)
            .flag(program.proven_inert)
            .flag(program.body.is_some());
        if let Some(body) = &program.body {
            fields
                .u32(body.globals.length)
                .bytes(globals_spans(&body.globals)?.as_slice())?
                .count_of(body.functions.len())?;
            for function in &body.functions {
                let mut function_fields = RecordFields::default();
                put_function(&mut function_fields, function)?;
                fields.bytes(function_fields.as_slice())?;
            }
        }
        writer.record(&fields)?;
    }
    Ok(writer.finish())
}

fn globals_spans(globals: &ProgramGlobals) -> Result<RecordFields, ProgramsNotBuilt> {
    let mut fields = RecordFields::default();
    fields.count_of(globals.spans.len())?;
    for span in &globals.spans {
        if !span_within(globals.length, span.offset, span.bytes.len()) {
            return Err(ProgramsNotBuilt::GlobalSpanBeyondGlobals);
        }
        fields.u32(span.offset).bytes(&span.bytes)?;
    }
    Ok(fields)
}

fn span_within(length: u32, offset: u32, bytes: usize) -> bool {
    u32::try_from(bytes)
        .ok()
        .and_then(|bytes| offset.checked_add(bytes))
        .is_some_and(|end| end <= length)
}

#[derive(Clone)]
pub struct SignaturePrograms<'m> {
    rules: ProgramRules,
    records: Records<'m>,
}

impl<'m> SignaturePrograms<'m> {
    pub fn read(bytes: &'m [u8]) -> Result<Self, ProgramsMalformed> {
        let (mut header, records) = Records::read(bytes)?.split_first()?;
        let rules = rules_of(&mut header)?;
        Ok(Self { rules, records })
    }

    #[must_use]
    pub fn rules(&self) -> &ProgramRules {
        &self.rules
    }

    #[must_use]
    pub fn count(&self) -> u32 {
        self.records.record_count()
    }

    pub fn programs(
        &self,
    ) -> impl Iterator<Item = Result<ProgramRecord<'m>, ProgramsMalformed>> + 'm {
        self.records
            .each()
            .map(|record| record.map_err(ProgramsMalformed::from).and_then(program_of))
    }

    pub fn index(&self) -> Result<ProgramIndex<'m>, ProgramsMalformed> {
        let programs = self
            .programs()
            .zip((0..).map(SignatureProgramId))
            .map(|(program, id)| program.and_then(|program| IndexedProgram::of(id, program)))
            .collect::<Result<Vec<_>, _>>()?;
        if u32::try_from(programs.len()).ok() != Some(self.count()) {
            return Err(ProgramsMalformed);
        }
        let triggerless_hooks_not_proven_inert = programs
            .iter()
            .enumerate()
            .filter(|(_, program)| {
                !program.triggered
                    && !program.proven_inert
                    && program.kind.hook_objects() != HookObjects::None
            })
            .map(|(index, _)| index)
            .collect();
        let hooks = programs
            .iter()
            .enumerate()
            .filter(|(_, program)| program.kind.hook_objects() != HookObjects::None)
            .map(|(index, _)| index)
            .collect();
        Ok(ProgramIndex {
            rules: self.rules.clone(),
            programs,
            triggerless_hooks_not_proven_inert,
            hooks,
        })
    }
}

pub struct ProgramIndex<'m> {
    rules: ProgramRules,
    programs: Vec<IndexedProgram<'m>>,
    triggerless_hooks_not_proven_inert: Vec<usize>,
    hooks: Vec<usize>,
}

impl<'m> ProgramIndex<'m> {
    #[must_use]
    pub fn rules(&self) -> &ProgramRules {
        &self.rules
    }

    #[must_use]
    pub fn program(&self, id: SignatureProgramId) -> Option<&IndexedProgram<'m>> {
        self.programs.get(usize::try_from(id.0).ok()?)
    }
    pub fn programs(&self) -> impl Iterator<Item = &IndexedProgram<'m>> {
        self.programs.iter()
    }

    pub fn hooks(
        &self,
        kind: ProgramKind,
    ) -> impl Iterator<Item = (SignatureProgramId, &IndexedProgram<'m>)> {
        self.hooks
            .iter()
            .filter_map(|index| {
                let id = SignatureProgramId(u32::try_from(*index).ok()?);
                Some((id, self.programs.get(*index)?))
            })
            .filter(move |(_, program)| program.kind == kind)
    }

    pub fn triggerless_hooks_not_proven_inert(&self) -> impl Iterator<Item = &IndexedProgram<'m>> {
        self.triggerless_hooks_not_proven_inert
            .iter()
            .filter_map(|index| self.programs.get(*index))
    }
}

pub struct IndexedProgram<'m> {
    pub id: SignatureProgramId,
    pub identifier: &'m str,
    pub kind: ProgramKind,
    pub from_signed_container: bool,
    pub triggered: bool,
    pub proven_inert: bool,
    pub code: Option<ProgramCode<'m>>,
}

impl<'m> IndexedProgram<'m> {
    fn of(id: SignatureProgramId, record: ProgramRecord<'m>) -> Result<Self, ProgramsMalformed> {
        Ok(Self {
            id,
            identifier: record.identifier,
            kind: record.kind,
            from_signed_container: record.from_signed_container,
            triggered: record.triggered,
            proven_inert: record.proven_inert,
            code: record.body.as_ref().map(BodyView::code).transpose()?,
        })
    }
}

pub struct ProgramCode<'m> {
    pub globals: GlobalsView<'m>,
    functions: Vec<FunctionView<'m>>,
}

impl<'m> ProgramCode<'m> {
    #[must_use]
    pub fn function(&self, index: u32) -> Option<&FunctionView<'m>> {
        self.functions.get(usize::try_from(index).ok()?)
    }

    #[must_use]
    pub fn function_count(&self) -> usize {
        self.functions.len()
    }
}

fn signed(value: u32) -> i32 {
    value.cast_signed()
}

fn rules_of(fields: &mut FieldReader<'_>) -> Result<ProgramRules, ProgramsMalformed> {
    let pointers = PointerNumbering {
        globals: signed(fields.u32()?),
        first_buffer: signed(fields.u32()?),
        first_frame: signed(fields.u32()?),
        frame_step: signed(fields.u32()?),
        renumbered_on_return: fields.flag()?,
    };
    let most_active_frames = fields.u32()?;
    let largest_frame = fields.u32()?;
    let largest_buffer = fields.u32()?;
    let mut facts = Vec::new();
    for _ in 0..fields.count(12)? {
        let number = signed(fields.u32()?);
        let bytes = fields.u32()?;
        facts.push(FactRegion {
            number,
            bytes,
            fields: fact_fields_of(fields)?,
        });
    }
    let section_record = SectionRecord {
        bytes: fields.u32()?,
        fields: fact_fields_of(fields)?,
    };
    let instruction_record = instruction_record_of(fields)?;
    let name_classes = name_classes_of(fields)?;
    let hooks = hook_rules_of(fields)?;
    fields.finish()?;
    let rules = ProgramRules {
        pointers,
        facts,
        section_record,
        instruction_record,
        largest_buffer,
        most_active_frames,
        largest_frame,
        name_classes,
        hooks,
    };
    if numbering_is_apart(&rules)
        && rules.section_record.is_within_the_largest()
        && rules
            .instruction_record
            .describes_every_operation_within_its_bytes()
        && fields_fit_their_regions(&rules)
        && rules.name_classes.prefixes_are_named()
        && rules.hooks.name_classes.prefixes_are_named()
        && rules.hooks.content_kinds.numbers_ascend()
    {
        Ok(rules)
    } else {
        Err(ProgramsMalformed)
    }
}

fn hook_rules_of(fields: &mut FieldReader<'_>) -> Result<HookRules, ProgramsMalformed> {
    let stops = fields.flag()?;
    let result = fields.u32()?;
    Ok(HookRules {
        result_that_stops: stops.then_some(result),
        hand_back_answers: HandBackAnswers {
            scanned: fields.u32()?,
            too_deep: fields.u32()?,
            passed_over: fields.u32()?,
            passed_over_from: fields.u32()?,
        },
        host_description: fields.bytes()?.to_vec(),
        content_kinds: content_kinds_of(fields)?,
        name_classes: name_classes_of(fields)?,
        host_answers: HostAnswers {
            scan_settings: settings_answer_of(fields)?,
            database_settings: settings_answer_of(fields)?,
            origins: OriginAnswers {
                as_given: fields.u32()?,
                found_inside_another: fields.u32()?,
                unpacked: fields.u32()?,
            },
            number: numbers_recognised_of(fields)?,
            number_pair: numbers_recognised_of(fields)?,
            length_no_text_has: fields.u32()?,
            host_words: host_words_of(fields)?,
        },
    })
}

fn settings_answer_of(fields: &mut FieldReader<'_>) -> Result<SettingsAnswer, ProgramsMalformed> {
    let always = fields.u32()?;
    let mut in_force = Vec::new();
    for _ in 0..fields.count(5)? {
        in_force.push(SettingBits {
            setting: decoded(&SETTINGS_IN_FORCE, fields.byte()?)?,
            bits: fields.u32()?,
        });
    }
    Ok(SettingsAnswer { always, in_force })
}

fn host_words_of(fields: &mut FieldReader<'_>) -> Result<Vec<HostWord>, ProgramsMalformed> {
    let mut words = Vec::new();
    for _ in 0..fields.count(8)? {
        let offset = fields.u32()?;
        let mut masks = Vec::new();
        for _ in 0..fields.count(4)? {
            masks.push(fields.u32()?);
        }
        words.push(HostWord {
            offset,
            fields: masks,
        });
    }
    Ok(words)
}

fn numbers_recognised_of(
    fields: &mut FieldReader<'_>,
) -> Result<NumbersRecognised, ProgramsMalformed> {
    let mut numbers = Vec::new();
    for _ in 0..fields.count(4)? {
        numbers.push(fields.u32()?);
    }
    Ok(NumbersRecognised {
        numbers,
        recognised: fields.u32()?,
        otherwise: fields.u32()?,
    })
}

fn content_kinds_of(fields: &mut FieldReader<'_>) -> Result<ContentKinds, ProgramsMalformed> {
    let last_number = fields.u32()?;
    let mut by_ascending_number = Vec::new();
    for _ in 0..fields.count(6)? {
        by_ascending_number.push((fields.u32()?, scanned_as_from_code(fields.u16()?)?));
    }
    Ok(ContentKinds {
        by_ascending_number,
        last_number,
    })
}

fn instruction_record_of(
    fields: &mut FieldReader<'_>,
) -> Result<X86InstructionRecord, ProgramsMalformed> {
    let bytes = fields.u32()?;
    let mut operation_numbers = Vec::new();
    for _ in 0..fields.count(2)? {
        operation_numbers.push(fields.u16()?);
    }
    let mut numbers_and_places = X86InstructionRecord::default().numbers_and_places();
    for value in &mut numbers_and_places {
        *value = fields.byte()?;
    }
    Ok(X86InstructionRecord::of(
        bytes,
        operation_numbers,
        numbers_and_places,
    ))
}

fn fact_fields_of(fields: &mut FieldReader<'_>) -> Result<Vec<FactField>, ProgramsMalformed> {
    let mut fact_fields = Vec::new();
    for _ in 0..fields.count(18)? {
        fact_fields.push(FactField {
            fact: decoded(&FACTS, fields.byte()?)?,
            offset: fields.u32()?,
            width: width_of(fields.byte()?)?,
            count: fields.u32()?,
            absent: fields.u64()?,
        });
    }
    Ok(fact_fields)
}

fn name_classes_of(fields: &mut FieldReader<'_>) -> Result<NameClasses, ProgramsMalformed> {
    let class_of_code = |code| indicator_from_code(code).ok_or(ProgramsMalformed);
    let mut by_prefix = Vec::new();
    for _ in 0..fields.count(5)? {
        by_prefix.push(PrefixClass {
            prefix: fields.bytes()?.to_vec(),
            indicator: class_of_code(fields.byte()?)?,
        });
    }
    Ok(NameClasses {
        by_prefix,
        otherwise: class_of_code(fields.byte()?)?,
    })
}

fn fields_fit_their_regions(rules: &ProgramRules) -> bool {
    let fit = |fields: &[FactField], bytes: u32| {
        fields.iter().all(|field| {
            field
                .count
                .checked_mul(field.width.bytes())
                .and_then(|span| span.checked_add(field.offset))
                .is_some_and(|end| end <= bytes)
        })
    };
    rules
        .facts
        .iter()
        .all(|region| fit(&region.fields, region.bytes))
        && fit(&rules.section_record.fields, rules.section_record.bytes)
}

fn numbering_is_apart(rules: &ProgramRules) -> bool {
    let pointers = rules.pointers;
    pointers.first_frame < 0
        && pointers.frame_step < 0
        && pointers.globals > 0
        && pointers.first_buffer > 0
        && rules.facts.iter().all(|region| region.number > 0)
        && numbers_below_buffers_are_distinct(rules)
}

fn numbers_below_buffers_are_distinct(rules: &ProgramRules) -> bool {
    let mut numbers: Vec<i32> = rules.facts.iter().map(|region| region.number).collect();
    numbers.push(rules.pointers.globals);
    let below_buffers = numbers
        .iter()
        .all(|number| *number < rules.pointers.first_buffer);
    numbers.sort_unstable();
    let count = numbers.len();
    numbers.dedup();
    below_buffers && numbers.len() == count
}

#[derive(Clone, Copy)]
pub struct ProgramRecord<'m> {
    pub identifier: &'m str,
    pub kind: ProgramKind,
    pub from_signed_container: bool,
    pub triggered: bool,
    pub proven_inert: bool,
    pub body: Option<BodyView<'m>>,
}

#[derive(Clone, Copy)]
pub struct GlobalsView<'m> {
    pub length: u32,
    span_count: usize,
    spans: &'m [u8],
}

impl<'m> GlobalsView<'m> {
    pub fn spans(&self) -> impl Iterator<Item = Result<(u32, &'m [u8]), ProgramsMalformed>> + 'm {
        let mut fields = FieldReader::over(self.spans);
        let length = self.length;
        let mut framed = true;
        (0..self.span_count).map_while(move |_| {
            if !framed {
                return None;
            }
            let span = span_of(&mut fields, length);
            framed = span.is_ok();
            Some(span)
        })
    }
}

fn span_of<'m>(
    fields: &mut FieldReader<'m>,
    length: u32,
) -> Result<(u32, &'m [u8]), ProgramsMalformed> {
    let offset = fields.u32()?;
    let bytes = fields.bytes()?;
    if span_within(length, offset, bytes.len()) {
        Ok((offset, bytes))
    } else {
        Err(ProgramsMalformed)
    }
}

fn globals_of(length: u32, spans: &[u8]) -> Result<GlobalsView<'_>, ProgramsMalformed> {
    let mut fields = FieldReader::over(spans);
    let span_count = fields.count(8)?;
    let globals = GlobalsView {
        length,
        span_count,
        spans: fields.rest(),
    };
    let mut walked = FieldReader::over(globals.spans);
    for _ in 0..span_count {
        span_of(&mut walked, length)?;
    }
    walked.finish()?;
    Ok(globals)
}

#[derive(Clone, Copy)]
pub struct BodyView<'m> {
    pub globals: GlobalsView<'m>,
    function_count: u32,
    functions: &'m [u8],
}

impl<'m> BodyView<'m> {
    #[must_use]
    pub fn function_count(&self) -> u32 {
        self.function_count
    }

    pub fn functions(
        &self,
    ) -> impl Iterator<Item = Result<FunctionView<'m>, ProgramsMalformed>> + 'm {
        let mut fields = FieldReader::over(self.functions);
        let mut framed = true;
        (0..self.function_count).map_while(move |_| {
            if !framed {
                return None;
            }
            let bytes = fields.bytes().map_err(ProgramsMalformed::from);
            framed = bytes.is_ok();
            Some(bytes.and_then(function_of))
        })
    }

    pub fn code(&self) -> Result<ProgramCode<'m>, ProgramsMalformed> {
        Ok(ProgramCode {
            globals: self.globals,
            functions: self.functions().collect::<Result<Vec<_>, _>>()?,
        })
    }

    pub fn function(&self, index: u32) -> Result<FunctionView<'m>, ProgramsMalformed> {
        self.functions()
            .nth(usize::try_from(index).map_err(|_| ProgramsMalformed)?)
            .ok_or(ProgramsMalformed)?
    }
}

#[derive(Clone, Copy)]
pub struct FunctionView<'m> {
    pub frame_bytes: u32,
    pub constants_at: u32,
    constants: &'m [u8],
    instructions: &'m [InstructionEntry],
    arguments: &'m [ArgumentEntry],
}

impl FunctionView<'_> {
    pub fn constants(&self) -> impl Iterator<Item = u64> + '_ {
        constants_in(self.constants)
    }

    #[must_use]
    pub fn instruction_count(&self) -> usize {
        self.instructions.len()
    }

    #[must_use]
    pub fn argument_count(&self) -> u32 {
        u32::try_from(self.arguments.len()).unwrap_or(u32::MAX)
    }

    pub fn instruction(&self, index: u32) -> Result<Instruction, ProgramsMalformed> {
        self.record(index).ok_or(ProgramsMalformed)?.instruction()
    }

    #[inline]
    #[must_use]
    pub fn record(&self, index: u32) -> Option<InstructionRecord<'_>> {
        let entry = self.instructions.get(usize::try_from(index).ok()?)?;
        Some(InstructionRecord { entry })
    }

    #[must_use]
    pub fn arguments(&self, range: ArgumentRange) -> Option<Arguments<'_>> {
        if range.count == 0 {
            return Some(Arguments { entries: &[] });
        }
        let first = usize::try_from(range.first).ok()?;
        let end = first.checked_add(usize::try_from(range.count).ok()?)?;
        Some(Arguments {
            entries: self.arguments.get(first..end)?,
        })
    }

    pub fn argument(&self, index: u32) -> Result<Argument, ProgramsMalformed> {
        let index = usize::try_from(index).map_err(|_| ProgramsMalformed)?;
        argument_of(self.arguments.get(index).ok_or(ProgramsMalformed)?)
    }
}

fn fits_its_frame(instruction: &Instruction, frame_bytes: u32) -> bool {
    frame_values_of(instruction).is_some_and(|values| {
        values.iter().all(|(operand, width)| match operand {
            Operand::Frame(offset) => {
                offset.is_multiple_of(width.bytes())
                    && offset
                        .checked_add(width.bytes())
                        .is_some_and(|end| end <= frame_bytes)
            }
            Operand::FrameAddress(_) | Operand::Global(_) | Operand::Zero => true,
        })
    })
}

fn frame_values_of(instruction: &Instruction) -> Option<[(Operand, Width); 4]> {
    let unused = (Operand::Zero, Width::Byte);
    let written = |destination, width| (Operand::Frame(destination), width);
    Some(match *instruction {
        Instruction::Arithmetic {
            width,
            destination,
            left,
            right,
            ..
        }
        | Instruction::Shift {
            width,
            destination,
            value: left,
            amount: right,
            ..
        } => [
            (left, width),
            (right, width),
            written(destination, width),
            unused,
        ],
        Instruction::Compare {
            width,
            destination,
            left,
            right,
            ..
        } => [
            (left, width),
            (right, width),
            written(destination, Width::Byte),
            unused,
        ],
        Instruction::Select {
            width,
            destination,
            condition,
            if_set,
            if_clear,
        } => [
            (condition, Width::Bit),
            (if_set, width),
            (if_clear, width),
            written(destination, width),
        ],
        Instruction::Copy {
            width,
            destination,
            source,
        }
        | Instruction::ByteSwap {
            width,
            destination,
            source,
        } => [(source, width), written(destination, width), unused, unused],
        Instruction::Resize {
            from,
            to,
            destination,
            source,
        }
        | Instruction::SignExtend {
            from,
            to,
            destination,
            source,
            ..
        } => [(source, from), written(destination, to), unused, unused],
        Instruction::Constant {
            width, destination, ..
        } => [written(destination, width), unused, unused, unused],
        Instruction::Branch { condition, .. } => [(condition, Width::Bit), unused, unused, unused],
        Instruction::Return { width, value } => [(value, width), unused, unused, unused],
        Instruction::ElementAddress { .. }
        | Instruction::MemberAddress { .. }
        | Instruction::Load { .. }
        | Instruction::Store { .. }
        | Instruction::FillMemory { .. }
        | Instruction::CopyMemory { .. }
        | Instruction::CompareMemory { .. }
        | Instruction::Jump { .. }
        | Instruction::Call { .. }
        | Instruction::Host { .. }
        | Instruction::ReturnNothing
        | Instruction::Abort => return None,
    })
}

fn constants_in(bytes: &[u8]) -> impl Iterator<Item = u64> + '_ {
    bytes
        .as_chunks::<8>()
        .0
        .iter()
        .map(|chunk| u64::from_le_bytes(*chunk))
}

fn argument_of(entry: &ArgumentEntry) -> Result<Argument, ProgramsMalformed> {
    Ok(Argument {
        value: operand_of(entry.value),
        width: width_of(entry.width)?,
        to: entry.to.get(),
    })
}

#[derive(Clone, Copy)]
pub struct Arguments<'f> {
    entries: &'f [ArgumentEntry],
}

impl Arguments<'_> {
    #[must_use]
    pub fn count(&self) -> usize {
        self.entries.len()
    }

    pub fn get(&self, index: usize) -> Result<Argument, ProgramsMalformed> {
        argument_of(self.entries.get(index).ok_or(ProgramsMalformed)?)
    }

    #[must_use]
    pub fn value(&self, index: usize) -> Option<Operand> {
        Some(operand_of(self.entries.get(index)?.value))
    }

    pub fn each(&self) -> impl Iterator<Item = Result<Argument, ProgramsMalformed>> + '_ {
        self.entries.iter().map(argument_of)
    }
}

fn function_of(bytes: &[u8]) -> Result<FunctionView<'_>, ProgramsMalformed> {
    let mut fields = FieldReader::over(bytes);
    let frame_bytes = fields.u32()?;
    let constants_at = fields.u32()?;
    let constants = fields.bytes()?;
    if constants.len() % 8 != 0 {
        return Err(ProgramsMalformed);
    }
    let instructions =
        <[InstructionEntry]>::ref_from_bytes(fields.bytes()?).map_err(|_| ProgramsMalformed)?;
    let arguments =
        <[ArgumentEntry]>::ref_from_bytes(fields.bytes()?).map_err(|_| ProgramsMalformed)?;
    fields.finish()?;
    Ok(FunctionView {
        frame_bytes,
        constants_at,
        constants,
        instructions,
        arguments,
    })
}

fn program_of(mut fields: FieldReader<'_>) -> Result<ProgramRecord<'_>, ProgramsMalformed> {
    let identifier = fields.text()?;
    let kind = decoded(&KINDS, fields.byte()?)?;
    let from_signed_container = fields.flag()?;
    let triggered = fields.flag()?;
    let proven_inert = fields.flag()?;
    let body = if fields.flag()? {
        let length = fields.u32()?;
        let globals = globals_of(length, fields.bytes()?)?;
        let function_count = u32::try_from(fields.count(4)?).map_err(|_| ProgramsMalformed)?;
        let functions = fields.rest();
        let mut framing = FieldReader::over(functions);
        for _ in 0..function_count {
            framing.bytes()?;
        }
        framing.finish()?;
        Some(BodyView {
            globals,
            function_count,
            functions,
        })
    } else {
        fields.finish()?;
        None
    };
    Ok(ProgramRecord {
        identifier,
        kind,
        from_signed_container,
        triggered,
        proven_inert,
        body,
    })
}
