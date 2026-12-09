use zerocopy::little_endian::U32;
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

use crate::model::{Indicator, SignatureProgramId};
use crate::names::{indicator_code, indicator_from_code};
use crate::object_kind::ObjectKind;
use crate::record_codec::{
    FieldReader, RecordFields, RecordMalformed, RecordTooLarge, RecordWriter, Records,
};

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
    OfKind(ObjectKind),
    Every,
    None,
}

impl ProgramKind {
    #[must_use]
    pub const fn hook_objects(self) -> HookObjects {
        match self {
            Self::ExecutableUnpacker | Self::EveryExecutable => {
                HookObjects::OfKind(ObjectKind::WindowsExecutable)
            }
            Self::Pdf => HookObjects::OfKind(ObjectKind::Pdf),
            Self::ElfUnpacker => HookObjects::OfKind(ObjectKind::Elf),
            Self::MachOUnpacker => HookObjects::OfKind(ObjectKind::MachO),
            Self::BeforeClassification => HookObjects::Every,
            Self::Logical | Self::Startup => HookObjects::None,
        }
    }

    #[must_use]
    pub fn hooks_into(self, kind: Option<ObjectKind>) -> bool {
        match (self.hook_objects(), kind) {
            (HookObjects::Every, _) => true,
            (HookObjects::OfKind(wanted), Some(kind)) => wanted == kind,
            (HookObjects::OfKind(_), None) | (HookObjects::None, _) => false,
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
    pub body: Option<ProgramBody>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fact {
    SubsignatureCount,
    SubsignatureFirstOffset,
    ObjectLength,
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PointerNumbering {
    pub globals: i32,
    pub first_buffer: i32,
    pub first_frame: i32,
    pub frame_step: i32,
    pub renumbered_on_return: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProgramRules {
    pub pointers: PointerNumbering,
    pub facts: Vec<FactRegion>,
    pub most_active_frames: u32,
    pub largest_frame: u32,
    pub name_classes: NameClasses,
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
const HOST_CALLS: [HostCall; 9] = [
    HostCall::ReadObject,
    HostCall::SeekObject,
    HostCall::FindInObject,
    HostCall::FindInObjectWithin,
    HostCall::ObjectByteAt,
    HostCall::ReadNumber,
    HostCall::ReportDetection,
    HostCall::CheckText,
    HostCall::CheckTextNotEmpty,
];
const FACTS: [Fact; 3] = [
    Fact::SubsignatureCount,
    Fact::SubsignatureFirstOffset,
    Fact::ObjectLength,
];
const KINDS: [ProgramKind; 8] = ProgramKind::ALL;

const OPERAND_FRAME: u32 = 0;
const OPERAND_FRAME_ADDRESS: u32 = 1 << 30;
const OPERAND_GLOBAL: u32 = 2 << 30;
const OPERAND_ZERO: u32 = 3 << 30;
const OPERAND_TAG: u32 = 3 << 30;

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
    d: U32,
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
    EmptyNamePrefix,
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

fn decoded<T: Copy>(table: &[T], code: u8) -> Result<T, ProgramsMalformed> {
    table
        .get(usize::from(code))
        .copied()
        .ok_or(ProgramsMalformed)
}

fn width_code(width: Width) -> u8 {
    position(&Width::ALL, &width)
}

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

fn encode(instruction: &Instruction) -> Result<InstructionEntry, ProgramsNotBuilt> {
    let [a, b, c] = slots(instruction)?;
    Ok(InstructionEntry {
        op: op_code(instruction),
        variant: variant_code(instruction),
        width: width_field(instruction),
        extra: extra_field(instruction),
        destination: U32::new(destination_of(instruction)),
        a,
        b,
        c,
        ..InstructionEntry::default()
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

fn decode(entry: &InstructionEntry) -> Result<Instruction, ProgramsMalformed> {
    match entry.op {
        OP_ARITHMETIC | OP_SHIFT | OP_COMPARE | OP_SELECT => decode_calculation(entry),
        OP_COPY | OP_RESIZE | OP_SIGN_EXTEND | OP_CONSTANT | OP_BYTE_SWAP => {
            decode_value_move(entry)
        }
        OP_ELEMENT_ADDRESS | OP_MEMBER_ADDRESS | OP_LOAD | OP_STORE | OP_FILL_MEMORY
        | OP_COPY_MEMORY | OP_COMPARE_MEMORY => decode_memory_access(entry),
        _ => decode_control(entry),
    }
}

fn slot_operands(entry: &InstructionEntry) -> (Operand, Operand, Operand) {
    (
        operand_of(entry.a),
        operand_of(entry.b),
        operand_of(entry.c),
    )
}

fn decode_calculation(entry: &InstructionEntry) -> Result<Instruction, ProgramsMalformed> {
    let destination = entry.destination.get();
    let width = width_of(entry.width)?;
    let (a, b, c) = slot_operands(entry);
    Ok(match entry.op {
        OP_ARITHMETIC => Instruction::Arithmetic {
            operation: decoded(&ARITHMETIC, entry.variant)?,
            width,
            destination,
            left: a,
            right: b,
        },
        OP_SHIFT => Instruction::Shift {
            shift: decoded(&SHIFTS, entry.variant)?,
            width,
            widest_amount: entry.extra,
            destination,
            value: a,
            amount: b,
        },
        OP_COMPARE => Instruction::Compare {
            comparison: decoded(&COMPARISONS, entry.variant)?,
            width,
            destination,
            left: a,
            right: b,
        },
        OP_SELECT => Instruction::Select {
            width,
            destination,
            condition: a,
            if_set: b,
            if_clear: c,
        },
        _ => return Err(ProgramsMalformed),
    })
}

fn decode_value_move(entry: &InstructionEntry) -> Result<Instruction, ProgramsMalformed> {
    let destination = entry.destination.get();
    let width = width_of(entry.width)?;
    let source = operand_of(entry.a);
    Ok(match entry.op {
        OP_COPY => Instruction::Copy {
            width,
            destination,
            source,
        },
        OP_RESIZE => Instruction::Resize {
            from: width_of(entry.extra)?,
            to: width,
            destination,
            source,
        },
        OP_SIGN_EXTEND => Instruction::SignExtend {
            from: width_of(entry.extra)?,
            sign_bit: entry.variant,
            to: width,
            destination,
            source,
        },
        OP_CONSTANT => Instruction::Constant {
            width,
            destination,
            value: entry.a.get(),
        },
        OP_BYTE_SWAP => Instruction::ByteSwap {
            width,
            destination,
            source,
        },
        _ => return Err(ProgramsMalformed),
    })
}

fn decode_memory_access(entry: &InstructionEntry) -> Result<Instruction, ProgramsMalformed> {
    let destination = entry.destination.get();
    let width = || width_of(entry.width);
    let (a, b, c) = slot_operands(entry);
    Ok(match entry.op {
        OP_ELEMENT_ADDRESS => Instruction::ElementAddress {
            destination,
            base: a,
            index: b,
            index_width: width()?,
            scale: entry.c.get(),
        },
        OP_MEMBER_ADDRESS => Instruction::MemberAddress {
            destination,
            base: a,
            offset: entry.b.get(),
        },
        OP_LOAD => Instruction::Load {
            width: width()?,
            destination,
            address: a,
        },
        OP_STORE => Instruction::Store {
            width: width()?,
            value: a,
            address: b,
        },
        OP_FILL_MEMORY => Instruction::FillMemory {
            address: a,
            value: b,
            length: c,
            length_width: width()?,
        },
        OP_COPY_MEMORY => Instruction::CopyMemory {
            to: a,
            from: b,
            length: c,
            length_width: width()?,
        },
        OP_COMPARE_MEMORY => Instruction::CompareMemory {
            width: width()?,
            destination,
            left: a,
            right: b,
            length: c,
            length_width: width_of(entry.extra)?,
        },
        _ => return Err(ProgramsMalformed),
    })
}

fn decode_control(entry: &InstructionEntry) -> Result<Instruction, ProgramsMalformed> {
    let destination = entry.destination.get();
    let width = || width_of(entry.width);
    let arguments = ArgumentRange {
        first: entry.b.get(),
        count: entry.c.get(),
    };
    Ok(match entry.op {
        OP_BRANCH => Instruction::Branch {
            condition: operand_of(entry.a),
            if_set: entry.b.get(),
            if_clear: entry.c.get(),
        },
        OP_JUMP => Instruction::Jump { to: entry.a.get() },
        OP_CALL => Instruction::Call {
            function: entry.a.get(),
            destination,
            arguments,
        },
        OP_HOST => Instruction::Host {
            call: decoded(&HOST_CALLS, entry.variant)?,
            width: width()?,
            destination,
            arguments,
        },
        OP_RETURN => Instruction::Return {
            width: width()?,
            value: operand_of(entry.a),
        },
        OP_RETURN_NOTHING => Instruction::ReturnNothing,
        OP_ABORT => Instruction::Abort,
        _ => return Err(ProgramsMalformed),
    })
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
        .count_of(rules.facts.len())?;
    for region in &rules.facts {
        fields
            .u32(region.number.cast_unsigned())
            .u32(region.bytes)
            .count_of(region.fields.len())?;
        for field in &region.fields {
            fields
                .byte(position(&FACTS, &field.fact))
                .u32(field.offset)
                .byte(width_code(field.width))
                .u32(field.count)
                .u64(field.absent);
        }
    }
    let classes = &rules.name_classes;
    fields.count_of(classes.by_prefix.len())?;
    for class in &classes.by_prefix {
        fields
            .bytes(&class.prefix)?
            .byte(indicator_code(class.indicator));
    }
    fields.byte(indicator_code(classes.otherwise));
    Ok(())
}

fn put_function(
    fields: &mut RecordFields,
    function: &ProgramFunction,
) -> Result<(), ProgramsNotBuilt> {
    let instructions = function
        .instructions
        .iter()
        .map(encode)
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
    if !fields_fit_their_regions(rules) {
        return Err(ProgramsNotBuilt::FactFieldBeyondRegion);
    }
    if !rules.name_classes.prefixes_are_named() {
        return Err(ProgramsNotBuilt::EmptyNamePrefix);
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
            .map(|program| program.and_then(IndexedProgram::of))
            .collect::<Result<Vec<_>, _>>()?;
        if u32::try_from(programs.len()).ok() != Some(self.count()) {
            return Err(ProgramsMalformed);
        }
        Ok(ProgramIndex {
            rules: self.rules.clone(),
            programs,
        })
    }
}

pub struct ProgramIndex<'m> {
    rules: ProgramRules,
    programs: Vec<IndexedProgram<'m>>,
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
}

pub struct IndexedProgram<'m> {
    pub identifier: &'m str,
    pub kind: ProgramKind,
    pub from_signed_container: bool,
    pub triggered: bool,
    pub code: Option<ProgramCode<'m>>,
}

impl<'m> IndexedProgram<'m> {
    fn of(record: ProgramRecord<'m>) -> Result<Self, ProgramsMalformed> {
        Ok(Self {
            identifier: record.identifier,
            kind: record.kind,
            from_signed_container: record.from_signed_container,
            triggered: record.triggered,
            code: record.body.as_ref().map(BodyView::code).transpose()?,
        })
    }
}

pub struct ProgramCode<'m> {
    pub globals: GlobalsView<'m>,
    functions: Vec<FunctionCode<'m>>,
}

impl<'m> ProgramCode<'m> {
    #[must_use]
    pub fn function(&self, index: u32) -> Option<&FunctionCode<'m>> {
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
    let mut facts = Vec::new();
    for _ in 0..fields.count(12)? {
        let number = signed(fields.u32()?);
        let bytes = fields.u32()?;
        let mut region_fields = Vec::new();
        for _ in 0..fields.count(18)? {
            region_fields.push(FactField {
                fact: decoded(&FACTS, fields.byte()?)?,
                offset: fields.u32()?,
                width: width_of(fields.byte()?)?,
                count: fields.u32()?,
                absent: fields.u64()?,
            });
        }
        facts.push(FactRegion {
            number,
            bytes,
            fields: region_fields,
        });
    }
    let name_classes = name_classes_of(fields)?;
    fields.finish()?;
    let rules = ProgramRules {
        pointers,
        facts,
        most_active_frames,
        largest_frame,
        name_classes,
    };
    if numbering_is_apart(&rules)
        && fields_fit_their_regions(&rules)
        && rules.name_classes.prefixes_are_named()
    {
        Ok(rules)
    } else {
        Err(ProgramsMalformed)
    }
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
    rules.facts.iter().all(|region| {
        region.fields.iter().all(|field| {
            field
                .count
                .checked_mul(field.width.bytes())
                .and_then(|span| span.checked_add(field.offset))
                .is_some_and(|end| end <= region.bytes)
        })
    })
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
            functions: self
                .functions()
                .map(|function| function.and_then(|function| function.decoded()))
                .collect::<Result<Vec<_>, _>>()?,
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
        let index = usize::try_from(index).map_err(|_| ProgramsMalformed)?;
        decode(self.instructions.get(index).ok_or(ProgramsMalformed)?)
    }

    pub fn argument(&self, index: u32) -> Result<Argument, ProgramsMalformed> {
        let index = usize::try_from(index).map_err(|_| ProgramsMalformed)?;
        argument_of(self.arguments.get(index).ok_or(ProgramsMalformed)?)
    }
}

impl<'m> FunctionView<'m> {
    fn decoded(&self) -> Result<FunctionCode<'m>, ProgramsMalformed> {
        let mut instructions = Vec::new();
        instructions
            .try_reserve_exact(self.instructions.len())
            .map_err(|_| ProgramsMalformed)?;
        for entry in self.instructions {
            let instruction = decode(entry)?;
            instructions.push(LoadedInstruction {
                instruction,
                fits_its_frame: fits_its_frame(&instruction, self.frame_bytes),
            });
        }
        let mut arguments = Vec::new();
        arguments
            .try_reserve_exact(self.arguments.len())
            .map_err(|_| ProgramsMalformed)?;
        for entry in self.arguments {
            arguments.push(argument_of(entry)?);
        }
        Ok(FunctionCode {
            frame_bytes: self.frame_bytes,
            constants_at: self.constants_at,
            constants: self.constants,
            instructions,
            arguments,
        })
    }
}

pub struct FunctionCode<'m> {
    pub frame_bytes: u32,
    pub constants_at: u32,
    constants: &'m [u8],
    instructions: Vec<LoadedInstruction>,
    arguments: Vec<Argument>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LoadedInstruction {
    pub instruction: Instruction,
    pub fits_its_frame: bool,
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

impl FunctionCode<'_> {
    pub fn constants(&self) -> impl Iterator<Item = u64> + '_ {
        constants_in(self.constants)
    }

    #[must_use]
    pub fn instructions(&self) -> &[LoadedInstruction] {
        &self.instructions
    }

    #[must_use]
    pub fn arguments(&self, range: ArgumentRange) -> Option<&[Argument]> {
        if range.count == 0 {
            return Some(&[]);
        }
        let first = usize::try_from(range.first).ok()?;
        let end = first.checked_add(usize::try_from(range.count).ok()?)?;
        self.arguments.get(first..end)
    }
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
        body,
    })
}
