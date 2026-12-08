#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ProgramOperation {
    Add,
    Subtract,
    Multiply,
    UnsignedDivide,
    SignedDivide,
    UnsignedRemainder,
    SignedRemainder,
    ShiftLeft,
    LogicalShiftRight,
    ArithmeticShiftRight,
    And,
    Or,
    Xor,
    Truncate,
    SignExtend,
    ZeroExtend,
    Branch,
    Jump,
    Return,
    ReturnVoid,
    CompareEqual,
    CompareNotEqual,
    CompareUnsignedGreater,
    CompareUnsignedGreaterOrEqual,
    CompareUnsignedLess,
    CompareUnsignedLessOrEqual,
    CompareSignedGreater,
    CompareSignedGreaterOrEqual,
    CompareSignedLessOrEqual,
    CompareSignedLess,
    Select,
    CallFunction,
    CallApi,
    Copy,
    ElementPointer,
    ElementPointerFromStart,
    ElementPointerNested,
    Store,
    Load,
    MemorySet,
    MemoryCopy,
    MemoryMove,
    MemoryCompare,
    IsBigEndian,
    Abort,
    ByteSwap16,
    ByteSwap32,
    ByteSwap64,
    PointerDifference32,
    PointerToInteger64,
}

impl ProgramOperation {
    #[must_use]
    pub fn writes_destination(self) -> bool {
        match self {
            Self::Add
            | Self::Subtract
            | Self::Multiply
            | Self::UnsignedDivide
            | Self::SignedDivide
            | Self::UnsignedRemainder
            | Self::SignedRemainder
            | Self::ShiftLeft
            | Self::LogicalShiftRight
            | Self::ArithmeticShiftRight
            | Self::And
            | Self::Or
            | Self::Xor
            | Self::Truncate
            | Self::SignExtend
            | Self::ZeroExtend
            | Self::CompareEqual
            | Self::CompareNotEqual
            | Self::CompareUnsignedGreater
            | Self::CompareUnsignedGreaterOrEqual
            | Self::CompareUnsignedLess
            | Self::CompareUnsignedLessOrEqual
            | Self::CompareSignedGreater
            | Self::CompareSignedGreaterOrEqual
            | Self::CompareSignedLessOrEqual
            | Self::CompareSignedLess
            | Self::Select
            | Self::CallFunction
            | Self::CallApi
            | Self::ElementPointer
            | Self::ElementPointerFromStart
            | Self::ElementPointerNested
            | Self::Load
            | Self::MemoryCompare
            | Self::IsBigEndian
            | Self::ByteSwap16
            | Self::ByteSwap32
            | Self::ByteSwap64
            | Self::PointerDifference32
            | Self::PointerToInteger64 => true,
            Self::Branch
            | Self::Jump
            | Self::Return
            | Self::ReturnVoid
            | Self::Copy
            | Self::Store
            | Self::MemorySet
            | Self::MemoryCopy
            | Self::MemoryMove
            | Self::Abort => false,
        }
    }

    pub const ALL: [Self; 50] = [
        Self::Add,
        Self::Subtract,
        Self::Multiply,
        Self::UnsignedDivide,
        Self::SignedDivide,
        Self::UnsignedRemainder,
        Self::SignedRemainder,
        Self::ShiftLeft,
        Self::LogicalShiftRight,
        Self::ArithmeticShiftRight,
        Self::And,
        Self::Or,
        Self::Xor,
        Self::Truncate,
        Self::SignExtend,
        Self::ZeroExtend,
        Self::Branch,
        Self::Jump,
        Self::Return,
        Self::ReturnVoid,
        Self::CompareEqual,
        Self::CompareNotEqual,
        Self::CompareUnsignedGreater,
        Self::CompareUnsignedGreaterOrEqual,
        Self::CompareUnsignedLess,
        Self::CompareUnsignedLessOrEqual,
        Self::CompareSignedGreater,
        Self::CompareSignedGreaterOrEqual,
        Self::CompareSignedLessOrEqual,
        Self::CompareSignedLess,
        Self::Select,
        Self::CallFunction,
        Self::CallApi,
        Self::Copy,
        Self::ElementPointer,
        Self::ElementPointerFromStart,
        Self::ElementPointerNested,
        Self::Store,
        Self::Load,
        Self::MemorySet,
        Self::MemoryCopy,
        Self::MemoryMove,
        Self::MemoryCompare,
        Self::IsBigEndian,
        Self::Abort,
        Self::ByteSwap16,
        Self::ByteSwap32,
        Self::ByteSwap64,
        Self::PointerDifference32,
        Self::PointerToInteger64,
    ];
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProgramType {
    Function { returns: u16, arguments: Vec<u16> },
    PackedStruct(Vec<u16>),
    Struct(Vec<u16>),
    Array { length: u32, element: u16 },
    Pointer(u16),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProgramGlobal {
    pub type_id: u16,
    pub initial: Vec<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProgramOperand {
    Value(u32),
    Constant(u32),
    Global(u32),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProgramConstant {
    pub value: u64,
    pub bits: u8,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProgramValue {
    pub type_id: u16,
    pub stack_allocated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProgramInstruction {
    pub operation: ProgramOperation,
    pub result_type: u16,
    pub destination: u32,
    pub operands: Vec<ProgramOperand>,
    pub blocks: Vec<u16>,
    pub callee: Option<u32>,
    pub type_operand: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProgramFunction {
    pub argument_count: u8,
    pub return_type: u16,
    pub values: Vec<ProgramValue>,
    pub constants: Vec<ProgramConstant>,
    pub blocks: Vec<Vec<ProgramInstruction>>,
}
