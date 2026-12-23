use debar_image::X86Operation as Op;

use crate::instruction_decoding::{OperandSize, Register};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Width {
    Always(OperandSize),
    DoubleOrWord,
    FarPointer,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Template {
    Absent,
    Exactly(Register),
    General(u8, Width),
    GeneralInModeByte(Width),
    SegmentInModeByte,
    ControlInModeByte,
    DebugInModeByte,
    RegisterAtPlace,
    Place(Width),
    MemoryPlace(Width),
    Immediate(Width),
    Relative(Width),
    Offset(Width),
    One,
}

pub type Templates = [Template; 3];
pub type ChosenByModeByte = fn(u8) -> Option<(Op, Templates)>;

pub enum Described {
    Always(Op, Templates),
    ByOperandSize {
        double: Op,
        word: Op,
        templates: Templates,
    },
    ByModeByte(ChosenByModeByte),
}

use Described::{Always, ByModeByte};
use Template::{
    Absent, Exactly, General, GeneralInModeByte, Immediate, MemoryPlace, Offset, One, Place,
    RegisterAtPlace, Relative,
};

const BYTE: Width = Width::Always(OperandSize::Byte);
const WORD: Width = Width::Always(OperandSize::Word);
const DOUBLE: Width = Width::Always(OperandSize::Double);
const FAR_ALWAYS: Width = Width::Always(OperandSize::Far);
const QUAD: Width = Width::Always(OperandSize::Quad);
const FULL: Width = Width::DoubleOrWord;
const FAR: Width = Width::FarPointer;
const ACCUMULATOR: u8 = 0;
const COUNTER: u8 = 1;
const DATA: u8 = 2;

const ARITHMETIC: [Op; 8] = [
    Op::Add,
    Op::Or,
    Op::Adc,
    Op::Sbb,
    Op::And,
    Op::Sub,
    Op::Xor,
    Op::Cmp,
];
const JUMPS: [Op; 16] = [
    Op::Jo,
    Op::Jno,
    Op::Jc,
    Op::Jnc,
    Op::Jz,
    Op::Jnz,
    Op::Jbe,
    Op::Ja,
    Op::Js,
    Op::Jns,
    Op::Jp,
    Op::Jnp,
    Op::Jl,
    Op::Jge,
    Op::Jle,
    Op::Jg,
];
const MOVES: [Op; 16] = [
    Op::Cmovo,
    Op::Cmovno,
    Op::Cmovc,
    Op::Cmovnc,
    Op::Cmovz,
    Op::Cmovnz,
    Op::Cmovbe,
    Op::Cmova,
    Op::Cmovs,
    Op::Cmovns,
    Op::Cmovp,
    Op::Cmovnp,
    Op::Cmovl,
    Op::Cmovge,
    Op::Cmovle,
    Op::Cmovg,
];
const SETS: [Op; 16] = [
    Op::Seto,
    Op::Setno,
    Op::Setc,
    Op::Setnc,
    Op::Setz,
    Op::Setnz,
    Op::Setbe,
    Op::Seta,
    Op::Sets,
    Op::Setns,
    Op::Setp,
    Op::Setnp,
    Op::Setl,
    Op::Setge,
    Op::Setle,
    Op::Setg,
];

const fn no_operands(operation: Op) -> Described {
    Always(operation, [Absent; 3])
}

const fn one(operation: Op, operand: Template) -> Described {
    Always(operation, [operand, Absent, Absent])
}

const fn two(operation: Op, first: Template, second: Template) -> Described {
    Always(operation, [first, second, Absent])
}

const fn three(operation: Op, first: Template, second: Template, third: Template) -> Described {
    Always(operation, [first, second, third])
}

const fn sized(double: Op, word: Op) -> Described {
    Described::ByOperandSize {
        double,
        word,
        templates: [Absent; 3],
    }
}

fn of_condition(operations: &[Op; 16], opcode: u8) -> Option<Op> {
    operations.get(usize::from(opcode & 0xf)).copied()
}

const fn byte_or_full(opcode: u8) -> Width {
    if opcode & 1 == 0 { BYTE } else { FULL }
}

const fn segment(number: u8) -> Option<Template> {
    match Register::segment(number) {
        Some(register) => Some(Exactly(register)),
        None => None,
    }
}

pub fn one_byte_opcode(opcode: u8) -> Option<Described> {
    if opcode < 0x90 {
        opcode_below_0x90(opcode)
    } else {
        opcode_from_0x90(opcode)
    }
}

fn opcode_below_0x90(opcode: u8) -> Option<Described> {
    let low = opcode & 7;
    let width = byte_or_full(opcode);
    Some(match opcode {
        0x06 | 0x0e | 0x16 | 0x1e => one(Op::Push, segment(opcode >> 3)?),
        0x07 | 0x17 | 0x1f => one(Op::Pop, segment(opcode >> 3)?),
        0x27 => no_operands(Op::Daa),
        0x2f => no_operands(Op::Das),
        0x37 => no_operands(Op::Aaa),
        0x3f => no_operands(Op::Aas),
        0x00..=0x3f => arithmetic(opcode)?,
        0x40..=0x47 => one(Op::Inc, General(low, FULL)),
        0x48..=0x4f => one(Op::Dec, General(low, FULL)),
        0x50..=0x57 => one(Op::Push, General(low, FULL)),
        0x58..=0x5f => one(Op::Pop, General(low, FULL)),
        0x60 => sized(Op::Pushad, Op::Pusha),
        0x61 => sized(Op::Popad, Op::Popa),
        0x62 => two(Op::Bound, GeneralInModeByte(FULL), MemoryPlace(FULL)),
        0x63 => two(Op::Arpl, Place(WORD), GeneralInModeByte(WORD)),
        0x68 => one(Op::Push, Immediate(FULL)),
        0x69 => three(
            Op::Imul,
            GeneralInModeByte(FULL),
            Place(FULL),
            Immediate(FULL),
        ),
        0x6a => one(Op::Push, Immediate(BYTE)),
        0x6b => three(
            Op::Imul,
            GeneralInModeByte(FULL),
            Place(FULL),
            Immediate(BYTE),
        ),
        0x6c => no_operands(Op::Insb),
        0x6d => sized(Op::Insd, Op::Insw),
        0x6e => no_operands(Op::Outsb),
        0x6f => sized(Op::Outsd, Op::Outsw),
        0x70..=0x7f => one(of_condition(&JUMPS, opcode)?, Relative(BYTE)),
        0x80 | 0x82 => ByModeByte(|middle| {
            Some((
                *ARITHMETIC.get(usize::from(middle))?,
                [Place(BYTE), Immediate(BYTE), Absent],
            ))
        }),
        0x81 => ByModeByte(|middle| {
            Some((
                *ARITHMETIC.get(usize::from(middle))?,
                [Place(FULL), Immediate(FULL), Absent],
            ))
        }),
        0x83 => ByModeByte(|middle| {
            Some((
                *ARITHMETIC.get(usize::from(middle))?,
                [Place(FULL), Immediate(BYTE), Absent],
            ))
        }),
        0x84 | 0x85 => two(Op::Test, Place(width), GeneralInModeByte(width)),
        0x86 | 0x87 => two(Op::Xchg, Place(width), GeneralInModeByte(width)),
        0x88 | 0x89 => two(Op::Mov, Place(width), GeneralInModeByte(width)),
        0x8a | 0x8b => two(Op::Mov, GeneralInModeByte(width), Place(width)),
        0x8c => two(Op::Mov, Place(WORD), Template::SegmentInModeByte),
        0x8d => two(Op::Lea, GeneralInModeByte(FULL), MemoryPlace(FULL)),
        0x8e => two(Op::Mov, Template::SegmentInModeByte, Place(WORD)),
        0x8f => {
            ByModeByte(|middle| (middle == 0).then_some((Op::Pop, [Place(FULL), Absent, Absent])))
        }
        _ => return None,
    })
}

fn opcode_from_0x90(opcode: u8) -> Option<Described> {
    let low = opcode & 7;
    let width = byte_or_full(opcode);
    Some(match opcode {
        0x90 => no_operands(Op::Nop),
        0x91..=0x97 => two(Op::Xchg, General(low, FULL), General(ACCUMULATOR, FULL)),
        0x98 => sized(Op::Cwde, Op::Cbw),
        0x99 => sized(Op::Cdq, Op::Cwd),
        0x9a => one(Op::Call, Immediate(FAR)),
        0x9b => no_operands(Op::Fwait),
        0x9c => sized(Op::Pushfd, Op::Pushf),
        0x9d => sized(Op::Popfd, Op::Popf),
        0x9e => no_operands(Op::Sahf),
        0x9f => no_operands(Op::Lahf),
        0xa0 | 0xa1 => two(Op::Mov, General(ACCUMULATOR, width), Offset(width)),
        0xa2 | 0xa3 => two(Op::Mov, Offset(width), General(ACCUMULATOR, width)),
        0xa4 => no_operands(Op::Movsb),
        0xa5 => sized(Op::Movsd, Op::Movsw),
        0xa6 => no_operands(Op::Cmpsb),
        0xa7 => sized(Op::Cmpsd, Op::Cmpsw),
        0xa8 | 0xa9 => two(Op::Test, General(ACCUMULATOR, width), Immediate(width)),
        0xaa => no_operands(Op::Stosb),
        0xab => sized(Op::Stosd, Op::Stosw),
        0xac => no_operands(Op::Lodsb),
        0xad => sized(Op::Lodsd, Op::Lodsw),
        0xae => no_operands(Op::Scasb),
        0xaf => sized(Op::Scasd, Op::Scasw),
        0xb0..=0xb7 => two(Op::Mov, General(low, BYTE), Immediate(BYTE)),
        0xb8..=0xbf => two(Op::Mov, General(low, FULL), Immediate(FULL)),
        0xc2 => one(Op::Retn, Immediate(WORD)),
        0xc3 => no_operands(Op::Retn),
        0xc4 => two(Op::Les, GeneralInModeByte(FULL), MemoryPlace(FULL)),
        0xc5 => two(Op::Lds, GeneralInModeByte(FULL), MemoryPlace(FULL)),
        0xc6 => ByModeByte(|middle| {
            (middle == 0).then_some((Op::Mov, [Place(BYTE), Immediate(BYTE), Absent]))
        }),
        0xc7 => ByModeByte(|middle| {
            (middle == 0).then_some((Op::Mov, [Place(FULL), Immediate(FULL), Absent]))
        }),
        0xc8 => two(Op::Enter, Immediate(WORD), Immediate(BYTE)),
        0xc9 => no_operands(Op::Leave),
        0xca => one(Op::Retf, Immediate(WORD)),
        0xcb => no_operands(Op::Retf),
        0xcc => no_operands(Op::Int3),
        0xcd => one(Op::Int, Immediate(BYTE)),
        0xce => no_operands(Op::Into),
        0xcf => no_operands(Op::Iret),
        0xc0 => ByModeByte(|middle| shift(middle, BYTE, Immediate(BYTE))),
        0xc1 => ByModeByte(|middle| shift(middle, FULL, Immediate(BYTE))),
        0xd0 => ByModeByte(|middle| shift(middle, BYTE, One)),
        0xd1 => ByModeByte(|middle| shift(middle, FULL, One)),
        0xd2 => ByModeByte(|middle| shift(middle, BYTE, General(COUNTER, BYTE))),
        0xd3 => ByModeByte(|middle| shift(middle, FULL, General(COUNTER, BYTE))),
        0xd4 => one(Op::Aam, Immediate(BYTE)),
        0xd5 => one(Op::Aad, Immediate(BYTE)),
        0xd7 => no_operands(Op::Xlat),
        0xe0 => one(Op::Loopne, Relative(BYTE)),
        0xe1 => one(Op::Loope, Relative(BYTE)),
        0xe2 => one(Op::Loop, Relative(BYTE)),
        0xe3 => one(Op::Jecxz, Relative(BYTE)),
        0xe4 | 0xe5 => two(Op::In, General(ACCUMULATOR, width), Immediate(BYTE)),
        0xe6 | 0xe7 => two(Op::Out, Immediate(BYTE), General(ACCUMULATOR, width)),
        0xe8 => one(Op::Call, Relative(FULL)),
        0xe9 => one(Op::Jmp, Relative(FULL)),
        0xea => one(Op::Jmp, Immediate(FAR)),
        0xeb => one(Op::Jmp, Relative(BYTE)),
        0xec | 0xed => two(Op::In, General(ACCUMULATOR, width), General(DATA, WORD)),
        0xee | 0xef => two(Op::Out, General(DATA, WORD), General(ACCUMULATOR, width)),
        0xf0 => no_operands(Op::Lock),
        0xf2 => no_operands(Op::RepeatWhileNotEqual),
        0xf3 => no_operands(Op::RepeatWhileEqual),
        0xf4 => no_operands(Op::Hlt),
        0xf5 => no_operands(Op::Cmc),
        0xf6 => ByModeByte(|middle| test_or_one_operand_arithmetic(middle, BYTE)),
        0xf7 => ByModeByte(|middle| test_or_one_operand_arithmetic(middle, FULL)),
        0xf8 => no_operands(Op::Clc),
        0xf9 => no_operands(Op::Stc),
        0xfa => no_operands(Op::Cli),
        0xfb => no_operands(Op::Sti),
        0xfc => no_operands(Op::Cld),
        0xfd => no_operands(Op::Std),
        0xfe => ByModeByte(|middle| match middle {
            0 => Some((Op::Inc, [Place(BYTE), Absent, Absent])),
            1 => Some((Op::Dec, [Place(BYTE), Absent, Absent])),
            _ => None,
        }),
        0xff => ByModeByte(|middle| {
            let (operation, width) = match middle {
                0 => (Op::Inc, FULL),
                1 => (Op::Dec, FULL),
                2 => (Op::Call, FULL),
                3 => (Op::Call, FAR),
                4 => (Op::Jmp, FULL),
                5 => (Op::Jmp, FAR),
                6 => (Op::Push, FULL),
                _ => return None,
            };
            Some((operation, [Place(width), Absent, Absent]))
        }),
        _ => return None,
    })
}

pub fn two_byte_opcode(opcode: u8) -> Option<Described> {
    if let Some(operation) = two_byte_operation_without_operands(opcode) {
        return Some(no_operands(operation));
    }
    let width = byte_or_full(opcode);
    Some(match opcode {
        0x00 => ByModeByte(|middle| {
            let operation = *[Op::Sldt, Op::Str, Op::Lldt, Op::Ltr, Op::Verr, Op::Verw]
                .get(usize::from(middle))?;
            Some((operation, [Place(WORD), Absent, Absent]))
        }),
        0x01 => ByModeByte(|middle| {
            let (operation, width) = match middle {
                0 => (Op::Sgdt, FAR_ALWAYS),
                1 => (Op::Sidt, FAR_ALWAYS),
                2 => (Op::Lgdt, FAR_ALWAYS),
                3 => (Op::Lidt, FAR_ALWAYS),
                7 => (Op::Invlpg, BYTE),
                _ => return None,
            };
            Some((operation, [MemoryPlace(width), Absent, Absent]))
        }),
        0x02 => two(Op::Lar, GeneralInModeByte(FULL), Place(FULL)),
        0x03 => two(Op::Lsl, GeneralInModeByte(FULL), Place(FULL)),
        0x20 => two(Op::Mov, RegisterAtPlace, Template::ControlInModeByte),
        0x21 => two(Op::Mov, RegisterAtPlace, Template::DebugInModeByte),
        0x22 => two(Op::Mov, Template::ControlInModeByte, RegisterAtPlace),
        0x23 => two(Op::Mov, Template::DebugInModeByte, RegisterAtPlace),
        0x40..=0x4f => two(
            of_condition(&MOVES, opcode)?,
            GeneralInModeByte(FULL),
            Place(FULL),
        ),
        0x80..=0x8f => one(of_condition(&JUMPS, opcode)?, Relative(FULL)),
        0x90..=0x9f => one(of_condition(&SETS, opcode)?, Place(BYTE)),
        0xa0 => one(Op::Push, segment(4)?),
        0xa1 => one(Op::Pop, segment(4)?),
        0xa3 => two(Op::Bt, Place(FULL), GeneralInModeByte(FULL)),
        0xa4 => three(
            Op::Shld,
            Place(FULL),
            GeneralInModeByte(FULL),
            Immediate(BYTE),
        ),
        0xa5 => three(
            Op::Shld,
            Place(FULL),
            GeneralInModeByte(FULL),
            General(COUNTER, BYTE),
        ),
        0xa8 => one(Op::Push, segment(5)?),
        0xa9 => one(Op::Pop, segment(5)?),
        0xab => two(Op::Bts, Place(FULL), GeneralInModeByte(FULL)),
        0xac => three(
            Op::Shrd,
            Place(FULL),
            GeneralInModeByte(FULL),
            Immediate(BYTE),
        ),
        0xad => three(
            Op::Shrd,
            Place(FULL),
            GeneralInModeByte(FULL),
            General(COUNTER, BYTE),
        ),
        0xaf => two(Op::Imul, GeneralInModeByte(FULL), Place(FULL)),
        0xb0 | 0xb1 => two(Op::Cmpxchg, Place(width), GeneralInModeByte(width)),
        0xb2 => two(Op::Lss, GeneralInModeByte(FULL), MemoryPlace(FULL)),
        0xb3 => two(Op::Btr, Place(FULL), GeneralInModeByte(FULL)),
        0xb4 => two(Op::Lfs, GeneralInModeByte(FULL), MemoryPlace(FULL)),
        0xb5 => two(Op::Lgs, GeneralInModeByte(FULL), MemoryPlace(FULL)),
        0xb6 => two(Op::Movzx, GeneralInModeByte(FULL), Place(BYTE)),
        0xb7 => two(Op::Movzx, GeneralInModeByte(FULL), Place(WORD)),
        0xba => ByModeByte(|middle| {
            let operation = match middle {
                4 => Op::Bt,
                5 => Op::Bts,
                6 => Op::Btr,
                7 => Op::Btc,
                _ => return None,
            };
            Some((operation, [Place(FULL), Immediate(BYTE), Absent]))
        }),
        0xbb => two(Op::Btc, Place(FULL), GeneralInModeByte(FULL)),
        0xbc => two(Op::Bsf, GeneralInModeByte(FULL), Place(FULL)),
        0xbd => two(Op::Bsr, GeneralInModeByte(FULL), Place(FULL)),
        0xbe => two(Op::Movsx, GeneralInModeByte(FULL), Place(BYTE)),
        0xbf => two(Op::Movsx, GeneralInModeByte(FULL), Place(WORD)),
        0xc0 | 0xc1 => two(Op::Xadd, Place(width), GeneralInModeByte(width)),
        0xc7 => ByModeByte(|middle| {
            (middle == 1).then_some((Op::Cmpxchg8b, [MemoryPlace(QUAD), Absent, Absent]))
        }),
        0xc8..=0xcf => one(Op::Bswap, General(opcode & 7, DOUBLE)),
        _ => return None,
    })
}

const fn two_byte_operation_without_operands(opcode: u8) -> Option<Op> {
    Some(match opcode {
        0x05 => Op::Syscall,
        0x06 => Op::Clts,
        0x07 => Op::Sysret,
        0x08 => Op::Invd,
        0x09 => Op::Wbinvd,
        0x0b => Op::Ud2,
        0x30 => Op::Wrmsr,
        0x31 => Op::Rdtsc,
        0x32 => Op::Rdmsr,
        0x33 => Op::Rdpmc,
        0x34 => Op::Sysenter,
        0x35 => Op::Sysexit,
        0xa2 => Op::Cpuid,
        0xaa => Op::Rsm,
        _ => return None,
    })
}

fn arithmetic(opcode: u8) -> Option<Described> {
    let operation = *ARITHMETIC.get(usize::from(opcode >> 3))?;
    let width = byte_or_full(opcode);
    Some(match opcode & 7 {
        0 | 1 => two(operation, Place(width), GeneralInModeByte(width)),
        2 | 3 => two(operation, GeneralInModeByte(width), Place(width)),
        4 | 5 => two(operation, General(ACCUMULATOR, width), Immediate(width)),
        _ => return None,
    })
}

const fn shift(middle: u8, width: Width, amount: Template) -> Option<(Op, Templates)> {
    let operation = match middle {
        0 => Op::Rol,
        1 => Op::Ror,
        2 => Op::Rcl,
        3 => Op::Rcr,
        4 => Op::Shl,
        5 => Op::Shr,
        7 => Op::Sar,
        _ => return None,
    };
    Some((operation, [Place(width), amount, Absent]))
}

const fn test_or_one_operand_arithmetic(middle: u8, width: Width) -> Option<(Op, Templates)> {
    let operation = match middle {
        0 => return Some((Op::Test, [Place(width), Immediate(width), Absent])),
        2 => Op::Not,
        3 => Op::Neg,
        4 => Op::Mul,
        5 => Op::Imul,
        6 => Op::Div,
        7 => Op::Idiv,
        _ => return None,
    };
    Some((operation, [Place(width), Absent, Absent]))
}
