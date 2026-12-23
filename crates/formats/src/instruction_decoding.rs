mod floating_point;
mod opcodes;
mod record;

pub use record::{InstructionRecord, instruction_record};

use debar_image::X86Operation;

use floating_point::{StackOperands, on_memory, on_the_stack};
use opcodes::{Described, Template, Width, one_byte_opcode, two_byte_opcode};

pub const LONGEST_INSTRUCTION: usize = 32;

const TWO_BYTE_OPCODES: u8 = 0x0f;
const OPERAND_SIZE_PREFIX: u8 = 0x66;
const ADDRESS_SIZE_PREFIX: u8 = 0x67;
const REGISTER_MODE: u8 = 3;
const SCALED_INDEX_FOLLOWS: u8 = 4;
const NO_INDEX: u8 = 4;
const NO_BASE: u8 = 5;
const BYTE_REGISTERS_OF_EACH_HALF: u8 = 4;
const NO_BASE_IN_A_WORD_ADDRESS: u8 = 6;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Instruction {
    pub operation: X86Operation,
    pub operand_size_prefixed: bool,
    pub address_size_prefixed: bool,
    pub segment: Option<Register>,
    pub operands: [Operand; 3],
    pub length: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Operand {
    Absent,
    Immediate(OperandSize, i64),
    Relative(OperandSize, i64),
    Register(Register),
    Memory(OperandSize, Address),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Address {
    pub scaled: Option<Register>,
    pub scale: u8,
    pub added: Option<Register>,
    pub displacement: i32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OperandSize {
    Byte,
    Word,
    Double,
    Far,
    Quad,
    Ten,
    State,
}

impl OperandSize {
    const fn encoded_bytes(self) -> u8 {
        match self {
            Self::Byte => 1,
            Self::Word => 2,
            Self::Double => 4,
            Self::Far => 6,
            Self::Quad => 8,
            Self::Ten => 10,
            Self::State => 0,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Register {
    Double(u8),
    Word(u8),
    LowByte(u8),
    HighByte(u8),
    Segment(u8),
    Control(u8),
    Debug(u8),
    FloatingPoint(u8),
}

impl Register {
    const fn general(number: u8, size: OperandSize) -> Self {
        match (size, number.checked_sub(BYTE_REGISTERS_OF_EACH_HALF)) {
            (OperandSize::Byte, None) => Self::LowByte(number),
            (OperandSize::Byte, Some(number)) => Self::HighByte(number),
            (OperandSize::Word, _) => Self::Word(number),
            (
                OperandSize::Double
                | OperandSize::Far
                | OperandSize::Quad
                | OperandSize::Ten
                | OperandSize::State,
                _,
            ) => Self::Double(number),
        }
    }

    const fn segment(number: u8) -> Option<Self> {
        match number {
            0..=5 => Some(Self::Segment(number)),
            _ => None,
        }
    }

    const fn control(number: u8) -> Option<Self> {
        match number {
            0 | 2..=4 => Some(Self::Control(number)),
            _ => None,
        }
    }

    const fn debug(number: u8) -> Option<Self> {
        match number {
            0..=3 | 6 | 7 => Some(Self::Debug(number)),
            _ => None,
        }
    }
}

pub fn decoded_instruction(code: &[u8]) -> Option<Instruction> {
    let mut decoder = Decoder {
        code,
        at: 0,
        operand_size_prefixed: false,
        address_size_prefixed: false,
        segment: None,
        mode_byte: None,
    };
    let (operation, operands) = decoder.operation_and_operands()?;
    Some(Instruction {
        operation,
        operand_size_prefixed: decoder.operand_size_prefixed,
        address_size_prefixed: decoder.address_size_prefixed,
        segment: decoder.segment,
        operands,
        length: decoder.at,
    })
}

#[derive(Clone, Copy)]
struct ModeByte {
    mode: u8,
    middle: u8,
    place: u8,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Displacement {
    SignExtended,
    ZeroExtended,
}

struct Decoder<'c> {
    code: &'c [u8],
    at: usize,
    operand_size_prefixed: bool,
    address_size_prefixed: bool,
    segment: Option<Register>,
    mode_byte: Option<ModeByte>,
}

impl Decoder<'_> {
    fn operation_and_operands(&mut self) -> Option<(X86Operation, [Operand; 3])> {
        let opcode = self.opcode_after_its_prefixes()?;
        if let Some(row) = floating_point_row(opcode) {
            return self.floating_point(row);
        }
        let described = if opcode == TWO_BYTE_OPCODES {
            two_byte_opcode(self.byte()?)?
        } else {
            one_byte_opcode(opcode)?
        };
        let (operation, templates) = match described {
            Described::Always(operation, templates) => (operation, templates),
            Described::ByOperandSize {
                double,
                word,
                templates,
            } => (
                if self.operand_size_prefixed {
                    word
                } else {
                    double
                },
                templates,
            ),
            Described::ByModeByte(chosen) => chosen(self.mode_byte()?.middle)?,
        };
        let mut operands = [Operand::Absent; 3];
        for (operand, template) in operands.iter_mut().zip(templates) {
            *operand = self.operand(template)?;
        }
        Some((operation, operands))
    }

    fn opcode_after_its_prefixes(&mut self) -> Option<u8> {
        loop {
            let byte = self.byte()?;
            match (byte, segment_prefix(byte)) {
                (OPERAND_SIZE_PREFIX, _) => self.operand_size_prefixed = true,
                (ADDRESS_SIZE_PREFIX, _) => self.address_size_prefixed = true,
                (_, Some(segment)) => self.segment = Some(segment),
                (opcode, None) => return Some(opcode),
            }
        }
    }

    fn byte(&mut self) -> Option<u8> {
        let byte = *self.code.get(self.at)?;
        self.at = self.at.checked_add(1)?;
        Some(byte)
    }

    fn mode_byte(&mut self) -> Option<ModeByte> {
        if let Some(read) = self.mode_byte {
            return Some(read);
        }
        let byte = self.byte()?;
        let read = ModeByte {
            mode: byte >> 6,
            middle: (byte >> 3) & 7,
            place: byte & 7,
        };
        self.mode_byte = Some(read);
        Some(read)
    }

    const fn size(&self, width: Width) -> OperandSize {
        match (width, self.operand_size_prefixed) {
            (Width::Always(size), _) => size,
            (Width::DoubleOrWord, false) | (Width::FarPointer, true) => OperandSize::Double,
            (Width::DoubleOrWord, true) => OperandSize::Word,
            (Width::FarPointer, false) => OperandSize::Far,
        }
    }

    fn operand(&mut self, template: Template) -> Option<Operand> {
        Some(match template {
            Template::Absent => Operand::Absent,
            Template::Exactly(register) => Operand::Register(register),
            Template::General(number, width) => {
                Operand::Register(Register::general(number, self.size(width)))
            }
            Template::GeneralInModeByte(width) => {
                let number = self.mode_byte()?.middle;
                Operand::Register(Register::general(number, self.size(width)))
            }
            Template::SegmentInModeByte => {
                Operand::Register(Register::segment(self.mode_byte()?.middle)?)
            }
            Template::ControlInModeByte => {
                Operand::Register(Register::control(self.mode_byte()?.middle)?)
            }
            Template::DebugInModeByte => {
                Operand::Register(Register::debug(self.mode_byte()?.middle)?)
            }
            Template::RegisterAtPlace => {
                let number = self.mode_byte()?.place;
                Operand::Register(Register::general(number, OperandSize::Double))
            }
            Template::Place(width) => self.place(width)?,
            Template::MemoryPlace(width) => match self.place(width)? {
                Operand::Register(_) => return None,
                memory => memory,
            },
            Template::Immediate(width) => {
                let size = self.size(width);
                Operand::Immediate(size, self.signed(size.encoded_bytes())?)
            }
            Template::Relative(width) => {
                let size = self.size(width);
                Operand::Relative(size, self.signed(size.encoded_bytes())?)
            }
            Template::One => Operand::Immediate(OperandSize::Word, 1),
            Template::Offset(width) => Operand::Memory(self.size(width), self.offset()?),
        })
    }

    fn place(&mut self, width: Width) -> Option<Operand> {
        let ModeByte { mode, place, .. } = self.mode_byte()?;
        let size = self.size(width);
        if mode == REGISTER_MODE {
            let named_at = match width {
                Width::FarPointer => self.size(Width::DoubleOrWord),
                Width::Always(_) | Width::DoubleOrWord => size,
            };
            return Some(Operand::Register(Register::general(place, named_at)));
        }
        let address = self.address(mode, place, Displacement::SignExtended)?;
        Some(Operand::Memory(size, address))
    }

    fn offset(&mut self) -> Option<Address> {
        let bytes = if self.address_size_prefixed { 2 } else { 4 };
        Some(Address {
            scaled: None,
            scale: 0,
            added: None,
            displacement: self.displacement(bytes, Displacement::ZeroExtended)?,
        })
    }

    fn address(&mut self, mode: u8, place: u8, extended: Displacement) -> Option<Address> {
        if self.address_size_prefixed {
            self.word_address(mode, place, extended)
        } else {
            self.double_address(mode, place, extended)
        }
    }

    fn double_address(&mut self, mode: u8, place: u8, extended: Displacement) -> Option<Address> {
        let double = |number| Register::general(number, OperandSize::Double);
        let (base, index) = if place == SCALED_INDEX_FOLLOWS {
            let byte = self.byte()?;
            let index = (byte >> 3) & 7;
            let scale = 1u8.checked_shl(u32::from(byte >> 6))?;
            (
                byte & 7,
                (index != NO_INDEX).then(|| (double(index), scale)),
            )
        } else {
            (place, None)
        };
        let has_base = mode != 0 || base != NO_BASE;
        let base = has_base.then(|| double(base));
        let displacement_bytes = match (mode, has_base) {
            (0, true) => 0,
            (1, _) => 1,
            _ => 4,
        };
        let displacement = self.displacement(displacement_bytes, extended)?;
        Some(match index {
            Some((index, scale)) => Address {
                scaled: Some(index),
                scale,
                added: base,
                displacement,
            },
            None => Address {
                scaled: base,
                scale: u8::from(has_base),
                added: None,
                displacement,
            },
        })
    }

    fn word_address(&mut self, mode: u8, place: u8, extended: Displacement) -> Option<Address> {
        let word = |number| Register::general(number, OperandSize::Word);
        let (bx, bp, si, di) = (word(3), word(5), word(6), word(7));
        if mode == 0 && place == NO_BASE_IN_A_WORD_ADDRESS {
            return Some(Address {
                scaled: None,
                scale: 0,
                added: Some(Register::general(0, OperandSize::Double)),
                displacement: self.displacement(2, extended)?,
            });
        }
        let (scaled, added) = match place {
            0 => (bx, Some(si)),
            1 => (bx, Some(di)),
            2 => (bp, Some(si)),
            3 => (bp, Some(di)),
            4 => (si, None),
            5 => (di, None),
            6 => (bp, None),
            _ => (bx, None),
        };
        Some(Address {
            scaled: Some(scaled),
            scale: 1,
            added,
            displacement: self.displacement(mode, extended)?,
        })
    }

    fn displacement(&mut self, bytes: u8, extended: Displacement) -> Option<i32> {
        let value = match extended {
            Displacement::SignExtended => self.signed(bytes)?.cast_unsigned(),
            Displacement::ZeroExtended => self.unsigned(bytes)?,
        };
        let low = u32::try_from(value & u64::from(u32::MAX)).ok()?;
        Some(low.cast_signed())
    }

    fn signed(&mut self, bytes: u8) -> Option<i64> {
        let value = self.unsigned(bytes)?;
        let unused = 64u32.checked_sub(u32::from(bytes).checked_mul(8)?)?;
        Some(
            value
                .checked_shl(unused)
                .unwrap_or(0)
                .cast_signed()
                .checked_shr(unused)
                .unwrap_or(0),
        )
    }

    fn unsigned(&mut self, bytes: u8) -> Option<u64> {
        let mut value = 0u64;
        for place in 0..u32::from(bytes) {
            let byte = u64::from(self.byte()?);
            value |= byte.checked_shl(place.checked_mul(8)?)?;
        }
        Some(value)
    }

    fn floating_point(&mut self, row: u8) -> Option<(X86Operation, [Operand; 3])> {
        let ModeByte {
            mode,
            middle,
            place,
        } = self.mode_byte()?;
        if mode != REGISTER_MODE {
            let (operation, size) = on_memory(row, middle)?;
            let address = self.address(mode, place, Displacement::ZeroExtended)?;
            let memory = Operand::Memory(size, address);
            return Some((operation, [memory, Operand::Absent, Operand::Absent]));
        }
        let (operation, operands) = on_the_stack(row, middle, place)?;
        let stack = |number| Operand::Register(Register::FloatingPoint(number));
        let (first, second) = match operands {
            StackOperands::None => (Operand::Absent, Operand::Absent),
            StackOperands::Chosen => (stack(place), Operand::Absent),
            StackOperands::TopThenChosen => (stack(0), stack(place)),
            StackOperands::ChosenThenTop => (stack(place), stack(0)),
        };
        Some((operation, [first, second, Operand::Absent]))
    }
}

const fn floating_point_row(opcode: u8) -> Option<u8> {
    match opcode {
        0xd8..=0xdf => Some(opcode & 7),
        _ => None,
    }
}

const fn segment_prefix(byte: u8) -> Option<Register> {
    match byte {
        0x26 => Register::segment(0),
        0x2e => Register::segment(1),
        0x36 => Register::segment(2),
        0x3e => Register::segment(3),
        0x64 => Register::segment(4),
        0x65 => Register::segment(5),
        _ => None,
    }
}
