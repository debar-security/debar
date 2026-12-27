use debar_image::{LARGEST_X86_INSTRUCTION_RECORD, X86InstructionRecord};

use crate::instruction_decoding::{
    Address, Instruction, Operand, OperandSize, Register, decoded_instruction,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InstructionRecord {
    pub bytes: [u8; LARGEST_X86_INSTRUCTION_RECORD],
    pub instruction_length: usize,
}

#[must_use]
pub fn instruction_record(code: &[u8], form: &X86InstructionRecord) -> Option<InstructionRecord> {
    let instruction = decoded_instruction(code)?;
    let mut writer = RecordWriter {
        form,
        bytes: [0; LARGEST_X86_INSTRUCTION_RECORD],
    };
    writer.instruction(&instruction)?;
    Some(InstructionRecord {
        bytes: writer.bytes,
        instruction_length: instruction.length,
    })
}

struct RecordWriter<'f> {
    form: &'f X86InstructionRecord,
    bytes: [u8; LARGEST_X86_INSTRUCTION_RECORD],
}

impl RecordWriter<'_> {
    fn instruction(&mut self, instruction: &Instruction) -> Option<()> {
        let places = self.form.places;
        let operation = self.form.number_of(instruction.operation)?;
        let segment = match instruction.segment {
            Some(segment) => self.register_number(segment),
            None => self.form.registers.no_segment_named,
        };
        self.put(places.operation, 0, &operation.to_le_bytes())?;
        for (at, value) in [
            (
                places.operand_size_prefixed,
                u8::from(instruction.operand_size_prefixed),
            ),
            (
                places.address_size_prefixed,
                u8::from(instruction.address_size_prefixed),
            ),
            (places.segment, segment),
        ] {
            self.put(at, 0, &[value])?;
        }
        for (operand_at, operand) in places.operands.into_iter().zip(instruction.operands) {
            self.operand(operand_at, operand)?;
        }
        Some(())
    }

    fn operand(&mut self, operand_at: u8, operand: Operand) -> Option<()> {
        let kinds = self.form.operand_kinds;
        let places = self.form.operand_places;
        let (kind, size_or_register) = match operand {
            Operand::Absent => (kinds.absent, 0),
            Operand::Immediate(size, _) => (kinds.immediate, self.size_number(size)),
            Operand::Relative(size, _) => (kinds.relative, self.size_number(size)),
            Operand::Register(register) => (kinds.register, self.register_number(register)),
            Operand::Memory(size, _) => (kinds.memory, self.size_number(size)),
        };
        self.put(operand_at, places.kind, &[kind])?;
        self.put(operand_at, places.size_or_register, &[size_or_register])?;
        match operand {
            Operand::Absent | Operand::Register(_) => Some(()),
            Operand::Immediate(_, value) | Operand::Relative(_, value) => {
                self.put(operand_at, places.value, &value.to_le_bytes())
            }
            Operand::Memory(_, address) => self.address(operand_at, address),
        }
    }

    fn address(&mut self, operand_at: u8, address: Address) -> Option<()> {
        let places = self.form.operand_places;
        let number = |register: Option<Register>| match register {
            Some(register) => self.register_number(register),
            None => self.form.registers.none_in_an_address,
        };
        let (scaled, added) = (number(address.scaled), number(address.added));
        self.put(operand_at, places.scaled_register, &[scaled])?;
        self.put(operand_at, places.added_register, &[added])?;
        self.put(operand_at, places.scale, &[address.scale])?;
        self.put(
            operand_at,
            places.displacement,
            &address.displacement.to_le_bytes(),
        )
    }

    fn put(&mut self, at: u8, within: u8, value: &[u8]) -> Option<()> {
        let start = usize::from(at).checked_add(usize::from(within))?;
        self.bytes
            .get_mut(start..start.checked_add(value.len())?)?
            .copy_from_slice(value);
        Some(())
    }

    const fn register_number(&self, register: Register) -> u8 {
        let numbers = &self.form.registers;
        let (first, number) = match register {
            Register::Double(number) => (numbers.first_double, number),
            Register::Word(number) => (numbers.first_word, number),
            Register::LowByte(number) => (numbers.first_low_byte, number),
            Register::HighByte(number) => (numbers.first_high_byte, number),
            Register::Segment(number) => (numbers.first_segment, number),
            Register::Control(number) => (numbers.first_control, number),
            Register::Debug(number) => (numbers.first_debug, number),
            Register::FloatingPoint(number) => (numbers.first_floating_point, number),
        };
        first.wrapping_add(number)
    }

    const fn size_number(&self, size: OperandSize) -> u8 {
        let numbers = &self.form.operand_sizes;
        match size {
            OperandSize::Byte => numbers.byte,
            OperandSize::Word => numbers.word,
            OperandSize::Double => numbers.double,
            OperandSize::Far => numbers.far,
            OperandSize::Quad => numbers.quad,
            OperandSize::Ten => numbers.ten,
            OperandSize::State => numbers.state,
        }
    }
}
