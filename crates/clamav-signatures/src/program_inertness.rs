use std::collections::BTreeMap;

use debar_image::{Comparison, Width};

use crate::parsed_program::{
    ProgramFunction, ProgramInstruction, ProgramOperand, ProgramOperation,
};
use crate::program_interface::INTERFACE_TYPES;
use crate::program_lowering::{
    FrameLayout, LITTLE_ENDIAN_ANSWER, Types, fixed_answer, interface_function, width_class,
};
use crate::program_text::ParsedProgram;

const ENTRY_FUNCTION: usize = 0;
const BREAK_VALUE: u64 = 0x000c_ea5e;
const PROOF_STEPS_PER_INSTRUCTION: usize = 256;
const CONSTANT_SLOT_BYTES: u32 = 8;
const WIDEST_KNOWN_BYTES: u32 = 8;
const COMPARISON_RESULT_BYTES: u32 = 1;
const INTEGER_HOST_RESULT_BYTES: u32 = 4;
const POINTER_BYTES: u32 = 8;
const HIGHEST_INTEGER_TYPE: u16 = 64;

const PURE_OBSERVATIONS: [&str; 23] = [
    "read",
    "seek",
    "file_find",
    "file_find_limit",
    "file_byteat",
    "fill_buffer",
    "read_number",
    "debug_print_str",
    "debug_print_str_start",
    "debug_print_str_nonl",
    "debug_print_uint",
    "bytecode_rt_error",
    "engine_functionality_level",
    "engine_dconf_level",
    "pdf_get_phase",
    "pdf_get_flags",
    "pdf_get_obj_num",
    "pdf_lookupobj",
    "pdf_getobjsize",
    "pdf_getobj",
    "pdf_getobjid",
    "pdf_getobjflags",
    "pdf_get_offset",
];

#[must_use]
pub fn proven_inert(program: &ParsedProgram<'_>) -> bool {
    prove_inert(program).is_ok()
}

struct NotProven;

fn prove_inert(program: &ParsedProgram<'_>) -> Result<(), NotProven> {
    let types = Types::new(&program.types);
    let frames = program
        .functions
        .iter()
        .map(|function| FrameLayout::of(&types, function))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| NotProven)?;
    let mut steps = ProofSteps::for_program(program);
    let mut reached = vec![false; program.functions.len()];
    *reached.get_mut(ENTRY_FUNCTION).ok_or(NotProven)? = true;
    let mut pending = vec![ENTRY_FUNCTION];
    while let Some(index) = pending.pop() {
        let function = program.functions.get(index).ok_or(NotProven)?;
        let frame = frames.get(index).ok_or(NotProven)?;
        let proof = FunctionProof::new(&types, function, frame, index == ENTRY_FUNCTION)?;
        for callee in proof.prove(&mut steps)? {
            let seen = reached.get_mut(callee).ok_or(NotProven)?;
            if !*seen {
                *seen = true;
                pending.push(callee);
            }
        }
    }
    Ok(())
}

struct ProofSteps {
    remaining: usize,
}

impl ProofSteps {
    fn for_program(program: &ParsedProgram<'_>) -> Self {
        let instructions = program
            .functions
            .iter()
            .flat_map(|function| &function.blocks)
            .map(Vec::len)
            .fold(1usize, usize::saturating_add);
        Self {
            remaining: instructions.saturating_mul(PROOF_STEPS_PER_INSTRUCTION),
        }
    }

    fn take(&mut self, count: usize) -> Result<(), NotProven> {
        self.remaining = self.remaining.checked_sub(count.max(1)).ok_or(NotProven)?;
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Known {
    value: u64,
    bytes: u32,
}

#[derive(Clone, Default)]
struct FrameKnowledge {
    by_place: BTreeMap<(u32, u32), Known>,
}

impl FrameKnowledge {
    fn len(&self) -> usize {
        self.by_place.len()
    }

    fn forget_everything(&mut self) {
        self.by_place.clear();
    }

    fn forget_overlapping(&mut self, offset: u32, bytes: u32) {
        let end = offset.saturating_add(bytes);
        let first = offset.saturating_sub(WIDEST_KNOWN_BYTES);
        let overlapping: Vec<(u32, u32)> = self
            .by_place
            .range((first, 0)..(end, 0))
            .filter(|((start, _), known)| start.saturating_add(known.bytes) > offset)
            .map(|(place, _)| *place)
            .collect();
        for place in overlapping {
            self.by_place.remove(&place);
        }
    }

    fn keep_only_agreeing(&mut self, other: &Self) -> bool {
        let before = self.by_place.len();
        self.by_place
            .retain(|place, known| other.by_place.get(place) == Some(known));
        self.by_place.len() != before
    }
}

enum Next {
    Continue,
    Leaves(Vec<usize>),
}

struct FunctionProof<'p> {
    function: &'p ProgramFunction,
    frame: &'p FrameLayout,
    slot_bytes: Vec<u32>,
    entry: bool,
}

impl<'p> FunctionProof<'p> {
    fn new(
        types: &Types<'_>,
        function: &'p ProgramFunction,
        frame: &'p FrameLayout,
        entry: bool,
    ) -> Result<Self, NotProven> {
        let mut slot_bytes = function
            .values
            .iter()
            .map(|value| types.size(value.type_id))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| NotProven)?;
        slot_bytes.extend(function.constants.iter().map(|_| CONSTANT_SLOT_BYTES));
        Ok(Self {
            function,
            frame,
            slot_bytes,
            entry,
        })
    }

    fn prove(&self, steps: &mut ProofSteps) -> Result<Vec<usize>, NotProven> {
        let block_count = self.function.blocks.len();
        let mut entries: Vec<Option<FrameKnowledge>> = vec![None; block_count];
        *entries.first_mut().ok_or(NotProven)? = Some(self.knowledge_on_entry()?);
        let mut queued = vec![false; block_count];
        let mut queue = vec![0usize];
        let mut callees = Vec::new();
        while let Some(block) = queue.pop() {
            if let Some(waiting) = queued.get_mut(block) {
                *waiting = false;
            }
            let mut knowledge = entries
                .get(block)
                .and_then(Option::clone)
                .ok_or(NotProven)?;
            steps.take(knowledge.len())?;
            let instructions = self.function.blocks.get(block).ok_or(NotProven)?;
            let successors = self.through(instructions, &mut knowledge, &mut callees, steps)?;
            for successor in successors {
                steps.take(knowledge.len())?;
                let entry = entries.get_mut(successor).ok_or(NotProven)?;
                let changed = match entry {
                    None => {
                        *entry = Some(knowledge.clone());
                        true
                    }
                    Some(existing) => existing.keep_only_agreeing(&knowledge),
                };
                let waiting = queued.get_mut(successor).ok_or(NotProven)?;
                if changed && !*waiting {
                    *waiting = true;
                    queue.push(successor);
                }
            }
        }
        Ok(callees)
    }

    fn knowledge_on_entry(&self) -> Result<FrameKnowledge, NotProven> {
        let mut knowledge = FrameKnowledge::default();
        for (index, constant) in self.function.constants.iter().enumerate() {
            let slot = u32::try_from(self.function.values.len().saturating_add(index))
                .map_err(|_| NotProven)?;
            let offset = self.offset(slot)?;
            knowledge.by_place.insert(
                (offset, slot),
                Known {
                    value: constant.value,
                    bytes: CONSTANT_SLOT_BYTES,
                },
            );
        }
        Ok(knowledge)
    }

    fn through(
        &self,
        instructions: &[ProgramInstruction],
        knowledge: &mut FrameKnowledge,
        callees: &mut Vec<usize>,
        steps: &mut ProofSteps,
    ) -> Result<Vec<usize>, NotProven> {
        for instruction in instructions {
            steps.take(1)?;
            if let Next::Leaves(successors) = self.step(instruction, knowledge, callees)? {
                return Ok(successors);
            }
        }
        Err(NotProven)
    }

    #[expect(clippy::too_many_lines)]
    fn step(
        &self,
        instruction: &ProgramInstruction,
        knowledge: &mut FrameKnowledge,
        callees: &mut Vec<usize>,
    ) -> Result<Next, NotProven> {
        use ProgramOperation as Op;
        let class = width_class(instruction.result_type);
        let destination = instruction.destination;
        match instruction.operation {
            Op::CompareEqual => self.compare(instruction, knowledge, Comparison::Equal)?,
            Op::CompareNotEqual => self.compare(instruction, knowledge, Comparison::NotEqual)?,
            Op::CompareUnsignedGreater => {
                self.compare(instruction, knowledge, Comparison::UnsignedGreater)?;
            }
            Op::CompareUnsignedGreaterOrEqual => {
                self.compare(instruction, knowledge, Comparison::UnsignedGreaterOrEqual)?;
            }
            Op::CompareUnsignedLess => {
                self.compare(instruction, knowledge, Comparison::UnsignedLess)?;
            }
            Op::CompareUnsignedLessOrEqual => {
                self.compare(instruction, knowledge, Comparison::UnsignedLessOrEqual)?;
            }
            Op::CompareSignedGreater => {
                self.compare(instruction, knowledge, Comparison::SignedGreater)?;
            }
            Op::CompareSignedGreaterOrEqual => {
                self.compare(instruction, knowledge, Comparison::SignedGreaterOrEqual)?;
            }
            Op::CompareSignedLessOrEqual => {
                self.compare(instruction, knowledge, Comparison::SignedLessOrEqual)?;
            }
            Op::CompareSignedLess => {
                self.compare(instruction, knowledge, Comparison::SignedLess)?;
            }
            Op::Copy => {
                let ProgramOperand::Value(target) = operand(instruction, 1)? else {
                    knowledge.forget_everything();
                    return Ok(Next::Continue);
                };
                let target_class = width_class(self.declared_type(target)?);
                let copied = self.read(knowledge, operand(instruction, 0)?, target_class)?;
                self.write(knowledge, target, class_bytes(target_class), copied)?;
            }
            Op::IsBigEndian => self.write(
                knowledge,
                destination,
                class_bytes(class),
                Some(u64::from(LITTLE_ENDIAN_ANSWER)),
            )?,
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
            | Op::Select
            | Op::Load => self.write(knowledge, destination, class_bytes(class), None)?,
            Op::ElementPointer
            | Op::ElementPointerFromStart
            | Op::ElementPointerNested
            | Op::PointerToInteger64
            | Op::ByteSwap64 => self.write(knowledge, destination, POINTER_BYTES, None)?,
            Op::PointerDifference32 | Op::MemoryCompare | Op::ByteSwap32 => {
                self.write(knowledge, destination, INTEGER_HOST_RESULT_BYTES, None)?;
            }
            Op::ByteSwap16 => self.write(knowledge, destination, 2, None)?,
            Op::Store | Op::MemorySet | Op::MemoryCopy | Op::MemoryMove => {
                knowledge.forget_everything();
            }
            Op::CallFunction => {
                knowledge.forget_everything();
                let callee = instruction
                    .callee
                    .and_then(|callee| usize::try_from(callee).ok())
                    .ok_or(NotProven)?;
                callees.push(callee);
            }
            Op::CallApi => self.host_call(instruction, knowledge)?,
            Op::Branch => {
                let condition = self.read(knowledge, operand(instruction, 0)?, Width::Bit)?;
                let taken = match condition {
                    Some(0) => vec![block(instruction, 1)?],
                    Some(_) => vec![block(instruction, 0)?],
                    None => vec![block(instruction, 0)?, block(instruction, 1)?],
                };
                return Ok(Next::Leaves(taken));
            }
            Op::Jump => return Ok(Next::Leaves(vec![block(instruction, 0)?])),
            Op::Return => {
                if self.entry {
                    let returned = self.read(knowledge, operand(instruction, 0)?, class)?;
                    hook_result_has_no_effect(
                        returned.and_then(|value| self.hook_result(class, value)),
                    )?;
                }
                return Ok(Next::Leaves(Vec::new()));
            }
            Op::ReturnVoid => {
                if self.entry {
                    let untouched = self.hook_result_slot_starts_zeroed().then_some(0);
                    hook_result_has_no_effect(untouched)?;
                }
                return Ok(Next::Leaves(Vec::new()));
            }
            Op::Abort => return Ok(Next::Leaves(Vec::new())),
        }
        Ok(Next::Continue)
    }

    fn host_call(
        &self,
        instruction: &ProgramInstruction,
        knowledge: &mut FrameKnowledge,
    ) -> Result<(), NotProven> {
        let api = instruction
            .callee
            .and_then(|callee| u16::try_from(callee).ok())
            .and_then(|callee| callee.checked_add(1))
            .ok_or(NotProven)?;
        let (name, prototype) = interface_function(api).ok_or(NotProven)?;
        if !PURE_OBSERVATIONS.contains(&name) {
            return Err(NotProven);
        }
        if !instruction.operands.is_empty() {
            knowledge.forget_everything();
        }
        let result_bytes = if returns_a_pointer(prototype) {
            POINTER_BYTES
        } else {
            INTEGER_HOST_RESULT_BYTES
        };
        self.write(
            knowledge,
            instruction.destination,
            result_bytes,
            fixed_answer(name).map(u64::from),
        )
    }

    fn hook_result_slot_starts_zeroed(&self) -> bool {
        self.function.argument_count == 0
    }

    fn hook_result(&self, class: Width, value: u64) -> Option<u64> {
        let written = match class {
            Width::Bit => value & 1,
            Width::Byte => value & 0xff,
            Width::Half => value & 0xffff,
            Width::Word | Width::Double => return Some(value & u64::from(u32::MAX)),
        };
        self.hook_result_slot_starts_zeroed().then_some(written)
    }

    fn compare(
        &self,
        instruction: &ProgramInstruction,
        knowledge: &mut FrameKnowledge,
        comparison: Comparison,
    ) -> Result<(), NotProven> {
        let class = width_class(instruction.result_type);
        let left = self.read(knowledge, operand(instruction, 0)?, class)?;
        let right = self.read(knowledge, operand(instruction, 1)?, class)?;
        let folded = left
            .zip(right)
            .and_then(|(left, right)| compared(comparison, class, left, right));
        self.write(
            knowledge,
            instruction.destination,
            COMPARISON_RESULT_BYTES,
            folded,
        )
    }

    fn declared_type(&self, value: u32) -> Result<u16, NotProven> {
        usize::try_from(value)
            .ok()
            .and_then(|value| self.function.values.get(value))
            .map(|value| value.type_id)
            .ok_or(NotProven)
    }

    fn slot_of(&self, operand: ProgramOperand) -> Result<u32, NotProven> {
        match operand {
            ProgramOperand::Value(id) => Ok(id),
            ProgramOperand::Constant(index) => u32::try_from(self.function.values.len())
                .ok()
                .and_then(|values| values.checked_add(index))
                .ok_or(NotProven),
            ProgramOperand::Global(_) => Err(NotProven),
        }
    }

    fn offset(&self, slot: u32) -> Result<u32, NotProven> {
        self.frame.slot(slot).map_err(|_| NotProven)
    }

    fn read(
        &self,
        knowledge: &FrameKnowledge,
        operand: ProgramOperand,
        class: Width,
    ) -> Result<Option<u64>, NotProven> {
        if let ProgramOperand::Global(_) = operand {
            return Ok(None);
        }
        let slot = self.slot_of(operand)?;
        let offset = self.offset(slot)?;
        let read_bytes = class_bytes(class);
        Ok(knowledge
            .by_place
            .get(&(offset, slot))
            .filter(|known| known.bytes >= read_bytes)
            .map(|known| masked(known.value, read_bytes) & class_mask(class)))
    }

    fn write(
        &self,
        knowledge: &mut FrameKnowledge,
        slot: u32,
        bytes: u32,
        value: Option<u64>,
    ) -> Result<(), NotProven> {
        let offset = self.offset(slot)?;
        knowledge.forget_overlapping(offset, bytes);
        let slot_bytes = usize::try_from(slot)
            .ok()
            .and_then(|slot| self.slot_bytes.get(slot))
            .copied()
            .ok_or(NotProven)?;
        let held = bytes.min(slot_bytes);
        if let Some(value) = value
            && held > 0
        {
            knowledge.by_place.insert(
                (offset, slot),
                Known {
                    value: masked(value, held),
                    bytes: held,
                },
            );
        }
        Ok(())
    }
}

fn hook_result_has_no_effect(result: Option<u64>) -> Result<(), NotProven> {
    match result {
        Some(value) if value != BREAK_VALUE => Ok(()),
        Some(_) | None => Err(NotProven),
    }
}

fn operand(instruction: &ProgramInstruction, index: usize) -> Result<ProgramOperand, NotProven> {
    instruction.operands.get(index).copied().ok_or(NotProven)
}

fn block(instruction: &ProgramInstruction, index: usize) -> Result<usize, NotProven> {
    instruction
        .blocks
        .get(index)
        .map(|block| usize::from(*block))
        .ok_or(NotProven)
}

fn returns_a_pointer(prototype: u16) -> bool {
    INTERFACE_TYPES
        .get(usize::from(prototype))
        .and_then(|interface| interface.contained.first())
        .is_none_or(|returned| *returned > HIGHEST_INTEGER_TYPE)
}

fn class_bytes(class: Width) -> u32 {
    match class {
        Width::Bit | Width::Byte => 1,
        Width::Half => 2,
        Width::Word => 4,
        Width::Double => 8,
    }
}

fn class_mask(class: Width) -> u64 {
    match class {
        Width::Bit => 1,
        Width::Byte | Width::Half | Width::Word | Width::Double => u64::MAX,
    }
}

fn masked(value: u64, bytes: u32) -> u64 {
    if bytes >= 8 {
        value
    } else {
        value & 1u64.wrapping_shl(bytes.saturating_mul(8)).wrapping_sub(1)
    }
}

fn sign_extended(value: u64, class: Width) -> Option<i64> {
    let bits: u32 = match class {
        Width::Bit => return None,
        Width::Byte => 8,
        Width::Half => 16,
        Width::Word => 32,
        Width::Double => 64,
    };
    let unused = 64u32.saturating_sub(bits);
    Some(
        value
            .wrapping_shl(unused)
            .cast_signed()
            .wrapping_shr(unused),
    )
}

fn compared(comparison: Comparison, class: Width, left: u64, right: u64) -> Option<u64> {
    let signed = || sign_extended(left, class).zip(sign_extended(right, class));
    let holds = match comparison {
        Comparison::Equal => left == right,
        Comparison::NotEqual => left != right,
        Comparison::UnsignedGreater => left > right,
        Comparison::UnsignedGreaterOrEqual => left >= right,
        Comparison::UnsignedLess => left < right,
        Comparison::UnsignedLessOrEqual => left <= right,
        Comparison::SignedGreater => signed().map(|(left, right)| left > right)?,
        Comparison::SignedGreaterOrEqual => signed().map(|(left, right)| left >= right)?,
        Comparison::SignedLess => signed().map(|(left, right)| left < right)?,
        Comparison::SignedLessOrEqual => signed().map(|(left, right)| left <= right)?,
    };
    Some(u64::from(holds))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::panic, clippy::indexing_slicing)]

    use debar_image::ProgramKind;

    use super::proven_inert;
    use crate::parsed_program::{
        ProgramConstant, ProgramFunction, ProgramInstruction, ProgramOperand, ProgramOperation,
        ProgramValue,
    };
    use crate::program_interface::INTERFACE_FUNCTIONS;
    use crate::program_text::ParsedProgram;

    const I1: u16 = 1;
    const I32: u16 = 32;
    const BREAK_VALUE: u64 = 0xcea5e;
    const LEVEL_THE_HOOK_WAITS_FOR: u64 = 55;

    struct Function {
        values: Vec<ProgramValue>,
        constants: Vec<ProgramConstant>,
        blocks: Vec<Vec<ProgramInstruction>>,
    }

    impl Function {
        fn new() -> Self {
            Self {
                values: Vec::new(),
                constants: Vec::new(),
                blocks: vec![Vec::new()],
            }
        }

        fn value(&mut self, type_id: u16) -> u32 {
            self.values.push(ProgramValue {
                type_id,
                stack_allocated: false,
            });
            u32::try_from(self.values.len().saturating_sub(1)).unwrap_or(u32::MAX)
        }

        fn constant(&mut self, value: u64) -> ProgramOperand {
            self.constants.push(ProgramConstant { value, bits: 32 });
            ProgramOperand::Constant(
                u32::try_from(self.constants.len().saturating_sub(1)).unwrap_or(u32::MAX),
            )
        }

        fn block(&mut self) -> u16 {
            self.blocks.push(Vec::new());
            u16::try_from(self.blocks.len().saturating_sub(1)).unwrap_or(u16::MAX)
        }

        fn push(&mut self, block: u16, instruction: ProgramInstruction) {
            self.blocks[usize::from(block)].push(instruction);
        }

        fn call_api(&mut self, block: u16, name: &str, operands: Vec<ProgramOperand>) -> u32 {
            let destination = self.value(I32);
            let api = INTERFACE_FUNCTIONS
                .iter()
                .position(|(known, _)| *known == name)
                .unwrap_or_else(|| panic!("no host call named {name}"));
            self.push(
                block,
                ProgramInstruction {
                    callee: Some(u32::try_from(api).unwrap_or(u32::MAX)),
                    ..instruction(ProgramOperation::CallApi, I32, destination, operands)
                },
            );
            destination
        }

        fn call_function(&mut self, block: u16, callee: u32) {
            let destination = self.value(I32);
            self.push(
                block,
                ProgramInstruction {
                    callee: Some(callee),
                    ..instruction(ProgramOperation::CallFunction, I32, destination, Vec::new())
                },
            );
        }

        fn compare(
            &mut self,
            block: u16,
            operation: ProgramOperation,
            left: ProgramOperand,
            right: ProgramOperand,
        ) -> u32 {
            let destination = self.value(I1);
            self.push(
                block,
                instruction(operation, I32, destination, vec![left, right]),
            );
            destination
        }

        fn branch(&mut self, block: u16, condition: u32, if_set: u16, if_clear: u16) {
            self.push(
                block,
                ProgramInstruction {
                    blocks: vec![if_set, if_clear],
                    ..instruction(
                        ProgramOperation::Branch,
                        0,
                        0,
                        vec![ProgramOperand::Value(condition)],
                    )
                },
            );
        }

        fn jump(&mut self, block: u16, to: u16) {
            self.push(
                block,
                ProgramInstruction {
                    blocks: vec![to],
                    ..instruction(ProgramOperation::Jump, 0, 0, Vec::new())
                },
            );
        }

        fn copy(&mut self, block: u16, from: ProgramOperand, to: u32) {
            self.push(
                block,
                instruction(
                    ProgramOperation::Copy,
                    0,
                    0,
                    vec![from, ProgramOperand::Value(to)],
                ),
            );
        }

        fn returns(&mut self, block: u16, value: ProgramOperand) {
            self.push(
                block,
                instruction(ProgramOperation::Return, I32, 0, vec![value]),
            );
        }

        fn returns_constant(&mut self, block: u16, value: u64) {
            let value = self.constant(value);
            self.returns(block, value);
        }

        fn parsed(self) -> ProgramFunction {
            ProgramFunction {
                argument_count: 0,
                return_type: I32,
                values: self.values,
                constants: self.constants,
                blocks: self.blocks,
            }
        }
    }

    fn instruction(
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

    fn hook(functions: Vec<ProgramFunction>) -> ParsedProgram<'static> {
        ParsedProgram {
            kind: ProgramKind::Pdf,
            trigger: None,
            apis: Vec::new(),
            types: Vec::new(),
            globals: Vec::new(),
            functions,
        }
    }

    fn acting_only_at_an_old_level(act: impl FnOnce(&mut Function, u16)) -> ParsedProgram<'static> {
        let mut entry = Function::new();
        let acts = entry.block();
        let ends = entry.block();
        let level = entry.call_api(0, "engine_dconf_level", Vec::new());
        let waited_for = entry.constant(LEVEL_THE_HOOK_WAITS_FOR);
        let at_that_level = entry.compare(
            0,
            ProgramOperation::CompareEqual,
            ProgramOperand::Value(level),
            waited_for,
        );
        entry.branch(0, at_that_level, acts, ends);
        act(&mut entry, acts);
        entry.returns_constant(ends, 0);
        hook(vec![entry.parsed()])
    }

    fn acting_unconditionally(act: impl FnOnce(&mut Function, u16)) -> ParsedProgram<'static> {
        let mut entry = Function::new();
        act(&mut entry, 0);
        hook(vec![entry.parsed()])
    }

    fn names(entry: &mut Function, block: u16) {
        let name = entry.constant(0);
        let length = entry.constant(4);
        entry.call_api(block, "setvirusname", vec![name, length]);
        entry.returns_constant(block, 0);
    }

    #[test]
    fn a_hook_acting_only_at_a_level_the_engine_never_answers_is_inert() {
        assert!(proven_inert(&acting_only_at_an_old_level(names)));
        assert!(proven_inert(&acting_only_at_an_old_level(
            |entry, block| entry.returns_constant(block, BREAK_VALUE)
        )));
    }

    #[test]
    fn a_hook_acting_at_the_level_the_engine_answers_is_not_inert() {
        let mut entry = Function::new();
        let acts = entry.block();
        let ends = entry.block();
        let level = entry.call_api(0, "engine_dconf_level", Vec::new());
        let waited_for = entry.constant(LEVEL_THE_HOOK_WAITS_FOR);
        let below_it = entry.compare(
            0,
            ProgramOperation::CompareUnsignedGreater,
            ProgramOperand::Value(level),
            waited_for,
        );
        entry.branch(0, below_it, acts, ends);
        names(&mut entry, acts);
        entry.returns_constant(ends, 0);
        assert!(!proven_inert(&hook(vec![entry.parsed()])));
    }

    #[test]
    fn a_hook_that_names_writes_or_sets_flags_is_not_inert() {
        assert!(!proven_inert(&acting_unconditionally(names)));
        for (call, arguments) in [
            ("write", 2),
            ("extract_new", 1),
            ("pdf_set_flags", 1),
            ("pdf_setobjflags", 2),
        ] {
            let program = acting_unconditionally(|entry, block| {
                let operands = (0..arguments).map(|_| entry.constant(0)).collect();
                entry.call_api(block, call, operands);
                entry.returns_constant(block, 0);
            });
            assert!(!proven_inert(&program), "{call}");
        }
    }

    #[test]
    fn a_hook_returning_the_break_value_or_a_value_it_cannot_fold_is_not_inert() {
        assert!(!proven_inert(&acting_unconditionally(|entry, block| {
            entry.returns_constant(block, BREAK_VALUE);
        })));
        assert!(!proven_inert(&acting_unconditionally(|entry, block| {
            let phase = entry.call_api(block, "pdf_get_phase", Vec::new());
            entry.returns(block, ProgramOperand::Value(phase));
        })));
        assert!(proven_inert(&acting_unconditionally(|entry, block| {
            entry.call_api(block, "pdf_get_phase", Vec::new());
            entry.returns_constant(block, 1);
        })));
    }

    #[test]
    fn a_hook_calling_a_host_call_outside_the_pure_observations_is_not_inert() {
        for call in [
            "engine_scan_options",
            "malloc",
            "disable_bytecode_if",
            "test1",
        ] {
            let program = acting_unconditionally(|entry, block| {
                entry.call_api(block, call, Vec::new());
                entry.returns_constant(block, 0);
            });
            assert!(!proven_inert(&program), "{call}");
        }
    }

    #[test]
    fn a_hook_whose_reachable_callee_names_is_not_inert() {
        let mut entry = Function::new();
        entry.call_function(0, 1);
        entry.returns_constant(0, 0);
        let mut callee = Function::new();
        names(&mut callee, 0);
        assert!(!proven_inert(&hook(vec![entry.parsed(), callee.parsed()])));

        let mut entry = Function::new();
        entry.returns_constant(0, 0);
        let mut unreached = Function::new();
        names(&mut unreached, 0);
        assert!(proven_inert(&hook(vec![
            entry.parsed(),
            unreached.parsed()
        ])));
    }

    #[test]
    fn a_write_to_memory_forgets_what_the_frame_held() {
        let program = acting_only_at_an_old_level(names);
        let mut clobbering = program.functions[0].blocks[0].clone();
        let store = instruction(
            ProgramOperation::Store,
            I32,
            0,
            vec![ProgramOperand::Constant(0), ProgramOperand::Constant(0)],
        );
        clobbering.insert(1, store);
        let mut functions = program.functions.clone();
        functions[0].blocks[0] = clobbering;
        assert!(!proven_inert(&hook(functions)));
    }

    #[test]
    fn a_value_copied_alike_on_every_path_is_folded_where_the_paths_meet() {
        let mut entry = Function::new();
        let acts = entry.block();
        let quiet = entry.block();
        let ends = entry.block();
        let result = entry.value(I32);
        let level = entry.call_api(0, "engine_dconf_level", Vec::new());
        let waited_for = entry.constant(LEVEL_THE_HOOK_WAITS_FOR);
        let at_that_level = entry.compare(
            0,
            ProgramOperation::CompareEqual,
            ProgramOperand::Value(level),
            waited_for,
        );
        entry.branch(0, at_that_level, acts, quiet);
        let break_value = entry.constant(BREAK_VALUE);
        entry.copy(acts, break_value, result);
        entry.jump(acts, ends);
        let nothing = entry.constant(0);
        entry.copy(quiet, nothing, result);
        entry.jump(quiet, ends);
        entry.returns(ends, ProgramOperand::Value(result));
        assert!(proven_inert(&hook(vec![entry.parsed()])));

        let mut entry = Function::new();
        let quiet = entry.block();
        let ends = entry.block();
        let result = entry.value(I32);
        let phase = entry.call_api(0, "pdf_get_phase", Vec::new());
        let first_phase = entry.constant(1);
        let in_it = entry.compare(
            0,
            ProgramOperation::CompareEqual,
            ProgramOperand::Value(phase),
            first_phase,
        );
        let break_value = entry.constant(BREAK_VALUE);
        entry.copy(0, break_value, result);
        entry.branch(0, in_it, ends, quiet);
        let nothing = entry.constant(0);
        entry.copy(quiet, nothing, result);
        entry.jump(quiet, ends);
        entry.returns(ends, ProgramOperand::Value(result));
        assert!(!proven_inert(&hook(vec![entry.parsed()])));
    }

    #[test]
    fn a_value_read_before_any_path_writes_it_is_not_folded() {
        let mut entry = Function::new();
        let result = entry.value(I32);
        entry.returns(0, ProgramOperand::Value(result));
        assert!(!proven_inert(&hook(vec![entry.parsed()])));
    }

    #[test]
    fn a_loop_reaches_its_fixed_point_and_a_hook_with_no_function_is_not_inert() {
        let mut entry = Function::new();
        let looping = entry.block();
        let ends = entry.block();
        entry.jump(0, looping);
        let phase = entry.call_api(looping, "pdf_get_phase", Vec::new());
        let first_phase = entry.constant(1);
        let in_it = entry.compare(
            looping,
            ProgramOperation::CompareEqual,
            ProgramOperand::Value(phase),
            first_phase,
        );
        entry.branch(looping, in_it, looping, ends);
        entry.returns_constant(ends, 0);
        assert!(proven_inert(&hook(vec![entry.parsed()])));
        assert!(!proven_inert(&hook(Vec::new())));
    }
}
