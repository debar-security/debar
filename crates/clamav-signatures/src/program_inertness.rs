use std::collections::BTreeMap;

use debar_image::{Comparison, ProgramProofBounds, Width};

use crate::parsed_program::{
    ProgramFunction, ProgramInstruction, ProgramOperand, ProgramOperation,
};
use crate::program_interface::INTERFACE_TYPES;
use crate::program_lowering::{
    FrameLayout, LITTLE_ENDIAN_ANSWER, Types, answer_in_every_mode, interface_function, width_class,
};
use crate::program_text::ParsedProgram;

const ENTRY_FUNCTION: usize = 0;
const BREAK_VALUE: u64 = 0x000c_ea5e;
const CONSTANT_SLOT_BYTES: u32 = 8;
const WIDEST_KNOWN_BYTES: u32 = 8;
const COMPARISON_RESULT_BYTES: u32 = 1;
const BYTE_ORDER_ANSWER_BYTES: u32 = 1;
const INTEGER_HOST_RESULT_BYTES: u32 = 4;
const POINTER_BYTES: u32 = 8;
const HIGHEST_INTEGER_TYPE: u16 = 64;

const PURE_OBSERVATIONS: [&str; 87] = [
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
    "pdf_get_dumpedobjid",
    "engine_scan_options",
    "engine_scan_options_ex",
    "engine_db_options",
    "get_file_reliability",
    "running_on_jit",
    "test1",
    "test2",
    "trace_directory",
    "trace_scope",
    "trace_source",
    "trace_op",
    "trace_value",
    "trace_ptr",
    "json_is_active",
    "json_get_object",
    "json_get_type",
    "json_get_array_length",
    "json_get_array_idx",
    "json_get_string_length",
    "json_get_string",
    "json_get_boolean",
    "json_get_int",
    "hex2ui",
    "ilog2",
    "ipow",
    "iexp",
    "isin",
    "icos",
    "entropy_buffer",
    "version_compare",
    "check_platform",
    "hashset_new",
    "hashset_add",
    "hashset_remove",
    "hashset_contains",
    "hashset_empty",
    "hashset_done",
    "map_new",
    "map_addkey",
    "map_setvalue",
    "map_remove",
    "map_find",
    "map_getvaluesize",
    "map_getvalue",
    "map_done",
    "buffer_pipe_new",
    "buffer_pipe_new_fromfile",
    "buffer_pipe_read_avail",
    "buffer_pipe_read_get",
    "buffer_pipe_read_stopped",
    "buffer_pipe_write_avail",
    "buffer_pipe_write_get",
    "buffer_pipe_write_stopped",
    "buffer_pipe_done",
    "inflate_init",
    "inflate_process",
    "inflate_done",
    "lzma_init",
    "lzma_process",
    "lzma_done",
    "bzip2_init",
    "bzip2_process",
    "bzip2_done",
];

pub struct DatabaseProofSteps {
    remaining: usize,
}

impl DatabaseProofSteps {
    #[must_use]
    pub fn for_one_database(bounds: ProgramProofBounds) -> Self {
        Self {
            remaining: as_count(bounds.steps_per_database),
        }
    }
}

pub fn proven_inert(
    program: &ParsedProgram<'_>,
    bounds: ProgramProofBounds,
    database: &mut DatabaseProofSteps,
) -> bool {
    let mut proof_bounds = ProofBounds::for_program(program, bounds, database.remaining);
    let proof = prove_inert(program, &mut proof_bounds);
    database.remaining = database
        .remaining
        .saturating_sub(proof_bounds.steps_taken());
    proof.is_ok()
}

fn as_count(bound: u64) -> usize {
    usize::try_from(bound).unwrap_or(usize::MAX)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NotProven {
    Unproven,
    PastAProofBound,
}

fn prove_inert(program: &ParsedProgram<'_>, bounds: &mut ProofBounds) -> Result<(), NotProven> {
    let types = Types::new(&program.types);
    let frames = program
        .functions
        .iter()
        .map(|function| FrameLayout::of(&types, function))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| NotProven::Unproven)?;
    let mut callees = CalleesReached {
        reached: vec![false; program.functions.len()],
        pending: Vec::new(),
    };
    callees.reach(ENTRY_FUNCTION)?;
    while let Some(index) = callees.pending.pop() {
        let function = program.functions.get(index).ok_or(NotProven::Unproven)?;
        let frame = frames.get(index).ok_or(NotProven::Unproven)?;
        FunctionProof::new(&types, function, frame, index == ENTRY_FUNCTION)?
            .prove(bounds, &mut callees)?;
    }
    Ok(())
}

struct CalleesReached {
    reached: Vec<bool>,
    pending: Vec<usize>,
}

impl CalleesReached {
    fn reach(&mut self, function: usize) -> Result<(), NotProven> {
        let seen = self.reached.get_mut(function).ok_or(NotProven::Unproven)?;
        if !*seen {
            *seen = true;
            self.pending.push(function);
        }
        Ok(())
    }
}

struct ProofBounds {
    steps_allowed: usize,
    steps_remaining: usize,
    most_known_values: usize,
}

impl ProofBounds {
    fn for_program(
        program: &ParsedProgram<'_>,
        bounds: ProgramProofBounds,
        database_remaining: usize,
    ) -> Self {
        let instructions = program
            .functions
            .iter()
            .flat_map(|function| &function.blocks)
            .map(Vec::len)
            .fold(0usize, usize::saturating_add);
        let steps_allowed = instructions
            .saturating_mul(as_count(bounds.steps_for_one_instruction()))
            .min(as_count(bounds.steps_for_one_program()))
            .min(database_remaining);
        Self {
            steps_allowed,
            steps_remaining: steps_allowed,
            most_known_values: as_count(bounds.known_values()),
        }
    }

    fn steps_taken(&self) -> usize {
        self.steps_allowed.saturating_sub(self.steps_remaining)
    }

    fn take(&mut self, count: usize) -> Result<(), NotProven> {
        self.steps_remaining = self
            .steps_remaining
            .checked_sub(count.max(1))
            .ok_or(NotProven::PastAProofBound)?;
        Ok(())
    }

    fn hold(&self, known_values: usize) -> Result<(), NotProven> {
        if known_values > self.most_known_values {
            return Err(NotProven::PastAProofBound);
        }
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

    fn keep_only_agreeing(&mut self, other: &Self) -> usize {
        let before = self.by_place.len();
        self.by_place
            .retain(|place, known| other.by_place.get(place) == Some(known));
        before.saturating_sub(self.by_place.len())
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
            .map_err(|_| NotProven::Unproven)?;
        slot_bytes.extend(function.constants.iter().map(|_| CONSTANT_SLOT_BYTES));
        Ok(Self {
            function,
            frame,
            slot_bytes,
            entry,
        })
    }

    fn prove(
        &self,
        bounds: &mut ProofBounds,
        callees: &mut CalleesReached,
    ) -> Result<(), NotProven> {
        let block_count = self.function.blocks.len();
        let mut entries: Vec<Option<FrameKnowledge>> = vec![None; block_count];
        bounds.hold(self.function.constants.len())?;
        let on_entry = self.knowledge_on_entry()?;
        let mut stored = on_entry.len();
        *entries.first_mut().ok_or(NotProven::Unproven)? = Some(on_entry);
        let mut queued = vec![false; block_count];
        let mut queue = vec![0usize];
        while let Some(block) = queue.pop() {
            if let Some(waiting) = queued.get_mut(block) {
                *waiting = false;
            }
            let on_arrival = entries
                .get(block)
                .and_then(Option::as_ref)
                .ok_or(NotProven::Unproven)?;
            bounds.hold(stored.saturating_add(on_arrival.len()))?;
            let mut knowledge = on_arrival.clone();
            bounds.take(knowledge.len())?;
            let instructions = self.function.blocks.get(block).ok_or(NotProven::Unproven)?;
            let successors = self.through(instructions, &mut knowledge, stored, bounds, callees)?;
            for successor in successors {
                bounds.take(knowledge.len())?;
                let entry = entries.get_mut(successor).ok_or(NotProven::Unproven)?;
                let changed = match entry {
                    None => {
                        stored = stored.saturating_add(knowledge.len());
                        bounds.hold(stored.saturating_add(knowledge.len()))?;
                        *entry = Some(knowledge.clone());
                        true
                    }
                    Some(existing) => {
                        let forgotten = existing.keep_only_agreeing(&knowledge);
                        stored = stored.saturating_sub(forgotten);
                        forgotten > 0
                    }
                };
                let waiting = queued.get_mut(successor).ok_or(NotProven::Unproven)?;
                if changed && !*waiting {
                    *waiting = true;
                    queue.push(successor);
                }
            }
        }
        Ok(())
    }

    fn knowledge_on_entry(&self) -> Result<FrameKnowledge, NotProven> {
        let mut knowledge = FrameKnowledge::default();
        for (index, constant) in self.function.constants.iter().enumerate() {
            let slot = u32::try_from(self.function.values.len().saturating_add(index))
                .map_err(|_| NotProven::Unproven)?;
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
        stored: usize,
        bounds: &mut ProofBounds,
        callees: &mut CalleesReached,
    ) -> Result<Vec<usize>, NotProven> {
        for instruction in instructions {
            bounds.take(1)?;
            bounds.hold(stored.saturating_add(knowledge.len()))?;
            if let Next::Leaves(successors) = self.step(instruction, knowledge, callees)? {
                return Ok(successors);
            }
        }
        Err(NotProven::Unproven)
    }

    fn step(
        &self,
        instruction: &ProgramInstruction,
        knowledge: &mut FrameKnowledge,
        callees: &mut CalleesReached,
    ) -> Result<Next, NotProven> {
        use ProgramOperation as Op;
        let class = width_class(instruction.result_type);
        let destination = instruction.destination;
        match instruction.operation {
            Op::CompareEqual
            | Op::CompareNotEqual
            | Op::CompareUnsignedGreater
            | Op::CompareUnsignedGreaterOrEqual
            | Op::CompareUnsignedLess
            | Op::CompareUnsignedLessOrEqual
            | Op::CompareSignedGreater
            | Op::CompareSignedGreaterOrEqual
            | Op::CompareSignedLessOrEqual
            | Op::CompareSignedLess => self.compare(instruction, knowledge)?,
            Op::Copy => self.copy(instruction, knowledge)?,
            Op::IsBigEndian => self.write(
                knowledge,
                destination,
                BYTE_ORDER_ANSWER_BYTES,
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
            Op::CallFunction => call_function(instruction, knowledge, callees)?,
            Op::CallApi => self.host_call(instruction, knowledge)?,
            Op::Branch => return self.branch(instruction, knowledge),
            Op::Jump => return Ok(Next::Leaves(vec![block(instruction, 0)?])),
            Op::Return => return self.returned(instruction, knowledge),
            Op::ReturnVoid => return self.returned_nothing(),
            Op::Abort => return Ok(Next::Leaves(Vec::new())),
        }
        Ok(Next::Continue)
    }

    fn copy(
        &self,
        instruction: &ProgramInstruction,
        knowledge: &mut FrameKnowledge,
    ) -> Result<(), NotProven> {
        let ProgramOperand::Value(target) = operand(instruction, 1)? else {
            knowledge.forget_everything();
            return Ok(());
        };
        let target_class = width_class(self.declared_type(target)?);
        let copied = self.read(knowledge, operand(instruction, 0)?, target_class)?;
        self.write(knowledge, target, class_bytes(target_class), copied)
    }

    fn branch(
        &self,
        instruction: &ProgramInstruction,
        knowledge: &FrameKnowledge,
    ) -> Result<Next, NotProven> {
        let condition = self.read(knowledge, operand(instruction, 0)?, Width::Bit)?;
        let taken = match condition {
            Some(0) => vec![block(instruction, 1)?],
            Some(_) => vec![block(instruction, 0)?],
            None => vec![block(instruction, 0)?, block(instruction, 1)?],
        };
        Ok(Next::Leaves(taken))
    }

    fn returned(
        &self,
        instruction: &ProgramInstruction,
        knowledge: &FrameKnowledge,
    ) -> Result<Next, NotProven> {
        if self.entry {
            let class = width_class(instruction.result_type);
            let value = self.read(knowledge, operand(instruction, 0)?, class)?;
            hook_result_has_no_effect(value.and_then(|value| self.hook_result(class, value)))?;
        }
        Ok(Next::Leaves(Vec::new()))
    }

    fn returned_nothing(&self) -> Result<Next, NotProven> {
        if self.entry {
            hook_result_has_no_effect(self.hook_result_slot_starts_zeroed().then_some(0))?;
        }
        Ok(Next::Leaves(Vec::new()))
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
            .ok_or(NotProven::Unproven)?;
        let (name, prototype) = interface_function(api).ok_or(NotProven::Unproven)?;
        if !PURE_OBSERVATIONS.contains(&name) {
            return Err(NotProven::Unproven);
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
            answer_in_every_mode(name).map(u64::from),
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
    ) -> Result<(), NotProven> {
        let comparison = comparison_of(instruction.operation).ok_or(NotProven::Unproven)?;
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
            .ok_or(NotProven::Unproven)
    }

    fn slot_of(&self, operand: ProgramOperand) -> Result<u32, NotProven> {
        match operand {
            ProgramOperand::Value(id) => Ok(id),
            ProgramOperand::Constant(index) => u32::try_from(self.function.values.len())
                .ok()
                .and_then(|values| values.checked_add(index))
                .ok_or(NotProven::Unproven),
            ProgramOperand::Global(_) => Err(NotProven::Unproven),
        }
    }

    fn offset(&self, slot: u32) -> Result<u32, NotProven> {
        self.frame.slot(slot).map_err(|_| NotProven::Unproven)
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
            .ok_or(NotProven::Unproven)?;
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
        Some(_) | None => Err(NotProven::Unproven),
    }
}

fn call_function(
    instruction: &ProgramInstruction,
    knowledge: &mut FrameKnowledge,
    callees: &mut CalleesReached,
) -> Result<(), NotProven> {
    knowledge.forget_everything();
    let callee = instruction
        .callee
        .and_then(|callee| usize::try_from(callee).ok())
        .ok_or(NotProven::Unproven)?;
    callees.reach(callee)
}

fn comparison_of(operation: ProgramOperation) -> Option<Comparison> {
    use ProgramOperation as Op;
    Some(match operation {
        Op::CompareEqual => Comparison::Equal,
        Op::CompareNotEqual => Comparison::NotEqual,
        Op::CompareUnsignedGreater => Comparison::UnsignedGreater,
        Op::CompareUnsignedGreaterOrEqual => Comparison::UnsignedGreaterOrEqual,
        Op::CompareUnsignedLess => Comparison::UnsignedLess,
        Op::CompareUnsignedLessOrEqual => Comparison::UnsignedLessOrEqual,
        Op::CompareSignedGreater => Comparison::SignedGreater,
        Op::CompareSignedGreaterOrEqual => Comparison::SignedGreaterOrEqual,
        Op::CompareSignedLessOrEqual => Comparison::SignedLessOrEqual,
        Op::CompareSignedLess => Comparison::SignedLess,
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
        | Op::Select
        | Op::CallFunction
        | Op::CallApi
        | Op::Copy
        | Op::ElementPointer
        | Op::ElementPointerFromStart
        | Op::ElementPointerNested
        | Op::Store
        | Op::Load
        | Op::MemorySet
        | Op::MemoryCopy
        | Op::MemoryMove
        | Op::MemoryCompare
        | Op::IsBigEndian
        | Op::Abort
        | Op::ByteSwap16
        | Op::ByteSwap32
        | Op::ByteSwap64
        | Op::PointerDifference32
        | Op::PointerToInteger64 => return None,
    })
}

fn operand(instruction: &ProgramInstruction, index: usize) -> Result<ProgramOperand, NotProven> {
    instruction
        .operands
        .get(index)
        .copied()
        .ok_or(NotProven::Unproven)
}

fn block(instruction: &ProgramInstruction, index: usize) -> Result<usize, NotProven> {
    instruction
        .blocks
        .get(index)
        .map(|block| usize::from(*block))
        .ok_or(NotProven::Unproven)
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

    use debar_image::ProgramProofBounds;

    use super::{DatabaseProofSteps, NotProven, ProofBounds, prove_inert, proven_inert};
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

    fn inert(program: &ParsedProgram<'_>) -> bool {
        let bounds = ProgramProofBounds::DEFAULT;
        proven_inert(
            program,
            bounds,
            &mut DatabaseProofSteps::for_one_database(bounds),
        )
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
        assert!(inert(&acting_only_at_an_old_level(names)));
        assert!(inert(&acting_only_at_an_old_level(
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
        assert!(!inert(&hook(vec![entry.parsed()])));
    }

    #[test]
    fn a_hook_that_names_writes_or_sets_flags_is_not_inert() {
        assert!(!inert(&acting_unconditionally(names)));
        for (call, arguments) in [
            ("write", 2),
            ("extract_new", 1),
            ("extract_set_container", 1),
            ("input_switch", 1),
            ("pdf_set_flags", 1),
            ("pdf_setobjflags", 2),
        ] {
            let program = acting_unconditionally(|entry, block| {
                let operands = (0..arguments).map(|_| entry.constant(0)).collect();
                entry.call_api(block, call, operands);
                entry.returns_constant(block, 0);
            });
            assert!(!inert(&program), "{call}");
        }
    }

    #[test]
    fn a_hook_returning_the_break_value_or_a_value_it_cannot_fold_is_not_inert() {
        assert!(!inert(&acting_unconditionally(|entry, block| {
            entry.returns_constant(block, BREAK_VALUE);
        })));
        assert!(!inert(&acting_unconditionally(|entry, block| {
            let phase = entry.call_api(block, "pdf_get_phase", Vec::new());
            entry.returns(block, ProgramOperand::Value(phase));
        })));
        assert!(inert(&acting_unconditionally(|entry, block| {
            entry.call_api(block, "pdf_get_phase", Vec::new());
            entry.returns_constant(block, 1);
        })));
    }

    #[test]
    fn a_hook_returning_an_answer_the_reference_changes_with_its_debug_output_is_not_inert() {
        for (call, arguments) in [("debug_print_uint", 1), ("debug_print_str_nonl", 2)] {
            let program = acting_unconditionally(|entry, block| {
                let operands = (0..arguments).map(|_| entry.constant(7)).collect();
                let answer = entry.call_api(block, call, operands);
                entry.returns(block, ProgramOperand::Value(answer));
            });
            assert!(!inert(&program), "{call}");
        }
    }

    #[test]
    fn a_hook_calling_a_host_call_outside_the_pure_observations_is_not_inert() {
        for call in [
            "disable_jit_if",
            "malloc",
            "disable_bytecode_if",
            "pdf_set_flags",
            "atoi",
        ] {
            let program = acting_unconditionally(|entry, block| {
                entry.call_api(block, call, Vec::new());
                entry.returns_constant(block, 0);
            });
            assert!(!inert(&program), "{call}");
        }
    }

    #[test]
    fn a_hook_only_asking_what_has_no_effect_is_inert() {
        for call in [
            "pdf_get_dumpedobjid",
            "engine_scan_options_ex",
            "test1",
            "test2",
            "trace_directory",
            "trace_scope",
            "trace_source",
            "trace_op",
            "trace_value",
            "trace_ptr",
            "json_get_object",
            "json_get_type",
            "json_get_array_length",
            "json_get_array_idx",
            "json_get_string_length",
            "json_get_string",
            "json_get_boolean",
            "json_get_int",
        ] {
            let asking = acting_unconditionally(|entry, block| {
                entry.call_api(block, call, Vec::new());
                entry.returns_constant(block, 0);
            });
            assert!(inert(&asking), "{call}");
        }
    }

    #[test]
    fn a_hook_naming_by_an_answer_that_differs_from_scan_to_scan_is_not_inert_and_one_only_asking_is()
     {
        for call in [
            "engine_scan_options",
            "engine_db_options",
            "get_file_reliability",
            "running_on_jit",
            "json_is_active",
            "pdf_get_phase",
        ] {
            let naming = acting_unconditionally(|entry, block| {
                let answer = entry.call_api(block, call, Vec::new());
                let acts = entry.block();
                let ends = entry.block();
                let nothing = entry.constant(0);
                let nothing_told = entry.compare(
                    block,
                    ProgramOperation::CompareEqual,
                    ProgramOperand::Value(answer),
                    nothing,
                );
                entry.branch(block, nothing_told, ends, acts);
                names(entry, acts);
                entry.returns_constant(ends, 0);
            });
            assert!(!inert(&naming), "{call}");
            let asking = acting_unconditionally(|entry, block| {
                entry.call_api(block, call, Vec::new());
                entry.returns_constant(block, 0);
            });
            assert!(inert(&asking), "{call}");
        }
    }

    #[test]
    fn a_hook_whose_reachable_callee_names_is_not_inert() {
        let mut entry = Function::new();
        entry.call_function(0, 1);
        entry.returns_constant(0, 0);
        let mut callee = Function::new();
        names(&mut callee, 0);
        assert!(!inert(&hook(vec![entry.parsed(), callee.parsed()])));

        let mut entry = Function::new();
        entry.returns_constant(0, 0);
        let mut unreached = Function::new();
        names(&mut unreached, 0);
        assert!(inert(&hook(vec![entry.parsed(), unreached.parsed()])));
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
        assert!(!inert(&hook(functions)));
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
        assert!(inert(&hook(vec![entry.parsed()])));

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
        assert!(!inert(&hook(vec![entry.parsed()])));
    }

    #[test]
    fn a_value_read_before_any_path_writes_it_is_not_folded() {
        let mut entry = Function::new();
        let result = entry.value(I32);
        entry.returns(0, ProgramOperand::Value(result));
        assert!(!inert(&hook(vec![entry.parsed()])));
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
        assert!(inert(&hook(vec![entry.parsed()])));
        assert!(!inert(&hook(Vec::new())));
    }

    #[test]
    fn the_byte_order_answer_settles_only_the_byte_it_writes() {
        let mut entry = Function::new();
        let acts = entry.block();
        let ends = entry.block();
        let read = entry.call_api(0, "pdf_get_phase", Vec::new());
        entry.push(
            0,
            instruction(ProgramOperation::IsBigEndian, I32, read, Vec::new()),
        );
        let nothing = entry.constant(0);
        let any_set = entry.compare(
            0,
            ProgramOperation::CompareNotEqual,
            ProgramOperand::Value(read),
            nothing,
        );
        entry.branch(0, any_set, acts, ends);
        names(&mut entry, acts);
        entry.returns_constant(ends, 0);
        assert!(!inert(&hook(vec![entry.parsed()])));
    }

    #[test]
    fn a_function_whose_proof_would_hold_more_known_values_than_the_bound_is_not_proven_inert() {
        let copies = 400u32;
        let jumps = 200u16;
        let mut entry = Function::new();
        for value in 0..copies {
            let held = entry.value(I32);
            let constant = entry.constant(u64::from(value));
            entry.copy(0, constant, held);
        }
        let mut from = 0;
        for _ in 0..jumps {
            let to = entry.block();
            entry.jump(from, to);
            from = to;
        }
        entry.returns_constant(from, 0);
        let program = hook(vec![entry.parsed()]);
        assert!(
            usize::from(jumps).saturating_mul(usize::try_from(copies).unwrap_or(0))
                > usize::try_from(ProgramProofBounds::DEFAULT.known_values()).unwrap_or(0)
        );
        let mut bounds =
            ProofBounds::for_program(&program, ProgramProofBounds::DEFAULT, usize::MAX);
        assert_eq!(
            prove_inert(&program, &mut bounds),
            Err(NotProven::PastAProofBound)
        );
        assert!(!inert(&program));
    }

    #[test]
    fn a_program_s_step_allowance_is_its_instructions_times_the_steps_for_each() {
        let mut entry = Function::new();
        entry.returns_constant(0, 0);
        let program = hook(vec![entry.parsed()]);
        let proven_with = |steps_per_instruction: u64| {
            let bounds = ProgramProofBounds {
                steps_per_database: steps_per_instruction << 18,
            };
            let proof_bounds = ProofBounds::for_program(&program, bounds, usize::MAX);
            let proven = proven_inert(
                &program,
                bounds,
                &mut DatabaseProofSteps::for_one_database(bounds),
            );
            (proof_bounds.steps_allowed, proven)
        };
        assert_eq!(proven_with(1), (1, false));
        assert_eq!(proven_with(2), (2, true));
    }

    #[test]
    fn one_program_takes_no_more_than_a_fixed_share_of_its_databases_steps() {
        let bounds = ProgramProofBounds::DEFAULT;
        let mut entry = Function::new();
        let held = entry.value(I32);
        for _ in 0..2 * bounds.steps_for_one_program() / bounds.steps_for_one_instruction() {
            let constant = entry.constant(0);
            entry.copy(0, constant, held);
        }
        entry.returns_constant(0, 0);
        let program = hook(vec![entry.parsed()]);

        let mut database = DatabaseProofSteps::for_one_database(bounds);
        let all = database.remaining;
        let allowed = ProofBounds::for_program(&program, bounds, all).steps_allowed;
        proven_inert(&program, bounds, &mut database);

        assert_eq!(allowed, all / 64);
        assert!(all - database.remaining <= all / 64);
        assert!(proven_inert(
            &acting_only_at_an_old_level(names),
            bounds,
            &mut database
        ));
    }

    #[test]
    fn a_database_whose_proof_steps_are_spent_proves_no_further_program_inert() {
        let program = acting_only_at_an_old_level(names);
        assert!(inert(&program));
        let bounds = ProgramProofBounds::DEFAULT;
        let mut spent = DatabaseProofSteps { remaining: 0 };
        assert!(!proven_inert(&program, bounds, &mut spent));
        let mut database = DatabaseProofSteps::for_one_database(bounds);
        let before = database.remaining;
        assert!(proven_inert(&program, bounds, &mut database));
        assert!(database.remaining < before);
    }

    #[test]
    fn a_function_with_more_constants_than_the_proof_may_hold_is_not_proven_inert() {
        let program = acting_only_at_an_old_level(names);
        let bounds = ProgramProofBounds {
            steps_per_database: 1 << 10,
        };
        let mut proof_bounds = ProofBounds::for_program(&program, bounds, usize::MAX);
        assert_eq!(
            prove_inert(&program, &mut proof_bounds),
            Err(NotProven::PastAProofBound)
        );
        assert_eq!(proof_bounds.steps_taken(), 0);
    }
}
