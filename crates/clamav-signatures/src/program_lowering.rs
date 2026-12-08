use debar_image::{
    Argument, ArgumentRange, Arithmetic, Comparison, DivisionOverflow, Fact, FactField, FactRegion,
    HostCall, MOST_OPERAND_OFFSET, Operand, PointerNumbering, ProgramBody, ProgramFunction,
    ProgramInstruction as Lowered, ProgramKind, ProgramRules, Shift, Width,
};

use crate::parsed_program::{
    ProgramFunction as ParsedFunction, ProgramGlobal, ProgramInstruction, ProgramOperand,
    ProgramOperation, ProgramType,
};
use crate::program_interface::{
    FIRST_DEFINED_TYPE, INTERFACE_FUNCTIONS, INTERFACE_TYPES, InterfaceTypeKind,
};
use crate::program_text::ParsedProgram;

const BUILT_IN_POINTERS: u16 = 65;
const POINTER_BYTES: u32 = 8;
const STRUCT_ALIGNMENT: u32 = 8;
const CONSTANT_BYTES: u32 = 8;
const FRAME_ALIGNMENT: u32 = 8;
const DEEPEST_TYPE: usize = 64;
const ENGINE_GLOBALS: u64 = 0x8000;
const FUNCTIONALITY_LEVEL_ANSWER: u32 = 234;
const LITTLE_ENDIAN_ANSWER: u32 = 0;
const QUIET_ANSWER: u32 = 0;
const HOST_RESULT_WIDTH: Width = Width::Word;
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
const LARGEST_GLOBALS: u32 = 1 << 20;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ProgramNeed {
    HookPoint(ProgramKind),
    HostCall(&'static str),
    ExecutableFacts,
    Operation(&'static str),
    LayoutBeyondForm,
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
        most_active_frames: MOST_ACTIVE_FRAMES,
        largest_frame: LARGEST_FRAME,
    }
}

#[must_use]
pub fn lower(program: &ParsedProgram<'_>, triggered: bool) -> Lowering {
    let types = Types::new(&program.types);
    let mut needs = Vec::new();
    if program.kind != ProgramKind::Logical || !triggered {
        needs.push(ProgramNeed::HookPoint(program.kind));
    }
    for api in &program.apis {
        if let Some(name) = missing_host_call(*api) {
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
    if GlobalLayout::reaches_region(&types, &program.globals, EXECUTABLE_FACTS_REGION) {
        needs.push(ProgramNeed::ExecutableFacts);
    }
    let lowered = lower_functions(&types, &globals, &program.functions);
    match lowered {
        Ok(functions) if needs.is_empty() => Lowering::Runnable(ProgramBody {
            globals: globals.bytes,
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
}

const HOST_CALLS: [(&str, CallMapping); 13] = [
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
    ("debug_print_uint", CallMapping::Answer(QUIET_ANSWER)),
];

fn interface_function(api: u16) -> Option<(&'static str, u16)> {
    INTERFACE_FUNCTIONS
        .get(usize::from(api.checked_sub(1)?))
        .copied()
}

fn mapping_of(name: &str) -> Option<&'static CallMapping> {
    HOST_CALLS
        .iter()
        .find(|(known, _)| *known == name)
        .map(|(_, mapping)| mapping)
}

fn missing_host_call(api: u16) -> Option<&'static str> {
    let (name, _) = interface_function(api)?;
    mapping_of(name).is_none().then_some(name)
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

struct Types<'t> {
    defined: &'t [ProgramType],
    layouts: Vec<Option<Result<Layout, ProgramNeed>>>,
    member_offsets: Vec<Vec<u32>>,
}

impl<'t> Types<'t> {
    fn new(defined: &'t [ProgramType]) -> Self {
        let mut types = Self {
            defined,
            layouts: vec![None; defined.len()],
            member_offsets: vec![Vec::new(); defined.len()],
        };
        for index in 0..defined.len() {
            if let Some(id) = u16::try_from(index)
                .ok()
                .and_then(|index| FIRST_DEFINED_TYPE.checked_add(index))
            {
                let _ = types.compute(id, 0);
            }
        }
        types
    }

    fn defined_index(id: u16) -> Option<usize> {
        id.checked_sub(FIRST_DEFINED_TYPE).map(usize::from)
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

    fn compute(&mut self, id: u16, depth: usize) -> Result<Layout, ProgramNeed> {
        if let Some(layout) = integer_type_layout(id) {
            return Ok(layout);
        }
        let Some(index) = Self::defined_index(id) else {
            return self
                .shape(id)
                .map(|_| integer_layout(POINTER_BYTES))
                .ok_or(ProgramNeed::LayoutBeyondForm);
        };
        if let Some(known) = self.layouts.get(index).copied().flatten() {
            return known;
        }
        let slot = self
            .layouts
            .get_mut(index)
            .ok_or(ProgramNeed::LayoutBeyondForm)?;
        *slot = Some(Err(ProgramNeed::LayoutBeyondForm));
        if depth > DEEPEST_TYPE {
            return Err(ProgramNeed::LayoutBeyondForm);
        }
        let layout = self.computed(id, index, depth.saturating_add(1));
        if let Some(slot) = self.layouts.get_mut(index) {
            *slot = Some(layout);
        }
        layout
    }

    fn computed(&mut self, id: u16, index: usize, depth: usize) -> Result<Layout, ProgramNeed> {
        Ok(match self.shape(id).ok_or(ProgramNeed::LayoutBeyondForm)? {
            Shape::Pointer(_) | Shape::Function => integer_layout(POINTER_BYTES),
            Shape::Members(members) => {
                let mut offsets = Vec::with_capacity(members.len());
                let mut size = 0u32;
                for member in members {
                    offsets.push(size);
                    size = size
                        .checked_add(self.compute(*member, depth)?.size)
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
                let element = self.compute(element, depth)?;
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
            Some(index) => self
                .layouts
                .get(index)
                .copied()
                .flatten()
                .unwrap_or(Err(ProgramNeed::LayoutBeyondForm)),
        }
    }

    fn size(&self, id: u16) -> Result<u32, ProgramNeed> {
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

fn width_class(type_id: u16) -> Width {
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
    bytes: Vec<u8>,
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
        if end > LARGEST_GLOBALS {
            return Err(ProgramNeed::LayoutBeyondForm);
        }
        let mut layout = Self {
            offsets,
            bytes: vec![0; usize::try_from(end).map_err(|_| ProgramNeed::LayoutBeyondForm)?],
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
        let start = usize::try_from(offset).map_err(|_| ProgramNeed::LayoutBeyondForm)?;
        if global.type_id >= BUILT_IN_POINTERS && types.is_pointer(global.type_id) {
            let value = self
                .pointer_target(global_count, global)
                .map_or(0, |(region, at)| composed_pointer(region, at));
            return self.write(start, &value.to_le_bytes());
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
        for (index, component) in global.initial.iter().enumerate() {
            let at = index
                .checked_mul(element_bytes)
                .and_then(|at| at.checked_add(start))
                .ok_or(ProgramNeed::LayoutBeyondForm)?;
            let bytes = component.to_le_bytes();
            self.write(at, bytes.get(..element_bytes).unwrap_or_default())?;
        }
        Ok(())
    }

    fn write(&mut self, at: usize, value: &[u8]) -> Result<(), ProgramNeed> {
        let end = at
            .checked_add(value.len())
            .ok_or(ProgramNeed::LayoutBeyondForm)?;
        self.bytes
            .get_mut(at..end)
            .ok_or(ProgramNeed::LayoutBeyondForm)?
            .copy_from_slice(value);
        Ok(())
    }

    fn reaches_region(types: &Types<'_>, globals: &[ProgramGlobal], region: i32) -> bool {
        globals.iter().any(|global| {
            types.is_pointer(global.type_id)
                && global.initial.get(1).is_some_and(|target| {
                    *target >= ENGINE_GLOBALS
                        && i64::try_from(target.wrapping_sub(ENGINE_GLOBALS))
                            .is_ok_and(|index| index.saturating_add(1) == i64::from(region))
                })
        })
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

struct FrameLayout {
    value_offsets: Vec<u32>,
    constants_at: u32,
    frame_bytes: u32,
}

impl FrameLayout {
    fn of(types: &Types<'_>, function: &ParsedFunction) -> Result<Self, ProgramNeed> {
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
            constants_at,
            frame_bytes,
        })
    }

    fn slot(&self, id: u32) -> Result<u32, ProgramNeed> {
        let id = usize::try_from(id).map_err(|_| ProgramNeed::LayoutBeyondForm)?;
        if let Some(offset) = self.value_offsets.get(id) {
            return Ok(*offset);
        }
        let constant = id
            .checked_sub(self.value_offsets.len())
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
    functions: &'l [ParsedFunction],
    frames: &'l [FrameLayout],
    function: &'l ParsedFunction,
    frame: &'l FrameLayout,
    block_starts: Vec<u32>,
    arguments: Vec<Argument>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Position {
    Value,
    Pointer,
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

    fn operand(&self, operand: ProgramOperand, position: Position) -> Result<Operand, ProgramNeed> {
        match operand {
            ProgramOperand::Value(id) => {
                let offset = within_form(self.frame.slot(id)?)?;
                let alloca = self
                    .function
                    .values
                    .get(usize::try_from(id).map_err(|_| ProgramNeed::LayoutBeyondForm)?)
                    .is_some_and(|value| value.stack_allocated);
                Ok(if alloca && position == Position::Pointer {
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

    fn nth(
        &self,
        instruction: &ProgramInstruction,
        index: usize,
        position: Position,
    ) -> Result<Operand, ProgramNeed> {
        let operand = *instruction
            .operands
            .get(index)
            .ok_or(ProgramNeed::LayoutBeyondForm)?;
        self.operand(operand, position)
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

    #[allow(clippy::too_many_lines)]
    fn instruction(&mut self, instruction: &ProgramInstruction) -> Result<Lowered, ProgramNeed> {
        use Position::{Pointer, Value};
        let width = width_class(instruction.result_type);
        let first = |this: &Self, position| this.nth(instruction, 0, position);
        let second = |this: &Self, position| this.nth(instruction, 1, position);
        let third = |this: &Self, position| this.nth(instruction, 2, position);
        let arithmetic = |this: &Self, operation| -> Result<Lowered, ProgramNeed> {
            Ok(Lowered::Arithmetic {
                operation,
                width,
                destination: this.destination(instruction)?,
                left: first(this, Value)?,
                right: second(this, Value)?,
            })
        };
        let shift = |this: &Self, shift| -> Result<Lowered, ProgramNeed> {
            Ok(Lowered::Shift {
                shift,
                width,
                widest_amount: u8::try_from(instruction.result_type)
                    .map_err(|_| ProgramNeed::LayoutBeyondForm)?,
                destination: this.destination(instruction)?,
                value: first(this, Value)?,
                amount: second(this, Value)?,
            })
        };
        let compare = |this: &Self, comparison| -> Result<Lowered, ProgramNeed> {
            Ok(Lowered::Compare {
                comparison,
                width,
                destination: this.destination(instruction)?,
                left: first(this, Value)?,
                right: second(this, Value)?,
            })
        };
        let overflow = if width == Width::Double {
            DivisionOverflow::Faults
        } else {
            DivisionOverflow::Wraps
        };
        let source_width = || {
            instruction
                .operands
                .first()
                .and_then(|operand| self.value_type(*operand))
                .ok_or(ProgramNeed::LayoutBeyondForm)
        };
        Ok(match instruction.operation {
            ProgramOperation::Add => arithmetic(self, Arithmetic::Add)?,
            ProgramOperation::Subtract => arithmetic(self, Arithmetic::Subtract)?,
            ProgramOperation::Multiply => arithmetic(self, Arithmetic::Multiply)?,
            ProgramOperation::UnsignedDivide => arithmetic(self, Arithmetic::UnsignedDivide)?,
            ProgramOperation::SignedDivide => arithmetic(self, Arithmetic::SignedDivide(overflow))?,
            ProgramOperation::UnsignedRemainder => arithmetic(self, Arithmetic::UnsignedRemainder)?,
            ProgramOperation::SignedRemainder => {
                arithmetic(self, Arithmetic::SignedRemainder(overflow))?
            }
            ProgramOperation::And => arithmetic(self, Arithmetic::And)?,
            ProgramOperation::Or => arithmetic(self, Arithmetic::Or)?,
            ProgramOperation::Xor => arithmetic(self, Arithmetic::Xor)?,
            ProgramOperation::ShiftLeft => shift(self, Shift::Left)?,
            ProgramOperation::LogicalShiftRight => shift(self, Shift::RightLogical)?,
            ProgramOperation::ArithmeticShiftRight => shift(self, Shift::RightArithmetic)?,
            ProgramOperation::Truncate | ProgramOperation::ZeroExtend => {
                let source = source_width()?;
                Lowered::Resize {
                    from: width_class(source),
                    to: width,
                    destination: self.destination(instruction)?,
                    source: first(self, Value)?,
                }
            }
            ProgramOperation::SignExtend => {
                let source = source_width()?;
                Lowered::SignExtend {
                    from: width_class(source),
                    sign_bit: u8::try_from(source).map_err(|_| ProgramNeed::LayoutBeyondForm)?,
                    to: width,
                    destination: self.destination(instruction)?,
                    source: first(self, Value)?,
                }
            }
            ProgramOperation::Branch => Lowered::Branch {
                condition: first(self, Value)?,
                if_set: self.block(instruction, 0)?,
                if_clear: self.block(instruction, 1)?,
            },
            ProgramOperation::Jump => Lowered::Jump {
                to: self.block(instruction, 0)?,
            },
            ProgramOperation::Return => Lowered::Return {
                width,
                value: first(self, Value)?,
            },
            ProgramOperation::ReturnVoid => Lowered::ReturnNothing,
            ProgramOperation::CompareEqual => compare(self, Comparison::Equal)?,
            ProgramOperation::CompareNotEqual => compare(self, Comparison::NotEqual)?,
            ProgramOperation::CompareUnsignedGreater => compare(self, Comparison::UnsignedGreater)?,
            ProgramOperation::CompareUnsignedGreaterOrEqual => {
                compare(self, Comparison::UnsignedGreaterOrEqual)?
            }
            ProgramOperation::CompareUnsignedLess => compare(self, Comparison::UnsignedLess)?,
            ProgramOperation::CompareUnsignedLessOrEqual => {
                compare(self, Comparison::UnsignedLessOrEqual)?
            }
            ProgramOperation::CompareSignedGreater => compare(self, Comparison::SignedGreater)?,
            ProgramOperation::CompareSignedGreaterOrEqual => {
                compare(self, Comparison::SignedGreaterOrEqual)?
            }
            ProgramOperation::CompareSignedLessOrEqual => {
                compare(self, Comparison::SignedLessOrEqual)?
            }
            ProgramOperation::CompareSignedLess => compare(self, Comparison::SignedLess)?,
            ProgramOperation::Select => Lowered::Select {
                width,
                destination: self.destination(instruction)?,
                condition: first(self, Value)?,
                if_set: second(self, Value)?,
                if_clear: third(self, Value)?,
            },
            ProgramOperation::CallFunction => self.call(instruction)?,
            ProgramOperation::CallApi => self.host_call(instruction, HOST_RESULT_WIDTH)?,
            ProgramOperation::Copy => {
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
                Lowered::Copy {
                    width: width_class(declared),
                    destination: within_form(self.frame.slot(target)?)?,
                    source: first(self, Value)?,
                }
            }
            ProgramOperation::ElementPointer => {
                let pointee = instruction
                    .type_operand
                    .and_then(|id| self.types.pointee(id))
                    .ok_or(ProgramNeed::LayoutBeyondForm)?;
                Lowered::ElementAddress {
                    destination: self.destination(instruction)?,
                    base: first(self, Value)?,
                    index: second(self, Value)?,
                    index_width: Width::Word,
                    scale: self.types.size(pointee)?,
                }
            }
            ProgramOperation::ElementPointerFromStart => {
                let pointee = instruction
                    .type_operand
                    .and_then(|id| self.types.pointee(id))
                    .ok_or(ProgramNeed::LayoutBeyondForm)?;
                if self.types.is_structure(pointee) {
                    let Some(ProgramOperand::Constant(index)) = instruction.operands.get(1) else {
                        return Err(ProgramNeed::LayoutBeyondForm);
                    };
                    let member = self
                        .function
                        .constants
                        .get(usize::try_from(*index).map_err(|_| ProgramNeed::LayoutBeyondForm)?)
                        .ok_or(ProgramNeed::LayoutBeyondForm)?
                        .value;
                    Lowered::MemberAddress {
                        destination: self.destination(instruction)?,
                        base: first(self, Pointer)?,
                        offset: self.types.member_offset(pointee, member)?,
                    }
                } else {
                    Lowered::ElementAddress {
                        destination: self.destination(instruction)?,
                        base: first(self, Pointer)?,
                        index: second(self, Value)?,
                        index_width: Width::Word,
                        scale: 1,
                    }
                }
            }
            ProgramOperation::Store => {
                let width = instruction
                    .operands
                    .first()
                    .and_then(|operand| self.value_type(*operand))
                    .map_or(width, width_class);
                Lowered::Store {
                    width,
                    value: first(self, Value)?,
                    address: second(self, Value)?,
                }
            }
            ProgramOperation::Load => Lowered::Load {
                width,
                destination: self.destination(instruction)?,
                address: first(self, Pointer)?,
            },
            ProgramOperation::MemorySet => Lowered::FillMemory {
                address: first(self, Pointer)?,
                value: second(self, Pointer)?,
                length: third(self, Pointer)?,
                length_width: Width::Double,
            },
            ProgramOperation::MemoryCopy => Lowered::CopyMemory {
                to: first(self, Pointer)?,
                from: second(self, Pointer)?,
                length: third(self, Pointer)?,
                length_width: Width::Word,
            },
            ProgramOperation::MemoryCompare => Lowered::CompareMemory {
                width: MEMORY_COMPARISON_WIDTH,
                destination: self.destination(instruction)?,
                left: first(self, Pointer)?,
                right: second(self, Pointer)?,
                length: third(self, Pointer)?,
                length_width: Width::Word,
            },
            ProgramOperation::IsBigEndian => Lowered::Constant {
                width,
                destination: self.destination(instruction)?,
                value: LITTLE_ENDIAN_ANSWER,
            },
            ProgramOperation::Abort => Lowered::Abort,
            ProgramOperation::ByteSwap16 => self.byte_swap(instruction, Width::Half)?,
            ProgramOperation::ByteSwap32 => self.byte_swap(instruction, Width::Word)?,
            ProgramOperation::ByteSwap64 => self.byte_swap(instruction, Width::Double)?,
            ProgramOperation::MemoryMove => return Err(ProgramNeed::Operation("memory move")),
            ProgramOperation::PointerDifference32 => {
                return Err(ProgramNeed::Operation("pointer difference"));
            }
            ProgramOperation::PointerToInteger64 => {
                return Err(ProgramNeed::Operation("pointer value"));
            }
            ProgramOperation::ElementPointerNested => {
                return Err(ProgramNeed::Operation("nested element pointer"));
            }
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
            source: self.nth(instruction, 0, Position::Value)?,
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
                value: self.operand(*operand, Position::Value)?,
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
        let call = match mapping_of(name).ok_or(ProgramNeed::HostCall(name))? {
            CallMapping::Answer(value) => {
                return Ok(Lowered::Constant {
                    width,
                    destination,
                    value: *value,
                });
            }
            CallMapping::Host(call) => *call,
        };
        let parameters = INTERFACE_TYPES
            .get(usize::from(prototype))
            .filter(|interface| interface.kind == InterfaceTypeKind::Function)
            .map(|interface| interface.contained.get(1..).unwrap_or_default())
            .ok_or(ProgramNeed::LayoutBeyondForm)?;
        if parameters.len() != instruction.operands.len() {
            return Err(ProgramNeed::Operation("a host call with other arguments"));
        }
        let mut arguments = Vec::new();
        for (operand, parameter) in instruction.operands.iter().zip(parameters) {
            arguments.push(Argument {
                value: self.operand(*operand, Position::Pointer)?,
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

    use super::{Lowering, ProgramNeed, lower};
    use crate::parsed_program::{
        ProgramConstant, ProgramFunction, ProgramGlobal, ProgramInstruction, ProgramOperand,
        ProgramOperation, ProgramType, ProgramValue,
    };
    use crate::program_text::ParsedProgram;
    use debar_image::{ProgramInstruction as Lowered, ProgramKind, Width};

    const I32: u16 = 32;
    const POINTER_TO_I16: u16 = 66;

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
    fn an_integer_array_holding_a_region_number_keeps_its_program_runnable() {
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
        let Lowering::NotYetRunnable(needs) = lower(&pointer, true) else {
            panic!("a pointer to the executable facts was lowered as runnable");
        };
        assert!(needs.contains(&ProgramNeed::ExecutableFacts));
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
}
