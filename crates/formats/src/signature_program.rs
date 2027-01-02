mod arithmetic;
mod globals_between_runs;
mod host_calls;
mod memory;
mod needle_search;
mod work_of_a_run;

use debar_image::{
    ArgumentRange, Fact, FactField, FunctionView, InstructionKind, InstructionRecord, Operand,
    ProgramCode, ProgramRules, SettingInForce, Width,
};
use debar_matching::WorkMeter;
use debar_platform::input::{InputError, ObjectBytes};

use crate::byte_store::{StoreError, StoreFault};
use crate::document_at_a_hook_point::DocumentHookPoint;
use crate::limits::Limit;
use crate::program_buffers::{ProgramBuffers, ProgramBuffersInMemory};
use crate::program_content::{ContentCollected, ProgramContent, ScanEnded};
pub use globals_between_runs::GlobalsBetweenRuns;
use memory::{Memory, Pointer, TextPiece, room_in, value_of, write_value};
use work_of_a_run::{ByteWork, WorkOfARun};

pub const SUBSIGNATURE_FACTS: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProgramFault {
    OutsideRegion,
    DivisionByZero,
    DivisionOverflow,
    ShiftTooFar,
    CallDepth,
    FrameTooLarge,
    Abort,
    NameUnreadable,
    FrameNumbersExhausted,
    Malformed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProgramLimit {
    Work,
    State,
    Buffers(Limit),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RunEnd {
    Finished {
        detection: Option<Vec<u8>>,
        result: u32,
    },
    Fault(ProgramFault),
    LimitReached(ProgramLimit),
    ScanEnded,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProgramRun {
    pub end: RunEnd,
    pub named_before_its_fault: Option<Vec<u8>>,
    pub work: u64,
    pub most_state_held: u64,
    pub most_frames_visited_per_lookup: u32,
    pub most_functions_visited_per_lookup: u32,
}

#[derive(Debug, Clone, Copy)]
pub struct TriggerFacts<'f> {
    pub counts: &'f [u32],
    pub first_offsets: &'f [Option<u32>],
}

#[derive(Debug, Clone, Copy)]
pub struct ProgramBounds {
    pub work: u64,
    pub state_bytes: u64,
}

#[derive(Debug, Clone, Copy)]
pub struct ScanTimeCharge<'m> {
    pub meter: &'m WorkMeter,
    pub units_for_program_work: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExecutableFacts {
    pub entry_point: u32,
    pub section_count: u16,
    pub header_bytes: u32,
    pub header_offset: u32,
    pub sections: Vec<ExecutableSectionFacts>,
    pub headers: Option<ExecutableHeaders>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExecutableHeaders {
    pub file_header: Vec<u8>,
    pub optional_header: Vec<u8>,
    pub data_directories: Vec<u8>,
    pub new_header_at: u32,
    pub overlay_start: u32,
    pub overlay_length: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ExecutableSectionFacts {
    pub virtual_address: u32,
    pub virtual_size: u32,
    pub start: u32,
    pub length: u32,
    pub characteristics: u32,
    pub declared_virtual_address: u32,
    pub declared_virtual_size: u32,
    pub declared_start: u32,
    pub declared_length: u32,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ObjectOrigin {
    #[default]
    AsGiven,
    FoundInsideAnother,
    Unpacked,
}

#[derive(Clone, Copy)]
pub enum RunsOn<'h> {
    AnyObject,
    AnExecutable(&'h ExecutableFacts),
    ADocument(DocumentHookPoint<'h>, &'h GlobalsBetweenRuns),
}

impl<'h> RunsOn<'h> {
    const fn globals_between_runs(self) -> Option<&'h GlobalsBetweenRuns> {
        match self {
            Self::ADocument(_, globals) => Some(globals),
            Self::AnyObject | Self::AnExecutable(_) => None,
        }
    }

    const fn executable(self) -> Option<&'h ExecutableFacts> {
        match self {
            Self::AnExecutable(executable) => Some(executable),
            Self::AnyObject | Self::ADocument(..) => None,
        }
    }

    const fn document(self) -> Option<DocumentHookPoint<'h>> {
        match self {
            Self::ADocument(point, _) => Some(point),
            Self::AnyObject | Self::AnExecutable(_) => None,
        }
    }
}

pub struct WhereAProgramRuns<'h> {
    pub runs_on: RunsOn<'h>,
    pub origin: ObjectOrigin,
    pub settings: &'h [SettingInForce],
}

impl WhereAProgramRuns<'_> {
    pub const ANYWHERE: Self = Self {
        runs_on: RunsOn::AnyObject,
        origin: ObjectOrigin::AsGiven,
        settings: &[],
    };
}

pub struct ProgramHost<'h> {
    pub place: &'h WhereAProgramRuns<'h>,
    pub buffers: &'h dyn ProgramBuffers,
    pub content: &'h mut dyn ProgramContent,
}

#[derive(Debug)]
pub enum RunFailure {
    Input(InputError),
    Store(StoreFault),
}

impl std::fmt::Display for RunFailure {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Input(error) => write!(formatter, "{error}"),
            Self::Store(fault) => write!(formatter, "{fault}"),
        }
    }
}

impl std::error::Error for RunFailure {}

impl From<InputError> for RunFailure {
    fn from(error: InputError) -> Self {
        Self::Input(error)
    }
}

#[derive(Debug)]
pub enum RunStop {
    Fault(ProgramFault),
    Limit(ProgramLimit),
    Input(Box<InputError>),
    Store(Box<StoreFault>),
    ScanEnded,
}

impl From<ScanEnded> for RunStop {
    fn from(ScanEnded: ScanEnded) -> Self {
        Self::ScanEnded
    }
}

pub(crate) fn stopped_by_the_store(error: StoreError) -> RunStop {
    match error {
        StoreError::Refused(Limit::ScanTime) => RunStop::Input(Box::new(InputError::WorkSpent)),
        StoreError::Refused(limit) => RunStop::Limit(ProgramLimit::Buffers(limit)),
        StoreError::Fault(fault) => RunStop::Store(Box::new(fault)),
    }
}

impl From<InputError> for RunStop {
    fn from(error: InputError) -> Self {
        Self::Input(Box::new(error))
    }
}

const ENTRY_FUNCTION: u32 = 0;
const NAME_PIECE_BYTES: usize = 4_096;
const BUFFER_REACHED_WORK: u64 = 2;
const OUTSIDE_REGION: RunStop = RunStop::Fault(ProgramFault::OutsideRegion);

pub fn run_program(
    rules: &ProgramRules,
    code: &ProgramCode<'_>,
    object: &dyn ObjectBytes,
    facts: TriggerFacts<'_>,
    bounds: ProgramBounds,
) -> Result<ProgramRun, RunFailure> {
    let uncharged = WorkMeter::unlimited();
    let buffers = ProgramBuffersInMemory::bounded_by(None);
    let mut content = ContentCollected::default();
    run_program_charged(
        rules,
        code,
        object,
        facts,
        bounds,
        ScanTimeCharge {
            meter: &uncharged,
            units_for_program_work: 1,
        },
        ProgramHost {
            place: &WhereAProgramRuns::ANYWHERE,
            buffers: &buffers,
            content: &mut content,
        },
    )
}

pub fn run_program_charged(
    rules: &ProgramRules,
    code: &ProgramCode<'_>,
    object: &dyn ObjectBytes,
    facts: TriggerFacts<'_>,
    bounds: ProgramBounds,
    charge: ScanTimeCharge<'_>,
    host: ProgramHost<'_>,
) -> Result<ProgramRun, RunFailure> {
    let ProgramHost {
        place,
        buffers,
        content,
    } = host;
    let mut run = Run {
        rules,
        code,
        object,
        input: ProgramInput::TheObject,
        input_length: object.length(),
        place,
        content,
        memory: Memory::unheld(rules.pointers, buffers),
        piece: Vec::new(),
        search_needle: Vec::new(),
        position: 0,
        detection: None,
        result: 0,
        work: WorkOfARun::bounded_by(bounds.work, charge),
        most_state_held: 0,
        most_functions_visited_per_lookup: 0,
        state_bytes: bounds.state_bytes,
    };
    let mut named_before_its_fault = None;
    let ended = match run.execute(facts) {
        Ok(()) => run.detection_name().map(|detection| RunEnd::Finished {
            detection,
            result: run.result,
        }),
        Err(RunStop::Fault(fault)) => match run.detection_name() {
            Ok(named) => {
                named_before_its_fault = named;
                Err(RunStop::Fault(fault))
            }
            Err(RunStop::Fault(_)) => Err(RunStop::Fault(fault)),
            Err(stop) => Err(stop),
        },
        Err(stop) => Err(stop),
    };
    let globals_held = run.hold_globals();
    let ended = ended.and_then(|end| globals_held.map(|()| end));
    if let Some(first) = run.memory.first_buffer() {
        buffers.free_from(first);
    }
    let settled = run.work.charge_what_is_left();
    let end = match (ended, settled) {
        (Err(RunStop::Input(error)), _) => return Err(RunFailure::Input(*error)),
        (Err(RunStop::Store(fault)), _) => return Err(RunFailure::Store(*fault)),
        (_, Err(error)) => return Err(RunFailure::Input(error)),
        (Ok(end), Ok(())) => end,
        (Err(stop), Ok(())) => end_of(stop)?,
    };
    Ok(ProgramRun {
        end,
        named_before_its_fault,
        work: run.work.done(),
        most_state_held: run.most_state_held,
        most_frames_visited_per_lookup: run.memory.most_frames_visited_per_lookup(),
        most_functions_visited_per_lookup: run.most_functions_visited_per_lookup,
    })
}

fn end_of(stop: RunStop) -> Result<RunEnd, RunFailure> {
    match stop {
        RunStop::Fault(fault) => Ok(RunEnd::Fault(fault)),
        RunStop::Limit(limit) => Ok(RunEnd::LimitReached(limit)),
        RunStop::Input(error) => Err(RunFailure::Input(*error)),
        RunStop::Store(fault) => Err(RunFailure::Store(*fault)),
        RunStop::ScanEnded => Ok(RunEnd::ScanEnded),
    }
}

const RUN_AT_A_DOCUMENT_POINT_WORK: u64 = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProgramInput {
    TheObject,
    WhatItWrote,
}

impl ProgramInput {
    fn read_at(
        self,
        object: &dyn ObjectBytes,
        content: &dyn ProgramContent,
        offset: u64,
        into: &mut [u8],
    ) -> Result<(), InputError> {
        match self {
            Self::TheObject => object.read_at(offset, into),
            Self::WhatItWrote => content.read_at(offset, into),
        }
    }
}

struct Run<'r> {
    rules: &'r ProgramRules,
    code: &'r ProgramCode<'r>,
    object: &'r dyn ObjectBytes,
    input: ProgramInput,
    input_length: u64,
    place: &'r WhereAProgramRuns<'r>,
    content: &'r mut dyn ProgramContent,
    memory: Memory<'r>,
    piece: Vec<u8>,
    search_needle: Vec<u8>,
    position: u64,
    detection: Option<Pointer>,
    result: u32,
    work: WorkOfARun<'r>,
    most_state_held: u64,
    most_functions_visited_per_lookup: u32,
    state_bytes: u64,
}

fn malformed() -> RunStop {
    RunStop::Fault(ProgramFault::Malformed)
}

impl<'r> Run<'r> {
    fn execute(&mut self, facts: TriggerFacts<'_>) -> Result<(), RunStop> {
        let fixed_state = self.admitted_fixed_state()?;
        self.charge_work(self.fact_setup_work())?;
        self.charge_bytes(ByteWork::Fill, fixed_state)?;
        self.charge_bytes(ByteWork::Copy, self.starting_global_bytes()?)?;
        self.memory = Memory::new(
            self.rules.pointers,
            self.code.globals,
            &self.rules.facts,
            self.state_bytes,
            self.memory.store(),
        )?;
        if let Some(globals) = self.place.runs_on.globals_between_runs() {
            self.charge_bytes(ByteWork::Copy, globals.length())?;
            self.memory.globals_last(globals)?;
        }
        self.fill_fact_regions(facts);
        self.most_state_held = self.memory.held_bytes();
        let entry = self.function(ENTRY_FUNCTION)?;
        self.enter(entry, ENTRY_FUNCTION)?;
        self.run_instructions(entry)
    }

    fn hold_globals(&mut self) -> Result<(), RunStop> {
        let Some(globals) = self.place.runs_on.globals_between_runs() else {
            return Ok(());
        };
        let Some((from, bytes)) = self.memory.globals_to_hold() else {
            return Ok(());
        };
        let length = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        self.work.owes_after_its_end(ByteWork::Copy, length);
        globals
            .hold(from, bytes)
            .map_err(|_| RunStop::Limit(ProgramLimit::State))
    }

    fn run_instructions(&mut self, entry: &'r FunctionView<'r>) -> Result<(), RunStop> {
        let mut function = entry;
        let mut at = 0u32;
        loop {
            self.count_instruction()?;
            let record = function.record(at).ok_or_else(malformed)?;
            let fits = record.fits_its_frame();
            let next = at.checked_add(1).ok_or_else(malformed)?;
            let mut reached = Next::At(next);
            match record.kind().ok_or_else(malformed)? {
                InstructionKind::Arithmetic => self.arithmetic(record, fits)?,
                InstructionKind::Shift => self.shift(record, fits)?,
                InstructionKind::Compare => self.compare(record, fits)?,
                InstructionKind::Select => self.select(record, fits)?,
                InstructionKind::Copy => self.copy(record, fits)?,
                InstructionKind::Resize => self.resize(record, fits)?,
                InstructionKind::SignExtend => self.sign_extend(record, fits)?,
                InstructionKind::Constant => self.constant(record, fits)?,
                InstructionKind::ByteSwap => self.byte_swap(record, fits)?,
                InstructionKind::ElementAddress => self.element_address(record)?,
                InstructionKind::MemberAddress => self.member_address(record)?,
                InstructionKind::Load => self.load(record)?,
                InstructionKind::Store => self.store(record)?,
                InstructionKind::FillMemory => self.fill_memory(record)?,
                InstructionKind::CopyMemory => self.copy_memory(record)?,
                InstructionKind::CompareMemory => self.compare_memory(record)?,
                InstructionKind::Branch => reached = self.branch(record, fits)?,
                InstructionKind::Jump => reached = Next::At(record.first_word()),
                InstructionKind::Call => {
                    let callee = record.first_word();
                    let destination = record.destination();
                    let arguments = record.arguments();
                    reached = self.call(function, callee, destination, arguments, next)?;
                }
                InstructionKind::Host => self.host(function, record)?,
                InstructionKind::Return => reached = self.return_value(record, fits)?,
                InstructionKind::ReturnNothing => reached = self.return_from(None)?,
                InstructionKind::Abort => return Err(RunStop::Fault(ProgramFault::Abort)),
            }
            match reached {
                Next::At(next) => at = next,
                Next::Enter(callee) => {
                    function = callee;
                    at = 0;
                }
                Next::Returned => {
                    let Some(caller) = self.memory.frames.last() else {
                        return Ok(());
                    };
                    at = caller.resume_at;
                    function = self.function(caller.function)?;
                }
            }
        }
    }

    #[inline]
    fn arithmetic(&mut self, record: InstructionRecord<'_>, fits: bool) -> Result<(), RunStop> {
        let operation = record.arithmetic().ok_or_else(malformed)?;
        let width = record.width().ok_or_else(malformed)?;
        let result = arithmetic::arithmetic(
            operation,
            width,
            self.operand(record.first(), width, fits)
                .ok_or(OUTSIDE_REGION)?,
            self.operand(record.second(), width, fits)
                .ok_or(OUTSIDE_REGION)?,
        )?;
        self.write_result(record.destination(), width, result, fits)
    }

    #[inline]
    fn shift(&mut self, record: InstructionRecord<'_>, fits: bool) -> Result<(), RunStop> {
        let shift = record.shift().ok_or_else(malformed)?;
        let width = record.width().ok_or_else(malformed)?;
        let result = arithmetic::shift(
            shift,
            width,
            record.widest_shift(),
            self.operand(record.first(), width, fits)
                .ok_or(OUTSIDE_REGION)?,
            self.operand(record.second(), width, fits)
                .ok_or(OUTSIDE_REGION)?,
        )?;
        self.write_result(record.destination(), width, result, fits)
    }

    #[inline]
    fn compare(&mut self, record: InstructionRecord<'_>, fits: bool) -> Result<(), RunStop> {
        let comparison = record.comparison().ok_or_else(malformed)?;
        let width = record.width().ok_or_else(malformed)?;
        let holds = arithmetic::compare(
            comparison,
            width,
            self.operand(record.first(), width, fits)
                .ok_or(OUTSIDE_REGION)?,
            self.operand(record.second(), width, fits)
                .ok_or(OUTSIDE_REGION)?,
        );
        self.write_result(record.destination(), Width::Byte, u64::from(holds), fits)
    }

    #[inline]
    fn select(&mut self, record: InstructionRecord<'_>, fits: bool) -> Result<(), RunStop> {
        let width = record.width().ok_or_else(malformed)?;
        let condition = self
            .operand(record.first(), Width::Bit, fits)
            .ok_or(OUTSIDE_REGION)?;
        let chosen = if condition == 1 {
            record.second()
        } else {
            record.third()
        };
        let value = self.operand(chosen, width, fits).ok_or(OUTSIDE_REGION)?;
        self.write_result(record.destination(), width, value, fits)
    }

    #[inline]
    fn copy(&mut self, record: InstructionRecord<'_>, fits: bool) -> Result<(), RunStop> {
        let width = record.width().ok_or_else(malformed)?;
        let value = self
            .operand(record.first(), width, fits)
            .ok_or(OUTSIDE_REGION)?;
        self.write_result(record.destination(), width, value, fits)
    }

    #[inline]
    fn resize(&mut self, record: InstructionRecord<'_>, fits: bool) -> Result<(), RunStop> {
        let from = record.second_width().ok_or_else(malformed)?;
        let to = record.width().ok_or_else(malformed)?;
        let value = self
            .operand(record.first(), from, fits)
            .ok_or(OUTSIDE_REGION)?;
        self.write_result(record.destination(), to, value, fits)
    }

    #[inline]
    fn sign_extend(&mut self, record: InstructionRecord<'_>, fits: bool) -> Result<(), RunStop> {
        let from = record.second_width().ok_or_else(malformed)?;
        let to = record.width().ok_or_else(malformed)?;
        let value = arithmetic::sign_extended(
            self.operand(record.first(), from, fits)
                .ok_or(OUTSIDE_REGION)?,
            record.sign_bit(),
        );
        self.write_result(record.destination(), to, value, fits)
    }

    #[inline]
    fn constant(&mut self, record: InstructionRecord<'_>, fits: bool) -> Result<(), RunStop> {
        let width = record.width().ok_or_else(malformed)?;
        let value = u64::from(record.first_word());
        self.write_result(record.destination(), width, value, fits)
    }

    #[inline]
    fn byte_swap(&mut self, record: InstructionRecord<'_>, fits: bool) -> Result<(), RunStop> {
        let width = record.width().ok_or_else(malformed)?;
        let value = arithmetic::byte_swapped(
            self.operand(record.first(), width, fits)
                .ok_or(OUTSIDE_REGION)?,
            width,
        );
        self.write_result(record.destination(), width, value, fits)
    }

    #[inline(never)]
    fn element_address(&mut self, record: InstructionRecord<'_>) -> Result<(), RunStop> {
        let index_width = record.width().ok_or_else(malformed)?;
        let index = arithmetic::signed_word(self.value(record.second(), index_width)?);
        let by = index.wrapping_mul(record.third_word().cast_signed());
        let address = self.address(record.first(), by)?;
        self.write(record.destination(), Width::Double, address.0)
    }

    #[inline(never)]
    fn member_address(&mut self, record: InstructionRecord<'_>) -> Result<(), RunStop> {
        let offset = record.second_word().cast_signed();
        let address = self.address(record.first(), offset)?;
        self.write(record.destination(), Width::Double, address.0)
    }

    #[inline(never)]
    fn load(&mut self, record: InstructionRecord<'_>) -> Result<(), RunStop> {
        let width = record.width().ok_or_else(malformed)?;
        let pointer = self.pointer(record.first())?;
        let mut held = [0u8; 8];
        let wanted = held.get_mut(..width_bytes(width)).ok_or_else(malformed)?;
        self.memory.read(pointer, wanted)?;
        let value = value_of(wanted, width);
        self.write(record.destination(), width, value)
    }

    #[inline(never)]
    fn store(&mut self, record: InstructionRecord<'_>) -> Result<(), RunStop> {
        let width = record.width().ok_or_else(malformed)?;
        let value = self.value(record.first(), width)?;
        let pointer = self.pointer(record.second())?;
        let mut held = [0u8; 8];
        let written = held.get_mut(..width_bytes(width)).ok_or_else(malformed)?;
        write_value(written, value);
        self.memory.write(pointer, written)
    }

    #[inline(never)]
    fn fill_memory(&mut self, record: InstructionRecord<'_>) -> Result<(), RunStop> {
        let length_width = record.width().ok_or_else(malformed)?;
        let fill = self.value(record.second(), Width::Word)?.to_le_bytes()[0];
        let length = low_word(self.value(record.third(), length_width)?);
        let pointer = self.pointer(record.first())?;
        self.memory.check(pointer, length)?;
        self.charge_bytes(ByteWork::Fill, u64::from(length))?;
        self.charge_reaching_a_buffer(pointer, length)?;
        self.memory.fill(pointer, length, fill)
    }

    #[inline(never)]
    fn copy_memory(&mut self, record: InstructionRecord<'_>) -> Result<(), RunStop> {
        let length_width = record.width().ok_or_else(malformed)?;
        let length = low_word(self.value(record.third(), length_width)?);
        let (to, from) = (
            self.pointer(record.first())?,
            self.pointer(record.second())?,
        );
        self.memory.check(to, length)?;
        self.memory.check(from, length)?;
        self.charge_bytes(ByteWork::Copy, u64::from(length))?;
        self.charge_reaching_a_buffer(to, length)?;
        self.charge_reaching_a_buffer(from, length)?;
        self.memory.copy_bytes(to, from, length)
    }

    #[inline(never)]
    fn compare_memory(&mut self, record: InstructionRecord<'_>) -> Result<(), RunStop> {
        let width = record.width().ok_or_else(malformed)?;
        let length_width = record.second_width().ok_or_else(malformed)?;
        let length = low_word(self.value(record.third(), length_width)?);
        let (left, right) = (
            self.pointer(record.first())?,
            self.pointer(record.second())?,
        );
        self.memory.check(left, length)?;
        self.memory.check(right, length)?;
        self.charge_bytes(ByteWork::Compare, u64::from(length))?;
        self.charge_reaching_a_buffer(left, length)?;
        self.charge_reaching_a_buffer(right, length)?;
        let order = self.memory.compare(left, right, length)?;
        let sign: i32 = match order {
            std::cmp::Ordering::Less => -1,
            std::cmp::Ordering::Equal => 0,
            std::cmp::Ordering::Greater => 1,
        };
        self.write(record.destination(), width, u64::from(sign.cast_unsigned()))
    }

    #[inline]
    fn branch(&mut self, record: InstructionRecord<'_>, fits: bool) -> Result<Next<'r>, RunStop> {
        let set = self
            .operand(record.first(), Width::Bit, fits)
            .ok_or(OUTSIDE_REGION)?
            == 1;
        Ok(Next::At(if set {
            record.second_word()
        } else {
            record.third_word()
        }))
    }

    #[inline(never)]
    fn host(
        &mut self,
        function: &'r FunctionView<'r>,
        record: InstructionRecord<'_>,
    ) -> Result<(), RunStop> {
        let call = record.host_call().ok_or_else(malformed)?;
        let width = record.width().ok_or_else(malformed)?;
        let result = self.host_call(function, call, record.arguments())?;
        self.write(record.destination(), width, result)
    }

    #[inline]
    fn return_value(
        &mut self,
        record: InstructionRecord<'_>,
        fits: bool,
    ) -> Result<Next<'r>, RunStop> {
        let width = record.width().ok_or_else(malformed)?;
        let value = self
            .operand(record.first(), width, fits)
            .ok_or(OUTSIDE_REGION)?;
        self.return_from(Some((width, value)))
    }

    #[inline]
    fn write_result(
        &mut self,
        destination: u32,
        width: Width,
        value: u64,
        fits: bool,
    ) -> Result<(), RunStop> {
        if self.write_operand(destination, width, value, fits) {
            Ok(())
        } else {
            Err(OUTSIDE_REGION)
        }
    }

    fn function(&mut self, index: u32) -> Result<&'r FunctionView<'r>, RunStop> {
        let found = self.code.function(index);
        let visited = u32::from(found.is_some());
        self.most_functions_visited_per_lookup =
            self.most_functions_visited_per_lookup.max(visited);
        found.ok_or_else(malformed)
    }

    #[inline]
    fn count_instruction(&mut self) -> Result<(), RunStop> {
        self.charge_work(1)
    }

    #[inline]
    fn charge_work(&mut self, units: u64) -> Result<(), RunStop> {
        self.work.charge(units)
    }

    fn charge_reaching_a_buffer(&mut self, pointer: Pointer, length: u32) -> Result<(), RunStop> {
        if self.memory.is_a_buffer(pointer) {
            self.charge_work(BUFFER_REACHED_WORK)?;
            self.charge_bytes(ByteWork::BufferReached, u64::from(length))?;
        }
        Ok(())
    }

    fn charge_bytes(&mut self, kind: ByteWork, bytes: u64) -> Result<(), RunStop> {
        self.work.charge_bytes(kind, bytes)
    }

    fn admitted_fixed_state(&self) -> Result<u64, RunStop> {
        self.rules
            .facts
            .iter()
            .try_fold(u64::from(self.code.globals.length), |held, region| {
                held.checked_add(u64::from(region.bytes))
            })
            .filter(|held| *held <= self.state_bytes)
            .ok_or(RunStop::Limit(ProgramLimit::State))
    }

    fn starting_global_bytes(&self) -> Result<u64, RunStop> {
        self.code.globals.spans().try_fold(0u64, |bytes, span| {
            let (_, written) = span.map_err(|_| malformed())?;
            Ok(bytes.saturating_add(u64::try_from(written.len()).unwrap_or(u64::MAX)))
        })
    }

    fn fact_setup_work(&self) -> u64 {
        let (at_a_hook_point, work_of_the_point) = match self.place.runs_on {
            RunsOn::AnyObject => (false, 0),
            RunsOn::AnExecutable(executable) => (executable.headers.is_some(), 0),
            RunsOn::ADocument(..) => (true, RUN_AT_A_DOCUMENT_POINT_WORK),
        };
        self.rules
            .facts
            .iter()
            .flat_map(|region| &region.fields)
            .filter(|field| at_a_hook_point || !field.fact.is_known_only_at_a_hook_point())
            .fold(work_of_the_point, |work, field| {
                work.saturating_add(u64::from(field.count))
            })
    }

    fn fill_fact_regions(&mut self, facts: TriggerFacts<'_>) {
        let sources = FactSources {
            trigger: facts,
            object_length: self.input_length,
            executable: self.place.runs_on.executable(),
            section: None,
        };
        for (region_index, region) in self.rules.facts.iter().enumerate() {
            if let Some(bytes) = self.memory.fact_bytes_mut(region_index) {
                fill_fields(bytes, &region.fields, &sources);
            }
        }
    }

    fn read_input(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        self.input
            .read_at(self.object, &*self.content, offset, into)
    }

    fn read_from(&mut self, input: ProgramInput, length: u64) {
        self.input = input;
        self.input_length = length;
        for (region_index, region) in self.rules.facts.iter().enumerate() {
            let Some(bytes) = self.memory.fact_bytes_mut(region_index) else {
                continue;
            };
            for field in &region.fields {
                if field.fact == Fact::ObjectLength {
                    fill_field(bytes, field, |_| Some(length_a_program_sees(length)));
                }
            }
        }
    }

    fn enter(&mut self, function: &FunctionView<'_>, index: u32) -> Result<(), RunStop> {
        if u32::try_from(self.memory.frames.len()).unwrap_or(u32::MAX)
            >= self.rules.most_active_frames
        {
            return Err(RunStop::Fault(ProgramFault::CallDepth));
        }
        if function.frame_bytes > self.rules.largest_frame {
            return Err(RunStop::Fault(ProgramFault::FrameTooLarge));
        }
        self.charge_bytes(ByteWork::Fill, u64::from(function.frame_bytes))?;
        self.memory.push_frame(function.frame_bytes, index)?;
        let frame = self.memory.current_bytes_mut().ok_or_else(malformed)?;
        let mut at = usize::try_from(function.constants_at).map_err(|_| malformed())?;
        for constant in function.constants() {
            let end = at.checked_add(8).ok_or_else(malformed)?;
            frame
                .get_mut(at..end)
                .ok_or_else(malformed)?
                .copy_from_slice(&constant.to_le_bytes());
            at = end;
        }
        self.most_state_held = self.most_state_held.max(self.memory.held_bytes());
        Ok(())
    }

    fn detection_name(&mut self) -> Result<Option<Vec<u8>>, RunStop> {
        let Some(pointer) = self.detection else {
            return Ok(None);
        };
        let mut name = Vec::new();
        loop {
            let at = u32::try_from(name.len())
                .map_err(|_| RunStop::Fault(ProgramFault::NameUnreadable))?
                .cast_signed();
            let read = self.memory.text_piece(
                pointer.moved_within_region(at),
                room_in(&mut self.piece, NAME_PIECE_BYTES)?,
            )?;
            let (read, text, ended) = match read {
                TextPiece::Ended { read, text } => (read, text, true),
                TextPiece::Continues { read } => (read, read, false),
            };
            self.charge_bytes(ByteWork::Copy, bytes_in(read))?;
            self.memory.hold(bytes_in(text))?;
            name.extend_from_slice(self.piece.get(..text).ok_or_else(malformed)?);
            if ended {
                return Ok(Some(name));
            }
        }
    }

    #[inline]
    fn value(&self, operand: Operand, width: Width) -> Result<u64, RunStop> {
        self.held_value(operand, width).ok_or(OUTSIDE_REGION)
    }

    #[inline]
    fn operand(&self, operand: Operand, width: Width, fits: bool) -> Option<u64> {
        match operand {
            Operand::Frame(offset) if fits => self.memory.read_fitted_frame(offset, width),
            other => self.held_value(other, width),
        }
    }

    #[inline]
    fn write_operand(&mut self, destination: u32, width: Width, value: u64, fits: bool) -> bool {
        if fits {
            self.memory.write_fitted_frame(destination, width, value)
        } else {
            self.memory.write_frame(destination, width, value)
        }
        .is_some()
    }

    #[inline]
    fn held_value(&self, operand: Operand, width: Width) -> Option<u64> {
        match operand {
            Operand::Frame(offset) => self.memory.read_frame(offset, width),
            Operand::Global(offset) => self.memory.read_global(offset, width),
            Operand::Zero => Some(0),
            Operand::FrameAddress(_) => None,
        }
    }

    fn pointer(&self, operand: Operand) -> Result<Pointer, RunStop> {
        match operand {
            Operand::FrameAddress(offset) => self.memory.frame_address(offset),
            other => self.value(other, Width::Double).map(Pointer),
        }
    }

    #[inline]
    fn write(&mut self, destination: u32, width: Width, value: u64) -> Result<(), RunStop> {
        self.memory
            .write_frame(destination, width, value)
            .ok_or(OUTSIDE_REGION)
    }

    fn address(&self, base: Operand, by: i32) -> Result<Pointer, RunStop> {
        match base {
            Operand::FrameAddress(offset) => {
                Ok(self.memory.frame_address(offset)?.moved_within_region(by))
            }
            other => Ok(Pointer(self.value(other, Width::Double)?).moved(by)),
        }
    }

    #[inline(never)]
    fn call(
        &mut self,
        caller: &'r FunctionView<'r>,
        target: u32,
        destination: u32,
        arguments: ArgumentRange,
        resume_at: u32,
    ) -> Result<Next<'r>, RunStop> {
        self.charge_work(u64::from(arguments.count))?;
        let passed = caller.arguments(arguments).ok_or_else(malformed)?;
        for argument in passed.each() {
            let argument = argument.map_err(|_| malformed())?;
            if matches!(
                argument.value,
                Operand::FrameAddress(_) | Operand::Global(_)
            ) {
                return Err(RunStop::Fault(ProgramFault::OutsideRegion));
            }
            self.value(argument.value, argument.width)?;
        }
        {
            let frame = self.memory.current_frame_mut()?;
            frame.resume_at = resume_at;
            frame.result_slot = destination;
        }
        let function = self.function(target)?;
        self.enter(function, target)?;
        for argument in passed.each() {
            let argument = argument.map_err(|_| malformed())?;
            let value = match argument.value {
                Operand::Frame(offset) => self
                    .memory
                    .read_frame_below(offset, argument.width)
                    .ok_or(RunStop::Fault(ProgramFault::OutsideRegion))?,
                Operand::Zero | Operand::FrameAddress(_) | Operand::Global(_) => 0,
            };
            self.write(argument.to, argument.width, value)?;
        }
        Ok(Next::Enter(function))
    }

    fn return_from(&mut self, returned: Option<(Width, u64)>) -> Result<Next<'r>, RunStop> {
        self.memory.pop_frame()?;
        if let Some((width, value)) = returned {
            match self.memory.frames.last() {
                Some(caller) => {
                    let slot = caller.result_slot;
                    self.write(slot, width, value)?;
                }
                None => self.result = arithmetic::run_result(value, width),
            }
        }
        Ok(Next::Returned)
    }

    fn host_call(
        &mut self,
        function: &'r FunctionView<'r>,
        call: debar_image::HostCall,
        arguments: ArgumentRange,
    ) -> Result<u64, RunStop> {
        self.charge_work(u64::from(arguments.count))?;
        let given = function.arguments(arguments).ok_or_else(malformed)?;
        host_calls::call(self, call, given)
    }
}

struct FactSources<'f> {
    trigger: TriggerFacts<'f>,
    object_length: u64,
    executable: Option<&'f ExecutableFacts>,
    section: Option<&'f ExecutableSectionFacts>,
}

fn fill_fields(bytes: &mut [u8], fields: &[FactField], sources: &FactSources<'_>) {
    for field in fields {
        fill_field(bytes, field, |index| sources.value(field.fact, index));
    }
}

fn fill_field(bytes: &mut [u8], field: &FactField, value_at: impl Fn(u32) -> Option<u64>) {
    for index in 0..field.count {
        let value = value_at(index).unwrap_or(field.absent);
        let at = index
            .checked_mul(field.width.bytes())
            .and_then(|at| at.checked_add(field.offset));
        let span = at.and_then(|at| {
            let start = usize::try_from(at).ok()?;
            let end = start.checked_add(usize::try_from(field.width.bytes()).ok()?)?;
            bytes.get_mut(start..end)
        });
        if let Some(span) = span {
            write_value(span, value);
        }
    }
}

fn length_a_program_sees(length: u64) -> u64 {
    length & u64::from(u32::MAX)
}

impl<'f> FactSources<'f> {
    fn of_a_section(object_length: u64, section: &'f ExecutableSectionFacts) -> Self {
        Self {
            trigger: TriggerFacts {
                counts: &[],
                first_offsets: &[],
            },
            object_length,
            executable: None,
            section: Some(section),
        }
    }

    fn value(&self, fact: Fact, index: u32) -> Option<u64> {
        let index = usize::try_from(index).ok()?;
        let first = (index == 0).then_some(());
        let executable = || first.and(self.executable);
        let section = || first.and(self.section);
        let headers = || self.executable.and_then(|facts| facts.headers.as_ref());
        match fact {
            Fact::SubsignatureCount => self.trigger.counts.get(index).copied().map(u64::from),
            Fact::SubsignatureFirstOffset => self
                .trigger
                .first_offsets
                .get(index)
                .copied()
                .flatten()
                .map(u64::from),
            Fact::ObjectLength => first.map(|()| length_a_program_sees(self.object_length)),
            Fact::ExecutableEntryPoint => executable().map(|facts| u64::from(facts.entry_point)),
            Fact::ExecutableSectionCount => {
                executable().map(|facts| u64::from(facts.section_count))
            }
            Fact::ExecutableHeaderBytes => executable().map(|facts| u64::from(facts.header_bytes)),
            Fact::ExecutableHeaderOffset => {
                executable().map(|facts| u64::from(facts.header_offset))
            }
            Fact::SectionVirtualAddress => section().map(|held| u64::from(held.virtual_address)),
            Fact::SectionVirtualSize => section().map(|held| u64::from(held.virtual_size)),
            Fact::SectionStart => section().map(|held| u64::from(held.start)),
            Fact::SectionLength => section().map(|held| u64::from(held.length)),
            Fact::SectionCharacteristics => section().map(|held| u64::from(held.characteristics)),
            Fact::SectionDeclaredVirtualAddress => {
                section().map(|held| u64::from(held.declared_virtual_address))
            }
            Fact::SectionDeclaredVirtualSize => {
                section().map(|held| u64::from(held.declared_virtual_size))
            }
            Fact::SectionDeclaredStart => section().map(|held| u64::from(held.declared_start)),
            Fact::SectionDeclaredLength => section().map(|held| u64::from(held.declared_length)),
            Fact::ExecutableFileHeader => word_stored(&headers()?.file_header, index),
            Fact::ExecutableOptionalHeader => word_stored(&headers()?.optional_header, index),
            Fact::ExecutableDataDirectories => word_stored(&headers()?.data_directories, index),
            Fact::ExecutableNewHeaderAt => {
                first.and(headers().map(|held| u64::from(held.new_header_at)))
            }
            Fact::ExecutableOverlayStart => {
                first.and(headers().map(|held| u64::from(held.overlay_start)))
            }
            Fact::ExecutableOverlayLength => {
                first.and(headers().map(|held| u64::from(held.overlay_length)))
            }
        }
    }
}

fn word_stored(bytes: &[u8], index: usize) -> Option<u64> {
    let word = bytes.as_chunks::<4>().0.get(index)?;
    Some(u64::from(u32::from_le_bytes(*word)))
}

enum Next<'r> {
    At(u32),
    Enter(&'r FunctionView<'r>),
    Returned,
}

fn bytes_in(length: usize) -> u64 {
    u64::try_from(length).unwrap_or(u64::MAX)
}

fn width_bytes(width: Width) -> usize {
    usize::try_from(width.bytes()).unwrap_or(8).min(8)
}

fn low_word(value: u64) -> u32 {
    u32::try_from(value & u64::from(u32::MAX)).unwrap_or(0)
}
