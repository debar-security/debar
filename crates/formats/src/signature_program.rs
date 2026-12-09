mod arithmetic;
mod host_calls;
mod memory;

use debar_image::{
    ArgumentRange, Fact, FunctionView, InstructionKind, Operand, ProgramCode, ProgramRules, Width,
};
use debar_platform::input::{InputError, ObjectBytes};

use memory::{Memory, Pointer, value_of, write_value};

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
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RunEnd {
    Finished {
        detection: Option<Vec<u8>>,
        result: u32,
    },
    Fault(ProgramFault),
    LimitReached(ProgramLimit),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProgramRun {
    pub end: RunEnd,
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

#[derive(Debug)]
pub enum RunStop {
    Fault(ProgramFault),
    Limit(ProgramLimit),
    Input(Box<InputError>),
}

impl From<InputError> for RunStop {
    fn from(error: InputError) -> Self {
        Self::Input(Box::new(error))
    }
}

const ENTRY_FUNCTION: u32 = 0;
const OUTSIDE_REGION: RunStop = RunStop::Fault(ProgramFault::OutsideRegion);

#[derive(Debug, Clone, Copy)]
enum ByteWork {
    Fill,
    Copy,
    Compare,
    ObjectRead,
    ObjectSearch,
    NumberParse,
}

impl ByteWork {
    const fn bytes_per_unit(self) -> u64 {
        match self {
            Self::Fill => 293,
            Self::Copy => 235,
            Self::Compare => 159,
            Self::ObjectRead => 123,
            Self::ObjectSearch => 93,
            Self::NumberParse => 3,
        }
    }
}

pub fn run_program(
    rules: &ProgramRules,
    code: &ProgramCode<'_>,
    object: &dyn ObjectBytes,
    facts: TriggerFacts<'_>,
    bounds: ProgramBounds,
) -> Result<ProgramRun, InputError> {
    let mut run = Run {
        rules,
        code,
        object,
        object_length: object.length(),
        memory: Memory::unheld(rules.pointers),
        search_chunk: Vec::new(),
        position: 0,
        detection: None,
        result: 0,
        work_left: bounds.work,
        most_state_held: 0,
        most_functions_visited_per_lookup: 0,
        bounds,
    };
    let end = match run.execute(facts) {
        Ok(()) => match run.detection_name() {
            Ok(detection) => RunEnd::Finished {
                detection,
                result: run.result,
            },
            Err(stop) => end_of(stop)?,
        },
        Err(stop) => end_of(stop)?,
    };
    Ok(ProgramRun {
        end,
        work: bounds.work.saturating_sub(run.work_left),
        most_state_held: run.most_state_held,
        most_frames_visited_per_lookup: run.memory.most_frames_visited_per_lookup(),
        most_functions_visited_per_lookup: run.most_functions_visited_per_lookup,
    })
}

fn end_of(stop: RunStop) -> Result<RunEnd, InputError> {
    match stop {
        RunStop::Fault(fault) => Ok(RunEnd::Fault(fault)),
        RunStop::Limit(limit) => Ok(RunEnd::LimitReached(limit)),
        RunStop::Input(error) => Err(*error),
    }
}

struct Run<'r> {
    rules: &'r ProgramRules,
    code: &'r ProgramCode<'r>,
    object: &'r dyn ObjectBytes,
    object_length: u64,
    memory: Memory,
    search_chunk: Vec<u8>,
    position: u64,
    detection: Option<Pointer>,
    result: u32,
    work_left: u64,
    most_state_held: u64,
    most_functions_visited_per_lookup: u32,
    bounds: ProgramBounds,
}

fn malformed() -> RunStop {
    RunStop::Fault(ProgramFault::Malformed)
}

impl<'r> Run<'r> {
    fn execute(&mut self, facts: TriggerFacts<'_>) -> Result<(), RunStop> {
        self.admit_fixed_state()?;
        self.charge_work(self.fact_setup_work())?;
        self.memory = Memory::new(
            self.rules.pointers,
            self.code.globals,
            &self.rules.facts,
            self.bounds.state_bytes,
        )?;
        self.fill_fact_regions(facts);
        self.most_state_held = self.memory.held_bytes();
        let entry = self.function(ENTRY_FUNCTION)?;
        self.enter(entry, ENTRY_FUNCTION)?;
        self.run_instructions(entry)
    }

    #[allow(clippy::too_many_lines)]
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
                InstructionKind::Arithmetic => {
                    let operation = record.arithmetic().ok_or_else(malformed)?;
                    let width = record.width().ok_or_else(malformed)?;
                    let destination = record.destination();
                    let left = record.first();
                    let right = record.second();
                    let result = arithmetic::arithmetic(
                        operation,
                        width,
                        self.operand(left, width, fits).ok_or(OUTSIDE_REGION)?,
                        self.operand(right, width, fits).ok_or(OUTSIDE_REGION)?,
                    )?;
                    if !self.write_operand(destination, width, result, fits) {
                        return Err(OUTSIDE_REGION);
                    }
                }
                InstructionKind::Shift => {
                    let shift = record.shift().ok_or_else(malformed)?;
                    let width = record.width().ok_or_else(malformed)?;
                    let widest_amount = record.widest_shift();
                    let destination = record.destination();
                    let value = record.first();
                    let amount = record.second();
                    let result = arithmetic::shift(
                        shift,
                        width,
                        widest_amount,
                        self.operand(value, width, fits).ok_or(OUTSIDE_REGION)?,
                        self.operand(amount, width, fits).ok_or(OUTSIDE_REGION)?,
                    )?;
                    if !self.write_operand(destination, width, result, fits) {
                        return Err(OUTSIDE_REGION);
                    }
                }
                InstructionKind::Compare => {
                    let comparison = record.comparison().ok_or_else(malformed)?;
                    let width = record.width().ok_or_else(malformed)?;
                    let destination = record.destination();
                    let left = record.first();
                    let right = record.second();
                    let holds = arithmetic::compare(
                        comparison,
                        width,
                        self.operand(left, width, fits).ok_or(OUTSIDE_REGION)?,
                        self.operand(right, width, fits).ok_or(OUTSIDE_REGION)?,
                    );
                    if !self.write_operand(destination, Width::Byte, u64::from(holds), fits) {
                        return Err(OUTSIDE_REGION);
                    }
                }
                InstructionKind::Select => {
                    let width = record.width().ok_or_else(malformed)?;
                    let destination = record.destination();
                    let condition = record.first();
                    let if_set = record.second();
                    let if_clear = record.third();
                    let chosen = if self
                        .operand(condition, Width::Bit, fits)
                        .ok_or(OUTSIDE_REGION)?
                        == 1
                    {
                        if_set
                    } else {
                        if_clear
                    };
                    let value = self.operand(chosen, width, fits).ok_or(OUTSIDE_REGION)?;
                    if !self.write_operand(destination, width, value, fits) {
                        return Err(OUTSIDE_REGION);
                    }
                }
                InstructionKind::Copy => {
                    let width = record.width().ok_or_else(malformed)?;
                    let destination = record.destination();
                    let source = record.first();
                    let value = self.operand(source, width, fits).ok_or(OUTSIDE_REGION)?;
                    if !self.write_operand(destination, width, value, fits) {
                        return Err(OUTSIDE_REGION);
                    }
                }
                InstructionKind::Resize => {
                    let from = record.second_width().ok_or_else(malformed)?;
                    let to = record.width().ok_or_else(malformed)?;
                    let destination = record.destination();
                    let source = record.first();
                    let value = self.operand(source, from, fits).ok_or(OUTSIDE_REGION)?;
                    if !self.write_operand(destination, to, value, fits) {
                        return Err(OUTSIDE_REGION);
                    }
                }
                InstructionKind::SignExtend => {
                    let from = record.second_width().ok_or_else(malformed)?;
                    let sign_bit = record.sign_bit();
                    let to = record.width().ok_or_else(malformed)?;
                    let destination = record.destination();
                    let source = record.first();
                    let value = arithmetic::sign_extended(
                        self.operand(source, from, fits).ok_or(OUTSIDE_REGION)?,
                        sign_bit,
                    );
                    if !self.write_operand(destination, to, value, fits) {
                        return Err(OUTSIDE_REGION);
                    }
                }
                InstructionKind::Constant => {
                    let width = record.width().ok_or_else(malformed)?;
                    let destination = record.destination();
                    let value = record.first_word();
                    if !self.write_operand(destination, width, u64::from(value), fits) {
                        return Err(OUTSIDE_REGION);
                    }
                }
                InstructionKind::ByteSwap => {
                    let width = record.width().ok_or_else(malformed)?;
                    let destination = record.destination();
                    let source = record.first();
                    let value = arithmetic::byte_swapped(
                        self.operand(source, width, fits).ok_or(OUTSIDE_REGION)?,
                        width,
                    );
                    if !self.write_operand(destination, width, value, fits) {
                        return Err(OUTSIDE_REGION);
                    }
                }
                InstructionKind::ElementAddress => {
                    let destination = record.destination();
                    let base = record.first();
                    let index = record.second();
                    let index_width = record.width().ok_or_else(malformed)?;
                    let scale = record.third_word();
                    let index = arithmetic::signed_word(self.value(index, index_width)?);
                    let by = index.wrapping_mul(scale.cast_signed());
                    let address = self.address(base, by)?;
                    self.write(destination, Width::Double, address.0)?;
                }
                InstructionKind::MemberAddress => {
                    let destination = record.destination();
                    let base = record.first();
                    let offset = record.second_word();
                    let address = self.address(base, offset.cast_signed())?;
                    self.write(destination, Width::Double, address.0)?;
                }
                InstructionKind::Load => {
                    let width = record.width().ok_or_else(malformed)?;
                    let destination = record.destination();
                    let address = record.first();
                    let pointer = self.pointer(address)?;
                    let held = self.memory.bytes_at(pointer, width.bytes())?;
                    let value = value_of(held, width);
                    self.write(destination, width, value)?;
                }
                InstructionKind::Store => {
                    let width = record.width().ok_or_else(malformed)?;
                    let value = record.first();
                    let address = record.second();
                    let value = self.value(value, width)?;
                    let pointer = self.pointer(address)?;
                    write_value(self.memory.bytes_at_mut(pointer, width.bytes())?, value);
                }
                InstructionKind::FillMemory => {
                    let address = record.first();
                    let value = record.second();
                    let length = record.third();
                    let length_width = record.width().ok_or_else(malformed)?;
                    let fill = self.value(value, Width::Word)?.to_le_bytes()[0];
                    let length = low_word(self.value(length, length_width)?);
                    let pointer = self.pointer(address)?;
                    self.memory.check(pointer, length)?;
                    self.charge_bytes(ByteWork::Fill, u64::from(length))?;
                    self.memory.bytes_at_mut(pointer, length)?.fill(fill);
                }
                InstructionKind::CopyMemory => {
                    let to = record.first();
                    let from = record.second();
                    let length = record.third();
                    let length_width = record.width().ok_or_else(malformed)?;
                    let length = low_word(self.value(length, length_width)?);
                    let (to, from) = (self.pointer(to)?, self.pointer(from)?);
                    self.memory.check(to, length)?;
                    self.memory.check(from, length)?;
                    self.charge_bytes(ByteWork::Copy, u64::from(length))?;
                    self.memory.copy_bytes(to, from, length)?;
                }
                InstructionKind::CompareMemory => {
                    let width = record.width().ok_or_else(malformed)?;
                    let destination = record.destination();
                    let left = record.first();
                    let right = record.second();
                    let length = record.third();
                    let length_width = record.second_width().ok_or_else(malformed)?;
                    let length = low_word(self.value(length, length_width)?);
                    let (left, right) = (self.pointer(left)?, self.pointer(right)?);
                    self.memory.check(left, length)?;
                    self.memory.check(right, length)?;
                    self.charge_bytes(ByteWork::Compare, u64::from(length))?;
                    let memory = &self.memory;
                    let order = memory
                        .bytes_at(left, length)?
                        .cmp(memory.bytes_at(right, length)?);
                    let sign: i32 = match order {
                        std::cmp::Ordering::Less => -1,
                        std::cmp::Ordering::Equal => 0,
                        std::cmp::Ordering::Greater => 1,
                    };
                    self.write(destination, width, u64::from(sign.cast_unsigned()))?;
                }
                InstructionKind::Branch => {
                    let condition = record.first();
                    let if_set = record.second_word();
                    let if_clear = record.third_word();
                    let set = self
                        .operand(condition, Width::Bit, fits)
                        .ok_or(OUTSIDE_REGION)?
                        == 1;
                    reached = Next::At(if set { if_set } else { if_clear });
                }
                InstructionKind::Jump => reached = Next::At(record.first_word()),
                InstructionKind::Call => {
                    let callee = record.first_word();
                    let destination = record.destination();
                    let arguments = record.arguments();
                    reached = self.call(function, callee, destination, arguments, next)?;
                }
                InstructionKind::Host => {
                    let call = record.host_call().ok_or_else(malformed)?;
                    let width = record.width().ok_or_else(malformed)?;
                    let destination = record.destination();
                    let arguments = record.arguments();
                    let result = self.host_call(function, call, arguments)?;
                    self.write(destination, width, u64::from(result))?;
                }
                InstructionKind::Return => {
                    let width = record.width().ok_or_else(malformed)?;
                    let value = record.first();
                    let value = self.operand(value, width, fits).ok_or(OUTSIDE_REGION)?;
                    reached = self.return_from(Some((width, value)))?;
                }
                InstructionKind::ReturnNothing => reached = self.return_from(None)?,
                InstructionKind::Abort => return Err(RunStop::Fault(ProgramFault::Abort)),
            }
            match reached {
                Next::At(next) => at = next,
                Next::Enter(callee) => {
                    function = self.function(callee)?;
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
        self.work_left = self
            .work_left
            .checked_sub(units)
            .ok_or(RunStop::Limit(ProgramLimit::Work))?;
        Ok(())
    }

    fn charge_bytes(&mut self, kind: ByteWork, bytes: u64) -> Result<(), RunStop> {
        self.charge_work(bytes.div_ceil(kind.bytes_per_unit()))
    }

    fn admit_fixed_state(&self) -> Result<(), RunStop> {
        let fixed_state = self
            .rules
            .facts
            .iter()
            .try_fold(u64::from(self.code.globals.length), |held, region| {
                held.checked_add(u64::from(region.bytes))
            });
        if fixed_state.is_some_and(|held| held <= self.bounds.state_bytes) {
            Ok(())
        } else {
            Err(RunStop::Limit(ProgramLimit::State))
        }
    }

    fn fact_setup_work(&self) -> u64 {
        self.rules
            .facts
            .iter()
            .flat_map(|region| &region.fields)
            .fold(0u64, |work, field| {
                work.saturating_add(u64::from(field.count))
            })
    }

    fn fill_fact_regions(&mut self, facts: TriggerFacts<'_>) {
        let object_length = self.object_length;
        for (region_index, region) in self.rules.facts.iter().enumerate() {
            let Some(bytes) = self.memory.fact_bytes_mut(region_index) else {
                continue;
            };
            for field in &region.fields {
                for index in 0..field.count {
                    let value =
                        fact_value(facts, object_length, field.fact, index).unwrap_or(field.absent);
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

    fn detection_name(&self) -> Result<Option<Vec<u8>>, RunStop> {
        self.detection
            .map(|pointer| self.memory.text_at(pointer))
            .transpose()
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

    fn call(
        &mut self,
        caller: &'r FunctionView<'r>,
        target: u32,
        destination: u32,
        arguments: ArgumentRange,
        resume_at: u32,
    ) -> Result<Next, RunStop> {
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
        Ok(Next::Enter(target))
    }

    fn return_from(&mut self, returned: Option<(Width, u64)>) -> Result<Next, RunStop> {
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
    ) -> Result<u32, RunStop> {
        self.charge_work(u64::from(arguments.count))?;
        let given = function.arguments(arguments).ok_or_else(malformed)?;
        host_calls::call(self, call, given)
    }
}

fn fact_value(facts: TriggerFacts<'_>, object_length: u64, fact: Fact, index: u32) -> Option<u64> {
    let index = usize::try_from(index).ok()?;
    match fact {
        Fact::SubsignatureCount => facts.counts.get(index).copied().map(u64::from),
        Fact::SubsignatureFirstOffset => facts
            .first_offsets
            .get(index)
            .copied()
            .flatten()
            .map(u64::from),
        Fact::ObjectLength => (index == 0).then_some(object_length & u64::from(u32::MAX)),
    }
}

enum Next {
    At(u32),
    Enter(u32),
    Returned,
}

fn low_word(value: u64) -> u32 {
    u32::try_from(value & u64::from(u32::MAX)).unwrap_or(0)
}
