mod arithmetic;
mod host_calls;
mod memory;

use debar_image::{
    Argument, ArgumentRange, Fact, FunctionView, Operand, ProgramCode,
    ProgramInstruction as Instruction, ProgramRules, Width,
};
use debar_platform::input::{InputError, ObjectBytes};

use memory::{Memory, Pointer, fact_regions, value_of, write_value};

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
    Input(InputError),
}

impl From<InputError> for RunStop {
    fn from(error: InputError) -> Self {
        Self::Input(error)
    }
}

const ENTRY_FUNCTION: u32 = 0;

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
        memory: None,
        position: 0,
        detection: None,
        result: 0,
        work: 0,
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
        work: run.work,
        most_state_held: run.most_state_held,
        most_frames_visited_per_lookup: run
            .memory
            .as_ref()
            .map_or(0, Memory::most_frames_visited_per_lookup),
        most_functions_visited_per_lookup: run.most_functions_visited_per_lookup,
    })
}

fn end_of(stop: RunStop) -> Result<RunEnd, InputError> {
    match stop {
        RunStop::Fault(fault) => Ok(RunEnd::Fault(fault)),
        RunStop::Limit(limit) => Ok(RunEnd::LimitReached(limit)),
        RunStop::Input(error) => Err(error),
    }
}

struct Run<'r> {
    rules: &'r ProgramRules,
    code: &'r ProgramCode<'r>,
    object: &'r dyn ObjectBytes,
    memory: Option<Memory>,
    position: u64,
    detection: Option<Pointer>,
    result: u32,
    work: u64,
    most_state_held: u64,
    most_functions_visited_per_lookup: u32,
    bounds: ProgramBounds,
}

fn malformed() -> RunStop {
    RunStop::Fault(ProgramFault::Malformed)
}

impl<'r> Run<'r> {
    fn memory(&self) -> Result<&Memory, RunStop> {
        self.memory.as_ref().ok_or_else(malformed)
    }

    fn memory_mut(&mut self) -> Result<&mut Memory, RunStop> {
        self.memory.as_mut().ok_or_else(malformed)
    }

    fn execute(&mut self, facts: TriggerFacts<'_>) -> Result<(), RunStop> {
        self.admit_fixed_state()?;
        self.charge_work(self.fact_setup_work())?;
        let regions = self.filled_fact_regions(facts)?;
        self.memory = Some(Memory::new(
            self.rules.pointers,
            self.code.globals,
            regions,
            self.bounds.state_bytes,
        )?);
        self.most_state_held = self.memory()?.held_bytes();
        let entry = self.function(ENTRY_FUNCTION)?;
        self.enter(&entry, ENTRY_FUNCTION)?;
        let mut function = entry;
        let mut at = 0u32;
        loop {
            self.count_instruction()?;
            let instruction = function.instruction(at).map_err(|_| malformed())?;
            match self.step(&function, instruction, at)? {
                Next::At(next) => at = next,
                Next::Enter(callee) => {
                    function = self.function(callee)?;
                    at = 0;
                }
                Next::Returned => {
                    let Some(caller) = self.memory()?.frames.last() else {
                        return Ok(());
                    };
                    at = caller.resume_at;
                    function = self.function(caller.function)?;
                }
            }
        }
    }

    fn function(&mut self, index: u32) -> Result<FunctionView<'r>, RunStop> {
        let found = self.code.function(index).copied();
        let visited = u32::from(found.is_some());
        self.most_functions_visited_per_lookup =
            self.most_functions_visited_per_lookup.max(visited);
        found.ok_or_else(malformed)
    }

    fn count_instruction(&mut self) -> Result<(), RunStop> {
        self.charge_work(1)
    }

    fn charge_work(&mut self, units: u64) -> Result<(), RunStop> {
        let spent = self.work.saturating_add(units);
        if spent > self.bounds.work {
            return Err(RunStop::Limit(ProgramLimit::Work));
        }
        self.work = spent;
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

    fn filled_fact_regions(&self, facts: TriggerFacts<'_>) -> Result<Vec<(i32, Vec<u8>)>, RunStop> {
        let mut regions = fact_regions(&self.rules.facts)?;
        for (region, (_, bytes)) in self.rules.facts.iter().zip(regions.iter_mut()) {
            for field in &region.fields {
                for index in 0..field.count {
                    let value = self
                        .fact_value(facts, field.fact, index)
                        .unwrap_or(field.absent);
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
        Ok(regions)
    }

    fn fact_value(&self, facts: TriggerFacts<'_>, fact: Fact, index: u32) -> Option<u64> {
        let index = usize::try_from(index).ok()?;
        match fact {
            Fact::SubsignatureCount => facts.counts.get(index).copied().map(u64::from),
            Fact::SubsignatureFirstOffset => facts
                .first_offsets
                .get(index)
                .copied()
                .flatten()
                .map(u64::from),
            Fact::ObjectLength => (index == 0).then(|| self.object.length() & u64::from(u32::MAX)),
        }
    }

    fn enter(&mut self, function: &FunctionView<'_>, index: u32) -> Result<(), RunStop> {
        let memory = self.memory()?;
        if u32::try_from(memory.frames.len()).unwrap_or(u32::MAX) >= self.rules.most_active_frames {
            return Err(RunStop::Fault(ProgramFault::CallDepth));
        }
        if function.frame_bytes > self.rules.largest_frame {
            return Err(RunStop::Fault(ProgramFault::FrameTooLarge));
        }
        self.charge_bytes(ByteWork::Fill, u64::from(function.frame_bytes))?;
        let frame = self.memory_mut()?.push_frame(function.frame_bytes, index)?;
        let mut at = usize::try_from(function.constants_at).map_err(|_| malformed())?;
        for constant in function.constants() {
            let end = at.checked_add(8).ok_or_else(malformed)?;
            frame
                .bytes
                .get_mut(at..end)
                .ok_or_else(malformed)?
                .copy_from_slice(&constant.to_le_bytes());
            at = end;
        }
        let memory = self.memory()?;
        let held = memory.held_bytes();
        self.most_state_held = self.most_state_held.max(held);
        Ok(())
    }

    fn detection_name(&self) -> Result<Option<Vec<u8>>, RunStop> {
        self.detection
            .map(|pointer| self.memory()?.text_at(pointer))
            .transpose()
    }

    fn value(&self, operand: Operand, width: Width) -> Result<u64, RunStop> {
        let memory = self.memory()?;
        match operand {
            Operand::Frame(offset) => memory.read_frame(offset, width),
            Operand::Global(offset) => memory.read_global(offset, width),
            Operand::Zero => Ok(0),
            Operand::FrameAddress(_) => Err(RunStop::Fault(ProgramFault::OutsideRegion)),
        }
    }

    fn pointer(&self, operand: Operand) -> Result<Pointer, RunStop> {
        match operand {
            Operand::FrameAddress(offset) => self.memory()?.frame_address(offset),
            other => self.value(other, Width::Double).map(Pointer),
        }
    }

    fn write(&mut self, destination: u32, width: Width, value: u64) -> Result<(), RunStop> {
        self.memory_mut()?.write_frame(destination, width, value)
    }

    fn argument(
        function: &FunctionView<'_>,
        range: ArgumentRange,
        index: u32,
    ) -> Result<Argument, RunStop> {
        if index >= range.count {
            return Err(malformed());
        }
        function
            .argument(range.first.checked_add(index).ok_or_else(malformed)?)
            .map_err(|_| malformed())
    }

    #[allow(clippy::too_many_lines)]
    fn step(
        &mut self,
        function: &FunctionView<'_>,
        instruction: Instruction,
        at: u32,
    ) -> Result<Next, RunStop> {
        let next = at.checked_add(1).ok_or_else(malformed)?;
        match instruction {
            Instruction::Arithmetic {
                operation,
                width,
                destination,
                left,
                right,
            } => {
                let result = arithmetic::arithmetic(
                    operation,
                    width,
                    self.value(left, width)?,
                    self.value(right, width)?,
                )?;
                self.write(destination, width, result)?;
            }
            Instruction::Shift {
                shift,
                width,
                widest_amount,
                destination,
                value,
                amount,
            } => {
                let result = arithmetic::shift(
                    shift,
                    width,
                    widest_amount,
                    self.value(value, width)?,
                    self.value(amount, width)?,
                )?;
                self.write(destination, width, result)?;
            }
            Instruction::Compare {
                comparison,
                width,
                destination,
                left,
                right,
            } => {
                let holds = arithmetic::compare(
                    comparison,
                    width,
                    self.value(left, width)?,
                    self.value(right, width)?,
                );
                self.write(destination, Width::Byte, u64::from(holds))?;
            }
            Instruction::Select {
                width,
                destination,
                condition,
                if_set,
                if_clear,
            } => {
                let chosen = if self.value(condition, Width::Bit)? == 1 {
                    if_set
                } else {
                    if_clear
                };
                let value = self.value(chosen, width)?;
                self.write(destination, width, value)?;
            }
            Instruction::Copy {
                width,
                destination,
                source,
            } => {
                let value = self.value(source, width)?;
                self.write(destination, width, value)?;
            }
            Instruction::Resize {
                from,
                to,
                destination,
                source,
            } => {
                let value = self.value(source, from)?;
                self.write(destination, to, value)?;
            }
            Instruction::SignExtend {
                from,
                sign_bit,
                to,
                destination,
                source,
            } => {
                let value = arithmetic::sign_extended(self.value(source, from)?, sign_bit);
                self.write(destination, to, value)?;
            }
            Instruction::Constant {
                width,
                destination,
                value,
            } => {
                self.write(destination, width, u64::from(value))?;
            }
            Instruction::ByteSwap {
                width,
                destination,
                source,
            } => {
                let value = arithmetic::byte_swapped(self.value(source, width)?, width);
                self.write(destination, width, value)?;
            }
            Instruction::ElementAddress {
                destination,
                base,
                index,
                index_width,
                scale,
            } => {
                let index = arithmetic::signed_word(self.value(index, index_width)?);
                let by = index.wrapping_mul(scale.cast_signed());
                let address = self.address(base, by)?;
                self.write(destination, Width::Double, address.0)?;
            }
            Instruction::MemberAddress {
                destination,
                base,
                offset,
            } => {
                let address = self.address(base, offset.cast_signed())?;
                self.write(destination, Width::Double, address.0)?;
            }
            Instruction::Load {
                width,
                destination,
                address,
            } => {
                let pointer = self.pointer(address)?;
                let held = self.memory()?.bytes_at(pointer, width.bytes())?;
                let value = value_of(held, width);
                self.write(destination, width, value)?;
            }
            Instruction::Store {
                width,
                value,
                address,
            } => {
                let value = self.value(value, width)?;
                let pointer = self.pointer(address)?;
                write_value(
                    self.memory_mut()?.bytes_at_mut(pointer, width.bytes())?,
                    value,
                );
            }
            Instruction::FillMemory {
                address,
                value,
                length,
                length_width,
            } => {
                let fill = self.value(value, Width::Word)?.to_le_bytes()[0];
                let length = low_word(self.value(length, length_width)?);
                let pointer = self.pointer(address)?;
                self.memory()?.check(pointer, length)?;
                self.charge_bytes(ByteWork::Fill, u64::from(length))?;
                self.memory_mut()?.bytes_at_mut(pointer, length)?.fill(fill);
            }
            Instruction::CopyMemory {
                to,
                from,
                length,
                length_width,
            } => {
                let length = low_word(self.value(length, length_width)?);
                let (to, from) = (self.pointer(to)?, self.pointer(from)?);
                self.memory()?.check(to, length)?;
                self.memory()?.check(from, length)?;
                self.charge_bytes(ByteWork::Copy, u64::from(length))?;
                self.memory_mut()?.copy_bytes(to, from, length)?;
            }
            Instruction::CompareMemory {
                width,
                destination,
                left,
                right,
                length,
                length_width,
            } => {
                let length = low_word(self.value(length, length_width)?);
                let (left, right) = (self.pointer(left)?, self.pointer(right)?);
                let memory = self.memory()?;
                memory.check(left, length)?;
                memory.check(right, length)?;
                self.charge_bytes(ByteWork::Compare, u64::from(length))?;
                let memory = self.memory()?;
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
            Instruction::Branch {
                condition,
                if_set,
                if_clear,
            } => {
                let set = self.value(condition, Width::Bit)? == 1;
                return Ok(Next::At(if set { if_set } else { if_clear }));
            }
            Instruction::Jump { to } => return Ok(Next::At(to)),
            Instruction::Call {
                function: callee,
                destination,
                arguments,
            } => {
                return self.call(function, callee, destination, arguments, next);
            }
            Instruction::Host {
                call,
                width,
                destination,
                arguments,
            } => {
                let result = self.host_call(function, call, arguments)?;
                self.write(destination, width, u64::from(result))?;
            }
            Instruction::Return { width, value } => {
                let value = self.value(value, width)?;
                return self.return_from(Some((width, value)));
            }
            Instruction::ReturnNothing => return self.return_from(None),
            Instruction::Abort => return Err(RunStop::Fault(ProgramFault::Abort)),
        }
        Ok(Next::At(next))
    }

    fn address(&self, base: Operand, by: i32) -> Result<Pointer, RunStop> {
        match base {
            Operand::FrameAddress(offset) => Ok(self
                .memory()?
                .frame_address(offset)?
                .moved_within_region(by)),
            other => Ok(Pointer(self.value(other, Width::Double)?).moved(by)),
        }
    }

    fn call(
        &mut self,
        caller: &FunctionView<'_>,
        target: u32,
        destination: u32,
        arguments: ArgumentRange,
        resume_at: u32,
    ) -> Result<Next, RunStop> {
        self.charge_work(u64::from(arguments.count))?;
        let mut passed = Vec::new();
        for index in 0..arguments.count {
            let argument = Self::argument(caller, arguments, index)?;
            if matches!(
                argument.value,
                Operand::FrameAddress(_) | Operand::Global(_)
            ) {
                return Err(RunStop::Fault(ProgramFault::OutsideRegion));
            }
            passed.push((
                argument.to,
                argument.width,
                self.value(argument.value, argument.width)?,
            ));
        }
        {
            let frame = self.memory_mut()?.frames.last_mut().ok_or_else(malformed)?;
            frame.resume_at = resume_at;
            frame.result_slot = destination;
        }
        let function = self.function(target)?;
        self.enter(&function, target)?;
        for (to, width, value) in passed {
            self.write(to, width, value)?;
        }
        Ok(Next::Enter(target))
    }

    fn return_from(&mut self, returned: Option<(Width, u64)>) -> Result<Next, RunStop> {
        let memory = self.memory_mut()?;
        memory.pop_frame()?;
        if let Some((width, value)) = returned {
            match memory.frames.last() {
                Some(caller) => {
                    let slot = caller.result_slot;
                    memory.write_frame(slot, width, value)?;
                }
                None => self.result = arithmetic::run_result(value, width),
            }
        }
        Ok(Next::Returned)
    }

    fn host_call(
        &mut self,
        function: &FunctionView<'_>,
        call: debar_image::HostCall,
        arguments: ArgumentRange,
    ) -> Result<u32, RunStop> {
        self.charge_work(u64::from(arguments.count))?;
        let mut given = Vec::new();
        for index in 0..arguments.count {
            given.push(Self::argument(function, arguments, index)?);
        }
        host_calls::call(self, call, &given)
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
