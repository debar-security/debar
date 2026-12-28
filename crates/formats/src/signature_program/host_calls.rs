mod computations;
mod pipe_decoders;
mod pipes;
mod sets_and_maps;

use std::ops::Range;

use debar_image::{
    Arguments, HostCall, LARGEST_SECTION_RECORD, LARGEST_X86_INSTRUCTION_RECORD, NumbersRecognised,
    Operand, SettingsAnswer, Width,
};

use crate::instruction_decoding::{LONGEST_INSTRUCTION, instruction_record};

use crate::program_content::{Admitted, HandedBack};

use super::memory::{Pointer, room_in};
use super::needle_search::NeedleSearch;
use super::work_of_a_run::ByteWork;
use super::{
    FactSources, ObjectOrigin, ProgramFault, ProgramInput, Run, RunStop, fill_fields, malformed,
    stopped_by_the_store,
};

pub use pipe_decoders::Streams;
pub use pipes::Pipes;
pub use sets_and_maps::SetsAndMaps;

const FAILED: u32 = u32::MAX;
const SEARCH_CHUNK: u64 = 4_096;
const LONGEST_NEEDLE: u32 = 1_024;
const LONGEST_ICON_GROUP_NAME: u32 = 127;
const NO_ICON_ALIKE: u32 = 0;
const NUMBER_WINDOW: u64 = 16;
const WHENCE_START: u32 = 0;
const WHENCE_POSITION: u32 = 1;
const WHENCE_END: u32 = 2;
const MEMORY_SEARCH_PIECE: u32 = 4096;
const INSTRUCTION_DECODING_WORK: u64 = 8;
const CONTENT_WRITE_WORK: u64 = 4;
const OBJECT_READ_WORK: u64 = 2;
const INPUT_SWITCH_WORK: u64 = 4;
const MEMORY_SEARCH_THROUGH_BUFFERS_WORK: u64 = 2;
const NULL_POINTER: u64 = 0;
const MOVED_PIECE: u32 = 4096;

enum PointerCheck {
    Length,
    LengthUnlessFrameVariable,
}

pub fn call(run: &mut Run<'_>, call: HostCall, arguments: Arguments<'_>) -> Result<u64, RunStop> {
    word_result(match call {
        HostCall::ReadObject => read_object(run, arguments),
        HostCall::SeekObject => {
            let offset = integer(run, arguments, 0)?.cast_signed();
            let whence = integer(run, arguments, 1)?;
            Ok(seek(run, offset, whence))
        }
        HostCall::FindInObject => {
            let length = integer(run, arguments, 1)?;
            let needle = checked_bytes(
                run,
                arguments,
                0,
                length,
                PointerCheck::LengthUnlessFrameVariable,
            )?;
            if length == 0 {
                return Ok(u64::from(FAILED));
            }
            let limit = u32::try_from(run.input_length & u64::from(u32::MAX))
                .unwrap_or(0)
                .cast_signed();
            find(run, needle, length, limit)
        }
        HostCall::FindInObjectWithin => {
            let length = integer(run, arguments, 1)?;
            let needle = checked_bytes(run, arguments, 0, length, PointerCheck::Length)?;
            let limit = integer(run, arguments, 2)?.cast_signed();
            find(run, needle, length, limit)
        }
        HostCall::ObjectByteAt => return object_byte_at(run, arguments),
        HostCall::ReadNumber => {
            let radix = integer(run, arguments, 0)?;
            read_number(run, radix)
        }
        HostCall::ReportDetection => {
            let length = integer(run, arguments, 1)?;
            let name = checked_pointer(
                run,
                arguments,
                0,
                length,
                PointerCheck::LengthUnlessFrameVariable,
            )?;
            run.detection = Some(name);
            Ok(0)
        }
        HostCall::CheckText => {
            checked_text(run, arguments, PointerCheck::LengthUnlessFrameVariable)?;
            Ok(0)
        }
        HostCall::CheckTextOfALengthTextsHave => check_text_of_a_length_texts_have(run, arguments),
        HostCall::CheckTextNotEmpty => {
            let length = checked_text(run, arguments, PointerCheck::LengthUnlessFrameVariable)?;
            Ok(if length == 0 { FAILED } else { 0 })
        }
        HostCall::AllocateBuffer => {
            let length = integer(run, arguments, 0)?;
            return allocate(run, length);
        }
        HostCall::FindInMemory => find_in_memory(run, arguments),
        HostCall::ExecutableSection => executable_section(run, arguments),
        HostCall::DecodeInstruction => decode_instruction(run, arguments),
        HostCall::WriteContent => write_content(run, arguments),
        HostCall::HandBackContent => hand_back_content(run),
        HostCall::ExecutableOffsetOfAnAddress => executable_offset_of(run, arguments),
        HostCall::DescribeHost => describe_host(run, arguments),
        HostCall::CheckIconGroupNames => check_icon_group_names(run, arguments),
        HostCall::CheckTextAndRefuse => {
            checked_text(run, arguments, PointerCheck::Length)?;
            Ok(FAILED)
        }
        HostCall::RecogniseNumber => {
            recognised(run, arguments, &run.rules.hooks.host_answers.number)
        }
        HostCall::RecogniseNumberPair => {
            recognised(run, arguments, &run.rules.hooks.host_answers.number_pair)
        }
        HostCall::DescribeScanSettings => {
            settings_described(run, &run.rules.hooks.host_answers.scan_settings)
        }
        HostCall::DescribeDatabaseSettings => {
            settings_described(run, &run.rules.hooks.host_answers.database_settings)
        }
        HostCall::DescribeOrigin => Ok(origin_described(run)),
        HostCall::DocumentObjectBytes => return document_object_bytes(run, arguments),
        HostCall::ChooseContentKind => choose_content_kind(run, arguments),
        HostCall::SwitchInput => switch_input(run, arguments),
        HostCall::Compute(computation) => computations::compute(run, computation, arguments),
        HostCall::OnSetsAndMaps(call) => return sets_and_maps::answered(run, call, arguments),
        HostCall::OnPipes(call) => return pipes::answered(run, call, arguments),
        HostCall::OnStreams(call) => return pipe_decoders::answered(run, call, arguments),
    })
}

fn object_byte_at(run: &mut Run<'_>, arguments: Arguments<'_>) -> Result<u64, RunStop> {
    let offset = run.value(operand(arguments, 0)?, Width::Word)?;
    if offset >= run.input_length {
        return Ok(u64::from(FAILED));
    }
    run.charge_work(1)?;
    let mut byte = [0u8; 1];
    run.read_input(offset, &mut byte)?;
    Ok(u64::from(byte[0]))
}

fn word_result(result: Result<u32, RunStop>) -> Result<u64, RunStop> {
    result.map(u64::from)
}

#[inline]
fn operand(arguments: Arguments<'_>, index: usize) -> Result<Operand, RunStop> {
    arguments.value(index).ok_or_else(malformed)
}

fn integer(run: &Run<'_>, arguments: Arguments<'_>, index: usize) -> Result<u32, RunStop> {
    let value = run.value(operand(arguments, index)?, Width::Word)?;
    Ok(u32::try_from(value & u64::from(u32::MAX)).unwrap_or(0))
}

fn checked_text(
    run: &Run<'_>,
    arguments: Arguments<'_>,
    check: PointerCheck,
) -> Result<u32, RunStop> {
    let length = integer(run, arguments, 1)?;
    checked_pointer(run, arguments, 0, length, check)?;
    Ok(length)
}

fn check_text_of_a_length_texts_have(
    run: &Run<'_>,
    arguments: Arguments<'_>,
) -> Result<u32, RunStop> {
    let length = checked_text(run, arguments, PointerCheck::LengthUnlessFrameVariable)?;
    let is_a_frame_variable = matches!(operand(arguments, 0)?, Operand::FrameAddress(_));
    if is_a_frame_variable && length >= run.rules.hooks.host_answers.length_no_text_has {
        return Err(RunStop::Fault(ProgramFault::OutsideRegion));
    }
    Ok(0)
}

fn checked_pointer(
    run: &Run<'_>,
    arguments: Arguments<'_>,
    index: usize,
    length: u32,
    check: PointerCheck,
) -> Result<Pointer, RunStop> {
    let given = operand(arguments, index)?;
    let pointer = run.pointer(given)?;
    let memory = &run.memory;
    match (check, given) {
        (PointerCheck::LengthUnlessFrameVariable, Operand::FrameAddress(_)) => {
            memory.check_start(pointer)?;
        }
        (PointerCheck::Length, Operand::FrameAddress(_)) => {
            return Err(RunStop::Fault(ProgramFault::OutsideRegion));
        }
        _ => memory.check(pointer, length)?,
    }
    Ok(pointer)
}

fn read_object(run: &mut Run<'_>, arguments: Arguments<'_>) -> Result<u32, RunStop> {
    let size = integer(run, arguments, 1)?;
    let buffer = checked_pointer(
        run,
        arguments,
        0,
        size,
        PointerCheck::LengthUnlessFrameVariable,
    )?;
    read_object_into(run, buffer, size)
}

fn read_object_into(run: &mut Run<'_>, buffer: Pointer, size: u32) -> Result<u32, RunStop> {
    let Some(remaining) = run.input_length.checked_sub(run.position) else {
        return Ok(if size == 0 { 0 } else { FAILED });
    };
    let count = u64::from(size).min(remaining);
    let count = u32::try_from(count).map_err(|_| malformed())?;
    if count == 0 {
        return Ok(0);
    }
    run.memory.check(buffer, count)?;
    run.charge_work(OBJECT_READ_WORK)?;
    run.charge_bytes(ByteWork::ObjectRead, u64::from(count))?;
    let position = run.position;
    if let Some(into) = run.memory.held_bytes_mut(buffer, count)? {
        run.input
            .read_at(run.object, &*run.content, position, into)?;
        run.position = position.saturating_add(u64::from(count));
        return Ok(count);
    }
    let mut moved = 0u32;
    while moved < count {
        let length = count.saturating_sub(moved).min(MOVED_PIECE);
        let piece = piece_of(&mut run.piece, length)?;
        run.input.read_at(
            run.object,
            &*run.content,
            position.saturating_add(u64::from(moved)),
            piece,
        )?;
        run.memory
            .write(buffer.moved_within_region(moved.cast_signed()), piece)?;
        moved = moved.saturating_add(length);
    }
    run.position = position.saturating_add(u64::from(count));
    Ok(count)
}

fn seek(run: &mut Run<'_>, offset: i32, whence: u32) -> u32 {
    let base = match whence {
        WHENCE_START => 0i64,
        WHENCE_POSITION => i64::try_from(run.position).unwrap_or(i64::MAX),
        WHENCE_END => i64::try_from(run.input_length).unwrap_or(i64::MAX),
        _ => return FAILED,
    };
    let target = base.saturating_add(i64::from(offset));
    let length = i64::try_from(run.input_length).unwrap_or(i64::MAX);
    if target < 0 || target > length {
        return FAILED;
    }
    run.position = target.cast_unsigned();
    u32::try_from(run.position & u64::from(u32::MAX)).unwrap_or(0)
}

struct CheckedBytes {
    pointer: Pointer,
    held: Option<Range<usize>>,
}

fn checked_bytes(
    run: &Run<'_>,
    arguments: Arguments<'_>,
    index: usize,
    length: u32,
    check: PointerCheck,
) -> Result<CheckedBytes, RunStop> {
    let given = operand(arguments, index)?;
    let pointer = run.pointer(given)?;
    let held = match (check, given) {
        (PointerCheck::LengthUnlessFrameVariable, Operand::FrameAddress(_)) => {
            run.memory.check_start(pointer)?;
            None
        }
        (PointerCheck::Length, Operand::FrameAddress(_)) => {
            return Err(RunStop::Fault(ProgramFault::OutsideRegion));
        }
        _ => run.memory.held_range(pointer, length)?,
    };
    Ok(CheckedBytes { pointer, held })
}

fn find(run: &mut Run<'_>, checked: CheckedBytes, length: u32, limit: i32) -> Result<u32, RunStop> {
    if length > LONGEST_NEEDLE || length == 0 || limit <= 0 {
        return Ok(FAILED);
    }
    run.charge_bytes(ByteWork::Copy, u64::from(length))?;
    let needle = checked.pointer;
    let held = match checked.held {
        Some(range) => Some(range),
        None => run.memory.held_range(needle, length)?,
    };
    if held.is_none() {
        let copied = piece_of(&mut run.search_needle, length)?;
        run.memory.read(needle, copied)?;
    }
    let Run {
        object,
        input,
        content,
        memory,
        piece,
        search_needle,
        position,
        input_length,
        ..
    } = run;
    let needle = match held {
        Some(range) => memory.held_bytes_in(range).ok_or_else(malformed)?,
        None => piece_of(search_needle, length)?,
    };
    let limit = u64::from(limit.cast_unsigned());
    let mut at = *position & u64::from(u32::MAX);
    let searched = limit.min(*input_length).saturating_sub(at);
    let mut search = NeedleSearch::prepared_for(needle, searched, memory.work())?;
    loop {
        if at > limit {
            return Ok(FAILED);
        }
        let wanted = SEARCH_CHUNK.min(limit.saturating_sub(at));
        let available = input_length.saturating_sub(at).min(wanted);
        if available < u64::from(length) {
            return Ok(FAILED);
        }
        memory
            .work()
            .charge_bytes(ByteWork::ObjectSearch, available)?;
        let chunk = piece_of(piece, u32::try_from(available).map_err(|_| malformed())?)?;
        input.read_at(*object, &**content, at, chunk)?;
        if let Some(found) = search.first_in(chunk, memory.work())? {
            let found = at.saturating_add(u64::try_from(found).unwrap_or(u64::MAX));
            return Ok(u32::try_from(found & u64::from(u32::MAX)).unwrap_or(FAILED));
        }
        at = at.saturating_add(available);
    }
}

fn piece_of(bytes: &mut Vec<u8>, length: u32) -> Result<&mut [u8], RunStop> {
    room_in(bytes, usize::try_from(length).map_err(|_| malformed())?)
}

fn is_digit(byte: u8, radix: u32) -> bool {
    char::from(byte).is_digit(radix)
}

fn read_number(run: &mut Run<'_>, radix: u32) -> Result<u32, RunStop> {
    if radix != 10 && radix != 16 {
        return Ok(FAILED);
    }
    let length = run.input_length;
    loop {
        let window_start = run.position;
        if window_start.saturating_add(NUMBER_WINDOW) > length {
            return Ok(FAILED);
        }
        run.charge_bytes(ByteWork::NumberParse, NUMBER_WINDOW)?;
        let mut window = [0u8; 16];
        run.read_input(window_start, &mut window)?;
        let Some(first) = window.iter().position(|byte| is_digit(*byte, radix)) else {
            run.position = window_start.saturating_add(NUMBER_WINDOW);
            continue;
        };
        let digit_at = window_start.saturating_add(u64::try_from(first).unwrap_or(u64::MAX));
        if digit_at.saturating_add(NUMBER_WINDOW) > length {
            return Ok(FAILED);
        }
        let (value, consumed) = parse_unsigned(run, digit_at, radix)?;
        run.position = digit_at.saturating_add(consumed);
        return Ok(u32::try_from(value & u64::from(u32::MAX)).unwrap_or(FAILED));
    }
}

fn object_byte(run: &Run<'_>, at: u64) -> Result<Option<u8>, RunStop> {
    if at >= run.input_length {
        return Ok(None);
    }
    let mut byte = [0u8; 1];
    run.read_input(at, &mut byte)?;
    Ok(Some(byte[0]))
}

fn parse_unsigned(run: &mut Run<'_>, from: u64, radix: u32) -> Result<(u64, u64), RunStop> {
    let mut digits = NumberDigits { run, examined: 0 };
    let mut at = from;
    if radix == 16
        && digits.byte_at(at)? == Some(b'0')
        && matches!(digits.byte_at(at.saturating_add(1))?, Some(b'x' | b'X'))
        && digits
            .byte_at(at.saturating_add(2))?
            .is_some_and(|byte| is_digit(byte, radix))
    {
        at = at.saturating_add(2);
    }
    let mut value = 0u64;
    let mut saturated = false;
    while let Some(byte) = digits.byte_at(at)? {
        let Some(digit) = char::from(byte).to_digit(radix) else {
            break;
        };
        match value
            .checked_mul(u64::from(radix))
            .and_then(|value| value.checked_add(u64::from(digit)))
        {
            Some(next) => value = next,
            None => saturated = true,
        }
        at = at.saturating_add(1);
    }
    let value = if saturated { u64::MAX } else { value };
    Ok((value, at.saturating_sub(from)))
}

struct NumberDigits<'n, 'r> {
    run: &'n mut Run<'r>,
    examined: u64,
}

impl NumberDigits<'_, '_> {
    fn byte_at(&mut self, at: u64) -> Result<Option<u8>, RunStop> {
        if self
            .examined
            .is_multiple_of(ByteWork::NumberParse.bytes_per_unit())
        {
            self.run.charge_work(1)?;
        }
        self.examined = self.examined.saturating_add(1);
        object_byte(self.run, at)
    }
}

fn allocate(run: &mut Run<'_>, length: u32) -> Result<u64, RunStop> {
    if length == 0 || length > run.rules.largest_buffer {
        return Ok(NULL_POINTER);
    }
    Ok(run.memory.allocate(length)?.0)
}

fn find_in_memory(run: &mut Run<'_>, arguments: Arguments<'_>) -> Result<u32, RunStop> {
    let haystack_length = integer(run, arguments, 1)?;
    let haystack = checked_bytes(run, arguments, 0, haystack_length, PointerCheck::Length)?;
    let needle_length = integer(run, arguments, 3)?;
    let needle = checked_bytes(run, arguments, 2, needle_length, PointerCheck::Length)?;
    if haystack_length == 0 || needle_length == 0 || needle_length > haystack_length {
        return Ok(FAILED);
    }
    if needle.pointer == haystack.pointer {
        return Ok(0);
    }
    if let (Some(haystack), Some(needle)) = (&haystack.held, &needle.held) {
        return find_in_held_regions(run, haystack, needle);
    }
    run.charge_work(MEMORY_SEARCH_THROUGH_BUFFERS_WORK)?;
    let searched = MemorySearch {
        haystack: haystack.pointer,
        haystack_length,
        needle: needle.pointer,
        needle_length,
    };
    searched.found_through_pieces(run)
}

fn find_in_held_regions(
    run: &mut Run<'_>,
    haystack: &Range<usize>,
    needle: &Range<usize>,
) -> Result<u32, RunStop> {
    run.charge_bytes(ByteWork::ObjectSearch, bytes_counted(haystack.len()))?;
    let memory = &run.memory;
    let work = memory.work();
    let held = |range: &Range<usize>| memory.held_bytes_in(range.clone()).ok_or_else(malformed);
    let haystack = held(haystack)?;
    let found = NeedleSearch::prepared_for(held(needle)?, bytes_counted(haystack.len()), work)?
        .first_in(haystack, work)?;
    match found {
        Some(found) => u32::try_from(found).map_err(|_| malformed()),
        None => Ok(FAILED),
    }
}

struct MemorySearch {
    haystack: Pointer,
    haystack_length: u32,
    needle: Pointer,
    needle_length: u32,
}

impl MemorySearch {
    fn found_through_pieces(&self, run: &mut Run<'_>) -> Result<u32, RunStop> {
        let mut prefix = std::mem::take(&mut run.search_needle);
        let mut window = std::mem::take(&mut run.piece);
        let found = self.found_in_a_window_moved_over_it(run, &mut prefix, &mut window);
        (run.search_needle, run.piece) = (prefix, window);
        found
    }

    fn found_in_a_window_moved_over_it(
        &self,
        run: &mut Run<'_>,
        prefix: &mut Vec<u8>,
        window: &mut Vec<u8>,
    ) -> Result<u32, RunStop> {
        let prefix_length = self.needle_length.min(MEMORY_SEARCH_PIECE);
        run.charge_bytes(ByteWork::Copy, u64::from(prefix_length))?;
        let prefix = piece_of(prefix, prefix_length)?;
        run.memory.read(self.needle, prefix)?;
        let mut search =
            NeedleSearch::prepared_for(prefix, u64::from(self.haystack_length), run.memory.work())?;
        let last_start = self.haystack_length.saturating_sub(self.needle_length);
        let readable_end = last_start.saturating_add(prefix_length);
        let carried_at_most =
            usize::try_from(prefix_length.saturating_sub(1)).map_err(|_| malformed())?;
        let window = piece_of(
            window,
            readable_end.min(MEMORY_SEARCH_PIECE.saturating_mul(2)),
        )?;
        let mut window_length = 0usize;
        let mut window_start = 0u32;
        let mut read_to = 0u32;
        while read_to < readable_end {
            let piece = readable_end
                .saturating_sub(read_to)
                .min(MEMORY_SEARCH_PIECE);
            let piece_bytes = usize::try_from(piece).map_err(|_| malformed())?;
            let filled = window_length.saturating_add(piece_bytes);
            run.charge_bytes(ByteWork::ObjectSearch, bytes_counted(filled))?;
            let into = window
                .get_mut(window_length..filled)
                .ok_or_else(malformed)?;
            run.memory.read(
                self.haystack.moved_within_region(read_to.cast_signed()),
                into,
            )?;
            read_to = read_to.saturating_add(piece);
            let mut from = 0usize;
            loop {
                let searched = window.get(from..filled).ok_or_else(malformed)?;
                let Some(found) = search.first_in(searched, run.memory.work())? else {
                    break;
                };
                let candidate = from.saturating_add(found);
                let at =
                    window_start.saturating_add(u32::try_from(candidate).map_err(|_| malformed())?);
                if self.whole_needle_at(run, at, prefix_length)? {
                    return Ok(at);
                }
                from = candidate.saturating_add(1);
            }
            let carried = carried_at_most.min(filled);
            window.copy_within(filled.saturating_sub(carried)..filled, 0);
            window_start = read_to.saturating_sub(u32::try_from(carried).map_err(|_| malformed())?);
            window_length = carried;
        }
        Ok(FAILED)
    }

    fn whole_needle_at(
        &self,
        run: &mut Run<'_>,
        at: u32,
        prefix_length: u32,
    ) -> Result<bool, RunStop> {
        let rest = self.needle_length.saturating_sub(prefix_length);
        if rest == 0 {
            return Ok(true);
        }
        run.charge_bytes(ByteWork::Compare, u64::from(rest).saturating_mul(2))?;
        let behind_the_prefix = |start: Pointer, at: u32| {
            let at = at.saturating_add(prefix_length).cast_signed();
            run.memory.located(start.moved_within_region(at), rest)
        };
        let haystack = behind_the_prefix(self.haystack, at)?;
        let needle = behind_the_prefix(self.needle, 0)?;
        let order = run.memory.compare(haystack, needle, rest)?;
        Ok(order == std::cmp::Ordering::Equal)
    }
}

fn bytes_counted(length: usize) -> u64 {
    u64::try_from(length).unwrap_or(u64::MAX)
}

fn decode_instruction(run: &mut Run<'_>, arguments: Arguments<'_>) -> Result<u32, RunStop> {
    let form = &run.rules.instruction_record;
    let record = checked_pointer(
        run,
        arguments,
        0,
        form.bytes,
        PointerCheck::LengthUnlessFrameVariable,
    )?;
    let available = run.input_length.saturating_sub(run.position);
    if available == 0 {
        return Ok(FAILED);
    }
    run.charge_work(INSTRUCTION_DECODING_WORK)?;
    let mut code = [0u8; LONGEST_INSTRUCTION];
    let length = usize::try_from(available).map_or(LONGEST_INSTRUCTION, |available| {
        available.min(LONGEST_INSTRUCTION)
    });
    let code = code.get_mut(..length).ok_or_else(malformed)?;
    run.read_input(run.position, code)?;
    let record_bytes = usize::try_from(form.bytes).map_err(|_| malformed())?;
    let Some(decoded) = instruction_record(code, form) else {
        let cleared_from = form.places.cleared_when_nothing_decodes;
        let cleared = record_bytes
            .checked_sub(usize::from(cleared_from))
            .and_then(|cleared| [0u8; LARGEST_X86_INSTRUCTION_RECORD].get(..cleared))
            .ok_or_else(malformed)?;
        run.memory
            .write(record.moved_within_region(i32::from(cleared_from)), cleared)?;
        return Ok(FAILED);
    };
    let written = decoded.bytes.get(..record_bytes).ok_or_else(malformed)?;
    run.memory.write(record, written)?;
    let next = run
        .position
        .saturating_add(u64::try_from(decoded.instruction_length).map_err(|_| malformed())?);
    Ok(u32::try_from(next & u64::from(u32::MAX)).unwrap_or(FAILED))
}

fn executable_section(run: &mut Run<'_>, arguments: Arguments<'_>) -> Result<u32, RunStop> {
    let record_bytes = run.rules.section_record.bytes;
    let record = checked_pointer(
        run,
        arguments,
        0,
        record_bytes,
        PointerCheck::LengthUnlessFrameVariable,
    )?;
    let number = integer(run, arguments, 1)?;
    let Some(executable) = run.executable else {
        return Ok(FAILED);
    };
    let Some(section) = usize::try_from(number)
        .ok()
        .and_then(|index| executable.sections.get(index))
    else {
        return Ok(FAILED);
    };
    let fields = &run.rules.section_record.fields;
    run.charge_work(u64::try_from(fields.len()).unwrap_or(u64::MAX))?;
    run.charge_bytes(ByteWork::Copy, u64::from(record_bytes).saturating_mul(2))?;
    let mut held = [0u8; LARGEST_SECTION_RECORD];
    let bytes = held
        .get_mut(..usize::try_from(record_bytes).map_err(|_| malformed())?)
        .ok_or_else(malformed)?;
    run.memory.read(record, bytes)?;
    fill_fields(
        bytes,
        fields,
        &FactSources::of_a_section(run.input_length, section),
    );
    run.memory.write(record, bytes)?;
    Ok(0)
}

fn write_content(run: &mut Run<'_>, arguments: Arguments<'_>) -> Result<u32, RunStop> {
    let length = integer(run, arguments, 1)?;
    let bytes = checked_pointer(
        run,
        arguments,
        0,
        length,
        PointerCheck::LengthUnlessFrameVariable,
    )?;
    if length.cast_signed() < 0 {
        return Ok(FAILED);
    }
    if length == 0 {
        return Ok(0);
    }
    let held = run.memory.held_range(bytes, length)?;
    run.charge_work(CONTENT_WRITE_WORK)?;
    if run.content.admits(u64::from(length))? == Admitted::PastALimit {
        return Ok(FAILED);
    }
    run.charge_bytes(ByteWork::Copy, u64::from(length))?;
    if let Some(held) = held {
        let written = run.memory.held_bytes_in(held).ok_or_else(malformed)?;
        run.content.write(written).map_err(stopped_by_the_store)?;
        return Ok(length);
    }
    let mut moved = 0u32;
    while moved < length {
        let taken = length.saturating_sub(moved).min(MOVED_PIECE);
        let piece = piece_of(&mut run.piece, taken)?;
        run.memory
            .read(bytes.moved_within_region(moved.cast_signed()), piece)?;
        run.content.write(piece).map_err(stopped_by_the_store)?;
        moved = moved.saturating_add(taken);
    }
    Ok(length)
}

fn hand_back_content(run: &mut Run<'_>) -> Result<u32, RunStop> {
    let answers = run.rules.hooks.hand_back_answers;
    let handed_back = run.content.hand_back(run.memory.held_bytes())?;
    if run.input == ProgramInput::WhatItWrote {
        run.input_length = run.input_length.min(run.content.length_to_read());
    }
    Ok(match handed_back {
        HandedBack::NothingWritten => 0,
        HandedBack::KeptForALimit => FAILED,
        HandedBack::Scanned => answers.scanned,
        HandedBack::TooDeep => answers.too_deep,
        HandedBack::PassedOver { length } if length < u64::from(answers.passed_over_from) => {
            answers.scanned
        }
        HandedBack::PassedOver { .. } => answers.passed_over,
    })
}

fn choose_content_kind(run: &mut Run<'_>, arguments: Arguments<'_>) -> Result<u32, RunStop> {
    let number = integer(run, arguments, 0)?;
    let kinds = &run.rules.hooks.content_kinds;
    let Some(scanned_as) = kinds.numbered(number) else {
        return Ok(FAILED);
    };
    run.content.scan_what_is_handed_back_as(scanned_as);
    Ok(0)
}

fn switch_input(run: &mut Run<'_>, arguments: Arguments<'_>) -> Result<u32, RunStop> {
    let reads_what_it_wrote = integer(run, arguments, 0)? != 0;
    run.charge_work(INPUT_SWITCH_WORK)?;
    match (run.input, reads_what_it_wrote) {
        (ProgramInput::TheObject, false) | (ProgramInput::WhatItWrote, true) => {}
        (ProgramInput::WhatItWrote, false) => {
            run.content.stop_reading();
            run.read_from(ProgramInput::TheObject, run.object.length());
            pipes::forget_what_was_read_back(run);
        }
        (ProgramInput::TheObject, true) => {
            let length = run.content.length_to_read();
            if length == 0 {
                return Ok(FAILED);
            }
            run.content.start_reading();
            run.read_from(ProgramInput::WhatItWrote, length);
        }
    }
    Ok(0)
}

fn executable_offset_of(run: &mut Run<'_>, arguments: Arguments<'_>) -> Result<u32, RunStop> {
    let address = integer(run, arguments, 0)?;
    let Some(executable) = run.executable else {
        return Ok(FAILED);
    };
    if address < executable.header_bytes {
        let is_inside = u64::from(address) < run.input_length;
        return Ok(if is_inside { address } else { FAILED });
    }
    for section in executable.sections.iter().rev() {
        run.charge_work(1)?;
        if let Some(within) = address.checked_sub(section.virtual_address)
            && within < section.length
        {
            return Ok(within.wrapping_add(section.start));
        }
    }
    Ok(FAILED)
}

fn describe_host(run: &mut Run<'_>, arguments: Arguments<'_>) -> Result<u32, RunStop> {
    let length = integer(run, arguments, 1)?;
    let record = checked_pointer(
        run,
        arguments,
        0,
        length,
        PointerCheck::LengthUnlessFrameVariable,
    )?;
    let described = usize::try_from(length)
        .ok()
        .and_then(|length| run.rules.hooks.host_description.get(..length));
    let Some(described) = described else {
        return Ok(FAILED);
    };
    run.charge_bytes(ByteWork::Copy, u64::from(length))?;
    run.memory.write(record, described)?;
    Ok(0)
}

fn check_icon_group_names(run: &Run<'_>, arguments: Arguments<'_>) -> Result<u32, RunStop> {
    let mut names_fit = true;
    for (name, length) in [(0, 1), (2, 3)] {
        let length = integer(run, arguments, length)?;
        checked_pointer(run, arguments, name, length, PointerCheck::Length)?;
        names_fit &= length <= LONGEST_ICON_GROUP_NAME;
    }
    let is_entered = run
        .executable
        .is_some_and(|executable| executable.entry_point != 0);
    Ok(if is_entered && names_fit {
        NO_ICON_ALIKE
    } else {
        FAILED
    })
}

fn recognised(
    run: &Run<'_>,
    arguments: Arguments<'_>,
    sought: &NumbersRecognised,
) -> Result<u32, RunStop> {
    for (index, number) in sought.numbers.iter().enumerate() {
        if integer(run, arguments, index)? != *number {
            return Ok(sought.otherwise);
        }
    }
    Ok(sought.recognised)
}

fn settings_described(run: &mut Run<'_>, answer: &SettingsAnswer) -> Result<u32, RunStop> {
    run.charge_work(u64::try_from(answer.in_force.len()).unwrap_or(u64::MAX))?;
    Ok(answer
        .in_force
        .iter()
        .filter(|told| run.settings.contains(&told.setting))
        .fold(answer.always, |described, told| described | told.bits))
}

const fn origin_described(run: &Run<'_>) -> u32 {
    let answers = run.rules.hooks.host_answers.origins;
    match run.origin {
        ObjectOrigin::AsGiven => answers.as_given,
        ObjectOrigin::FoundInsideAnother => answers.found_inside_another,
        ObjectOrigin::Unpacked => answers.unpacked,
    }
}

fn document_object_bytes(run: &Run<'_>, arguments: Arguments<'_>) -> Result<u64, RunStop> {
    if integer(run, arguments, 1)? == 0 {
        return Err(RunStop::Fault(ProgramFault::OutsideRegion));
    }
    Ok(NULL_POINTER)
}
