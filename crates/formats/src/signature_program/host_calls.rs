use std::ops::Range;

use debar_image::{Argument, Arguments, HostCall, Operand, Width};

use super::memory::Pointer;
use super::{ByteWork, FactSources, ProgramFault, Run, RunStop, fill_fields, malformed};

const FAILED: u32 = u32::MAX;
const SEARCH_CHUNK: u64 = 4_096;
const LONGEST_NEEDLE: u32 = 1_024;
const NUMBER_WINDOW: u64 = 16;
const WHENCE_START: u32 = 0;
const WHENCE_POSITION: u32 = 1;
const WHENCE_END: u32 = 2;
const OBJECT_READ_PIECE: usize = 4096;
const MEMORY_SEARCH_PIECE: u32 = 4096;
const NULL_POINTER: u64 = 0;
const OBJECT_READ_PIECE_WORD: u32 = 4096;

enum PointerCheck {
    Length,
    LengthUnlessFrameVariable,
}

pub fn call(run: &mut Run<'_>, call: HostCall, arguments: Arguments<'_>) -> Result<u64, RunStop> {
    word_result(match call {
        HostCall::ReadObject => {
            let size = integer(run, arguments, 1)?;
            let buffer = checked_pointer(
                run,
                arguments,
                0,
                size,
                PointerCheck::LengthUnlessFrameVariable,
            )?;
            read_object(run, buffer, size)
        }
        HostCall::SeekObject => {
            let offset = integer(run, arguments, 0)?.cast_signed();
            let whence = integer(run, arguments, 1)?;
            Ok(seek(run, offset, whence))
        }
        HostCall::FindInObject => {
            let length = integer(run, arguments, 1)?;
            let needle = checked_needle(
                run,
                arguments,
                length,
                PointerCheck::LengthUnlessFrameVariable,
            )?;
            if length == 0 {
                return Ok(u64::from(FAILED));
            }
            let limit = u32::try_from(run.object_length & u64::from(u32::MAX))
                .unwrap_or(0)
                .cast_signed();
            find(run, needle, length, limit)
        }
        HostCall::FindInObjectWithin => {
            let length = integer(run, arguments, 1)?;
            let needle = checked_needle(run, arguments, length, PointerCheck::Length)?;
            let limit = integer(run, arguments, 2)?.cast_signed();
            find(run, needle, length, limit)
        }
        HostCall::ObjectByteAt => {
            let offset = u64::from(integer(run, arguments, 0)?);
            if offset >= run.object_length {
                return Ok(u64::from(FAILED));
            }
            run.charge_work(1)?;
            let mut byte = [0u8; 1];
            run.object.read_at(offset, &mut byte)?;
            Ok(u32::from(byte[0]))
        }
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
            let length = integer(run, arguments, 1)?;
            checked_pointer(
                run,
                arguments,
                0,
                length,
                PointerCheck::LengthUnlessFrameVariable,
            )?;
            Ok(0)
        }
        HostCall::CheckTextNotEmpty => {
            let length = integer(run, arguments, 1)?;
            checked_pointer(
                run,
                arguments,
                0,
                length,
                PointerCheck::LengthUnlessFrameVariable,
            )?;
            Ok(if length == 0 { FAILED } else { 0 })
        }
        HostCall::AllocateBuffer => {
            let length = integer(run, arguments, 0)?;
            return allocate(run, length);
        }
        HostCall::FindInMemory => find_in_memory(run, arguments),
        HostCall::ExecutableSection => executable_section(run, arguments),
    })
}

fn word_result(result: Result<u32, RunStop>) -> Result<u64, RunStop> {
    result.map(u64::from)
}

fn nth(arguments: Arguments<'_>, index: usize) -> Result<Argument, RunStop> {
    arguments.get(index).map_err(|_| malformed())
}

fn integer(run: &Run<'_>, arguments: Arguments<'_>, index: usize) -> Result<u32, RunStop> {
    let value = run.value(nth(arguments, index)?.value, Width::Word)?;
    Ok(u32::try_from(value & u64::from(u32::MAX)).unwrap_or(0))
}

fn checked_pointer(
    run: &Run<'_>,
    arguments: Arguments<'_>,
    index: usize,
    length: u32,
    check: PointerCheck,
) -> Result<Pointer, RunStop> {
    let operand = nth(arguments, index)?.value;
    let pointer = run.pointer(operand)?;
    let memory = &run.memory;
    match (check, operand) {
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

fn read_object(run: &mut Run<'_>, buffer: Pointer, size: u32) -> Result<u32, RunStop> {
    let remaining = run.object_length.saturating_sub(run.position);
    let count = u64::from(size).min(remaining);
    let count = u32::try_from(count).map_err(|_| malformed())?;
    if count == 0 {
        return Ok(0);
    }
    run.memory.check(buffer, count)?;
    run.charge_bytes(ByteWork::ObjectRead, u64::from(count))?;
    let (object, position) = (run.object, run.position);
    if let Some(into) = run.memory.held_bytes_mut(buffer, count)? {
        object.read_at(position, into)?;
        run.position = position.saturating_add(u64::from(count));
        return Ok(count);
    }
    let mut piece = [0u8; OBJECT_READ_PIECE];
    let mut moved = 0u32;
    while moved < count {
        let length = count.saturating_sub(moved).min(OBJECT_READ_PIECE_WORD);
        let held = piece
            .get_mut(..usize::try_from(length).map_err(|_| malformed())?)
            .ok_or_else(malformed)?;
        object.read_at(position.saturating_add(u64::from(moved)), held)?;
        run.memory
            .write(buffer.moved_within_region(moved.cast_signed()), held)?;
        moved = moved.saturating_add(length);
    }
    run.position = position.saturating_add(u64::from(count));
    Ok(count)
}

fn seek(run: &mut Run<'_>, offset: i32, whence: u32) -> u32 {
    let base = match whence {
        WHENCE_START => 0i64,
        WHENCE_POSITION => i64::try_from(run.position).unwrap_or(i64::MAX),
        WHENCE_END => i64::try_from(run.object_length).unwrap_or(i64::MAX),
        _ => return FAILED,
    };
    let target = base.saturating_add(i64::from(offset));
    let length = i64::try_from(run.object_length).unwrap_or(i64::MAX);
    if target < 0 || target > length {
        return FAILED;
    }
    run.position = target.cast_unsigned();
    u32::try_from(run.position & u64::from(u32::MAX)).unwrap_or(0)
}

struct CheckedNeedle {
    pointer: Pointer,
    held: Option<Range<usize>>,
}

fn checked_needle(
    run: &Run<'_>,
    arguments: Arguments<'_>,
    length: u32,
    check: PointerCheck,
) -> Result<CheckedNeedle, RunStop> {
    let operand = nth(arguments, 0)?.value;
    let pointer = run.pointer(operand)?;
    let held = match (check, operand) {
        (PointerCheck::LengthUnlessFrameVariable, Operand::FrameAddress(_)) => {
            run.memory.check_start(pointer)?;
            None
        }
        (PointerCheck::Length, Operand::FrameAddress(_)) => {
            return Err(RunStop::Fault(ProgramFault::OutsideRegion));
        }
        _ => run.memory.held_range(pointer, length)?,
    };
    Ok(CheckedNeedle { pointer, held })
}

fn find(
    run: &mut Run<'_>,
    checked: CheckedNeedle,
    length: u32,
    limit: i32,
) -> Result<u32, RunStop> {
    if length > LONGEST_NEEDLE || length == 0 || limit <= 0 {
        return Ok(FAILED);
    }
    run.charge_bytes(ByteWork::Copy, u64::from(length))?;
    let needle = checked.pointer;
    let held = match checked.held {
        Some(range) => Some(range),
        None => run.memory.held_range(needle, length)?,
    };
    let needle = if let Some(range) = held {
        Needle::Held(range)
    } else {
        let mut copied = std::mem::take(&mut run.search_needle);
        copied.resize(usize::try_from(length).map_err(|_| malformed())?, 0);
        let read = run.memory.read(needle, &mut copied);
        run.search_needle = copied;
        read?;
        Needle::Copied
    };
    let limit = u64::from(limit.cast_unsigned());
    let mut at = run.position & u64::from(u32::MAX);
    loop {
        if at > limit {
            return Ok(FAILED);
        }
        let wanted = SEARCH_CHUNK.min(limit.saturating_sub(at));
        let available = run.object_length.saturating_sub(at).min(wanted);
        if available < u64::from(length) {
            return Ok(FAILED);
        }
        run.charge_bytes(ByteWork::ObjectSearch, available)?;
        if let Some(found) = found_in_chunk(run, &needle, at, available)? {
            let found = at.saturating_add(u64::try_from(found).unwrap_or(u64::MAX));
            return Ok(u32::try_from(found & u64::from(u32::MAX)).unwrap_or(FAILED));
        }
        at = at.saturating_add(available);
    }
}

enum Needle {
    Held(Range<usize>),
    Copied,
}

fn found_in_chunk(
    run: &mut Run<'_>,
    needle: &Needle,
    at: u64,
    available: u64,
) -> Result<Option<usize>, RunStop> {
    let start = usize::try_from(at).map_err(|_| malformed())?;
    let end = start
        .checked_add(usize::try_from(available).map_err(|_| malformed())?)
        .ok_or_else(malformed)?;
    let Run {
        object,
        memory,
        search_chunk,
        search_needle,
        ..
    } = run;
    let needle = match needle {
        Needle::Held(range) => memory.held_bytes_in(range.clone()).ok_or_else(malformed)?,
        Needle::Copied => search_needle.as_slice(),
    };
    search_chunk.clear();
    search_chunk.resize(end.saturating_sub(start), 0);
    object.read_at(at, search_chunk)?;
    Ok(first_found(search_chunk, needle))
}

fn first_found(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    match needle {
        [byte] => memchr::memchr(*byte, haystack),
        _ => memchr::memmem::find(haystack, needle),
    }
}

fn is_digit(byte: u8, radix: u32) -> bool {
    char::from(byte).is_digit(radix)
}

fn read_number(run: &mut Run<'_>, radix: u32) -> Result<u32, RunStop> {
    if radix != 10 && radix != 16 {
        return Ok(FAILED);
    }
    let length = run.object_length;
    loop {
        let window_start = run.position;
        if window_start.saturating_add(NUMBER_WINDOW) > length {
            return Ok(FAILED);
        }
        run.charge_bytes(ByteWork::NumberParse, NUMBER_WINDOW)?;
        let mut window = [0u8; 16];
        run.object.read_at(window_start, &mut window)?;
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
    if at >= run.object_length {
        return Ok(None);
    }
    let mut byte = [0u8; 1];
    run.object.read_at(at, &mut byte)?;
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
    run.charge_bytes(ByteWork::Fill, u64::from(length))?;
    Ok(run.memory.allocate(length)?.0)
}

fn find_in_memory(run: &mut Run<'_>, arguments: Arguments<'_>) -> Result<u32, RunStop> {
    let haystack_length = integer(run, arguments, 1)?;
    let haystack = checked_pointer(run, arguments, 0, haystack_length, PointerCheck::Length)?;
    let needle_length = integer(run, arguments, 3)?;
    let needle = checked_pointer(run, arguments, 2, needle_length, PointerCheck::Length)?;
    if haystack_length == 0 || needle_length == 0 || needle_length > haystack_length {
        return Ok(FAILED);
    }
    if needle == haystack {
        return Ok(0);
    }
    run.charge_bytes(ByteWork::Copy, u64::from(needle_length))?;
    let needle = run.memory.bytes_of(needle, needle_length)?;
    let overlap = needle_length.saturating_sub(1);
    let mut at = 0u32;
    while at < haystack_length {
        let piece = haystack_length.saturating_sub(at).min(MEMORY_SEARCH_PIECE);
        let searched = piece
            .saturating_add(overlap)
            .min(haystack_length.saturating_sub(at));
        run.charge_bytes(ByteWork::ObjectSearch, u64::from(piece))?;
        let held = run
            .memory
            .bytes_of(haystack.moved_within_region(at.cast_signed()), searched)?;
        if let Some(found) = first_found(&held, &needle) {
            let found = u32::try_from(found).map_err(|_| malformed())?;
            return Ok(at.saturating_add(found));
        }
        at = at.saturating_add(piece);
    }
    Ok(FAILED)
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
    let mut bytes = run
        .memory
        .bytes_of(record, run.rules.section_record.bytes)?;
    fill_fields(
        &mut bytes,
        fields,
        &FactSources::of_a_section(run.object_length, section),
    );
    run.memory.write(record, &bytes)?;
    Ok(0)
}
