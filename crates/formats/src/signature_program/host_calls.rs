use std::ops::Range;

use debar_image::{Argument, HostCall, Operand, Width};

use super::memory::Pointer;
use super::{ByteWork, ProgramFault, Run, RunStop, malformed};

const FAILED: u32 = u32::MAX;
const SEARCH_CHUNK: u64 = 4_096;
const LONGEST_NEEDLE: u32 = 1_024;
const NUMBER_WINDOW: u64 = 16;
const WHENCE_START: u32 = 0;
const WHENCE_POSITION: u32 = 1;
const WHENCE_END: u32 = 2;

enum PointerCheck {
    Length,
    LengthUnlessFrameVariable,
}

pub fn call(run: &mut Run<'_>, call: HostCall, arguments: &[Argument]) -> Result<u32, RunStop> {
    match call {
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
            let needle = checked_pointer(
                run,
                arguments,
                0,
                length,
                PointerCheck::LengthUnlessFrameVariable,
            )?;
            if length == 0 {
                return Ok(FAILED);
            }
            let limit = u32::try_from(run.object_length & u64::from(u32::MAX))
                .unwrap_or(0)
                .cast_signed();
            find(run, needle, length, limit)
        }
        HostCall::FindInObjectWithin => {
            let length = integer(run, arguments, 1)?;
            let needle = checked_pointer(run, arguments, 0, length, PointerCheck::Length)?;
            let limit = integer(run, arguments, 2)?.cast_signed();
            find(run, needle, length, limit)
        }
        HostCall::ObjectByteAt => {
            let offset = u64::from(integer(run, arguments, 0)?);
            if offset >= run.object_length {
                return Ok(FAILED);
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
    }
}

fn nth(arguments: &[Argument], index: usize) -> Result<Argument, RunStop> {
    arguments.get(index).copied().ok_or_else(malformed)
}

fn integer(run: &Run<'_>, arguments: &[Argument], index: usize) -> Result<u32, RunStop> {
    let value = run.value(nth(arguments, index)?.value, Width::Word)?;
    Ok(u32::try_from(value & u64::from(u32::MAX)).unwrap_or(0))
}

fn checked_pointer(
    run: &Run<'_>,
    arguments: &[Argument],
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
    run.memory.bytes_at(buffer, count)?;
    run.charge_bytes(ByteWork::ObjectRead, u64::from(count))?;
    let (object, position) = (run.object, run.position);
    let into = run.memory.bytes_at_mut(buffer, count)?;
    object.read_at(position, into)?;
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

fn find(run: &mut Run<'_>, needle: Pointer, length: u32, limit: i32) -> Result<u32, RunStop> {
    if length > LONGEST_NEEDLE || length == 0 || limit <= 0 {
        return Ok(FAILED);
    }
    run.charge_bytes(ByteWork::Copy, u64::from(length))?;
    let needle = run.memory.range_at(needle, length)?;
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
        if let Some(found) = found_in_chunk(run, needle.clone(), at, available)? {
            let found = at.saturating_add(u64::try_from(found).unwrap_or(u64::MAX));
            return Ok(u32::try_from(found & u64::from(u32::MAX)).unwrap_or(FAILED));
        }
        at = at.saturating_add(available);
    }
}

fn found_in_chunk(
    run: &mut Run<'_>,
    needle: Range<usize>,
    at: u64,
    available: u64,
) -> Result<Option<usize>, RunStop> {
    let start = usize::try_from(at).map_err(|_| malformed())?;
    let end = start
        .checked_add(usize::try_from(available).map_err(|_| malformed())?)
        .ok_or_else(malformed)?;
    let Run {
        object,
        object_in_memory,
        memory,
        search_chunk,
        ..
    } = run;
    let needle = memory.held_bytes_in(needle).ok_or_else(malformed)?;
    if let Some(chunk) = object_in_memory.and_then(|whole| whole.get(start..end)) {
        return Ok(first_found(chunk, needle));
    }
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
