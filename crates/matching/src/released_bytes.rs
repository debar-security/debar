use std::ops::{ControlFlow, Range};

use debar_platform::input::{InputError, ObjectBytes};

use crate::verification::{PositionSet, RetainedBytes};

const STARTS_PER_WINDOW: u64 = 64 * 1024;

#[derive(Debug, Clone, Copy)]
pub(crate) struct Reach {
    pub(crate) before: u64,
    pub(crate) after: u64,
}

#[inline]
pub(crate) fn starts_held(retained: &RetainedBytes<'_>, before: u64, starts: &PositionSet) -> bool {
    starts
        .first()
        .is_none_or(|first| first.saturating_sub(before) >= retained.first_position)
}

pub(crate) fn each_window_of_starts(
    retained: &RetainedBytes<'_>,
    object: &dyn ObjectBytes,
    reach: Reach,
    starts: &PositionSet,
    mut visit: impl FnMut(&RetainedBytes<'_>, &PositionSet) -> ControlFlow<()>,
) -> Result<(), InputError> {
    let (Some(first), Some(last)) = (starts.first(), starts.last()) else {
        return Ok(());
    };
    if starts_held(retained, reach.before, starts) {
        let _ = visit(retained, starts);
        return Ok(());
    }
    if let Some(whole) = object.bytes_in_memory() {
        let whole = RetainedBytes {
            bytes: whole,
            first_position: 0,
            object_length: retained.object_length,
            examined: retained.examined,
        };
        let _ = visit(&whole, starts);
        return Ok(());
    }
    let starts_end = last.saturating_add(1).min(retained.object_length);
    let mut read = Vec::new();
    let mut window_start = first;
    while window_start < starts_end {
        let window_end = window_start
            .saturating_add(STARTS_PER_WINDOW)
            .min(starts_end);
        let starts_in_window = starts.within(&(window_start..window_end));
        if !starts_in_window.is_empty() {
            let bytes = read_again(
                object,
                window_start.saturating_sub(reach.before)
                    ..window_end
                        .saturating_add(reach.after)
                        .min(retained.object_length),
                &mut read,
            )?;
            let window = RetainedBytes {
                bytes,
                first_position: window_start.saturating_sub(reach.before),
                object_length: retained.object_length,
                examined: retained.examined,
            };
            if visit(&window, &starts_in_window).is_break() {
                return Ok(());
            }
        }
        window_start = window_end;
    }
    Ok(())
}

pub(crate) fn each_window_of_released(
    object: &dyn ObjectBytes,
    released: Range<u64>,
    overlap: u64,
    mut visit: impl FnMut(u64, &[u8]),
) -> Result<(), InputError> {
    if let Some(whole) = object.bytes_in_memory() {
        let from = usize::try_from(released.start).unwrap_or(usize::MAX);
        let to = usize::try_from(released.end.saturating_add(overlap))
            .unwrap_or(usize::MAX)
            .min(whole.len());
        if let Some(bytes) = whole.get(from..to) {
            visit(released.start, bytes);
        }
        return Ok(());
    }
    let mut read = Vec::new();
    let mut window_start = released.start;
    while window_start < released.end {
        let window_end = window_start
            .saturating_add(STARTS_PER_WINDOW)
            .min(released.end);
        let bytes = read_again(
            object,
            window_start..window_end.saturating_add(overlap).min(object.length()),
            &mut read,
        )?;
        visit(window_start, bytes);
        window_start = window_end;
    }
    Ok(())
}

fn read_again<'b>(
    object: &dyn ObjectBytes,
    span: Range<u64>,
    into: &'b mut Vec<u8>,
) -> Result<&'b [u8], InputError> {
    let length = usize::try_from(span.end.saturating_sub(span.start)).unwrap_or(0);
    into.resize(length, 0);
    object.read_again_at(span.start, into)?;
    Ok(into)
}

#[derive(Clone, Copy)]
pub enum ObjectSource<'o> {
    Held(&'o [u8]),
    Read(&'o dyn ObjectBytes),
}

impl<'o> From<&'o [u8]> for ObjectSource<'o> {
    fn from(held: &'o [u8]) -> Self {
        Self::Held(held)
    }
}

impl<'o> From<&'o dyn ObjectBytes> for ObjectSource<'o> {
    fn from(read: &'o dyn ObjectBytes) -> Self {
        Self::Read(read)
    }
}

impl ObjectBytes for ObjectSource<'_> {
    fn length(&self) -> u64 {
        match self {
            Self::Held(held) => held.length(),
            Self::Read(read) => read.length(),
        }
    }

    fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        match self {
            Self::Held(held) => held.read_at(offset, into),
            Self::Read(read) => read.read_at(offset, into),
        }
    }

    fn read_again_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        match self {
            Self::Held(held) => held.read_again_at(offset, into),
            Self::Read(read) => read.read_again_at(offset, into),
        }
    }

    fn bytes_in_memory(&self) -> Option<&[u8]> {
        match self {
            Self::Held(held) => Some(held),
            Self::Read(read) => read.bytes_in_memory(),
        }
    }
}
