use std::ops::Range;

use debar_platform::input::{InputError, ObjectBytes};

use crate::little_endian::{Fields, read_within};
use crate::zip::headers::{CENTRAL_HEADER_LENGTH, DeclaredSizes, LOCAL_HEADER_LENGTH};

const TOLD_IN_A_ZIP64_FIELD: u32 = 0xffff_ffff;
const ZIP64_FIELD: u16 = 0x0001;
const FIELD_HEADER_LENGTH: usize = 4;
const FULL_ZIP64_FIELD_LENGTH: u64 = 24;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ToldByACentralRecord {
    pub sizes: Option<DeclaredSizes>,
    pub local_header_at: Option<u64>,
}

pub fn told_by_a_central_record(
    object: &dyn ObjectBytes,
    record_at: u64,
    record: &Fields<'_>,
) -> Result<ToldByACentralRecord, InputError> {
    let in_four_bytes = [24, 20, 42].map(|field| record.u32_at(field));
    let extra = if in_four_bytes.contains(&TOLD_IN_A_ZIP64_FIELD) {
        let extra_at = record_at
            .saturating_add(CENTRAL_HEADER_LENGTH)
            .saturating_add(u64::from(record.u16_at(28)));
        read_within(object, extra_at, u64::from(record.u16_at(30)))?.unwrap_or_default()
    } else {
        Vec::new()
    };
    let mut in_eight_bytes = zip64_field_in(&extra)
        .unwrap_or_default()
        .as_chunks::<8>()
        .0
        .iter()
        .map(|value| u64::from_le_bytes(*value));
    let [real, compressed, local_header_at] = in_four_bytes.map(|value| {
        if value == TOLD_IN_A_ZIP64_FIELD {
            in_eight_bytes.next()
        } else {
            Some(u64::from(value))
        }
    });
    Ok(ToldByACentralRecord {
        sizes: compressed
            .zip(real)
            .map(|(compressed, real)| DeclaredSizes { compressed, real }),
        local_header_at,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReadByOneWay {
    pub compressed: u64,
    pub local_header_at: u64,
}

pub fn each_way_a_zip64_field_tells(
    object: &dyn ObjectBytes,
    record_at: u64,
    record: &Fields<'_>,
) -> Result<Vec<ReadByOneWay>, InputError> {
    let [real, compressed, local_header_at] = [24, 20, 42].map(|field| record.u32_at(field));
    let in_four_bytes = ReadByOneWay {
        compressed: u64::from(compressed),
        local_header_at: u64::from(local_header_at),
    };
    let is_told_in_eight = |value| value == TOLD_IN_A_ZIP64_FIELD;
    if ![real, compressed, local_header_at]
        .into_iter()
        .any(is_told_in_eight)
    {
        return Ok(vec![in_four_bytes]);
    }
    let extra_at = record_at
        .saturating_add(CENTRAL_HEADER_LENGTH)
        .saturating_add(u64::from(record.u16_at(28)));
    let extra_length = usize::from(record.u16_at(30));
    let most = u64::from(record.u16_at(30)).saturating_add(FULL_ZIP64_FIELD_LENGTH);
    let held = most.min(object.length().saturating_sub(extra_at));
    let extra_and_beyond = read_within(object, extra_at, held)?.unwrap_or_default();
    let extra = extra_and_beyond.get(..extra_length).unwrap_or_default();
    let mut ways = Vec::new();
    let mut note = |way: ReadByOneWay| {
        if ways.last() != Some(&way) {
            ways.push(way);
        }
    };
    for value_at in values_of_zip64_fields_in(extra) {
        let mut told_here = value_at
            .clone()
            .step_by(8)
            .filter(|at| at.saturating_add(8) <= value_at.end)
            .map(|at| Fields::of(&extra_and_beyond).u64_at(at));
        let mut in_turn = |value: u32| {
            is_told_in_eight(value)
                .then(|| told_here.next())
                .flatten()
                .unwrap_or_else(|| u64::from(value))
        };
        in_turn(real);
        note(ReadByOneWay {
            compressed: in_turn(compressed),
            local_header_at: in_turn(local_header_at),
        });
        let in_full = |value: u32, after: usize| {
            let at = value_at.start.saturating_add(after);
            let is_held = at.saturating_add(8) <= extra_and_beyond.len();
            if is_told_in_eight(value) && is_held {
                Fields::of(&extra_and_beyond).u64_at(at)
            } else {
                u64::from(value)
            }
        };
        note(ReadByOneWay {
            compressed: in_full(compressed, 8),
            local_header_at: in_full(local_header_at, 16),
        });
    }
    if ways.is_empty() {
        ways.push(in_four_bytes);
    }
    Ok(ways)
}

fn values_of_zip64_fields_in(extra: &[u8]) -> Vec<Range<usize>> {
    let mut found = Vec::new();
    let mut at = 0usize;
    while let Some(head) = extra.get(at..at.saturating_add(FIELD_HEADER_LENGTH)) {
        let fields = Fields::of(head);
        let starts_at = at.saturating_add(FIELD_HEADER_LENGTH);
        at = starts_at.saturating_add(usize::from(fields.u16_at(2)));
        if fields.u16_at(0) == ZIP64_FIELD {
            found.push(starts_at..at.min(extra.len()));
        }
    }
    found
}

pub fn sizes_told_by_a_local_header(
    object: &dyn ObjectBytes,
    header_at: u64,
    header: &Fields<'_>,
) -> Result<DeclaredSizes, InputError> {
    let [compressed, real] = [18, 22].map(|field| header.u32_at(field));
    let in_four_bytes = DeclaredSizes {
        compressed: u64::from(compressed),
        real: u64::from(real),
    };
    if ![compressed, real].contains(&TOLD_IN_A_ZIP64_FIELD) {
        return Ok(in_four_bytes);
    }
    let extra_at = header_at
        .saturating_add(LOCAL_HEADER_LENGTH)
        .saturating_add(u64::from(header.u16_at(26)));
    let extra = read_within(object, extra_at, u64::from(header.u16_at(28)))?.unwrap_or_default();
    let field = zip64_field_in(&extra).unwrap_or_default();
    let in_eight_bytes = |value: u32, at: usize| {
        if value == TOLD_IN_A_ZIP64_FIELD && field.len() >= at.saturating_add(8) {
            Fields::of(field).u64_at(at)
        } else {
            u64::from(value)
        }
    };
    Ok(DeclaredSizes {
        compressed: in_eight_bytes(compressed, 8),
        real: in_eight_bytes(real, 0),
    })
}

pub fn compressed_size_in_a_local_header(extra: &[u8]) -> Option<u64> {
    zip64_field_in(extra)
        .filter(|field| field.len() >= 16)
        .map(|field| Fields::of(field).u64_at(8))
}

fn zip64_field_in(extra: &[u8]) -> Option<&[u8]> {
    let mut rest = extra;
    while let Some((head, body)) = rest.split_at_checked(FIELD_HEADER_LENGTH) {
        let fields = Fields::of(head);
        let (field, after) = body.split_at_checked(usize::from(fields.u16_at(2)))?;
        if fields.u16_at(0) == ZIP64_FIELD {
            return Some(field);
        }
        rest = after;
    }
    None
}
