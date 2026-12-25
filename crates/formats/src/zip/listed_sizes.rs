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
    pub real: u64,
    pub compressed: u64,
    pub local_header_at: u64,
}

impl ReadByOneWay {
    const fn of([real, compressed, local_header_at]: [u64; 3]) -> Self {
        Self {
            real,
            compressed,
            local_header_at,
        }
    }
}

pub fn each_way_a_central_record_tells(
    object: &dyn ObjectBytes,
    record_at: u64,
    record: &Fields<'_>,
) -> Result<Vec<ReadByOneWay>, InputError> {
    let extra_at = record_at
        .saturating_add(CENTRAL_HEADER_LENGTH)
        .saturating_add(u64::from(record.u16_at(28)));
    each_way_told(
        object,
        [24, 20, 42].map(|field| record.u32_at(field)),
        extra_at,
        record.u16_at(30),
    )
}

pub fn each_way_a_local_header_tells(
    object: &dyn ObjectBytes,
    header_at: u64,
    header: &Fields<'_>,
) -> Result<Vec<ReadByOneWay>, InputError> {
    let extra_at = header_at
        .saturating_add(LOCAL_HEADER_LENGTH)
        .saturating_add(u64::from(header.u16_at(26)));
    each_way_told(
        object,
        [header.u32_at(22), header.u32_at(18), 0],
        extra_at,
        header.u16_at(28),
    )
}

pub fn tells_in_a_zip64_field(in_four_bytes: &[u32]) -> bool {
    in_four_bytes.contains(&TOLD_IN_A_ZIP64_FIELD)
}

fn each_way_told(
    object: &dyn ObjectBytes,
    in_four_bytes: [u32; 3],
    extra_at: u64,
    extra_length: u16,
) -> Result<Vec<ReadByOneWay>, InputError> {
    if !tells_in_a_zip64_field(&in_four_bytes) {
        return Ok(vec![ReadByOneWay::of(in_four_bytes.map(u64::from))]);
    }
    let most = u64::from(extra_length).saturating_add(FULL_ZIP64_FIELD_LENGTH);
    let held = most.min(object.length().saturating_sub(extra_at));
    let extra_and_beyond = read_within(object, extra_at, held)?.unwrap_or_default();
    Ok(each_way_the_fields_tell(
        in_four_bytes,
        &extra_and_beyond,
        usize::from(extra_length),
    ))
}

fn each_way_the_fields_tell(
    in_four_bytes: [u32; 3],
    extra_and_beyond: &[u8],
    extra_length: usize,
) -> Vec<ReadByOneWay> {
    let extra = extra_and_beyond.get(..extra_length).unwrap_or_default();
    let mut ways = Vec::new();
    let mut note = |told: [u64; 3]| {
        let way = ReadByOneWay::of(told);
        if ways.last() != Some(&way) {
            ways.push(way);
        }
    };
    let untold = ToldSoFar::by(in_four_bytes);
    let mut told_field_after_field = [
        (WhichAreWanted::ThoseNotTold, untold),
        (WhichAreWanted::ThoseStillAsTheyWere, untold),
    ]
    .map(|(wanted, told)| [(wanted, told, false), (wanted, told, true)]);
    for field in values_of_zip64_fields_in(extra) {
        let mut alone = untold;
        alone.take_in_turn(
            WhichAreWanted::ThoseNotTold,
            extra_and_beyond,
            field.clone(),
        );
        note(alone.values);
        note(untold.each_at_its_place(extra_and_beyond, field.start));
        for (wanted, told, reads_past_the_field) in told_field_after_field.as_flattened_mut() {
            let ends_at = if *reads_past_the_field {
                extra_and_beyond.len()
            } else {
                field.end
            };
            if told.take_in_turn(*wanted, extra_and_beyond, field.start..ends_at) {
                note(told.values);
            }
        }
    }
    if ways.is_empty() {
        ways.push(ReadByOneWay::of(untold.values));
    }
    ways
}

#[derive(Clone, Copy)]
enum WhichAreWanted {
    ThoseNotTold,
    ThoseStillAsTheyWere,
}

#[derive(Clone, Copy)]
struct ToldSoFar {
    values: [u64; 3],
    are_wanted: [bool; 3],
}

impl ToldSoFar {
    fn by(in_four_bytes: [u32; 3]) -> Self {
        Self {
            values: in_four_bytes.map(u64::from),
            are_wanted: in_four_bytes.map(|value| value == TOLD_IN_A_ZIP64_FIELD),
        }
    }

    fn take_in_turn(&mut self, wanted: WhichAreWanted, bytes: &[u8], within: Range<usize>) -> bool {
        let mut at = within.start;
        let mut some_are_taken = false;
        for (value, is_wanted) in self.values.iter_mut().zip(&mut self.are_wanted) {
            let ends_at = at.saturating_add(8);
            if *is_wanted && ends_at <= within.end {
                *value = Fields::of(bytes).u64_at(at);
                *is_wanted = match wanted {
                    WhichAreWanted::ThoseNotTold => false,
                    WhichAreWanted::ThoseStillAsTheyWere => {
                        [u64::from(TOLD_IN_A_ZIP64_FIELD), u64::MAX].contains(value)
                    }
                };
                some_are_taken = true;
                at = ends_at;
            }
        }
        some_are_taken
    }

    fn each_at_its_place(&self, bytes: &[u8], starts_at: usize) -> [u64; 3] {
        let mut at = starts_at;
        let mut values = self.values;
        for (value, is_wanted) in values.iter_mut().zip(self.are_wanted) {
            let ends_at = at.saturating_add(8);
            if is_wanted && ends_at <= bytes.len() {
                *value = Fields::of(bytes).u64_at(at);
            }
            at = ends_at;
        }
        values
    }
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
