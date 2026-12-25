use debar_platform::input::{InputError, ObjectBytes};

use crate::little_endian::{Fields, read_within};
use crate::zip::headers::{CENTRAL_HEADER_LENGTH, DeclaredSizes};

const TOLD_IN_A_ZIP64_FIELD: u32 = 0xffff_ffff;
const ZIP64_FIELD: u16 = 0x0001;
const FIELD_HEADER_LENGTH: usize = 4;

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
