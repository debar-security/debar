use debar_platform::input::{InputError, ObjectBytes as _};

use crate::little_endian::{Fields, read_within};
use crate::object::Object;
use crate::zip::directories::{charge_a_structure, charge_searched};
use crate::zip::headers::{
    BZIP2, DEFLATED, DEFLATED_64, ENCRYPTED, LOCAL_HEADER_LENGTH, SHRUNK, STORED,
};
use crate::zip::shrunk::begins_as_shrunk_data;

const IMPLODED: u16 = 6;
const EXTRA_FIELD_HEADER_LENGTH: usize = 4;
const LONGEST_BESIDE_A_DAMAGED_EXTRA_FIELD: usize = 512;
const LONGEST_NAME_TAKEN: u16 = 1 << 14;
const LAST_METHOD_TAKEN: u16 = 1 << 8;

pub fn may_be_passed_over(archive: &Object<'_>, header_at: u64) -> Result<bool, InputError> {
    charge_a_structure(archive)?;
    let Some(fixed) = read_within(archive, header_at, LOCAL_HEADER_LENGTH)? else {
        return Ok(true);
    };
    let fields = Fields::of(&fixed);
    if fields.u16_at(26) > LONGEST_NAME_TAKEN || fields.u16_at(8) > LAST_METHOD_TAKEN {
        return Ok(true);
    }
    let name_length = u64::from(fields.u16_at(26));
    let behind_it = name_length.saturating_add(u64::from(fields.u16_at(28)));
    let name_at = header_at.saturating_add(LOCAL_HEADER_LENGTH);
    charge_searched(archive, behind_it)?;
    let Some(behind_it) = read_within(archive, name_at, behind_it)? else {
        return Ok(true);
    };
    let (name, extra) = behind_it
        .split_at_checked(usize::from(fields.u16_at(26)))
        .unwrap_or_default();
    let has_more_behind_a_zero = name
        .iter()
        .skip_while(|byte| **byte != 0)
        .any(|byte| *byte != 0);
    let names_no_file_plainly =
        name.is_empty() || name.len() > LONGEST_BESIDE_A_DAMAGED_EXTRA_FIELD;
    Ok(has_more_behind_a_zero
        || left_where_an_extra_field_ends_past_them(extra).is_some_and(|left| {
            names_no_file_plainly || left > LONGEST_BESIDE_A_DAMAGED_EXTRA_FIELD
        }))
}

pub fn is_passed_over_and_tells_of_no_member(
    archive: &Object<'_>,
    header_at: u64,
) -> Result<bool, InputError> {
    let Some(fixed) = read_within(archive, header_at, LOCAL_HEADER_LENGTH)? else {
        return Ok(false);
    };
    let fields = Fields::of(&fixed);
    let data = header_at
        .checked_add(LOCAL_HEADER_LENGTH)
        .and_then(|name_at| name_at.checked_add(u64::from(fields.u16_at(26))))
        .and_then(|extra_at| extra_at.checked_add(u64::from(fields.u16_at(28))))
        .and_then(|data_at| archive.onward_from(data_at));
    let Some(data) = data else {
        return Ok(false);
    };
    let is_encrypted = fields.u16_at(6) & ENCRYPTED != 0;
    let tells_of_no_member = match fields.u16_at(8) {
        STORED | SHRUNK | IMPLODED | DEFLATED | DEFLATED_64 | BZIP2 if is_encrypted => {
            u64::from(fields.u32_at(18)) > data.length()
        }
        SHRUNK => !begins_as_shrunk_data(&data)?,
        _ => false,
    };
    Ok(tells_of_no_member && may_be_passed_over(archive, header_at)?)
}

fn left_where_an_extra_field_ends_past_them(extra: &[u8]) -> Option<usize> {
    let mut left = extra;
    while let Some((header, fields)) = left.split_at_checked(EXTRA_FIELD_HEADER_LENGTH) {
        let length = usize::from(Fields::of(header).u16_at(2));
        match fields.get(length..) {
            Some(rest) => left = rest,
            None => return Some(fields.len()),
        }
    }
    None
}
