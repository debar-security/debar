use debar_platform::input::InputError;

use crate::little_endian::{Fields, read_within};
use crate::object::Object;
use crate::zip::directories::{charge_a_structure, charge_searched};
use crate::zip::headers::LOCAL_HEADER_LENGTH;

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
