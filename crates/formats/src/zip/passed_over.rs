use debar_platform::input::InputError;

use crate::little_endian::{Fields, read_within};
use crate::module::EndTold;
use crate::object::Object;
use crate::zip::directories::{as_offset, charge_a_structure, charge_searched};
use crate::zip::headers::{
    CENTRAL_HEADER_MAGIC, LOCAL_HEADER_LENGTH, LOCAL_HEADER_MAGIC, SIZES_IN_A_DATA_DESCRIPTOR,
};
use crate::zip::listed_sizes::{
    SizesLeftUntold, a_local_header_asks, sizes_however_its_zip64_field_is_read,
};

const EXTRA_FIELD_HEADER_LENGTH: usize = 4;
const FIELDS_WALKED_FOR_A_UNIT: u64 = 8;
const LONGEST_BESIDE_A_DAMAGED_EXTRA_FIELD: usize = 512;
const LONGEST_NAME_TAKEN: u16 = 1 << 14;
const LAST_METHOD_TAKEN: u16 = 1 << 8;
const LENGTHS_OF_A_SIGNED_DATA_DESCRIPTOR: [u64; 2] = [16, 24];
const MAGIC_LENGTH: u64 = 4;
const DATA_DESCRIPTOR_MAGIC: [u8; 4] = *b"PK\x07\x08";

#[derive(Clone, Copy, PartialEq, Eq)]
enum BeginsAnArchive {
    Always,
    WhereARecordFollowsItsMember,
    Never,
}

pub fn may_be_passed_over(archive: &Object<'_>, header_at: u64) -> Result<bool, InputError> {
    Ok(where_it_begins_an_archive(archive, header_at)? != BeginsAnArchive::Always)
}

pub fn is_reached_only_behind_a_member(
    archive: &Object<'_>,
    header_at: u64,
) -> Result<bool, InputError> {
    Ok(match where_it_begins_an_archive(archive, header_at)? {
        BeginsAnArchive::Always => false,
        BeginsAnArchive::WhereARecordFollowsItsMember => {
            !a_record_may_follow_its_member(archive, header_at)?
        }
        BeginsAnArchive::Never => true,
    })
}

fn where_it_begins_an_archive(
    archive: &Object<'_>,
    header_at: u64,
) -> Result<BeginsAnArchive, InputError> {
    charge_a_structure(archive)?;
    let Some(fixed) = read_within(archive, header_at, LOCAL_HEADER_LENGTH)? else {
        return Ok(BeginsAnArchive::Never);
    };
    let fields = Fields::of(&fixed);
    let name_length = u64::from(fields.u16_at(26));
    let behind_it = name_length.saturating_add(u64::from(fields.u16_at(28)));
    let name_at = header_at.saturating_add(LOCAL_HEADER_LENGTH);
    charge_searched(archive, behind_it)?;
    charge_fields_walked(archive, fields.u16_at(28))?;
    let Some(behind_it) = read_within(archive, name_at, behind_it)? else {
        return Ok(BeginsAnArchive::Never);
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
    let its_extra_field_is_damaged = left_where_an_extra_field_ends_past_them(extra)
        .is_some_and(|left| names_no_file_plainly || left > LONGEST_BESIDE_A_DAMAGED_EXTRA_FIELD);
    Ok(if has_more_behind_a_zero || its_extra_field_is_damaged {
        BeginsAnArchive::Never
    } else if fields.u16_at(26) > LONGEST_NAME_TAKEN || fields.u16_at(8) > LAST_METHOD_TAKEN {
        BeginsAnArchive::WhereARecordFollowsItsMember
    } else {
        BeginsAnArchive::Always
    })
}

fn a_record_may_follow_its_member(
    archive: &Object<'_>,
    header_at: u64,
) -> Result<bool, InputError> {
    let sizes_follow_its_data = read_within(archive, header_at, LOCAL_HEADER_LENGTH)?
        .is_some_and(|fixed| Fields::of(&fixed).u16_at(6) & SIZES_IN_A_DATA_DESCRIPTOR != 0);
    if sizes_follow_its_data {
        return Ok(true);
    }
    Ok(match end_told_by_a_local_header(archive, header_at)? {
        EndTold::Nowhere => false,
        EndTold::InMoreThanOneWay => true,
        EndTold::At(end) => read_within(archive, end, MAGIC_LENGTH)?
            .is_some_and(|magic| magic == LOCAL_HEADER_MAGIC || magic == CENTRAL_HEADER_MAGIC),
    })
}

pub fn end_told_by_a_local_header(
    archive: &Object<'_>,
    header_at: u64,
) -> Result<EndTold, InputError> {
    charge_a_structure(archive)?;
    let Some(fixed) = read_within(archive, header_at, LOCAL_HEADER_LENGTH)? else {
        return Ok(EndTold::Nowhere);
    };
    let fields = Fields::of(&fixed);
    let compressed = if a_local_header_asks(&fields, SizesLeftUntold::default()) {
        match sizes_however_its_zip64_field_is_read(archive, header_at, &fields)? {
            Some(sizes) => sizes.compressed,
            None => return Ok(EndTold::InMoreThanOneWay),
        }
    } else {
        u64::from(fields.u32_at(18))
    };
    Ok(EndTold::At(
        header_at
            .saturating_add(LOCAL_HEADER_LENGTH)
            .saturating_add(u64::from(fields.u16_at(26)))
            .saturating_add(u64::from(fields.u16_at(28)))
            .saturating_add(compressed),
    ))
}

pub fn a_descriptor_ends_at(archive: &Object<'_>, at: u64) -> Result<bool, InputError> {
    charge_a_structure(archive)?;
    for length in LENGTHS_OF_A_SIGNED_DATA_DESCRIPTOR {
        let Some(descriptor_at) = at.checked_sub(length) else {
            continue;
        };
        if read_within(archive, descriptor_at, MAGIC_LENGTH)?
            .is_some_and(|start| start == DATA_DESCRIPTOR_MAGIC)
        {
            return Ok(true);
        }
    }
    Ok(false)
}

fn charge_fields_walked(archive: &Object<'_>, extra_length: u16) -> Result<(), InputError> {
    let most_fields = as_offset(usize::from(extra_length) / EXTRA_FIELD_HEADER_LENGTH);
    archive
        .work()
        .charge_within_the_budget(most_fields.div_ceil(FIELDS_WALKED_FOR_A_UNIT))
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
