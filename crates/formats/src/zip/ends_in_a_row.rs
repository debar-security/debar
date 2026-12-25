use debar_platform::input::InputError;

use crate::charged_list::ChargedList;
use crate::held_bytes::BoundedMemory;
use crate::little_endian::{Fields, read_within};
use crate::object::Object;
use crate::where_it_ends::{EndOfOneInARow, EndsInARow};
use crate::zip::directories::{
    CENTRAL_RECORD_LENGTH, CENTRAL_RECORD_MAGIC, END_RECORD_LENGTH, END_RECORD_MAGIC, EndRecord,
    LOCAL_HEADER_MAGIC, charge_a_structure, holds_the_magic,
};
use crate::zip::marks::MarksOf;
use crate::zip::zip64_records::Zip64Records;

const LOCAL_HEADER_TOLD_AT: usize = 42;

pub fn ends_of_archives_in_a_row(
    row: &Object<'_>,
    memory: &BoundedMemory,
) -> Result<Option<EndsInARow>, InputError> {
    let mut marks = MarksOf::of(row, END_RECORD_MAGIC);
    let mut ends = EndsInARow::within(memory);
    let mut from = 0;
    while let Some(at) = marks.next_from(from)? {
        from = at.saturating_add(1);
        let fixed = read_within(row, at, END_RECORD_LENGTH)?.unwrap_or_default();
        let Some(end_record) = EndRecord::at_the_start_of(&fixed, at) else {
            break;
        };
        let end = EndOfOneInARow {
            starts_at: None,
            structure_ends_at: at.saturating_add(END_RECORD_LENGTH),
            ends_at: end_record.ends_at(),
        };
        let starts = starts_told_by(row, &end_record, memory)?;
        let is_held = match starts.as_slice() {
            [] => ends.pushed(end),
            starts => starts.iter().all(|starts_at| {
                ends.pushed(EndOfOneInARow {
                    starts_at: Some(*starts_at),
                    ..end
                })
            }),
        };
        if !is_held {
            return Ok(None);
        }
    }
    Ok(Some(ends.in_order()))
}

fn starts_told_by(
    row: &Object<'_>,
    end_record: &EndRecord,
    memory: &BoundedMemory,
) -> Result<ChargedList<u64>, InputError> {
    charge_a_structure(row)?;
    let wide = Zip64Records::before(row, end_record.at)?.found;
    let mut starts = ChargedList::within(memory);
    let told = std::iter::once((
        u64::from(end_record.directory_length),
        u64::from(end_record.directory_said_to_start_at),
    ))
    .chain(
        wide.iter()
            .map(|wide| (wide.directory_length, wide.directory_said_to_start_at)),
    );
    for (length, said_to_start_at) in told {
        for directory_ends_at in
            std::iter::once(end_record.at).chain(wide.iter().map(|wide| wide.at))
        {
            let Some(directory_at) = directory_ends_at.checked_sub(length) else {
                continue;
            };
            let Some(first) = read_within(row, directory_at, CENTRAL_RECORD_LENGTH)?
                .filter(|first| first.starts_with(CENTRAL_RECORD_MAGIC))
            else {
                continue;
            };
            let first_listed_at = u64::from(Fields::of(&first).u32_at(LOCAL_HEADER_TOLD_AT));
            for listed_at in [0, first_listed_at] {
                let Some(starts_at) = directory_at
                    .checked_add(listed_at)
                    .and_then(|at| at.checked_sub(said_to_start_at))
                else {
                    continue;
                };
                if !starts.as_slice().contains(&starts_at)
                    && holds_the_magic(row, starts_at, LOCAL_HEADER_MAGIC)?
                    && !starts.pushed(starts_at)
                {
                    return Ok(starts);
                }
            }
        }
    }
    Ok(starts)
}
