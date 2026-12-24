use debar_platform::input::InputError;

use crate::little_endian::{Fields, read_within};
use crate::object::Object;
use crate::zip::directories::{
    CENTRAL_RECORD_MAGIC, EndRecord, SIZE_IN_A_ZIP64_FIELD, ZIP64_END_LOCATOR_LENGTH,
    ZIP64_END_LOCATOR_MAGIC, ZIP64_END_RECORD_LENGTH, ZIP64_END_RECORD_MAGIC, as_offset,
    charge_a_structure, holds_the_magic,
};

pub const COUNT_IN_A_ZIP64_RECORD: u16 = 0xffff;
const LENGTH_A_RECORD_DOES_NOT_COUNT: u64 = 12;
const LOCATORS_ARE_LOOKED_FOR_WITHIN: u64 = 84;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WideEndRecord {
    pub at: u64,
    pub lists: u64,
    pub directory_said_to_start_at: u64,
    pub directory_length: u64,
    ends_at: u64,
    volume: u32,
    lists_in_its_volume: u64,
}

impl WideEndRecord {
    fn at(archive: &Object<'_>, at: u64) -> Result<Option<Self>, InputError> {
        let record = read_within(archive, at, ZIP64_END_RECORD_LENGTH)?.unwrap_or_default();
        if !record.starts_with(ZIP64_END_RECORD_MAGIC) {
            return Ok(None);
        }
        let fields = Fields::of(&record);
        Ok(Some(Self {
            at,
            ends_at: at
                .saturating_add(LENGTH_A_RECORD_DOES_NOT_COUNT)
                .saturating_add(fields.u64_at(4)),
            volume: fields.u32_at(16),
            lists_in_its_volume: fields.u64_at(24),
            lists: fields.u64_at(32),
            directory_said_to_start_at: fields.u64_at(48),
            directory_length: fields.u64_at(40),
        }))
    }

    const fn lists_nothing(&self) -> bool {
        self.lists == 0 && self.lists_in_its_volume == 0 && self.directory_length == 0
    }

    fn leads_to_a_directory(&self, archive: &Object<'_>) -> Result<bool, InputError> {
        for starts_at in [
            Some(self.directory_said_to_start_at),
            self.at.checked_sub(self.directory_length),
        ]
        .into_iter()
        .flatten()
        {
            if holds_the_magic(archive, starts_at, CENTRAL_RECORD_MAGIC)? {
                return Ok(true);
            }
        }
        Ok(false)
    }
}

pub struct Zip64Records {
    pub found: Vec<WideEndRecord>,
    are_told_of: bool,
    pub are_sound: bool,
}

impl Zip64Records {
    pub fn before(archive: &Object<'_>, end_record_at: u64) -> Result<Self, InputError> {
        let mut told = Self {
            found: Vec::new(),
            are_told_of: false,
            are_sound: true,
        };
        let Some(locator_at) = end_record_at.checked_sub(ZIP64_END_LOCATOR_LENGTH) else {
            return Ok(told);
        };
        charge_a_structure(archive)?;
        let looked_at_from = end_record_at.saturating_sub(LOCATORS_ARE_LOOKED_FOR_WITHIN);
        let length = end_record_at.saturating_sub(looked_at_from);
        let before = read_within(archive, looked_at_from, length)?.unwrap_or_default();
        let Some(locator) = before.last_chunk::<20>() else {
            return Ok(told);
        };
        let said_to_be_at = Fields::of(locator).u64_at(8);
        told.are_told_of = locator.starts_with(ZIP64_END_LOCATOR_MAGIC);
        if told.are_told_of {
            for at in [
                Some(said_to_be_at),
                locator_at.checked_sub(ZIP64_END_RECORD_LENGTH),
            ]
            .into_iter()
            .flatten()
            {
                if told.found.iter().all(|found| found.at != at) {
                    told.found.extend(WideEndRecord::at(archive, at)?);
                }
            }
        }
        told.are_sound = (!told.are_told_of || told.is_one_ending_at(locator_at))
            && !told.some_program_follows_others(
                archive,
                &before,
                looked_at_from,
                said_to_be_at,
            )?;
        Ok(told)
    }

    pub fn and_the_end_record_list_nothing(&self, end_record: &EndRecord) -> bool {
        let is_nothing_or_told_here = |value: u32, told_here: u32| {
            value == 0 || (value == told_here && !self.found.is_empty())
        };
        self.are_sound
            && self.found.iter().all(WideEndRecord::lists_nothing)
            && is_nothing_or_told_here(
                u32::from(end_record.lists),
                u32::from(COUNT_IN_A_ZIP64_RECORD),
            )
            && is_nothing_or_told_here(end_record.directory_length, SIZE_IN_A_ZIP64_FIELD)
    }

    pub fn hold_a_field_of(&self, end_record: &EndRecord) -> bool {
        self.are_told_of
            || !self.are_sound
            || end_record.directory_said_to_start_at == SIZE_IN_A_ZIP64_FIELD
            || end_record.directory_length == SIZE_IN_A_ZIP64_FIELD
    }

    fn is_one_ending_at(&self, locator_at: u64) -> bool {
        match self.found.as_slice() {
            [record] => {
                record.ends_at == locator_at
                    && (record.volume > 0 || record.lists_in_its_volume == record.lists)
            }
            _ => false,
        }
    }

    fn some_program_follows_others(
        &self,
        archive: &Object<'_>,
        before: &[u8],
        looked_at_from: u64,
        said_to_be_at: u64,
    ) -> Result<bool, InputError> {
        let end = looked_at_from.saturating_add(as_offset(before.len()));
        let locator_at = end.saturating_sub(ZIP64_END_LOCATOR_LENGTH);
        let is_found = |at: u64| self.found.iter().any(|found| found.at == at);
        if !is_found(said_to_be_at)
            && said_to_be_at
                .checked_add(ZIP64_END_RECORD_LENGTH)
                .is_some_and(|end| end <= locator_at)
            && ends_whatever_its_mark_at(archive, said_to_be_at, locator_at)?
        {
            return Ok(true);
        }
        for index in memchr::memmem::find_iter(before, ZIP64_END_LOCATOR_MAGIC) {
            let Some(said_to_be_at) = before.get(index..).and_then(|locator| {
                let locator = locator.first_chunk::<20>()?;
                Some(Fields::of(locator).u64_at(8))
            }) else {
                continue;
            };
            if !is_found(said_to_be_at) && leads_to_a_directory(archive, said_to_be_at)? {
                return Ok(true);
            }
            let is_in_its_place = looked_at_from.saturating_add(as_offset(index)) == locator_at;
            if !is_in_its_place && is_found(said_to_be_at) {
                return Ok(true);
            }
        }
        for index in memchr::memmem::find_iter(before, ZIP64_END_RECORD_MAGIC) {
            let at = looked_at_from.saturating_add(as_offset(index));
            if !is_found(at) && leads_to_a_directory(archive, at)? {
                return Ok(true);
            }
        }
        Ok(false)
    }
}

fn leads_to_a_directory(archive: &Object<'_>, at: u64) -> Result<bool, InputError> {
    charge_a_structure(archive)?;
    match WideEndRecord::at(archive, at)? {
        Some(record) => record.leads_to_a_directory(archive),
        None => Ok(false),
    }
}

fn ends_whatever_its_mark_at(
    archive: &Object<'_>,
    at: u64,
    locator_at: u64,
) -> Result<bool, InputError> {
    let start = read_within(archive, at, LENGTH_A_RECORD_DOES_NOT_COUNT)?.unwrap_or_default();
    Ok(start.len() == 12
        && at
            .checked_add(LENGTH_A_RECORD_DOES_NOT_COUNT)
            .and_then(|counted_from| counted_from.checked_add(Fields::of(&start).u64_at(4)))
            == Some(locator_at))
}
