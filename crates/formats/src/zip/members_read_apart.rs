use debar_platform::input::{InputError, ObjectBytes};

use crate::accounts::Accounts;
use crate::charged_list::ChargedList;
use crate::held_bytes::BoundedMemory;
use crate::module::{ListedMember, ObjectWindow};
use crate::object::Object;
use crate::zip::directories::charge_a_structure;
use crate::zip::headers::{Record, extra_length_at, record_told_by_its_zip64_field};

const BYTES_READ_FOR_EACH_BYTE: u64 = 4;
const UNITS_FOR_A_BYTE_OF_FIELDS: u64 = 3;
const READ_HOWEVER_SHORT_THE_FILE: u64 = 64 * 1024;

pub struct MembersReadApart {
    records: ChargedList<Record>,
    left_to_read: Option<u64>,
}

impl MembersReadApart {
    pub fn within(memory: &BoundedMemory) -> Self {
        Self {
            records: ChargedList::within(memory),
            left_to_read: None,
        }
    }

    pub fn takes(&mut self, archive: &Object<'_>, record: Record) -> bool {
        self.has_room_to_read(archive, record.compressed_size) && self.records.pushed(record)
    }

    pub fn end_of_one_told_by_its_zip64_field(
        &mut self,
        archive: &Object<'_>,
        header_at: u64,
    ) -> Result<Option<u64>, InputError> {
        charge_a_structure(archive)?;
        let extra_length = extra_length_at(archive, header_at)?;
        if !self.has_room_to_read(archive, extra_length) {
            return Ok(None);
        }
        archive
            .work()
            .charge_within_the_budget(extra_length.saturating_mul(UNITS_FOR_A_BYTE_OF_FIELDS))?;
        let told = record_told_by_its_zip64_field(archive, header_at)?;
        Ok(told.and_then(|record| self.takes(archive, record).then(|| record.end())))
    }

    pub fn put_in_order(&mut self) {
        self.records.sort_by_key(|record| record.offset);
        self.records
            .join_neighbours(|before, after| before.offset == after.offset);
    }

    pub fn as_slice(&self) -> &[Record] {
        self.records.as_slice()
    }

    pub fn first_from(&self, at: u64) -> Option<&Record> {
        let before = self.as_slice().partition_point(|record| record.offset < at);
        self.as_slice().get(before)
    }

    pub fn last_up_to(&self, at: u64) -> Option<&Record> {
        let up_to_it = self
            .as_slice()
            .partition_point(|record| record.offset <= at);
        self.as_slice().get(up_to_it.checked_sub(1)?)
    }

    pub fn each(&self) -> impl Iterator<Item = ListedMember> {
        self.as_slice().iter().flat_map(|record| {
            [record.read_apart(), record.stored_data_read_as_it_lies()]
                .into_iter()
                .flatten()
        })
    }

    pub fn note_as_scanned_in(&self, accounts: &Accounts) {
        for record in self.as_slice() {
            accounts.scanned_window(ObjectWindow {
                offset: record.data_offset(),
                length: record.compressed_size,
            });
        }
    }

    fn has_room_to_read(&mut self, archive: &Object<'_>, bytes: u64) -> bool {
        let left = self.left_to_read.unwrap_or_else(|| {
            archive
                .length()
                .saturating_mul(BYTES_READ_FOR_EACH_BYTE)
                .saturating_add(READ_HOWEVER_SHORT_THE_FILE)
        });
        let left_after_it = left.checked_sub(bytes);
        self.left_to_read = Some(left_after_it.unwrap_or(left));
        left_after_it.is_some()
    }
}
