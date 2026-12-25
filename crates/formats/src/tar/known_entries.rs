use debar_image::ObjectKind;
use debar_platform::input::{InputError, ObjectBytes};

use crate::after_an_archives_end::first_byte_not_zero;
use crate::module::ObjectWindow;
use crate::object::Object;
use crate::tar::extended_records::stated_in_the_blocks_of;
use crate::tar::header::{
    BLOCK_BYTES, BLOCK_LENGTH, Block, a_reader_finds_its_checksum, checksum_holds,
    holds_a_sparse_file, holds_extended_records, size_of_the_data_after,
};
use crate::tar::known_header::{KnownEntry, KnownHeader};
use crate::tar::known_records::{
    KnownRecords, is_a_list_of_a_folder, known_long_name_is_a_folders,
};

const UNITS_FOR_A_HEADER: u64 = 64;

#[derive(Debug, Default)]
pub struct KnownEntries {
    waiting: Waiting,
    unknown_from: Option<u64>,
    without_data_for_its_size_at: Option<u64>,
    is_told: bool,
}

#[derive(Debug, Default, Clone, Copy)]
struct Waiting {
    from: Option<u64>,
    long_name_is_a_folders: Option<bool>,
    has_a_long_link: bool,
    records: Option<KnownRecords>,
    has_a_reader_without_the_records: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OfASparseFile(pub bool);

impl KnownEntries {
    pub fn header(
        &mut self,
        archive: &Object<'_>,
        at: u64,
        block: &Block,
    ) -> Result<OfASparseFile, InputError> {
        archive
            .work()
            .charge_within_the_budget(UNITS_FOR_A_HEADER)?;
        let waiting = std::mem::take(&mut self.waiting);
        let followed = match KnownHeader::of(block) {
            Some(known) => waiting.followed_by(known.entry(), archive, at)?,
            None => None,
        };
        let Some(followed) = followed else {
            self.is_unknown_from(waiting.from.unwrap_or(at));
            return may_be_of_a_sparse_file(archive, at, block);
        };
        Ok(OfASparseFile(match followed {
            Followed::Waiting(waiting) => {
                self.waiting = waiting;
                waiting.records.is_some_and(KnownRecords::of_a_sparse_file)
            }
            Followed::Entry => holds_a_sparse_file(block),
            Followed::EntryWithoutDataForItsSize => {
                self.without_data_for_its_size_at.get_or_insert(at);
                false
            }
        }))
    }

    pub fn the_end(
        &mut self,
        archive: &Object<'_>,
        at: u64,
        block: &Block,
    ) -> Result<(), InputError> {
        if a_reader_finds_its_checksum(block) {
            self.header(archive, at, block)?;
        }
        self.nothing_follows();
        Ok(())
    }

    pub fn nothing_follows(&mut self) {
        if let Some(from) = self.waiting.from {
            self.is_unknown_from(from);
        }
    }

    pub fn kind_of_the_archive_after_the_end(
        &mut self,
        at: u64,
        first_header: &Block,
    ) -> Option<ObjectKind> {
        let known = KnownHeader::of(first_header);
        if known.is_none() {
            self.is_unknown_from(at);
        }
        known.map(KnownHeader::opened_as)
    }

    pub fn is_unknown_from(&mut self, at: u64) {
        self.unknown_from.get_or_insert(at);
    }

    pub fn is_told_first(&mut self) -> bool {
        self.unknown_from.is_some() && !std::mem::replace(&mut self.is_told, true)
    }

    pub const fn unknown_from(&self) -> Option<u64> {
        self.unknown_from
    }

    pub const fn without_data_for_its_size_at(&self) -> Option<u64> {
        self.without_data_for_its_size_at
    }
}

enum Followed {
    Waiting(Waiting),
    Entry,
    EntryWithoutDataForItsSize,
}

impl Waiting {
    fn followed_by(
        self,
        entry: KnownEntry,
        archive: &Object<'_>,
        at: u64,
    ) -> Result<Option<Followed>, InputError> {
        let data_at = at.saturating_add(BLOCK_LENGTH);
        let data = |size: u64| {
            let window = ObjectWindow {
                offset: data_at,
                length: size,
            };
            (window.end() <= archive.length()).then_some(window)
        };
        let is_entry = |is_known: bool| is_known.then_some(Followed::Entry);
        let size_stated = self.records.and_then(KnownRecords::size);
        Ok(match entry {
            KnownEntry::File {
                size,
                is_named_as_a_folder,
            } => {
                let by_the_records = self.records.and_then(KnownRecords::names_a_folder);
                let without_the_records = self.long_name_is_a_folders;
                let by_the_header = is_named_as_a_folder
                    && without_the_records.is_none()
                    && (by_the_records.is_none() || self.has_a_reader_without_the_records);
                let is_a_folder_to_a_reader = by_the_records == Some(true)
                    || without_the_records == Some(true)
                    || by_the_header;
                is_entry(
                    size_stated.is_none_or(|stated| stated == size)
                        && (size == 0 || !is_a_folder_to_a_reader),
                )
            }
            KnownEntry::WithoutData => is_entry(size_stated.is_none_or(|stated| stated == 0)),
            KnownEntry::ListOfAFolder { size } => {
                let Some(data) = data(size).filter(|_| size_stated.is_none()) else {
                    return Ok(None);
                };
                is_entry(is_a_list_of_a_folder(archive, data)?)
            }
            KnownEntry::SparseFile => is_entry(size_stated.is_none()),
            KnownEntry::WithoutDataForItsSize => self
                .records
                .is_none()
                .then_some(Followed::EntryWithoutDataForItsSize),
            KnownEntry::LongName { size } => {
                let is_first = self.long_name_is_a_folders.is_none() && self.records.is_none();
                let Some(data) = data(size).filter(|_| is_first) else {
                    return Ok(None);
                };
                known_long_name_is_a_folders(archive, data)?.map(|is_a_folders| {
                    Followed::Waiting(Self {
                        from: self.from.or(Some(at)),
                        long_name_is_a_folders: Some(is_a_folders),
                        ..self
                    })
                })
            }
            KnownEntry::LongLink { size } => {
                let is_first = !self.has_a_long_link && self.records.is_none();
                let Some(data) = data(size).filter(|_| is_first) else {
                    return Ok(None);
                };
                known_long_name_is_a_folders(archive, data)?.map(|_| {
                    Followed::Waiting(Self {
                        from: self.from.or(Some(at)),
                        has_a_long_link: true,
                        ..self
                    })
                })
            }
            KnownEntry::Records { size } | KnownEntry::RecordsOnlySomeReadersKnow { size } => {
                let Some(data) = data(size).filter(|_| self.records.is_none()) else {
                    return Ok(None);
                };
                KnownRecords::of(archive, data)?.map(|records| {
                    Followed::Waiting(Self {
                        from: self.from.or(Some(at)),
                        records: Some(records),
                        has_a_reader_without_the_records: matches!(
                            entry,
                            KnownEntry::RecordsOnlySomeReadersKnow { .. }
                        ),
                        ..self
                    })
                })
            }
            KnownEntry::RecordsForEveryFile { size } => {
                let Some(data) = data(size).filter(|_| self.from.is_none()) else {
                    return Ok(None);
                };
                is_entry(KnownRecords::for_every_file(archive, data)?)
            }
        })
    }
}

fn may_be_of_a_sparse_file(
    archive: &Object<'_>,
    at: u64,
    block: &Block,
) -> Result<OfASparseFile, InputError> {
    if !holds_extended_records(block) {
        return Ok(OfASparseFile(holds_a_sparse_file(block)));
    }
    let offset = at.saturating_add(BLOCK_LENGTH);
    let present = archive.length().saturating_sub(offset);
    let data = ObjectWindow {
        offset,
        length: size_of_the_data_after(block).min(present),
    };
    let stated = stated_in_the_blocks_of(archive, data)?;
    Ok(OfASparseFile(stated.of_a_sparse_file))
}

pub enum WhatFollowsALink {
    Header,
    Zeros,
    DataBehindZeros,
    Data,
}

pub fn what_follows_a_link(
    archive: &Object<'_>,
    at: u64,
    size: u64,
) -> Result<WhatFollowsALink, InputError> {
    archive
        .work()
        .charge_within_the_budget(UNITS_FOR_A_HEADER)?;
    let left = archive.length().saturating_sub(at);
    if left == 0 {
        return Ok(WhatFollowsALink::Zeros);
    }
    if left < BLOCK_LENGTH {
        return Ok(WhatFollowsALink::Data);
    }
    let mut block: Block = [0; BLOCK_BYTES];
    archive.read_at(at, &mut block)?;
    if checksum_holds(&block) {
        return Ok(WhatFollowsALink::Header);
    }
    if block.iter().any(|byte| *byte != 0) {
        return Ok(WhatFollowsALink::Data);
    }
    let end = at.saturating_add(size);
    let written_from = first_byte_not_zero(archive, at)?;
    Ok(if written_from.is_some_and(|found| found < end) {
        WhatFollowsALink::DataBehindZeros
    } else {
        WhatFollowsALink::Zeros
    })
}
