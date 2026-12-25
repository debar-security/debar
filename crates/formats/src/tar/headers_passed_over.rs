use debar_matching::ByteWork;
use debar_platform::input::{InputError, ObjectBytes};

use crate::module::ObjectWindow;
use crate::object::Object;
use crate::tar::extended_records::{StatedSize, stated_in_the_blocks_of};
use crate::tar::header::{
    BLOCK_BYTES, BLOCK_LENGTH, Block, EntryType, a_reader_finds_its_checksum, blocks_for,
    checksum_holds, declared_size, entry_type, holds_a_sparse_file, holds_extended_records,
    is_for_every_file_after_it, is_of_the_entry_after_it, size_the_format_declares, skipped_for,
};
use crate::tar::known_entries::{KnownEntries, WhatFollowsALink, what_follows_a_link};

const UNITS_FOR_A_HEADER: u64 = 96;
const BLOCKS_READ_AT_ONCE: u64 = 128;
const SIZES_OF_A_FILE: usize = 3;

pub struct HeadersPassedOver {
    walk: WalkOfTheReference,
    at: u64,
    metadata_end: u64,
    size_waiting: Option<SizeForTheHeaderFrom>,
    size_for_every_file: StatedSize,
    beside_the_walk: Option<KnownEntries>,
}

#[derive(Debug, Clone, Copy)]
struct SizeForTheHeaderFrom {
    at: u64,
    size: StatedSize,
}

#[derive(Debug, Default, Clone, Copy)]
struct WalkOfTheReference {
    at: u64,
    carried_size: u64,
    ended: bool,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct FoundAtAHeader {
    files: [Option<ObjectWindow>; SIZES_OF_A_FILE],
    pub a_sparse_file: bool,
    pub an_unknown_header: bool,
}

impl FoundAtAHeader {
    pub fn files(&self) -> impl Iterator<Item = ObjectWindow> {
        self.files.into_iter().flatten()
    }

    fn add(&mut self, file: ObjectWindow) {
        if file.length == 0 || self.files.contains(&Some(file)) {
            return;
        }
        if let Some(free) = self.files.iter_mut().find(|held| held.is_none()) {
            *free = Some(file);
        }
    }
}

impl WalkOfTheReference {
    const fn is_at(&self, at: u64) -> bool {
        !self.ended && self.at == at
    }

    fn pass(&mut self, block: &Block) {
        self.at = self.at.saturating_add(BLOCK_LENGTH);
        if block.first() == Some(&0) {
            self.ended = true;
            return;
        }
        let entry_type = entry_type(block);
        if !checksum_holds(block) || entry_type == EntryType::NotFollowed {
            return;
        }
        let size = declared_size(block);
        self.carried_size = size.unwrap_or(self.carried_size);
        if entry_type == EntryType::Member && size.is_some() {
            self.at = self.at.saturating_add(blocks_for(self.carried_size));
            self.carried_size = 0;
            return;
        }
        match skipped_for(self.carried_size) {
            Some(skipped) => self.at = self.at.saturating_add(skipped),
            None => self.ended = true,
        }
    }
}

impl HeadersPassedOver {
    pub fn from_the_header_at(at: u64) -> Self {
        Self::beside(WalkOfTheReference {
            at,
            ..WalkOfTheReference::default()
        })
    }

    pub fn beside_the_walk_from(at: u64) -> Self {
        Self {
            beside_the_walk: Some(KnownEntries::default()),
            ..Self::from_the_header_at(at)
        }
    }

    pub fn after_the_end_from(at: u64) -> Self {
        Self::beside(WalkOfTheReference {
            at,
            ended: true,
            ..WalkOfTheReference::default()
        })
    }

    fn beside(walk: WalkOfTheReference) -> Self {
        Self {
            at: walk.at,
            walk,
            metadata_end: 0,
            size_waiting: None,
            size_for_every_file: StatedSize::None,
            beside_the_walk: None,
        }
    }

    pub fn next_header(
        &mut self,
        archive: &Object<'_>,
    ) -> Result<Option<FoundAtAHeader>, InputError> {
        let mut blocks_at_once = 1u64;
        let mut piece = Vec::new();
        loop {
            let left = archive.length().saturating_sub(self.at);
            let whole = left.saturating_sub(left.checked_rem(BLOCK_LENGTH).unwrap_or(0));
            let read = whole.min(blocks_at_once.saturating_mul(BLOCK_LENGTH));
            if read == 0 {
                return Ok(None);
            }
            archive
                .work()
                .charge_bytes_within_the_budget(ByteWork::Digested, read)?;
            piece.resize(usize::try_from(read).unwrap_or(0), 0);
            archive.read_at(self.at, &mut piece)?;
            for block in piece.as_chunks::<BLOCK_BYTES>().0 {
                let at = self.at;
                self.at = at.saturating_add(BLOCK_LENGTH);
                let is_read_by_the_walk = self.walk.is_at(at);
                if is_read_by_the_walk {
                    self.walk.pass(block);
                }
                if !a_reader_finds_its_checksum(block) {
                    continue;
                }
                archive
                    .work()
                    .charge_within_the_budget(UNITS_FOR_A_HEADER)?;
                let an_unknown_header = match &mut self.beside_the_walk {
                    Some(known) if !is_read_by_the_walk => {
                        known.header(archive, at, block)?;
                        known.unknown_from().is_some()
                    }
                    Some(_) | None => false,
                };
                let found = self.found_at(archive, at, block, is_read_by_the_walk)?;
                return Ok(Some(FoundAtAHeader {
                    an_unknown_header,
                    ..found
                }));
            }
            blocks_at_once = blocks_at_once.saturating_mul(2).min(BLOCKS_READ_AT_ONCE);
        }
    }

    fn found_at(
        &mut self,
        archive: &Object<'_>,
        at: u64,
        header: &Block,
        is_read_by_the_walk: bool,
    ) -> Result<FoundAtAHeader, InputError> {
        let own_size = self.size_waiting_for_the_header_at(at);
        let data_at = at.saturating_add(BLOCK_LENGTH);
        let present = archive.length().saturating_sub(data_at);
        let declared = size_the_format_declares(header);
        if is_of_the_entry_after_it(header) {
            let data = ObjectWindow {
                offset: data_at,
                length: declared.unwrap_or(0).min(present),
            };
            return self.of_the_entry_after(archive, at, header, data, own_size);
        }
        let mut found = FoundAtAHeader {
            a_sparse_file: holds_a_sparse_file(header),
            ..FoundAtAHeader::default()
        };
        let entry_type = entry_type(header);
        let handed_on_by_the_walk = (is_read_by_the_walk && entry_type == EntryType::Member)
            .then(|| declared_size(header))
            .flatten();
        for size in [
            declared.map_or(StatedSize::None, StatedSize::Of),
            own_size,
            self.size_for_every_file,
        ] {
            let StatedSize::Of(size) = size else {
                continue;
            };
            if Some(size) == handed_on_by_the_walk {
                continue;
            }
            if entry_type == EntryType::NotFollowed
                && matches!(
                    what_follows_a_link(archive, data_at, size)?,
                    WhatFollowsALink::Header(_) | WhatFollowsALink::Zeros
                )
            {
                continue;
            }
            found.add(ObjectWindow {
                offset: data_at,
                length: size.min(present),
            });
        }
        Ok(found)
    }

    fn of_the_entry_after(
        &mut self,
        archive: &Object<'_>,
        at: u64,
        header: &Block,
        data: ObjectWindow,
        size_stated_before: StatedSize,
    ) -> Result<FoundAtAHeader, InputError> {
        let mut found = FoundAtAHeader::default();
        if at < self.metadata_end {
            return Ok(found);
        }
        self.metadata_end = data.offset.saturating_add(blocks_for(data.length));
        let mut size = size_stated_before;
        if holds_extended_records(header) {
            let stated = stated_in_the_blocks_of(archive, data)?;
            found.a_sparse_file = stated.of_a_sparse_file;
            if is_for_every_file_after_it(header) {
                self.size_for_every_file = self.size_for_every_file.with(stated.size);
            } else {
                size = size.with(stated.size);
            }
        }
        if size != StatedSize::None {
            self.size_waiting = Some(SizeForTheHeaderFrom {
                at: self.metadata_end,
                size,
            });
        }
        Ok(found)
    }

    fn size_waiting_for_the_header_at(&mut self, at: u64) -> StatedSize {
        self.size_waiting
            .take_if(|waiting| waiting.at <= at)
            .map_or(StatedSize::None, |waiting| waiting.size)
    }
}

#[cfg(test)]
mod tests {
    use debar_matching::WorkMeter;

    use super::*;

    #[test]
    fn looking_for_headers_passed_over_is_charged_for_the_bytes_it_reads() {
        const BYTES: usize = 512 * 1024;
        let digested = WorkMeter::unlimited();
        digested.charge_bytes(ByteWork::Digested, BYTES.try_into().unwrap());
        let work = WorkMeter::unlimited();
        let archive = Object::held(vec![b'x'; BYTES], work.clone());
        let mut passed_over = HeadersPassedOver::from_the_header_at(0);
        assert_eq!(passed_over.next_header(&archive).unwrap(), None);
        assert!(work.spent() >= digested.spent(), "{}", work.spent());
    }
}
