use debar_matching::ByteWork;
use debar_platform::input::{InputError, ObjectBytes};

use crate::after_an_archives_end::first_byte_not_zero;
use crate::module::ObjectWindow;
use crate::object::Object;
use crate::tar::extended_records::{
    StatedSize, every_byte_is_of_a_record, stated_in_the_blocks_of,
};
use crate::tar::header::{
    BLOCK_BYTES, BLOCK_LENGTH, Block, EntryType, a_reader_finds_its_checksum, blocks_for,
    checksum_holds, declared_size, entry_type, holds_a_sparse_file, holds_extended_records,
    is_for_every_file_after_it, is_of_the_entry_after_it, size_is_oddly_written,
    size_the_format_declares, skipped_for,
};

const UNITS_FOR_A_HEADER: u64 = 96;
const BLOCKS_READ_AT_ONCE: u64 = 128;
const SIZES_OF_A_FILE: usize = 3;

pub struct HeadersPassedOver {
    walk: WalkOfTheReference,
    at: u64,
    follows_the_end: bool,
    metadata_end: u64,
    size_waiting: Option<SizeForTheHeaderFrom>,
    size_for_every_file: StatedSize,
}

#[derive(Debug, Clone, Copy)]
struct HeaderFound<'b> {
    at: u64,
    block: &'b Block,
    is_read_by_the_walk: bool,
    before_the_end: bool,
}

#[derive(Debug, Clone, Copy)]
struct SizeForTheHeaderFrom {
    at: u64,
    size: StatedSize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WhatFollowsALink {
    Header,
    Zeros,
    DataBehindZeros,
    Data,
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
    pub sizes_contradict: bool,
    pub a_sparse_file: bool,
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
        Self {
            walk: WalkOfTheReference {
                at,
                ..WalkOfTheReference::default()
            },
            at,
            follows_the_end: false,
            metadata_end: 0,
            size_waiting: None,
            size_for_every_file: StatedSize::None,
        }
    }

    pub fn after_the_end_from(at: u64) -> Self {
        Self {
            follows_the_end: true,
            ..Self::from_the_header_at(at)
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
                let before_the_end = !self.walk.ended && !self.follows_the_end;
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
                let header = HeaderFound {
                    at,
                    block,
                    is_read_by_the_walk,
                    before_the_end,
                };
                return self.found_at(archive, &header).map(Some);
            }
            blocks_at_once = blocks_at_once.saturating_mul(2).min(BLOCKS_READ_AT_ONCE);
        }
    }

    fn found_at(
        &mut self,
        archive: &Object<'_>,
        found_header: &HeaderFound<'_>,
    ) -> Result<FoundAtAHeader, InputError> {
        let HeaderFound {
            at,
            block: header,
            is_read_by_the_walk,
            before_the_end,
        } = *found_header;
        let own_size = self.size_waiting_for_the_header_at(at);
        let data_at = at.saturating_add(BLOCK_LENGTH);
        let declared = size_the_format_declares(header);
        let data = ObjectWindow {
            offset: data_at,
            length: declared
                .unwrap_or(0)
                .min(archive.length().saturating_sub(data_at)),
        };
        if is_of_the_entry_after_it(header) {
            return self.of_the_entry_after(archive, found_header, data, own_size);
        }
        let mut found = FoundAtAHeader {
            a_sparse_file: holds_a_sparse_file(header),
            sizes_contradict: size_is_oddly_written(header),
            ..FoundAtAHeader::default()
        };
        let entry_type = entry_type(header);
        let handed_on_by_the_walk = (is_read_by_the_walk && entry_type == EntryType::Member)
            .then(|| declared_size(header))
            .flatten();
        let present = archive.length().saturating_sub(data_at);
        for size in [
            declared.map_or(StatedSize::None, StatedSize::Of),
            own_size,
            self.size_for_every_file,
        ] {
            let StatedSize::Of(size) = size else {
                found.sizes_contradict |= size == StatedSize::Unreadable;
                continue;
            };
            if Some(size) == handed_on_by_the_walk {
                continue;
            }
            let follows = if entry_type == EntryType::NotFollowed {
                what_follows_a_link(archive, data_at, size)?
            } else {
                WhatFollowsALink::Data
            };
            if matches!(follows, WhatFollowsALink::Header | WhatFollowsALink::Zeros) {
                continue;
            }
            found.sizes_contradict |= before_the_end
                && follows == WhatFollowsALink::Data
                && size > present
                && !(is_read_by_the_walk && Some(size) == declared);
            found.add(ObjectWindow {
                offset: data_at,
                length: size.min(present),
            });
        }
        found.sizes_contradict |= match self.size_for_every_file {
            StatedSize::Of(size) => Some(size) != declared,
            StatedSize::None | StatedSize::Unreadable => false,
        };
        Ok(found)
    }

    fn of_the_entry_after(
        &mut self,
        archive: &Object<'_>,
        found_header: &HeaderFound<'_>,
        data: ObjectWindow,
        size_stated_before: StatedSize,
    ) -> Result<FoundAtAHeader, InputError> {
        let header = found_header.block;
        let mut found = FoundAtAHeader {
            sizes_contradict: size_is_oddly_written(header),
            ..FoundAtAHeader::default()
        };
        if found_header.at < self.metadata_end {
            found.sizes_contradict |= holds_extended_records(header);
            return Ok(found);
        }
        self.metadata_end = data.offset.saturating_add(blocks_for(data.length));
        let mut size = size_stated_before;
        if holds_extended_records(header) {
            let stated = stated_in_the_blocks_of(archive, data)?;
            found.a_sparse_file = stated.of_a_sparse_file;
            let is_cut_past_the_end = !found_header.before_the_end
                && size_the_format_declares(header).is_some_and(|size| size > data.length);
            found.sizes_contradict |=
                !is_cut_past_the_end && !every_byte_is_of_a_record(archive, data)?;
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

fn what_follows_a_link(
    archive: &Object<'_>,
    at: u64,
    size: u64,
) -> Result<WhatFollowsALink, InputError> {
    if archive.length().saturating_sub(at) < BLOCK_LENGTH {
        return Ok(WhatFollowsALink::Data);
    }
    let mut block: Block = [0; BLOCK_BYTES];
    archive.read_at(at, &mut block)?;
    if a_reader_finds_its_checksum(&block) {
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
