use debar_platform::input::{InputError, ObjectBytes};

use crate::after_an_archives_end::first_byte_not_zero;
use crate::module::ObjectWindow;
use crate::object::Object;
use crate::tar::extended_records::{StatedSize, stated_in_the_blocks_of};
use crate::tar::header::{
    BLOCK_BYTES, BLOCK_LENGTH, Block, DataOf, a_reader_finds_its_checksum, can_only_be_a_header,
    checksum_holds, checksum_is_written_as_every_reader_takes_it, holds_a_long_file_name,
    holds_a_sparse_file, holds_extended_records, is_a_hard_link_of_another_version,
    is_a_posix_hard_link, is_for_every_file_after_it, is_named_as_a_folder,
    is_of_the_entry_after_it, recognised_header, size_is_oddly_written, size_of_the_data_after,
    size_the_format_declares, whose_data_follows,
};
use crate::unix_path::LONGEST_PATH;

#[derive(Debug, Default)]
pub struct WhereReadersDiffer {
    size_before: Option<(u64, StatedSize)>,
    named_a_folder_before: Option<bool>,
    named_a_folder_for_every_file: bool,
    has_extended_headers: bool,
    from: Option<u64>,
    read_quietly_from: Option<u64>,
    is_told: bool,
}

impl WhereReadersDiffer {
    pub fn header(
        &mut self,
        archive: &Object<'_>,
        at: u64,
        block: &Block,
    ) -> Result<OfASparseFile, InputError> {
        if !checksum_is_written_as_every_reader_takes_it(block) || size_is_oddly_written(block) {
            self.differ_from(at);
        }
        if is_of_the_entry_after_it(block) {
            return self.header_of_the_entry_after(archive, at, block);
        }
        if let Some((before, stated)) = self.size_before.take()
            && size_the_format_declares(block).map(StatedSize::Of) != Some(stated)
        {
            self.differ_from(before);
        }
        let named_before = self.named_a_folder_before.take();
        let size = size_the_format_declares(block).unwrap_or(0);
        if size > 0 {
            let named_a_folder = named_before.unwrap_or_else(|| is_named_as_a_folder(block))
                || self.named_a_folder_for_every_file;
            match whose_data_follows(block) {
                DataOf::AFile if named_a_folder => self.differ_from(at),
                DataOf::AFile => {}
                DataOf::AFolder => {
                    self.read_quietly_from.get_or_insert(at);
                }
                DataOf::ALink => {
                    self.read_quietly_from.get_or_insert(at);
                    let is_read_with_its_data = is_a_hard_link_of_another_version(block)
                        || (self.has_extended_headers && is_a_posix_hard_link(block));
                    if is_read_with_its_data {
                        self.differ_from(at);
                    }
                    self.link_with_a_size(archive, at, size)?;
                }
                DataOf::NoFile => self.differ_from(at),
            }
        }
        Ok(OfASparseFile(holds_a_sparse_file(block)))
    }

    fn header_of_the_entry_after(
        &mut self,
        archive: &Object<'_>,
        at: u64,
        block: &Block,
    ) -> Result<OfASparseFile, InputError> {
        if let Some((before, _)) = self.size_before {
            self.differ_from(before);
        }
        let offset = at.saturating_add(BLOCK_LENGTH);
        let present = archive.length().saturating_sub(offset);
        let data = ObjectWindow {
            offset,
            length: size_of_the_data_after(block).min(present),
        };
        if data.length == 0 {
            self.differ_from(at);
        }
        if holds_a_long_file_name(block) {
            let is_a_folders = may_name_a_folder(archive, data)?;
            self.named_before(is_a_folders);
        }
        if !holds_extended_records(block) {
            return Ok(OfASparseFile(false));
        }
        self.has_extended_headers = true;
        let stated = stated_in_the_blocks_of(archive, data)?;
        let is_for_every_file = is_for_every_file_after_it(block);
        if let Some(is_a_folders) = stated.names_a_folder {
            if is_for_every_file {
                self.named_a_folder_for_every_file |= is_a_folders;
            } else {
                self.named_before(is_a_folders);
            }
        }
        if stated.size != StatedSize::None {
            if is_for_every_file {
                self.differ_from(at);
            }
            self.size_before.get_or_insert((at, stated.size));
        }
        Ok(OfASparseFile(stated.of_a_sparse_file))
    }

    pub fn the_end(
        &mut self,
        archive: &Object<'_>,
        at: u64,
        block: &Block,
    ) -> Result<(), InputError> {
        if let Some((before, _)) = self.size_before {
            self.differ_from(before);
        }
        if a_reader_finds_its_checksum(block) {
            self.header(archive, at, block)?;
        }
        Ok(())
    }

    pub fn archive_after_the_end(&mut self, at: u64, first_header: &Block) {
        let is_opened_as_a_tar =
            recognised_header(first_header).is_some() && can_only_be_a_header(first_header);
        if !is_opened_as_a_tar {
            self.differ_from(at);
        }
    }

    pub fn differ_from(&mut self, at: u64) {
        self.from.get_or_insert(at);
    }

    pub fn is_told_first(&mut self) -> bool {
        self.from.is_some() && !std::mem::replace(&mut self.is_told, true)
    }

    pub fn from(&self) -> Option<u64> {
        self.from
    }

    pub fn read_quietly_from(&self) -> Option<u64> {
        self.read_quietly_from
    }

    fn named_before(&mut self, is_a_folders: bool) {
        self.named_a_folder_before =
            Some(is_a_folders || self.named_a_folder_before.unwrap_or(false));
    }

    fn link_with_a_size(
        &mut self,
        archive: &Object<'_>,
        link_at: u64,
        size: u64,
    ) -> Result<(), InputError> {
        let at = link_at.saturating_add(BLOCK_LENGTH);
        let is_as_writers_leave_it = match what_follows_a_link(archive, at, size)? {
            WhatFollowsALink::Header(next) => can_only_be_a_header(&next),
            WhatFollowsALink::Zeros | WhatFollowsALink::DataBehindZeros => true,
            WhatFollowsALink::Data => false,
        };
        if !is_as_writers_leave_it {
            self.differ_from(link_at);
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OfASparseFile(pub bool);

pub enum WhatFollowsALink {
    Header(Box<Block>),
    Zeros,
    DataBehindZeros,
    Data,
}

pub fn what_follows_a_link(
    archive: &Object<'_>,
    at: u64,
    size: u64,
) -> Result<WhatFollowsALink, InputError> {
    let left = archive.length().saturating_sub(at);
    if left == 0 {
        return Ok(WhatFollowsALink::Zeros);
    }
    if left < BLOCK_LENGTH {
        return Ok(WhatFollowsALink::Data);
    }
    let mut block: Block = [0; BLOCK_BYTES];
    archive.read_at(at, &mut block)?;
    if block.first() != Some(&0) && checksum_holds(&block) {
        return Ok(WhatFollowsALink::Header(Box::new(block)));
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

fn may_name_a_folder(archive: &Object<'_>, name: ObjectWindow) -> Result<bool, InputError> {
    let read = name.length.min(LONGEST_PATH.saturating_add(1));
    let mut text = vec![0; usize::try_from(read).unwrap_or(0)];
    archive.read_at(name.offset, &mut text)?;
    let path = text.split(|byte| *byte == 0).next().unwrap_or_default();
    let ends_beyond_what_was_read = path.len() == text.len() && read < name.length;
    Ok(path.ends_with(b"/") || ends_beyond_what_was_read)
}
