use std::collections::BTreeSet;

use debar_platform::input::{InputError, ObjectBytes};

use crate::charged_list::ChargedList;
use crate::held_bytes::{BoundedMemory, GrowingRoom};
use crate::iso_9660::directory_records::{
    DirectoryRecord, LONGEST_RECORD_READ, SHORTEST_RECORD, StoredExtent,
};
use crate::iso_9660::names::{NamesStoredAs, name_the_reference_matches};
use crate::iso_9660::volume::{SECTOR_DATA_BYTES, SYSTEM_AREA_SECTORS, Volume};
use crate::object::Object;

const DESCRIPTOR_BYTES_READ: usize = 2454;
const NEXT_DESCRIPTOR_WITHIN: std::ops::Range<usize> = 2049..DESCRIPTOR_BYTES_READ;
const SMALLEST_OFFSET_OF_A_DESCRIPTOR: u64 = 32_768;
pub const STANDARD_IDENTIFIER: &[u8] = b"CD001";
const STANDARD_IDENTIFIER_AT: usize = 1;
const BLOCK_SIZE_AT: usize = 128;
const ESCAPES_AT: usize = 88;
const ROOT_RECORD_AT: usize = 156;
pub const SUPPLEMENTARY: u8 = 2;
const TERMINATOR: u8 = 0xff;
const JOLIET_ESCAPES: [&[u8]; 3] = [b"%/@", b"%/C", b"%/E"];
const BLOCK_SIZES_READ: [u32; 3] = [512, 1024, 2048];
const HELD_FOR_A_BLOCK_SEEN_BYTES: u64 = 20;
const MOST_DIRECTORY_BLOCKS_THE_REFERENCE_READS: usize = 1024;
const SMALLEST_DIRECTORY: u32 = 34;
const UNITS_FOR_A_RECORD: u64 = 24;

pub struct ImageTheReferenceReads {
    pub volume: Volume,
    pub primary_root: StoredExtent,
    pub joliet_root: Option<StoredExtent>,
}

impl ImageTheReferenceReads {
    pub fn at_the_mark(object: &Object<'_>, mark_at: u64) -> Result<Option<Self>, InputError> {
        if mark_at < SMALLEST_OFFSET_OF_A_DESCRIPTOR {
            return Ok(None);
        }
        let mut primary = [0u8; DESCRIPTOR_BYTES_READ];
        if !read_if_whole(object, mark_at, &mut primary)? {
            return Ok(None);
        }
        let Some(volume) = volume_of(object, mark_at, &primary) else {
            return Ok(None);
        };
        let root = root_record_of(&primary);
        if root.is_interleaved() {
            return Ok(None);
        }
        Ok(Some(Self {
            volume,
            primary_root: root.as_the_reference_reads_it(),
            joliet_root: joliet_root_of(object, &volume)?,
        }))
    }

    pub fn a_record_stands_in_its_root(&self, object: &Object<'_>) -> Result<bool, InputError> {
        let Some(at) = self
            .volume
            .place_of_a_block_the_reference_reads(u64::from(self.primary_root.block))
        else {
            return Ok(false);
        };
        let mut stored = [0u8; SHORTEST_RECORD];
        Ok(read_if_whole(object, at, &mut stored)?
            && DirectoryRecord::at_the_start_of(&stored).length() >= SHORTEST_RECORD
            && DirectoryRecord::at_the_start_of(&stored).name_length() > 0)
    }
}

pub fn root_record_of(descriptor: &[u8]) -> DirectoryRecord<'_> {
    DirectoryRecord::at_the_start_of(descriptor.get(ROOT_RECORD_AT..).unwrap_or_default())
}

pub fn sector_bytes_shown_by(descriptor_and_after: &[u8]) -> Option<u64> {
    let searched = descriptor_and_after.get(NEXT_DESCRIPTOR_WITHIN)?;
    let found = searched
        .windows(STANDARD_IDENTIFIER.len())
        .position(|bytes| bytes == STANDARD_IDENTIFIER)?;
    u64::try_from(found).ok()?.checked_add(SECTOR_DATA_BYTES)
}

fn volume_of(object: &Object<'_>, mark_at: u64, primary: &[u8]) -> Option<Volume> {
    let sector_bytes = sector_bytes_shown_by(primary)?;
    let stored = primary.get(BLOCK_SIZE_AT..)?.first_chunk::<2>()?;
    let block_bytes = u32::from(u16::from_le_bytes(*stored));
    if !BLOCK_SIZES_READ.contains(&block_bytes) {
        return None;
    }
    Volume::starting_before(mark_at, sector_bytes, block_bytes, object)
}

fn joliet_root_of(
    object: &Object<'_>,
    volume: &Volume,
) -> Result<Option<StoredExtent>, InputError> {
    let mut descriptor = [0u8; 2048];
    for sector in SYSTEM_AREA_SECTORS..SYSTEM_AREA_SECTORS.saturating_mul(2) {
        if !read_if_whole(object, volume.sector_at(sector), &mut descriptor)?
            || holds(&descriptor, 0, &[TERMINATOR])
            || !holds(&descriptor, STANDARD_IDENTIFIER_AT, STANDARD_IDENTIFIER)
        {
            break;
        }
        let root = root_record_of(&descriptor);
        if holds(&descriptor, 0, &[SUPPLEMENTARY])
            && JOLIET_ESCAPES
                .iter()
                .any(|escape| holds(&descriptor, ESCAPES_AT, escape))
            && !root.is_interleaved()
        {
            return Ok(Some(root.as_the_reference_reads_it()));
        }
    }
    Ok(None)
}

fn holds(bytes: &[u8], at: usize, expected: &[u8]) -> bool {
    bytes
        .get(at..)
        .is_some_and(|from_there| from_there.starts_with(expected))
}

fn read_if_whole(object: &Object<'_>, at: u64, into: &mut [u8]) -> Result<bool, InputError> {
    let wanted = u64::try_from(into.len()).unwrap_or(u64::MAX);
    if at
        .checked_add(wanted)
        .is_none_or(|end| end > object.length())
    {
        return Ok(false);
    }
    object.read_at(at, into)?;
    Ok(true)
}

pub struct TreeTheReferenceReads {
    volume: Volume,
    names: NamesStoredAs,
    directories: ChargedList<Directory>,
    blocks_seen: BTreeSet<u32>,
    room_for_blocks_seen: GrowingRoom,
    had_no_room: bool,
}

struct Directory {
    block: u32,
    left: u32,
    being_read: Option<BlockBeingRead>,
}

#[derive(Clone, Copy)]
struct BlockBeingRead {
    at: u64,
    left: u32,
}

pub enum FoundInTheTree {
    Record {
        name: Vec<u8>,
        extent: StoredExtent,
        opened_as: OpenedAs,
    },
    Ended,
    EndedWithTheReading,
    EndedForWantOfRoom,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpenedAs {
    Nothing,
    ADirectory,
    AFile,
}

impl TreeTheReferenceReads {
    pub fn from(
        root: StoredExtent,
        volume: Volume,
        names: NamesStoredAs,
        memory: &BoundedMemory,
    ) -> Self {
        let mut tree = Self {
            volume,
            names,
            directories: ChargedList::within(memory),
            blocks_seen: BTreeSet::new(),
            room_for_blocks_seen: memory.growing_room(),
            had_no_room: false,
        };
        tree.open_a_directory(root);
        tree
    }

    pub fn open_a_directory(&mut self, directory: StoredExtent) {
        if directory.length >= SMALLEST_DIRECTORY {
            let kept = self.directories.pushed(Directory {
                block: directory.block,
                left: directory.length,
                being_read: None,
            });
            if !kept {
                self.directories.clear();
                self.had_no_room = true;
            }
        }
    }

    pub fn volume(&self) -> &Volume {
        &self.volume
    }

    pub fn next(&mut self, object: &Object<'_>) -> Result<FoundInTheTree, InputError> {
        while let Some(directory) = self.directories.last_mut() {
            let Some(block) = directory.being_read else {
                if directory.left == 0 {
                    self.directories.pop();
                    continue;
                }
                if self.blocks_seen.len() > MOST_DIRECTORY_BLOCKS_THE_REFERENCE_READS {
                    return Ok(FoundInTheTree::EndedWithTheReading);
                }
                object.work().charge_within_the_budget(UNITS_FOR_A_RECORD)?;
                if self.blocks_seen.contains(&directory.block) {
                    directory.goes_on_after_a_block_of(self.volume.block_bytes);
                    continue;
                }
                if !self
                    .room_for_blocks_seen
                    .grown_by(HELD_FOR_A_BLOCK_SEEN_BYTES)
                {
                    return Ok(FoundInTheTree::EndedForWantOfRoom);
                }
                self.blocks_seen.insert(directory.block);
                match self
                    .volume
                    .place_of_a_block_the_reference_reads(u64::from(directory.block))
                {
                    Some(at) => {
                        directory.being_read = Some(BlockBeingRead {
                            at,
                            left: self.volume.block_bytes.min(directory.left),
                        });
                    }
                    None => {
                        self.directories.pop();
                    }
                }
                continue;
            };
            let mut stored = [0u8; LONGEST_RECORD_READ];
            let readable = usize::try_from(block.left)
                .unwrap_or(usize::MAX)
                .min(stored.len());
            let bytes = stored.get_mut(..readable).unwrap_or_default();
            object.work().charge_within_the_budget(UNITS_FOR_A_RECORD)?;
            object.read_at(block.at, bytes)?;
            let record = DirectoryRecord::at_the_start_of(bytes);
            if record.length() == 0 {
                directory.goes_on_after_a_block_of(self.volume.block_bytes);
                continue;
            }
            let length = u32::try_from(record.length()).unwrap_or(u32::MAX);
            if length > block.left {
                self.directories.pop();
                continue;
            }
            directory.being_read = Some(BlockBeingRead {
                at: block.at.saturating_add(u64::from(length)),
                left: block.left.saturating_sub(length),
            });
            if record.length() < SHORTEST_RECORD || record.names_itself_or_its_parent() {
                continue;
            }
            return Ok(FoundInTheTree::Record {
                name: name_the_reference_matches(record.name(), self.names),
                extent: record.as_the_reference_reads_it(),
                opened_as: if record.is_interleaved() {
                    OpenedAs::Nothing
                } else if record.is_a_directory() {
                    OpenedAs::ADirectory
                } else {
                    OpenedAs::AFile
                },
            });
        }
        Ok(if self.had_no_room {
            FoundInTheTree::EndedForWantOfRoom
        } else {
            FoundInTheTree::Ended
        })
    }
}

impl Directory {
    fn goes_on_after_a_block_of(&mut self, block_bytes: u32) {
        self.being_read = None;
        self.block = self.block.wrapping_add(1);
        self.left = self.left.saturating_sub(block_bytes);
    }
}
