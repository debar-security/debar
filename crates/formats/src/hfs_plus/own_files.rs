use debar_platform::input::{InputError, ObjectBytes as _};

use crate::big_endian::big_endian_u16;
use crate::charged_list::ChargedList;
use crate::held_bytes::BoundedMemory;
use crate::hfs_plus::attributes::bytes_of_an_attribute;
use crate::hfs_plus::bytes_of_a_tree::{BytesOfARecord, bytes_of_a_tree, key_and_body};
use crate::hfs_plus::catalog_record::{FILE, FILE_RECORD_BYTES, FOLDER, THREADS};
use crate::hfs_plus::fork_in_place::ForkInPlace;
use crate::hfs_plus::forks::{Forks, KindOfFork, bytes_of_an_extent_record};
use crate::hfs_plus::tree::LeavesRead;
use crate::hfs_plus::volume::{Fork, Volume};
use crate::module::ObjectWindow;

pub const THE_EXTENTS_FILE: u32 = 3;
pub const THE_CATALOG_FILE: u32 = 4;
const THE_ALLOCATION_FILE: u32 = 6;
pub const THE_STARTUP_FILE: u32 = 7;
pub const THE_ATTRIBUTES_FILE: u32 = 8;
const BLOCKS_IN_A_BYTE: u64 = 8;
const FOLDER_RECORD_BYTES: usize = 88;
const PARENT_IN_A_KEY_ENDS_AT: usize = 6;
const NAME_IN_A_KEY_AT: usize = 8;
const NAME_OF_A_THREAD_AT: usize = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OwnFile {
    Allocation,
    Extents,
    Catalog,
    Attributes,
}

pub const OWN_FILES: [OwnFile; 4] = [
    OwnFile::Allocation,
    OwnFile::Extents,
    OwnFile::Catalog,
    OwnFile::Attributes,
];

pub struct BytesOfAnOwnFile<'o> {
    pub fork: ForkInPlace<'o>,
    pub unused: ChargedList<ObjectWindow>,
    pub behind_its_end: ObjectWindow,
    pub read: LeavesRead,
    pub is_whole: bool,
}

impl OwnFile {
    const fn fork_of(self, volume: &Volume) -> (Fork, u32) {
        match self {
            Self::Allocation => (volume.allocation, THE_ALLOCATION_FILE),
            Self::Extents => (volume.extents, THE_EXTENTS_FILE),
            Self::Catalog => (volume.catalog, THE_CATALOG_FILE),
            Self::Attributes => (volume.attributes, THE_ATTRIBUTES_FILE),
        }
    }

    pub fn surveyed<'o>(
        self,
        volume: &Volume,
        forks: &Forks<'o>,
        memory: &BoundedMemory,
    ) -> Result<BytesOfAnOwnFile<'o>, InputError> {
        let (fork, number) = self.fork_of(volume);
        let found = forks.fork(&fork, number, KindOfFork::Data)?;
        let again = forks.fork(&fork, number, KindOfFork::Data)?;
        let bytes_of: fn(&[u8]) -> BytesOfARecord = match self {
            Self::Allocation => {
                let mut unused = ChargedList::within(memory);
                let used = u64::from(volume.blocks).div_ceil(BLOCKS_IN_A_BYTE);
                let length = found.bytes.length();
                let has_room = used >= length
                    || unused.pushed(ObjectWindow {
                        offset: used,
                        length: length.saturating_sub(used),
                    });
                return Ok(BytesOfAnOwnFile {
                    fork: found.bytes,
                    unused,
                    behind_its_end: found.behind_its_end,
                    read: if has_room {
                        LeavesRead::ToTheEnd
                    } else {
                        LeavesRead::NoRoom
                    },
                    is_whole: found.is_whole,
                });
            }
            Self::Extents => bytes_of_an_extent_record,
            Self::Catalog => bytes_of_a_catalog_record,
            Self::Attributes => bytes_of_an_attribute,
        };
        let tree = bytes_of_a_tree(&again.bytes.into_an_object(), memory, bytes_of)?;
        Ok(BytesOfAnOwnFile {
            read: if fork.length == 0 {
                LeavesRead::ToTheEnd
            } else {
                tree.read
            },
            fork: found.bytes,
            unused: tree.unused,
            behind_its_end: found.behind_its_end,
            is_whole: found.is_whole,
        })
    }
}

impl BytesOfAnOwnFile<'_> {
    pub fn each_used(&self, each: &mut dyn FnMut(ObjectWindow)) -> Result<(), InputError> {
        let mut from = 0u64;
        for unused in self.unused.as_slice() {
            self.fork.each_window_of(from, unused.offset, each)?;
            from = from.max(unused.end());
        }
        self.fork.each_window_of(from, self.fork.length(), each)
    }
}

fn bytes_of_a_catalog_record(record: &[u8]) -> BytesOfARecord {
    let found = key_and_body(record, Some((PARENT_IN_A_KEY_ENDS_AT, NAME_IN_A_KEY_AT)));
    let kind = big_endian_u16(record, found.body_start);
    let length = match kind {
        FILE => FILE_RECORD_BYTES,
        FOLDER => FOLDER_RECORD_BYTES,
        kind if THREADS.contains(&kind) => {
            let units =
                big_endian_u16(record, found.body_start.saturating_add(NAME_OF_A_THREAD_AT));
            usize::from(units)
                .saturating_mul(2)
                .saturating_add(NAME_OF_A_THREAD_AT)
                .saturating_add(2)
        }
        _ => 0,
    };
    BytesOfARecord {
        record_end: found.body_start.saturating_add(length),
        ..found
    }
}
