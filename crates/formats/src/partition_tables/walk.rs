use debar_platform::input::InputError;

use crate::module::ObjectWindow;
use crate::object::Object;
use crate::partition_tables::apple_map_walk::AppleMapWalk;
use crate::partition_tables::boot_record_walk::BootRecordWalk;
use crate::partition_tables::guid_table_walk::GuidTableWalk;

pub const MOST_PARTITIONS: u32 = 50;
pub const UNITS_FOR_AN_ENTRY: u64 = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Listed {
    BootSector(ObjectWindow),
    Partition(ObjectWindow),
}

pub enum WalkAsTheReferenceReads {
    BootRecord(BootRecordWalk),
    GuidTables(GuidTableWalk),
    AppleMap(AppleMapWalk),
}

impl WalkAsTheReferenceReads {
    pub fn next(&mut self, disk: &Object<'_>) -> Result<Option<Listed>, InputError> {
        match self {
            Self::BootRecord(walk) => walk.next(disk),
            Self::GuidTables(walk) => Ok(walk.next(disk)?.map(Listed::Partition)),
            Self::AppleMap(walk) => Ok(walk.next(disk)?.map(Listed::Partition)),
        }
    }
}

pub fn window_listed(offset: u64, length: u64, disk_length: u64) -> Option<ObjectWindow> {
    let left = disk_length.checked_sub(offset)?;
    let length = if length == 0 { left } else { length };
    (length > 0 && length <= left).then_some(ObjectWindow { offset, length })
}
