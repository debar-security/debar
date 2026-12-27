pub(crate) mod resource_pages;
mod resource_tree;
mod version_blocks;

use debar_matching::{Marking, PlacesMarked, WorkMeter};
use debar_platform::input::{InputError, ObjectBytes};

use crate::held_bytes::{BoundedMemory, GrowingRoom};
use resource_pages::ResourcePages;
use resource_tree::each_version_data_entry;
use version_blocks::VersionBlocks;

const DATA_ENTRY_BYTES: u64 = 16;
const DATA_ENTRY_SIZE_AT: u64 = 4;
const SHORTEST_RESOURCE: u64 = 4;
const LONGEST_BLOCK: u64 = 0xffff;

pub struct ResourceDirectory {
    pub address: u32,
    pub size: u32,
}

pub trait AddressMap {
    fn file_offset(&self, address: u32) -> Option<u32>;
}

#[derive(Debug)]
pub struct RoomForVersionInformation {
    memory: BoundedMemory,
    keys: GrowingRoom,
    left_some_out: bool,
}

impl RoomForVersionInformation {
    #[must_use]
    pub fn within(memory: &BoundedMemory) -> Self {
        Self {
            memory: memory.clone(),
            keys: memory.growing_room(),
            left_some_out: false,
        }
    }

    #[must_use]
    pub const fn left_some_out(&self) -> bool {
        self.left_some_out
    }
}

pub enum WalkCutShort {
    Input(InputError),
    FoundNoRoom,
}

impl From<InputError> for WalkCutShort {
    fn from(error: InputError) -> Self {
        Self::Input(error)
    }
}

pub struct WalkMemory<'r> {
    while_walking: GrowingRoom,
    until_matched: &'r mut GrowingRoom,
}

impl WalkMemory<'_> {
    pub fn grown_while_walking(&mut self, bytes: u64) -> Result<(), WalkCutShort> {
        if self.while_walking.grown_by(bytes) {
            Ok(())
        } else {
            Err(WalkCutShort::FoundNoRoom)
        }
    }

    pub fn marked_while_walking(
        &mut self,
        places: &mut PlacesMarked,
        place: u64,
    ) -> Result<(), WalkCutShort> {
        marked_within(&mut self.while_walking, places, place)
    }

    pub fn marked_until_matched(
        &mut self,
        places: &mut PlacesMarked,
        place: u64,
    ) -> Result<(), WalkCutShort> {
        marked_within(self.until_matched, places, place)
    }
}

fn marked_within(
    room: &mut GrowingRoom,
    places: &mut PlacesMarked,
    place: u64,
) -> Result<(), WalkCutShort> {
    match places.mark_where_held(place, &mut |bytes| room.grown_by(bytes)) {
        Marking::Done => Ok(()),
        Marking::FoundNoRoom => Err(WalkCutShort::FoundNoRoom),
    }
}

pub fn string_keys(
    object: &dyn ObjectBytes,
    resources: &ResourceDirectory,
    addresses: &dyn AddressMap,
    work: &WorkMeter,
    room: &mut RoomForVersionInformation,
) -> Result<PlacesMarked, InputError> {
    if resources.size == 0 {
        return Ok(PlacesMarked::default());
    }
    let mut pages = ResourcePages::new(object, work);
    let mut blocks = VersionBlocks::default();
    let mut memory = WalkMemory {
        while_walking: room.memory.growing_room(),
        until_matched: &mut room.keys,
    };
    let walked = each_version_data_entry(
        &mut pages,
        addresses,
        resources.address,
        &mut memory,
        &mut |pages, memory, data_entry| match resource_data(pages, addresses, data_entry)? {
            Some((start, available)) => blocks.read_resource(start, available, pages, memory),
            None => Ok(()),
        },
    );
    match walked {
        Ok(()) => {}
        Err(WalkCutShort::FoundNoRoom) => room.left_some_out = true,
        Err(WalkCutShort::Input(error)) => return Err(error),
    }
    Ok(blocks.string_keys)
}

fn resource_data(
    pages: &mut ResourcePages<'_>,
    addresses: &dyn AddressMap,
    data_entry: u32,
) -> Result<Option<(u64, u64)>, InputError> {
    let Some(entry_at) = pages.file_offset(addresses, data_entry)? else {
        return Ok(None);
    };
    if pages.bytes(entry_at, DATA_ENTRY_BYTES)?.is_none() {
        return Ok(None);
    }
    let (Some(data_address), Some(size)) = (
        pages.u32_at(entry_at)?,
        pages.u32_at(entry_at.saturating_add(DATA_ENTRY_SIZE_AT))?,
    ) else {
        return Ok(None);
    };
    let Some(start) = pages.file_offset(addresses, data_address)? else {
        return Ok(None);
    };
    let size = u64::from(size);
    let fits = start
        .checked_add(size)
        .is_some_and(|end| end <= pages.length());
    if size <= SHORTEST_RESOURCE || !fits {
        return Ok(None);
    }
    Ok(Some((start, size.min(LONGEST_BLOCK))))
}
