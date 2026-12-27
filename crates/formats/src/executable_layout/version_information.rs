mod block_runs;
pub(crate) mod resource_pages;
mod version_blocks;

use debar_matching::{PlacesMarked, WorkMeter};
use debar_platform::input::{InputError, ObjectBytes};

use crate::executable_layout::program_resources::{NameWanted, ResourceType, Resources, Visited};
use crate::executable_layout::walk_room::{WalkCutShort, WalkRoom, left_some_out};
use crate::held_bytes::BoundedMemory;
use resource_pages::ResourcePages;
use version_blocks::VersionBlocks;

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
    keys: WalkRoom,
    left_some_out: bool,
}

impl RoomForVersionInformation {
    #[must_use]
    pub fn within(memory: &BoundedMemory) -> Self {
        Self {
            memory: memory.clone(),
            keys: WalkRoom::within(memory),
            left_some_out: false,
        }
    }

    #[must_use]
    pub const fn left_some_out(&self) -> bool {
        self.left_some_out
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
    let mut blocks = VersionBlocks::kept_within(&mut room.keys);
    let walked = Resources::new(
        ResourcePages::new(object, work),
        addresses,
        resources.address,
        &room.memory,
    )
    .each_data_entry(
        ResourceType::Version,
        NameWanted::Any,
        &mut |resources, data_entry| {
            if let Some((start, available)) = resource_data(resources, data_entry)? {
                blocks.read_resource(start, available, resources)?;
            }
            Ok(Visited::Settled)
        },
    );
    let string_keys = blocks.into_keys();
    room.left_some_out |= left_some_out(walked)?;
    Ok(string_keys)
}

fn resource_data(
    resources: &mut Resources<'_, '_>,
    data_entry: u32,
) -> Result<Option<(u64, u64)>, WalkCutShort> {
    let addresses = resources.addresses;
    let pages = &mut resources.pages;
    let Some(entry_at) = pages.file_offset(addresses, data_entry)? else {
        return Ok(None);
    };
    let Some([a0, a1, a2, a3, s0, s1, s2, s3, ..]) = pages.array_at::<16>(entry_at)? else {
        return Ok(None);
    };
    let data_address = u32::from_le_bytes([a0, a1, a2, a3]);
    let size = u64::from(u32::from_le_bytes([s0, s1, s2, s3]));
    let Some(start) = pages.file_offset(addresses, data_address)? else {
        return Ok(None);
    };
    let fits = start
        .checked_add(size)
        .is_some_and(|end| end <= pages.length());
    if size <= SHORTEST_RESOURCE || !fits {
        return Ok(None);
    }
    Ok(Some((start, size.min(LONGEST_BLOCK))))
}
