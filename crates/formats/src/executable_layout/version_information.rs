pub(crate) mod resource_pages;
mod resource_tree;
mod version_blocks;

use std::collections::hash_map::Entry;
use std::collections::{BTreeSet, HashMap, HashSet};

use debar_matching::WorkMeter;
use debar_platform::input::{InputError, ObjectBytes};

use resource_pages::ResourcePages;
use resource_tree::version_data_entries;
use version_blocks::{VersionBlocks, VersionResource};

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

pub fn string_keys(
    object: &dyn ObjectBytes,
    resources: &ResourceDirectory,
    addresses: &dyn AddressMap,
    work: &WorkMeter,
) -> Result<Vec<u64>, InputError> {
    if resources.size == 0 {
        return Ok(Vec::new());
    }
    let mut pages = ResourcePages::new(object, work);
    let data_entries = version_data_entries(&mut pages, addresses, resources.address)?;
    let mut blocks = VersionBlocks::new(&mut pages);
    let mut resources_read: HashMap<u64, Option<VersionResource>> = HashMap::new();
    let mut keys = BTreeSet::new();
    let mut starts_whose_keys_are_kept = HashSet::new();
    for data_entry in data_entries {
        let Some((start, available)) = resource_data(blocks.pages(), addresses, data_entry)? else {
            continue;
        };
        let resource = match resources_read.entry(start) {
            Entry::Occupied(read) => read.into_mut(),
            Entry::Vacant(unread) => unread.insert(blocks.resource_at(start)?),
        };
        if let Some(resource) = resource
            && u64::from(resource.length) <= available
            && starts_whose_keys_are_kept.insert(start)
        {
            blocks.pages().charge_keys(resource.string_keys.len())?;
            keys.extend(resource.string_keys.iter().copied());
        }
    }
    Ok(keys.into_iter().collect())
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
