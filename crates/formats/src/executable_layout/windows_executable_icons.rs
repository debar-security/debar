mod distance_from_gray;
mod exact_power;
mod icon_bitmap;
mod icon_metrics;
mod icon_resources;
mod icon_scaling;

use std::collections::BTreeSet;

use debar_matching::{MeasuredIcon, WorkMeter};
use debar_platform::input::{InputError, ObjectBytes};

use crate::executable_layout::version_information::resource_pages::ResourcePages;
use crate::executable_layout::windows_executable::program_resources;
use distance_from_gray::Rounding;
use icon_bitmap::decoded_icon;
use icon_metrics::{Distances, measured};
use icon_resources::{NameWanted, ResourceType, Resources, Visited};
use icon_scaling::scaled;

const GROUP_DATA_ENTRY_BYTES: u64 = 16;
const GROUP_SIZE_AT: u64 = 4;
const GROUP_HEADER_BYTES: u64 = 6;
const GROUP_COUNT_AT: u64 = 4;
const GROUP_ENTRY_BYTES: u64 = 14;
const GROUP_ENTRY_ID_AT: u64 = 12;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExecutableIcons {
    pub icons: Vec<MeasuredIcon>,
    pub icon_entry_limit_reached: bool,
}

pub fn executable_icons(
    object: &dyn ObjectBytes,
    work: &WorkMeter,
    most_icon_entries: u64,
) -> Result<ExecutableIcons, InputError> {
    let mut walk = IconWalk {
        work,
        most_icon_entries,
        found: ExecutableIcons::default(),
        first_group_name: None,
        icon_entries: 0,
        at_the_entry_limit: false,
        icons_seen: BTreeSet::new(),
    };
    match walk.every_icon(object) {
        Ok(()) | Err(InputError::WorkSpent) => Ok(walk.found),
        Err(error) => Err(error),
    }
}

struct IconWalk<'w> {
    work: &'w WorkMeter,
    most_icon_entries: u64,
    found: ExecutableIcons,
    first_group_name: Option<u32>,
    icon_entries: u64,
    at_the_entry_limit: bool,
    icons_seen: BTreeSet<u32>,
}

impl IconWalk<'_> {
    fn every_icon(&mut self, object: &dyn ObjectBytes) -> Result<(), InputError> {
        let Some(program) = program_resources(object)? else {
            return Ok(());
        };
        let work = self.work;
        let mut pages = ResourcePages::new(object, work);
        let mut resources = Resources::new(&mut pages, &program.addresses, program.root);
        resources.each_data_entry(
            ResourceType::IconGroup,
            NameWanted::Any,
            &mut |resources, name, data_entry| self.group(resources, name, data_entry),
        )?;
        Ok(())
    }

    fn group(
        &mut self,
        resources: &mut Resources<'_, '_>,
        name: u32,
        data_entry: u32,
    ) -> Result<Visited, InputError> {
        match self.first_group_name {
            None => self.first_group_name = Some(name),
            Some(first) if first != name => return Ok(Visited::StopTheWalk),
            Some(_) => {}
        }
        let Some(icon_ids) = group_icon_ids(resources, data_entry)? else {
            return Ok(Visited::Unchanged);
        };
        if self.at_the_entry_limit && !icon_ids.is_empty() {
            self.found.icon_entry_limit_reached = true;
            return Ok(Visited::StopTheWalk);
        }
        let ids_counted = icon_ids.len();
        let mut ids_left = ids_counted;
        for icon_id in icon_ids {
            ids_left = ids_left.saturating_sub(1);
            resources.each_data_entry(
                ResourceType::Icon,
                NameWanted::Id(u32::from(icon_id)),
                &mut |resources, _, icon_entry| self.icon(resources, icon_entry),
            )?;
            self.icon_entries = self.icon_entries.saturating_add(1);
            if self.icon_entries >= self.most_icon_entries {
                if ids_left > 0 {
                    self.found.icon_entry_limit_reached = true;
                    return Ok(Visited::StopTheWalk);
                }
                self.at_the_entry_limit = true;
                return Ok(Visited::Changed);
            }
        }
        Ok(if ids_counted == 0 {
            Visited::Unchanged
        } else {
            Visited::Changed
        })
    }

    fn icon(
        &mut self,
        resources: &mut Resources<'_, '_>,
        icon_entry: u32,
    ) -> Result<Visited, InputError> {
        if !self.icons_seen.insert(icon_entry) {
            return Ok(Visited::Unchanged);
        }
        let Some(decoded) = decoded_icon(resources.pages, resources.addresses, icon_entry)? else {
            return Ok(Visited::Changed);
        };
        let icon = scaled(decoded);
        let mut distances = Distances::new();
        let each_rounded = measured(&icon, Rounding::EachOperation, &mut distances, self.work)?;
        let fused = measured(&icon, Rounding::FusedMultiplyAdd, &mut distances, self.work)?;
        self.found.icons.push(each_rounded);
        if fused != each_rounded {
            self.found.icons.push(fused);
        }
        Ok(Visited::Changed)
    }
}

fn group_icon_ids(
    resources: &mut Resources<'_, '_>,
    data_entry: u32,
) -> Result<Option<Vec<u16>>, InputError> {
    let pages = &mut *resources.pages;
    let Some(entry_at) = pages.file_offset(resources.addresses, data_entry)? else {
        return Ok(None);
    };
    if pages.bytes(entry_at, GROUP_DATA_ENTRY_BYTES)?.is_none() {
        return Ok(None);
    }
    let (Some(directory_address), Some(group_bytes)) = (
        pages.u32_at(entry_at)?,
        pages.u32_at(entry_at.saturating_add(GROUP_SIZE_AT))?,
    ) else {
        return Ok(None);
    };
    let group_bytes = u64::from(group_bytes);
    if group_bytes <= GROUP_HEADER_BYTES {
        return Ok(None);
    }
    let Some(directory_at) = pages.file_offset(resources.addresses, directory_address)? else {
        return Ok(None);
    };
    let fits = directory_at
        .checked_add(group_bytes)
        .is_some_and(|end| end <= pages.length());
    if !fits {
        return Ok(None);
    }
    let Some(listed) = pages.u16_at(directory_at.saturating_add(GROUP_COUNT_AT))? else {
        return Ok(None);
    };
    let entries = u64::from(listed).min(
        group_bytes
            .saturating_sub(GROUP_HEADER_BYTES)
            .checked_div(GROUP_ENTRY_BYTES)
            .unwrap_or(0),
    );
    let first_entry_at = directory_at.saturating_add(GROUP_HEADER_BYTES);
    let Some(bytes) = pages.bytes(first_entry_at, entries.saturating_mul(GROUP_ENTRY_BYTES))?
    else {
        return Ok(None);
    };
    let id_at = usize::try_from(GROUP_ENTRY_ID_AT).unwrap_or(0);
    let entry_bytes = usize::try_from(GROUP_ENTRY_BYTES).unwrap_or(1);
    Ok(Some(
        bytes
            .chunks_exact(entry_bytes)
            .filter_map(|entry| {
                entry
                    .get(id_at..id_at.saturating_add(2))
                    .and_then(|id| <[u8; 2]>::try_from(id).ok())
                    .map(u16::from_le_bytes)
            })
            .collect(),
    ))
}
