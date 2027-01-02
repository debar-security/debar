mod apple_maps;
mod boot_records;
mod guid_tables;
mod other_labels;
mod pieces;

use debar_platform::input::{InputError, ObjectBytes as _};

use crate::apple_disk_image::partition_recognised::may_hold_a_volume_none_recognises;
use crate::charged_list::ChargedList;
use crate::disk_layouts::{a_disk_is_marked_in, is_laid_out_as_a_disc, is_laid_out_as_a_volume};
use crate::held_bytes::BoundedMemory;
use crate::module::ObjectWindow;
use crate::object::Object;
use crate::partition_tables::boot_record::first_sector;
use crate::partition_tables::bytes_left_over::BytesLeftOver;
pub use crate::partition_tables::sound_disk::guid_tables::holds_a_guid_table_that_leads_nowhere;
pub use crate::partition_tables::sound_disk::pieces::{
    is_a_marked_piece_that_leads_nowhere, is_a_piece_that_leads_nowhere,
};

const UNITS_FOR_A_PARTITION: u64 = 256;
const UNITS_FOR_A_WINDOW: u64 = 8;

pub struct SoundDisk {
    partitions: ChargedList<ObjectWindow>,
}

struct Tables {
    most_bytes_beside_partitions: u64,
    partitions: ChargedList<ObjectWindow>,
    windows: ChargedList<ObjectWindow>,
    lists: usize,
    are_sound: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use]
enum Found {
    NoTable,
    ASoundTable,
    ATableReadInOtherWays,
}

impl SoundDisk {
    pub fn read_alike_by_every_reader(
        disk: &Object<'_>,
        most_bytes_beside_partitions: u64,
        memory: &BoundedMemory,
    ) -> Result<Option<Self>, InputError> {
        let mut tables = Tables::within(memory, most_bytes_beside_partitions);
        tables.window(first_sector());
        let beside_a_guid_table =
            tables.of_a_list(disk, |listed, _| guid_tables::read(disk, listed))?;
        tables.of_a_list(disk, |listed, before| {
            let guid_table = beside_a_guid_table.then_some(before);
            boot_records::read(disk, guid_table, listed)
        })?;
        tables.of_a_list(disk, |listed, _| apple_maps::read(disk, listed))?;
        if !tables.are_sound
            || tables.lists == 0
            || is_laid_out_as_a_volume(disk)?
            || other_labels::holds_one(disk, tables.partitions.as_slice())?
            || !tables.partitions_lie_beside_each_other(disk)?
            || !tables.leave_nothing_out(disk)?
        {
            return Ok(None);
        }
        Ok(Some(Self {
            partitions: tables.partitions,
        }))
    }

    pub fn lists_no_partition_beside(&self, listed: &[ObjectWindow]) -> bool {
        self.partitions
            .as_slice()
            .iter()
            .filter(|window| window.offset > 0)
            .all(|window| {
                listed
                    .binary_search_by_key(&(window.offset, window.length), |other| {
                        (other.offset, other.length)
                    })
                    .is_ok()
            })
    }

    pub fn holds_a_partition_none_recognises(&self, disk: &Object<'_>) -> Result<bool, InputError> {
        for window in self.partitions.as_slice() {
            disk.work()
                .charge_within_the_budget(UNITS_FOR_A_PARTITION)?;
            let Some(partition) = disk.window(window.offset, window.length) else {
                return Ok(true);
            };
            if window.offset > 0 && may_hold_a_volume_none_recognises(&partition, &disk.work())? {
                return Ok(true);
            }
        }
        Ok(false)
    }
}

impl Tables {
    fn within(memory: &BoundedMemory, most_bytes_beside_partitions: u64) -> Self {
        Self {
            most_bytes_beside_partitions,
            partitions: ChargedList::within(memory),
            windows: ChargedList::within(memory),
            lists: 0,
            are_sound: true,
        }
    }

    fn window(&mut self, window: ObjectWindow) {
        self.are_sound &= self.windows.pushed(window);
    }

    fn partition(&mut self, window: ObjectWindow) {
        self.are_sound &= self.partitions.pushed(window);
    }

    fn of_a_list(
        &mut self,
        disk: &Object<'_>,
        read: impl FnOnce(&mut Self, &[ObjectWindow]) -> Result<Found, InputError>,
    ) -> Result<bool, InputError> {
        if !self.are_sound {
            return Ok(false);
        }
        let memory = self.partitions.memory().clone();
        let before = std::mem::replace(&mut self.partitions, ChargedList::within(&memory));
        let found = read(self, before.as_slice())?;
        self.are_sound &= found != Found::ATableReadInOtherWays;
        if found != Found::ASoundTable {
            self.partitions = before;
            return Ok(false);
        }
        self.are_sound &= self.lists == 0 || {
            self.charge_sorting(disk)?;
            self.partitions
                .sort_by_key(|window| (window.offset, window.length));
            lists_the_same(before.as_slice(), self.partitions.as_slice())
        };
        for from_the_start in before.as_slice().iter().take_while(|one| one.offset == 0) {
            self.partition(*from_the_start);
        }
        self.charge_sorting(disk)?;
        self.partitions
            .sort_by_key(|window| (window.offset, window.length));
        self.lists = self.lists.saturating_add(1);
        Ok(true)
    }

    fn partitions_lie_beside_each_other(&mut self, disk: &Object<'_>) -> Result<bool, InputError> {
        self.charge_sorting(disk)?;
        self.windows
            .sort_by_key(|window| (window.offset, window.length));
        self.windows.join_neighbours(|before, next| before == next);
        let mut before_each = self.windows.as_slice().iter().peekable();
        let mut ends_at = 0u64;
        for partition in self.partitions.as_slice() {
            if partition.offset == 0 {
                continue;
            }
            while let Some(table) = before_each.next_if(|table| table.offset < partition.offset) {
                if table.offset < ends_at {
                    return Ok(false);
                }
                ends_at = table.end();
            }
            if partition.offset < ends_at {
                return Ok(false);
            }
            ends_at = partition.end();
        }
        for table in before_each {
            if table.offset < ends_at {
                return Ok(false);
            }
            ends_at = table.end();
        }
        Ok(ends_at <= disk.length())
    }

    fn charge_sorting(&self, disk: &Object<'_>) -> Result<(), InputError> {
        let windows = self.partitions.len().saturating_add(self.windows.len());
        let halvings = u64::from(windows.checked_ilog2().unwrap_or(0)).saturating_add(1);
        disk.work().charge_within_the_budget(
            u64::try_from(windows)
                .unwrap_or(u64::MAX)
                .saturating_mul(halvings)
                .saturating_mul(UNITS_FOR_A_WINDOW),
        )
    }

    fn leave_nothing_out(&self, disk: &Object<'_>) -> Result<bool, InputError> {
        let starts_with = |length: u64| {
            disk.window(0, length)
                .map_or(Ok(false), |volume| is_laid_out_as_a_disc(&volume))
        };
        let from_the_start = || {
            self.partitions
                .as_slice()
                .iter()
                .take_while(|window| window.offset == 0)
        };
        for window in from_the_start() {
            if !starts_with(window.length)? || self.is_cut_by(window) {
                return Ok(false);
            }
        }
        if is_laid_out_as_a_disc(disk)? {
            return Ok(true);
        }
        let mut covered = ChargedList::within(self.partitions.memory());
        let mut left = disk.length();
        for window in self
            .partitions
            .as_slice()
            .iter()
            .chain(self.windows.as_slice())
        {
            left = left.saturating_sub(window.length);
            if !covered.pushed(*window) {
                return Ok(false);
            }
        }
        if left > self.most_bytes_beside_partitions {
            return Ok(false);
        }
        let no_cuts = ChargedList::within(self.partitions.memory());
        let Some(beside) =
            BytesLeftOver::outside(covered, ChargedList::within(no_cuts.memory()), no_cuts)
        else {
            return Ok(false);
        };
        beside.are_zeros(disk)
    }

    fn is_cut_by(&self, from_the_start: &ObjectWindow) -> bool {
        self.partitions.as_slice().iter().any(|window| {
            window.offset < from_the_start.end() && from_the_start.end() < window.end()
        })
    }
}

fn lists_the_same(before: &[ObjectWindow], now: &[ObjectWindow]) -> bool {
    let is_beside_the_volume_it_starts = |window: &&ObjectWindow| window.offset > 0;
    before
        .iter()
        .filter(is_beside_the_volume_it_starts)
        .eq(now.iter().filter(is_beside_the_volume_it_starts))
}

fn is_marked_from(disk: &Object<'_>, start: u64) -> Result<bool, InputError> {
    disk.work()
        .charge_within_the_budget(UNITS_FOR_A_PARTITION)?;
    disk.onward_from(start)
        .map_or(Ok(false), |there| a_disk_is_marked_in(&there))
}
