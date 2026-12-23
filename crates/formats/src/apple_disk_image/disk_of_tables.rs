use debar_platform::input::{InputError, ObjectBytes};

use crate::apple_disk_image::block_table::{BlockTable, Holding, SECTOR_BYTES};
use crate::apple_disk_image::image_of_runs::{ImageOfRuns, Placed, ReadingState};
use crate::apple_disk_image::volumes_of_the_disk::every_volume_is_a_table;
use crate::charged_list::ChargedList;
use crate::held_bytes::BoundedMemory;
use crate::object::{Object, ReadingCharged, Regenerable as _};

const UNITS_FOR_A_RUN_PLACED: u64 = 2;
const UNITS_FOR_AN_ITEM_SORTED_AT_EACH_DEPTH: u64 = 2;
const FEWEST_TABLES_OF_A_DISK: usize = 2;

pub struct DiskOfTables {
    tables: ChargedList<OnTheDisk>,
    runs: ChargedList<Placed>,
    state: ReadingState,
    is_whole: bool,
    is_in_reach: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OnTheDisk {
    pub starts_at: u64,
    pub length: u64,
}

impl OnTheDisk {
    pub const fn end(&self) -> u64 {
        self.starts_at.saturating_add(self.length)
    }
}

pub enum DiskSeen<'o> {
    ShownByItsTables,
    MoreThanItsTables(Box<ImageOfRuns<'o>>),
    TablesInNoOrder,
    NoRoom,
}

impl DiskOfTables {
    pub fn within(memory: &BoundedMemory) -> Self {
        Self {
            tables: ChargedList::within(memory),
            runs: ChargedList::within(memory),
            state: ReadingState::OF_WHAT_THE_REFERENCE_READS,
            is_whole: true,
            is_in_reach: true,
        }
    }

    pub fn a_table_was_decoded(
        &mut self,
        table: &BlockTable,
        decoded: &ImageOfRuns<'_>,
        image: &Object<'_>,
    ) -> Result<(), InputError> {
        self.state = self.state.that_holds_both(decoded.state());
        let runs = decoded.runs().as_slice().iter().copied();
        self.placed(table, decoded.length(), runs, image)
    }

    pub fn a_table_was_read_as_it_says(
        &mut self,
        table: &BlockTable,
        image: &Object<'_>,
    ) -> Result<(), InputError> {
        let length = table.runs.as_slice().iter().fold(0, |end: u64, run| {
            end.max(run.first_byte().saturating_add(run.bytes_declared()))
        });
        let runs = table
            .runs
            .as_slice()
            .iter()
            .filter(|run| run.holding != Holding::Nothing)
            .map(|run| Placed {
                run: *run,
                starts_at: run.first_byte(),
                length: run.bytes_declared(),
            });
        self.placed(table, length, runs, image)
    }

    fn placed(
        &mut self,
        table: &BlockTable,
        length: u64,
        runs: impl IntoIterator<Item = Placed>,
        image: &Object<'_>,
    ) -> Result<(), InputError> {
        let starts_at = table.first_sector.saturating_mul(SECTOR_BYTES);
        self.is_in_reach &= table
            .first_sector
            .checked_mul(SECTOR_BYTES)
            .and_then(|starts_at| starts_at.checked_add(length))
            .is_some();
        self.is_whole &= self.tables.pushed(OnTheDisk { starts_at, length });
        for placed in runs {
            image
                .work()
                .charge_within_the_budget(UNITS_FOR_A_RUN_PLACED)?;
            self.is_whole &= self.runs.pushed(Placed {
                starts_at: starts_at.saturating_add(placed.starts_at),
                ..placed
            });
            if !self.is_whole {
                return Ok(());
            }
        }
        Ok(())
    }

    pub fn seen_whole<'o>(
        &mut self,
        image: &Object<'o>,
        memory: &BoundedMemory,
    ) -> Result<DiskSeen<'o>, InputError> {
        let mut tables = std::mem::replace(&mut self.tables, ChargedList::within(memory));
        let mut runs = std::mem::replace(&mut self.runs, ChargedList::within(memory));
        if !self.is_whole {
            return Ok(DiskSeen::NoRoom);
        }
        if tables.len() < FEWEST_TABLES_OF_A_DISK {
            return Ok(DiskSeen::ShownByItsTables);
        }
        charge_sorting(image, tables.len())?;
        charge_sorting(image, runs.len())?;
        tables.sort_by_key(|table| table.starts_at);
        runs.sort_by_key(|run| run.starts_at);
        let tables = tables.as_slice();
        let lie_over_one_another = tables
            .windows(2)
            .any(|pair| matches!(pair, [before, next] if before.end() > next.starts_at));
        if lie_over_one_another || !self.is_in_reach {
            return Ok(DiskSeen::TablesInNoOrder);
        }
        let length = tables.last().map_or(0, OnTheDisk::end);
        let disk = ImageOfRuns::of_runs(image, runs, length, self.state);
        let Some(_reading) = ReadingCharged::within(memory, self.state.most) else {
            return Ok(DiskSeen::NoRoom);
        };
        let is_shown = every_volume_is_a_table(&Object::borrowed(&disk, image.work()), tables)?;
        disk.release_reading_state();
        Ok(if is_shown {
            DiskSeen::ShownByItsTables
        } else {
            DiskSeen::MoreThanItsTables(Box::new(disk))
        })
    }
}

fn charge_sorting(image: &Object<'_>, items: usize) -> Result<(), InputError> {
    let items = u64::try_from(items).unwrap_or(u64::MAX);
    let depths = u64::from(items.checked_ilog2().unwrap_or(0)).saturating_add(1);
    image.work().charge_within_the_budget(
        items
            .saturating_mul(depths)
            .saturating_mul(UNITS_FOR_AN_ITEM_SORTED_AT_EACH_DEPTH),
    )
}
