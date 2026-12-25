use debar_platform::input::InputError;
use flate2::Crc;

use crate::apple_disk_image::block_table::BlockTable;
use crate::apple_disk_image::partition_checksum::PartitionChecksum;
use crate::apple_disk_image::trailer::Trailer;
use crate::charged_list::{ChargedItems, ChargedList};
use crate::held_bytes::BoundedMemory;
use crate::module::ObjectWindow;
use crate::object::Object;

const UNITS_FOR_A_RUN_NOTED: u64 = 2;
const UNITS_FOR_A_RUN_SORTED_AT_EACH_DEPTH: u64 = 2;

pub struct RunsOfTheTables {
    runs: ChargedList<ObjectWindow>,
    checksums_of_tables: Crc,
    met: u64,
    proved: u64,
}

pub struct BytesInNoRun {
    runs: ChargedItems<ObjectWindow>,
    at: u64,
    end: u64,
}

impl RunsOfTheTables {
    pub fn within(memory: &BoundedMemory) -> Self {
        Self {
            runs: ChargedList::within(memory),
            checksums_of_tables: Crc::new(),
            met: 0,
            proved: 0,
        }
    }

    pub const fn a_table_was_met(&mut self) {
        self.met = self.met.saturating_add(1);
    }

    pub const fn it_was_no_table_of_its_own(&mut self) {
        self.met = self.met.saturating_sub(1);
    }

    pub fn a_table_was_read(
        &mut self,
        table: &BlockTable,
        data_fork_starts_at: u64,
        partition: &PartitionChecksum,
        image: &Object<'_>,
    ) -> Result<(), InputError> {
        let Some(checksum) = table
            .checksum
            .filter(|checksum| *checksum == partition.value())
        else {
            return Ok(());
        };
        self.checksums_of_tables.update(&checksum.to_be_bytes());
        let runs = u64::try_from(table.runs.len()).unwrap_or(u64::MAX);
        image
            .work()
            .charge_within_the_budget(runs.saturating_mul(UNITS_FOR_A_RUN_NOTED))?;
        for run in table.runs.as_slice() {
            if !run.holding.holds_data() || run.length == 0 {
                continue;
            }
            let run = ObjectWindow {
                offset: data_fork_starts_at
                    .saturating_add(table.data_starts_at)
                    .saturating_add(run.offset),
                length: run.length,
            };
            if let Some(last) = self.runs.last_mut()
                && last.end() == run.offset
            {
                last.length = last.length.saturating_add(run.length);
            } else if !self.runs.pushed(run) {
                return Ok(());
            }
        }
        self.proved = self.proved.saturating_add(1);
        Ok(())
    }

    pub fn bytes_in_none(
        &mut self,
        image: &Object<'_>,
        memory: &BoundedMemory,
    ) -> Result<Option<BytesInNoRun>, InputError> {
        let Some(trailer) = Trailer::of(image)? else {
            return Ok(None);
        };
        let every_run_is_known = self.proved == self.met
            && trailer.checksum_of_tables == Some(self.checksums_of_tables.sum());
        if !every_run_is_known {
            self.runs = ChargedList::within(memory);
            let data_fork = trailer.data_fork_within().unwrap_or(ObjectWindow {
                offset: 0,
                length: trailer.starts_at,
            });
            if !self.runs.pushed(data_fork) {
                return Ok(None);
            }
        }
        if let Some(list) = trailer.property_list_within(image)
            && !self.runs.pushed(list)
        {
            return Ok(None);
        }
        let runs = u64::try_from(self.runs.len()).unwrap_or(u64::MAX);
        let depths = u64::from(runs.checked_ilog2().unwrap_or(0)).saturating_add(1);
        image.work().charge_within_the_budget(
            runs.saturating_mul(depths)
                .saturating_mul(UNITS_FOR_A_RUN_SORTED_AT_EACH_DEPTH),
        )?;
        self.runs.sort_by_key(|run| run.offset);
        Ok(Some(BytesInNoRun {
            runs: std::mem::replace(&mut self.runs, ChargedList::within(memory)).into_items(),
            at: 0,
            end: trailer.starts_at,
        }))
    }
}

impl Iterator for BytesInNoRun {
    type Item = ObjectWindow;

    fn next(&mut self) -> Option<ObjectWindow> {
        loop {
            let run = self.runs.next();
            let stops_at = run.map_or(self.end, |run| run.offset.min(self.end));
            let left_over = ObjectWindow {
                offset: self.at,
                length: stops_at.saturating_sub(self.at),
            };
            self.at = self.at.max(run.map_or(self.end, |run| run.end()));
            if left_over.length > 0 {
                return Some(left_over);
            }
            run?;
        }
    }
}
