use debar_platform::input::{InputError, ObjectBytes};

use crate::apple_disk_image::block_table::{BlockTable, Holding, SECTOR_BYTES};
use crate::apple_disk_image::image_of_runs::{ImageOfRuns, Placed, ReadingState};
use crate::apple_disk_image::volumes_of_the_disk::every_volume_is_shown_by_a_table;
use crate::charged_list::ChargedList;
use crate::facts::PartitionTable;
use crate::held_bytes::BoundedMemory;
use crate::object::{Object, ReadingCharged, Regenerable as _};
use crate::partition_tables::{SoundDisk, tables_marked_and_not_left_by_a_switch};

const UNITS_FOR_A_RUN_PLACED: u64 = 2;
const FREE_BYTES_READ_FOR_EACH_BYTE: u64 = 16;
const FREE_BYTES_READ_IN_ANY_IMAGE: u64 = 1 << 20;
const UNITS_FOR_AN_ITEM_SORTED_AT_EACH_DEPTH: u64 = 2;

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
    ShownByItsTables(Vec<PartitionTable>),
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
        if length == 0 {
            return Ok(());
        }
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
        sectors_of_the_disk: u64,
        image: &Object<'o>,
        memory: &BoundedMemory,
    ) -> Result<DiskSeen<'o>, InputError> {
        let mut tables = std::mem::replace(&mut self.tables, ChargedList::within(memory));
        let mut runs = std::mem::replace(&mut self.runs, ChargedList::within(memory));
        if !self.is_whole {
            return Ok(DiskSeen::NoRoom);
        }
        charge_sorting(image, tables.len())?;
        charge_sorting(image, runs.len())?;
        tables.sort_by_key(|table| (table.starts_at, table.length));
        runs.sort_by_key(|run| run.starts_at);
        let tables = tables.as_slice();
        let lie_over_one_another = tables
            .windows(2)
            .any(|pair| matches!(pair, [before, next] if before.end() > next.starts_at));
        if lie_over_one_another || !self.is_in_reach {
            return Ok(DiskSeen::TablesInNoOrder);
        }
        let length = tables
            .last()
            .map_or(0, OnTheDisk::end)
            .max(sectors_of_the_disk.saturating_mul(SECTOR_BYTES));
        let disk = ImageOfRuns::of_runs(image, runs, length, self.state);
        let Some(_reading) = ReadingCharged::within(memory, self.state.most) else {
            return Ok(DiskSeen::NoRoom);
        };
        let is_shown = every_volume_is_shown_by_a_table(
            &Object::borrowed(&disk, image.work()),
            tables,
            image.length(),
        )?;
        let named = if is_shown && tables.len() > 1 {
            tables_not_read_alike(
                &Object::borrowed(&disk, image.work()),
                image.length(),
                memory,
            )?
        } else {
            Vec::new()
        };
        disk.release_reading_state();
        Ok(if is_shown {
            DiskSeen::ShownByItsTables(named)
        } else {
            DiskSeen::MoreThanItsTables(Box::new(disk))
        })
    }
}

fn tables_not_read_alike(
    disk: &Object<'_>,
    bytes_of_the_image: u64,
    memory: &BoundedMemory,
) -> Result<Vec<PartitionTable>, InputError> {
    let tables = tables_marked_and_not_left_by_a_switch(disk, &[])?;
    let most_beside_partitions = bytes_of_the_image
        .saturating_mul(FREE_BYTES_READ_FOR_EACH_BYTE)
        .max(FREE_BYTES_READ_IN_ANY_IMAGE);
    if tables.is_empty()
        || SoundDisk::read_alike_by_every_reader(disk, most_beside_partitions, memory)?.is_some()
    {
        return Ok(Vec::new());
    }
    Ok(tables)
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

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::arithmetic_side_effects)]

    use debar_matching::WorkMeter;

    use super::*;
    use crate::apple_disk_image::block_table::Run;

    const SECTOR: usize = 512;

    fn table(first_sector: u64, runs: &[(Holding, u64, u64, u64)]) -> BlockTable {
        let mut listed = ChargedList::within(&BoundedMemory::bounded_by(None));
        for (holding, first_sector, sectors, offset) in runs {
            assert!(listed.pushed(Run {
                holding: *holding,
                first_sector: *first_sector,
                sectors: *sectors,
                offset: *offset,
                length: sectors * SECTOR_BYTES,
            }));
        }
        BlockTable {
            first_sector,
            runs: listed,
            data_starts_at: 0,
            checksum: None,
        }
    }

    fn seen(
        tables: &[BlockTable],
        file: &Object<'static>,
        memory: &BoundedMemory,
    ) -> DiskSeen<'static> {
        let mut disk = DiskOfTables::within(memory);
        for table in tables {
            disk.a_table_was_read_as_it_says(table, file).unwrap();
        }
        disk.seen_whole(0, file, memory).unwrap()
    }

    fn unbounded() -> BoundedMemory {
        BoundedMemory::bounded_by(None)
    }

    fn a_file() -> (Vec<u8>, Object<'static>) {
        let mut contents: Vec<u8> = (0..6u8)
            .flat_map(|sector| [b'a' + sector; SECTOR])
            .collect();
        contents
            .get_mut(SECTOR - 2..SECTOR)
            .unwrap()
            .copy_from_slice(&[0x55, 0xaa]);
        contents.get_mut(446..510).unwrap().fill(0x05);
        let file = Object::held(contents.clone(), WorkMeter::unlimited());
        (contents, file)
    }

    #[test]
    fn a_disk_lays_every_run_where_its_table_and_its_sectors_say() {
        let (contents, file) = a_file();
        let tables = [
            table(4, &[(Holding::Stored, 0, 2, 2048)]),
            table(
                0,
                &[
                    (Holding::Stored, 2, 1, 1024),
                    (Holding::Stored, 0, 2, 0),
                    (Holding::Nothing, 1, 1, 1024),
                    (Holding::Zeros, 3, 1, 0),
                ],
            ),
        ];
        let DiskSeen::MoreThanItsTables(disk) = seen(&tables, &file, &unbounded()) else {
            panic!("the disk was left out");
        };
        let mut expected = contents;
        expected.get_mut(3 * SECTOR..4 * SECTOR).unwrap().fill(0);
        let mut read = vec![1; expected.len()];
        assert_eq!(disk.length(), expected.as_slice().length());
        disk.read_at(0, &mut read).unwrap();
        assert!(read == expected);
    }

    #[test]
    fn tables_that_share_a_sector_are_in_no_order_and_an_empty_table_shares_none() {
        let (_, file) = a_file();
        let beside = |starts_at, sectors| {
            let tables = [
                table(1, &[(Holding::Stored, 0, 3, 0)]),
                table(starts_at, &[(Holding::Stored, 0, sectors, 0)]),
            ];
            matches!(
                seen(&tables, &file, &unbounded()),
                DiskSeen::TablesInNoOrder
            )
        };
        assert!(beside(3, 1));
        assert!(beside(0, 2));
        assert!(!beside(4, 1));
        assert!(!beside(0, 1));
        for at in [0, 1, 2, 3, 4, 1 << 55, u64::MAX] {
            assert!(!beside(at, 0));
        }
    }

    #[test]
    fn a_disk_with_no_room_for_its_runs_or_its_reading_is_named() {
        let (_, file) = a_file();
        let tables = [table(1, &[(Holding::Stored, 0, 3, 0)])];
        let state = ReadingState::OF_WHAT_THE_REFERENCE_READS.most;
        for (room, is_enough) in [(0, false), (state - 1, false), (2 * state, true)] {
            let seen = seen(&tables, &file, &BoundedMemory::bounded_by(Some(room)));
            assert_eq!(!matches!(seen, DiskSeen::NoRoom), is_enough, "{room}");
        }
        let runs: Vec<_> = (0..4096).map(|at| (Holding::Stored, at, 1, 0)).collect();
        let memory = BoundedMemory::bounded_by(Some(state + 4096));
        let seen = seen(&[table(1, &runs)], &file, &memory);
        assert!(matches!(seen, DiskSeen::NoRoom));
    }

    #[test]
    fn a_disk_states_the_most_any_of_its_tables_needs_to_be_read() {
        let (_, file) = a_file();
        let most = ReadingState::OF_WHAT_THE_REFERENCE_READS.most * 3;
        let state = ReadingState {
            most,
            largest_decoder: most,
        };
        let memory = unbounded();
        let listed = table(0, &[(Holding::Stored, 0, 6, 0)]);
        let mut runs = ChargedList::within(&memory);
        assert!(runs.pushed(Placed {
            run: *listed.runs.as_slice().first().unwrap(),
            starts_at: 0,
            length: 3072,
        }));
        let decoded = ImageOfRuns::of_runs(&file, runs, 3072, state);
        let mut disk = DiskOfTables::within(&memory);
        disk.a_table_was_decoded(&listed, &decoded, &file).unwrap();
        disk.a_table_was_read_as_it_says(&table(7, &[(Holding::Stored, 0, 1, 0)]), &file)
            .unwrap();
        let DiskSeen::MoreThanItsTables(disk) = disk.seen_whole(0, &file, &memory).unwrap() else {
            panic!("the disk was left out");
        };
        assert_eq!(disk.state(), state);
    }

    #[test]
    fn placing_and_sorting_are_charged_for_every_table_and_every_run() {
        const MANY: u64 = 4096;
        const DEPTHS: u64 = 13;
        let one_run = |at| (Holding::Stored, at, 1, 0);
        let of_many_runs = [table(1, &(0..MANY).map(one_run).collect::<Vec<_>>())];
        let of_one_run: Vec<BlockTable> = (0..MANY).map(|at| table(at, &[one_run(0)])).collect();
        for tables in [of_many_runs.as_slice(), of_one_run.as_slice()] {
            let work = WorkMeter::unlimited();
            let file = Object::held(vec![0; SECTOR], work.clone());
            seen(tables, &file, &unbounded());
            let least = (MANY * UNITS_FOR_A_RUN_PLACED)
                + MANY * DEPTHS * UNITS_FOR_AN_ITEM_SORTED_AT_EACH_DEPTH;
            assert!(work.spent() >= least, "{} of {least}", work.spent());
        }
    }
}
