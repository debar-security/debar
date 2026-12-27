use debar_platform::input::{InputError, ObjectBytes as _};

use crate::object::Object;
use crate::partition_tables::boot_record::{
    BootRecord, EXTENDED, Entry, NOTHING, SECTOR_BYTES, first_sector,
};
use crate::partition_tables::walk::{Listed, MOST_PARTITIONS, UNITS_FOR_AN_ENTRY, window_listed};

pub struct BootRecordWalk {
    entries: std::array::IntoIter<Entry, 4>,
    boot_sector: Option<Listed>,
    counted: u32,
    chain: Option<Chain>,
}

struct Chain {
    starts_at: u64,
    sectors: u64,
    link: u64,
    record: Option<ChainedRecord>,
}

struct ChainedRecord {
    listing: [Entry; 2],
    unused: [Entry; 2],
    next: usize,
    before: SeenInTheRecord,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SeenInTheRecord {
    None,
    Empty,
    Partition,
    Extended,
}

enum Step {
    Listed(Listed),
    GoOn,
    ChainEnded,
    WalkEnded,
}

impl BootRecordWalk {
    pub fn of(record: BootRecord) -> Self {
        Self {
            entries: record.entries.into_iter(),
            boot_sector: Some(Listed::BootSector(first_sector())),
            counted: 0,
            chain: None,
        }
    }

    pub fn next(&mut self, disk: &Object<'_>) -> Result<Option<Listed>, InputError> {
        if let Some(boot_sector) = self.boot_sector.take() {
            return Ok(Some(boot_sector));
        }
        loop {
            disk.work().charge_within_the_budget(UNITS_FOR_AN_ENTRY)?;
            if let Some(chain) = &mut self.chain {
                match chain.step(disk, &mut self.counted)? {
                    Step::Listed(listed) => return Ok(Some(listed)),
                    Step::GoOn => {}
                    Step::ChainEnded => self.chain = None,
                    Step::WalkEnded => return Ok(None),
                }
                continue;
            }
            if self.counted >= MOST_PARTITIONS {
                return Ok(None);
            }
            let Some(entry) = self.entries.next() else {
                return Ok(None);
            };
            if entry.holds == EXTENDED {
                self.chain = Some(Chain {
                    starts_at: entry.first,
                    sectors: entry.sectors,
                    link: 0,
                    record: None,
                });
                continue;
            }
            self.counted = self.counted.saturating_add(1);
            if entry.holds == NOTHING {
                continue;
            }
            if let Some(window) = window_of(entry.first, entry.sectors, disk) {
                return Ok(Some(Listed::Partition(window)));
            }
        }
    }
}

fn window_of(first: u64, sectors: u64, disk: &Object<'_>) -> Option<crate::module::ObjectWindow> {
    window_listed(
        first.saturating_mul(SECTOR_BYTES),
        sectors.saturating_mul(SECTOR_BYTES),
        disk.length(),
    )
}

impl Chain {
    fn step(&mut self, disk: &Object<'_>, counted: &mut u32) -> Result<Step, InputError> {
        let Some(record) = &mut self.record else {
            let found = BootRecord::at_sector(disk, self.starts_at.saturating_add(self.link))?;
            let Some(found) = found.filter(|found| {
                found.is_marked && found.has_known_statuses_where_partitions_are_listed()
            }) else {
                return Ok(Step::WalkEnded);
            };
            *counted = counted.saturating_add(1);
            let [first, second, third, fourth] = found.entries;
            self.record = Some(ChainedRecord {
                listing: [first, second],
                unused: [third, fourth],
                next: 0,
                before: SeenInTheRecord::None,
            });
            return Ok(Step::GoOn);
        };
        let Some(entry) = record.listing.get(record.next).copied() else {
            if record.unused.iter().any(|entry| entry.holds != NOTHING) {
                return Ok(Step::WalkEnded);
            }
            self.record = None;
            return Ok(if self.link == 0 || *counted >= MOST_PARTITIONS {
                Step::ChainEnded
            } else {
                Step::GoOn
            });
        };
        record.next = record.next.saturating_add(1);
        match (entry.holds, record.before) {
            (NOTHING, SeenInTheRecord::None) => record.before = SeenInTheRecord::Empty,
            (NOTHING, SeenInTheRecord::Partition | SeenInTheRecord::Empty) => self.link = 0,
            (NOTHING, SeenInTheRecord::Extended) => {}
            (EXTENDED, SeenInTheRecord::Extended) => return Ok(Step::WalkEnded),
            (EXTENDED, SeenInTheRecord::None) => {
                record.before = SeenInTheRecord::Extended;
                self.link = entry.first;
            }
            (EXTENDED, SeenInTheRecord::Partition | SeenInTheRecord::Empty) => {
                self.link = entry.first;
            }
            (_, before) => {
                match before {
                    SeenInTheRecord::None => record.before = SeenInTheRecord::Partition,
                    SeenInTheRecord::Partition | SeenInTheRecord::Empty => self.link = 0,
                    SeenInTheRecord::Extended => {}
                }
                return Ok(self.partition(entry, disk));
            }
        }
        Ok(Step::GoOn)
    }

    fn partition(&self, entry: Entry, disk: &Object<'_>) -> Step {
        let first = self
            .starts_at
            .saturating_add(self.link)
            .saturating_add(entry.first);
        if first.saturating_add(entry.sectors) > self.starts_at.saturating_add(self.sectors) {
            return Step::WalkEnded;
        }
        window_of(first, entry.sectors, disk)
            .map_or(Step::GoOn, |window| Step::Listed(Listed::Partition(window)))
    }
}
