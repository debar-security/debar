use debar_platform::input::InputError;

use crate::ole2::directory::EntryIndex;
use crate::ole2::sectors::{ChainOf, Sector, Sectors};
use crate::ole2::visited::{Visited, VisitedCharge};

const END_OF_CHAIN: Sector = Sector(-2);

pub struct DirectoryInOrder {
    visited: Visited,
    step: u64,
    sector: Option<Sector>,
    slot: i32,
    entries: i32,
    ended: Option<DirectoryEnd>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DirectoryEnd {
    Whole,
    Broken,
}

pub struct EntryPlace {
    pub index: EntryIndex,
    pub sector: Sector,
    pub slot: i32,
}

impl DirectoryInOrder {
    pub fn starting(charge: &VisitedCharge) -> Self {
        Self {
            visited: Visited::new(charge),
            step: 0,
            sector: None,
            slot: 0,
            entries: 0,
            ended: None,
        }
    }

    pub const fn has_ended(&self) -> bool {
        self.ended.is_some()
    }

    pub fn ended_broken(&self) -> bool {
        self.ended == Some(DirectoryEnd::Broken)
    }

    pub const fn entries(&self) -> i32 {
        self.entries
    }

    pub fn next_place(&mut self, sectors: &Sectors<'_>) -> Result<Option<EntryPlace>, InputError> {
        if self.has_ended() {
            return Ok(None);
        }
        let in_a_sector = sectors.geometry().sectors_hold.directory_entries;
        if let Some(sector) = self.sector
            && self.slot < in_a_sector
        {
            return Ok(Some(self.entry_in(sector)));
        }
        let sector = sectors.chain_from(ChainOf::Directory, self.step)?;
        if in_a_sector == 0
            || sector.is_end()
            || sectors.piece(sector, 0).is_none()
            || !self.visited.first_visit(sector.0)
        {
            self.ended = Some(if sector == END_OF_CHAIN && self.step > 0 {
                DirectoryEnd::Whole
            } else {
                DirectoryEnd::Broken
            });
            return Ok(None);
        }
        self.step = self.step.saturating_add(1);
        self.sector = Some(sector);
        self.slot = 0;
        Ok(Some(self.entry_in(sector)))
    }

    const fn entry_in(&mut self, sector: Sector) -> EntryPlace {
        let place = EntryPlace {
            index: EntryIndex(self.entries),
            sector,
            slot: self.slot,
        };
        self.slot = self.slot.saturating_add(1);
        self.entries = self.entries.saturating_add(1);
        place
    }
}
