use std::cell::Cell;
use std::num::NonZeroU32;

use super::stored_blocks::Block;
use super::{RunStop, malformed, stopped_by_the_store};
use crate::program_buffers::{ProgramBuffer, ProgramBuffers};

const RECORD_BYTES: u32 = 16;
const RECORDS_IN_A_PAGE: u32 = 256;
const PAGE_BYTES: u32 = 4_096;
const RECENT: u32 = 8;
const RECENT_SLOTS: usize = 8;
const ALWAYS: u32 = 0;
const OF_THE_OBJECT: u32 = u32::MAX;
const SHARED_UNTIL_WRITTEN: u32 = u32::MAX - 1;
const REMEMBERED_WORK: u64 = 1;
const READ_AGAIN_WORK: u64 = 5;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Loan(NonZeroU32);

impl Loan {
    pub fn from_word(word: u32) -> Option<Self> {
        NonZeroU32::new(word).map(Self)
    }

    pub fn word(loan: Option<Self>) -> u32 {
        loan.map_or(ALWAYS, |loan| loan.0.get())
    }
}

#[derive(Debug, Clone, Copy)]
pub enum LentBytes {
    Block { block: Block, loan: Option<Loan> },
    OfTheObject { at: u32 },
    SharedUntilWritten(Block),
}

#[derive(Debug, Clone, Copy)]
pub struct LentRegion {
    pub bytes: LentBytes,
    pub length: u32,
}

impl LentRegion {
    fn record(self) -> [u8; 16] {
        let mut record = [0u8; 16];
        let (buffer, at, kind) = match self.bytes {
            LentBytes::Block { block, loan } => (block.buffer.0, block.at, Loan::word(loan)),
            LentBytes::OfTheObject { at } => (0, at, OF_THE_OBJECT),
            LentBytes::SharedUntilWritten(block) => {
                (block.buffer.0, block.at, SHARED_UNTIL_WRITTEN)
            }
        };
        let words = [buffer, at, self.length, kind];
        for (into, word) in record.as_chunks_mut::<4>().0.iter_mut().zip(words) {
            *into = word.to_le_bytes();
        }
        record
    }

    fn of_record(record: &[u8; 16]) -> Self {
        let mut words = [0u32; 4];
        for (word, held) in words.iter_mut().zip(record.as_chunks::<4>().0) {
            *word = u32::from_le_bytes(*held);
        }
        let [buffer, at, length, kind] = words;
        let block = Block {
            buffer: ProgramBuffer(buffer),
            at,
        };
        let bytes = match kind {
            OF_THE_OBJECT => LentBytes::OfTheObject { at },
            SHARED_UNTIL_WRITTEN => LentBytes::SharedUntilWritten(block),
            loan => LentBytes::Block {
                block,
                loan: Loan::from_word(loan),
            },
        };
        Self { bytes, length }
    }

    fn loan(self) -> Option<Loan> {
        match self.bytes {
            LentBytes::Block { loan, .. } => loan,
            LentBytes::OfTheObject { .. } | LentBytes::SharedUntilWritten(_) => None,
        }
    }
}

#[derive(Default)]
pub struct LentRegions {
    pages: Vec<ProgramBuffer>,
    count: u32,
    withdrawn: Vec<bool>,
    recent: [Cell<Option<(u32, LentRegion)>>; RECENT_SLOTS],
}

pub enum Lent {
    Known(LentRegion),
    Withdrawn,
    NotThisNumber,
}

impl LentRegions {
    pub fn needs_a_page(&self) -> bool {
        self.count.is_multiple_of(RECORDS_IN_A_PAGE)
    }

    pub fn page_bytes() -> u32 {
        PAGE_BYTES
    }

    pub fn add_page(&mut self, page: ProgramBuffer) {
        self.pages.push(page);
    }

    pub fn lend(&mut self, store: &dyn ProgramBuffers, region: LentRegion) -> Result<u32, RunStop> {
        let index = self.count;
        self.record(store, index, region)?;
        self.count = index.checked_add(1).ok_or_else(malformed)?;
        Ok(index)
    }

    pub fn record(
        &self,
        store: &dyn ProgramBuffers,
        index: u32,
        region: LentRegion,
    ) -> Result<(), RunStop> {
        let (page, at) = self.record_place(index)?;
        store
            .write(page, at, &region.record())
            .map_err(stopped_by_the_store)?;
        self.remember(index, region);
        Ok(())
    }

    pub fn new_loan(&mut self) -> Result<Loan, RunStop> {
        self.withdrawn.push(false);
        u32::try_from(self.withdrawn.len())
            .ok()
            .and_then(Loan::from_word)
            .ok_or_else(malformed)
    }

    pub fn withdraw(&mut self, loan: Loan) {
        if let Some(withdrawn) = place_of(loan).and_then(|at| self.withdrawn.get_mut(at)) {
            *withdrawn = true;
        }
    }

    pub fn holds(&self, index: u32) -> bool {
        index < self.count
    }

    pub fn lookup_work(&self, index: u32) -> u64 {
        if self.remembered(index).is_some() {
            REMEMBERED_WORK
        } else {
            READ_AGAIN_WORK
        }
    }

    pub fn region(&self, store: &dyn ProgramBuffers, index: u32) -> Result<Lent, RunStop> {
        if !self.holds(index) {
            return Ok(Lent::NotThisNumber);
        }
        let region = if let Some(region) = self.remembered(index) {
            region
        } else {
            let (page, at) = self.record_place(index)?;
            let mut record = [0u8; 16];
            store
                .read(page, at, &mut record)
                .map_err(stopped_by_the_store)?;
            let region = LentRegion::of_record(&record);
            self.remember(index, region);
            region
        };
        let is_withdrawn = region
            .loan()
            .and_then(place_of)
            .and_then(|at| self.withdrawn.get(at))
            .is_some_and(|withdrawn| *withdrawn);
        Ok(if is_withdrawn {
            Lent::Withdrawn
        } else {
            Lent::Known(region)
        })
    }

    fn recent_slot(&self, index: u32) -> Option<&Cell<Option<(u32, LentRegion)>>> {
        self.recent.get(usize::try_from(index % RECENT).ok()?)
    }

    fn remembered(&self, index: u32) -> Option<LentRegion> {
        self.recent_slot(index)?
            .get()
            .filter(|(held, _)| *held == index)
            .map(|(_, region)| region)
    }

    fn remember(&self, index: u32, region: LentRegion) {
        if let Some(slot) = self.recent_slot(index) {
            slot.set(Some((index, region)));
        }
    }

    fn record_place(&self, index: u32) -> Result<(ProgramBuffer, u32), RunStop> {
        let page = usize::try_from(index / RECORDS_IN_A_PAGE)
            .ok()
            .and_then(|page| self.pages.get(page))
            .ok_or_else(malformed)?;
        let within = (index % RECORDS_IN_A_PAGE).saturating_mul(RECORD_BYTES);
        Ok((*page, within))
    }
}

fn place_of(loan: Loan) -> Option<usize> {
    usize::try_from(loan.0.get().checked_sub(1)?).ok()
}
