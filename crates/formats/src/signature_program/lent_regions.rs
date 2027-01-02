use std::cell::Cell;

use super::priced_store::PricedStore;
use super::stored_blocks::Block;
use super::{RunStop, malformed};
use crate::program_buffers::ProgramBuffer;

const RECORD_BYTES: u32 = 16;
const RECORDS_IN_A_PAGE: u32 = 256;
const PAGE_BYTES: u32 = 4_096;
const RECENT: u32 = 8;
const RECENT_SLOTS: usize = 8;
const ALWAYS: u32 = 0;
const LOOKUP_WORK: u64 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Loan(u32);

impl Loan {
    pub fn from_word(word: u32) -> Option<Self> {
        (word != ALWAYS).then_some(Self(word))
    }

    pub fn word(loan: Option<Self>) -> u32 {
        loan.map_or(ALWAYS, |loan| loan.0)
    }
}

#[derive(Debug, Clone, Copy)]
pub struct LentRegion {
    pub block: Block,
    pub length: u32,
    pub loan: Option<Loan>,
}

impl LentRegion {
    fn record(self) -> [u8; 16] {
        let mut record = [0u8; 16];
        let words = [
            self.block.buffer.0,
            self.block.at,
            self.length,
            Loan::word(self.loan),
        ];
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
        let [buffer, at, length, loan] = words;
        Self {
            block: Block {
                buffer: ProgramBuffer(buffer),
                at,
            },
            length,
            loan: Loan::from_word(loan),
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

    pub fn lend(&mut self, store: &PricedStore<'_>, region: LentRegion) -> Result<u32, RunStop> {
        let index = self.count;
        store.write(self.record_place(index)?, &region.record())?;
        self.count = index.checked_add(1).ok_or_else(malformed)?;
        self.remember(index, region);
        Ok(index)
    }

    pub fn new_loan(&mut self) -> Result<Loan, RunStop> {
        self.withdrawn.push(false);
        u32::try_from(self.withdrawn.len())
            .map(Loan)
            .map_err(|_| malformed())
    }

    pub fn withdraw(&mut self, loan: Loan) {
        if let Some(withdrawn) = place_of(loan).and_then(|at| self.withdrawn.get_mut(at)) {
            *withdrawn = true;
        }
    }

    pub fn region(&self, store: &PricedStore<'_>, index: u32) -> Result<Lent, RunStop> {
        if index >= self.count {
            return Ok(Lent::NotThisNumber);
        }
        store.work.charge(LOOKUP_WORK)?;
        let region = if let Some(region) = self.remembered(index) {
            region
        } else {
            let mut record = [0u8; 16];
            store.read(self.record_place(index)?, &mut record)?;
            let region = LentRegion::of_record(&record);
            self.remember(index, region);
            region
        };
        let is_withdrawn = region
            .loan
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

    fn record_place(&self, index: u32) -> Result<Block, RunStop> {
        let buffer = usize::try_from(index / RECORDS_IN_A_PAGE)
            .ok()
            .and_then(|page| self.pages.get(page))
            .copied()
            .ok_or_else(malformed)?;
        Ok(Block {
            buffer,
            at: (index % RECORDS_IN_A_PAGE).saturating_mul(RECORD_BYTES),
        })
    }
}

fn place_of(loan: Loan) -> Option<usize> {
    usize::try_from(loan.0.checked_sub(1)?).ok()
}
