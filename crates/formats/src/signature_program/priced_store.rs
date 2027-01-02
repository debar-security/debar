use super::stored_blocks::Block;
use super::work_of_a_run::{ByteWork, WorkOfARun};
use super::{RunStop, stopped_by_the_store};
use crate::program_buffers::{PagesMoved, ProgramBuffer, ProgramBuffers, bytes_in_whole_pages};

const STORE_REACHED_WORK: u64 = 3;
const PAGE_SEALED_WORK: u64 = 256;
const PAGE_OPENED_WORK: u64 = 256;

pub struct PricedStore<'b> {
    store: &'b dyn ProgramBuffers,
    pub work: WorkOfARun<'b>,
}

impl<'b> PricedStore<'b> {
    pub fn new(store: &'b dyn ProgramBuffers, work: WorkOfARun<'b>) -> Self {
        Self { store, work }
    }

    pub fn allocate(&self, length: u32) -> Result<ProgramBuffer, RunStop> {
        self.work
            .charge_bytes(ByteWork::PagesMade, bytes_in_whole_pages(length))?;
        self.store.allocate(length).map_err(stopped_by_the_store)
    }

    pub fn read(&self, from: Block, into: &mut [u8]) -> Result<(), RunStop> {
        self.charge_reaching(into.len())?;
        self.store
            .read(from.buffer, from.at, into)
            .map_err(stopped_by_the_store)
            .and_then(|moved| self.charge_pages(moved))
    }

    pub fn write(&self, to: Block, bytes: &[u8]) -> Result<(), RunStop> {
        self.charge_reaching(bytes.len())?;
        self.store
            .write(to.buffer, to.at, bytes)
            .map_err(stopped_by_the_store)
            .and_then(|moved| self.charge_pages(moved))
    }

    #[inline]
    fn charge_reaching(&self, bytes: usize) -> Result<(), RunStop> {
        let bytes = u64::try_from(bytes).unwrap_or(u64::MAX);
        self.work
            .charge(STORE_REACHED_WORK.saturating_add(ByteWork::StoreReached.units_for(bytes)))
    }

    #[inline]
    fn charge_pages(&self, moved: PagesMoved) -> Result<(), RunStop> {
        if moved == PagesMoved::NONE {
            return Ok(());
        }
        let sealed = u64::from(moved.sealed).saturating_mul(PAGE_SEALED_WORK);
        let opened = u64::from(moved.opened).saturating_mul(PAGE_OPENED_WORK);
        self.work.charge(sealed.saturating_add(opened))
    }
}
