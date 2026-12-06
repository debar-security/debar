mod open_pages;
mod slots;

use std::cell::RefCell;
use std::rc::Rc;
use std::sync::Arc;

use debar_formats::{
    ByteStore, ChargedRoom, Limit, ProducedBytesHeld, Production, StoreError, StoreFault,
};
use debar_platform::input::{InputError, ObjectBytes};
use debar_platform::spill::{
    CHUNK_BYTES, ChunkPlace, PAGE_BYTES, PageInChunk, Seal, Slot, Spill, SpillFile, SpilledContent,
};

use crate::byte_store::open_pages::{OPEN_PAGES_BYTES, OpenPages};
use crate::byte_store::slots::Slots;

pub const CHUNK_LENGTH: u64 = 128 * 1024;
const CHUNKS_IN_MEMORY_AT_THE_TOP: usize = 2;
const MEMORY_THE_STORE_WORKS_IN: u64 = 2 * CHUNK_LENGTH + OPEN_PAGES_BYTES + SEALED_SLOT_BYTES;
const SEALED_SLOT_BYTES: u64 = 131_584;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeptBytesSettings {
    pub most_held: Option<u64>,
    pub kept_bound: Option<u64>,
}

pub struct KeptBytes {
    stack: Rc<RefCell<Stack>>,
}

impl KeptBytes {
    pub fn new(
        spill: Option<Arc<Spill>>,
        settings: KeptBytesSettings,
        held: &ProducedBytesHeld,
    ) -> Self {
        Self {
            stack: Rc::new(RefCell::new(Stack {
                spill,
                file: None,
                chunks: Vec::new(),
                extent: 0,
                units: Vec::new(),
                producing: false,
                held: held.clone(),
                settings,
                slots: Slots::default(),
                open_pages: OpenPages::default(),
                fault: None,
                chunks_held: 0,
            })),
        }
    }

    pub fn take_fault(&self) -> Option<StoreFault> {
        self.stack.borrow_mut().fault.take()
    }

    pub fn store(&self) -> Rc<dyn ByteStore> {
        Rc::new(Self {
            stack: Rc::clone(&self.stack),
        })
    }

    #[cfg(test)]
    fn chunks_spilled(&self) -> usize {
        self.stack
            .borrow()
            .chunks
            .iter()
            .filter(|chunk| matches!(chunk, Chunk::Spilled { .. }))
            .count()
    }

    #[cfg(test)]
    fn extent(&self) -> u64 {
        self.stack.borrow().extent
    }
}

impl ByteStore for KeptBytes {
    fn produce(&self) -> Result<Box<dyn Production>, StoreError> {
        let unit = self.stack.borrow_mut().begin_a_unit()?;
        Ok(Box::new(UnitBeingProduced {
            stack: Rc::clone(&self.stack),
            unit,
            finished: false,
        }))
    }

    fn memory_it_can_give_back(&self) -> u64 {
        self.stack.borrow().memory_it_can_give_back()
    }

    fn give_back_memory(&self, bytes: u64) {
        let mut stack = self.stack.borrow_mut();
        if let Err(fault) = stack.give_back_memory(bytes) {
            stack.fault.get_or_insert(fault);
        }
    }
}

struct Stack {
    spill: Option<Arc<Spill>>,
    file: Option<SpillFile>,
    chunks: Vec<Chunk>,
    extent: u64,
    units: Vec<UnitPlace>,
    producing: bool,
    held: ProducedBytesHeld,
    settings: KeptBytesSettings,
    slots: Slots,
    open_pages: OpenPages,
    fault: Option<StoreFault>,
    chunks_held: u64,
}

enum Chunk {
    InMemory {
        bytes: Box<[u8]>,
        held: Option<ChargedRoom>,
    },
    Spilled {
        slot: Slot,
        seal: Seal,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct UnitPlace {
    start: u64,
    length: u64,
    freed: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct UnitIndex(usize);

impl Stack {
    fn begin_a_unit(&mut self) -> Result<UnitIndex, StoreError> {
        if self.producing {
            return Err(StoreError::Fault(StoreFault::ProducedWhileProducing));
        }
        self.producing = true;
        self.units.push(UnitPlace {
            start: self.extent,
            length: 0,
            freed: false,
        });
        Ok(UnitIndex(self.units.len().saturating_sub(1)))
    }

    fn write(&mut self, unit: UnitIndex, bytes: &[u8]) -> Result<(), StoreError> {
        let written = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        let end = self.extent.saturating_add(written);
        if let Some(kept_bound) = self.settings.kept_bound
            && end > kept_bound
        {
            return Err(StoreError::Fault(StoreFault::BoundExceeded { kept_bound }));
        }
        let mut rest = bytes;
        while !rest.is_empty() {
            let (index, within) = chunk_of(self.extent);
            let Some(Chunk::InMemory { bytes: chunk, .. }) = self.chunks.get_mut(index) else {
                self.make_writable(index)?;
                continue;
            };
            let free = chunk.get_mut(within..).unwrap_or_default();
            let copied = free.len().min(rest.len());
            let (now, later) = rest.split_at(copied);
            if let Some(into) = free.get_mut(..copied) {
                into.copy_from_slice(now);
            }
            rest = later;
            self.extent = self
                .extent
                .saturating_add(u64::try_from(copied).unwrap_or(u64::MAX));
        }
        if let Some(place) = self.units.get_mut(unit.0) {
            place.length = place.length.saturating_add(written);
        }
        Ok(())
    }

    fn settle_below_the_top(&mut self) -> Result<(), StoreError> {
        let below_the_top = self
            .chunks
            .len()
            .saturating_sub(CHUNKS_IN_MEMORY_AT_THE_TOP);
        for index in 0..below_the_top {
            if matches!(
                self.chunks.get(index),
                Some(Chunk::InMemory { held: None, .. })
            ) {
                self.settle(index)?;
            }
        }
        Ok(())
    }

    fn settle(&mut self, index: usize) -> Result<(), StoreError> {
        if self.room_to_hold_a_chunk() {
            if let Some(Chunk::InMemory { held, .. }) = self.chunks.get_mut(index) {
                *held = Some(ChargedRoom::charged_to(&self.held, CHUNK_LENGTH));
                self.chunks_held = self.chunks_held.saturating_add(1);
            }
            return Ok(());
        }
        self.spill_chunk(index)
    }

    fn spill_chunk(&mut self, index: usize) -> Result<(), StoreError> {
        self.open_the_spill_file()?;
        let slot = self.slots.take();
        let (Some(file), Some(Chunk::InMemory { bytes, held })) =
            (self.file.as_mut(), self.chunks.get(index))
        else {
            return Ok(());
        };
        let was_held = held.is_some();
        let seal = file
            .seal_chunk(slot, place_of(index), bytes)
            .map_err(|error| StoreError::Fault(StoreFault::SpillNotWritten(error)))?;
        if let Some(chunk) = self.chunks.get_mut(index) {
            *chunk = Chunk::Spilled { slot, seal };
        }
        if was_held {
            self.chunks_held = self.chunks_held.saturating_sub(1);
        }
        Ok(())
    }

    fn memory_it_can_give_back(&self) -> u64 {
        if self.spill.is_none() {
            return 0;
        }
        self.chunks_held.saturating_mul(CHUNK_LENGTH)
    }

    fn give_back_memory(&mut self, bytes: u64) -> Result<(), StoreFault> {
        if self.spill.is_none() {
            return Ok(());
        }
        let mut given_back = 0u64;
        for index in 0..self.chunks.len() {
            if given_back >= bytes {
                break;
            }
            if matches!(
                self.chunks.get(index),
                Some(Chunk::InMemory { held: Some(_), .. })
            ) {
                match self.spill_chunk(index) {
                    Ok(()) => {}
                    Err(StoreError::Fault(fault)) => return Err(fault),
                    Err(StoreError::Refused(_)) => return Ok(()),
                }
                given_back = given_back.saturating_add(CHUNK_LENGTH);
            }
        }
        Ok(())
    }

    fn room_to_hold_a_chunk(&self) -> bool {
        self.settings.most_held.is_none_or(|most| {
            self.held
                .bytes()
                .checked_add(CHUNK_LENGTH)
                .and_then(|held| held.checked_add(MEMORY_THE_STORE_WORKS_IN))
                .is_some_and(|held| held <= most)
        })
    }

    fn open_the_spill_file(&mut self) -> Result<(), StoreError> {
        if self.file.is_some() {
            return Ok(());
        }
        let Some(spill) = &self.spill else {
            return Err(StoreError::Refused(Limit::MostProducedBytesHeld));
        };
        let file = spill
            .file_for_a_scan()
            .map_err(|error| StoreError::Fault(StoreFault::SpillNotSetUp(error)))?;
        self.file = Some(file);
        Ok(())
    }

    fn make_writable(&mut self, index: usize) -> Result<(), StoreError> {
        match self.chunks.get(index) {
            None => {
                self.chunks.push(Chunk::InMemory {
                    bytes: vec![0; CHUNK_BYTES].into_boxed_slice(),
                    held: None,
                });
                self.settle_below_the_top()
            }
            Some(&Chunk::Spilled { slot, seal }) => {
                let mut bytes = vec![0; CHUNK_BYTES].into_boxed_slice();
                if let Some(file) = self.file.as_mut() {
                    file.open_chunk(slot, place_of(index), seal, &mut bytes)
                        .map_err(|error| StoreError::Fault(StoreFault::SpillUnreadable(error)))?;
                }
                self.slots.give_back(slot);
                if let Some(chunk) = self.chunks.get_mut(index) {
                    *chunk = Chunk::InMemory { bytes, held: None };
                }
                Ok(())
            }
            Some(Chunk::InMemory { .. }) => Ok(()),
        }
    }

    fn finish(&mut self) {
        self.producing = false;
    }

    fn free(&mut self, unit: UnitIndex) {
        if let Some(place) = self.units.get_mut(unit.0) {
            place.freed = true;
        }
        while let Some(top) = self.units.last().filter(|top| top.freed) {
            self.extent = top.start;
            self.units.pop();
        }
        let chunks_used = self.extent.div_ceil(CHUNK_LENGTH);
        let chunks_used = usize::try_from(chunks_used).unwrap_or(usize::MAX);
        for dropped in self.chunks.drain(chunks_used.min(self.chunks.len())..) {
            match dropped {
                Chunk::Spilled { slot, .. } => self.slots.give_back(slot),
                Chunk::InMemory { held: Some(_), .. } => {
                    self.chunks_held = self.chunks_held.saturating_sub(1);
                }
                Chunk::InMemory { held: None, .. } => {}
            }
        }
    }

    fn read(&mut self, at: u64, into: &mut [u8]) -> Result<(), InputError> {
        let mut at = at;
        let mut filled = 0usize;
        while let Some(rest) = into.get_mut(filled..).filter(|rest| !rest.is_empty()) {
            let (index, within) = chunk_of(at);
            let copied = match self.chunks.get(index) {
                Some(Chunk::InMemory { bytes, .. }) => {
                    let available = bytes.get(within..).unwrap_or_default();
                    let copied = available.len().min(rest.len());
                    if let (Some(to), Some(from)) =
                        (rest.get_mut(..copied), available.get(..copied))
                    {
                        to.copy_from_slice(from);
                    }
                    copied
                }
                Some(&Chunk::Spilled { slot, seal }) => {
                    self.read_spilled(index, slot, seal, within, rest)?
                }
                None => 0,
            };
            if copied == 0 {
                return Err(InputError::BeyondTheEnd {
                    offset: at,
                    wanted: u64::try_from(rest.len()).unwrap_or(u64::MAX),
                    length: self.extent,
                });
            }
            filled = filled.saturating_add(copied);
            at = at.saturating_add(u64::try_from(copied).unwrap_or(u64::MAX));
        }
        Ok(())
    }

    fn read_spilled(
        &mut self,
        index: usize,
        slot: Slot,
        seal: Seal,
        within: usize,
        into: &mut [u8],
    ) -> Result<usize, InputError> {
        let page_index = within.checked_div(PAGE_BYTES).unwrap_or(0);
        let within_the_page = within.checked_rem(PAGE_BYTES).unwrap_or(0);
        let Some(page) = PageInChunk::new(page_index) else {
            return Ok(0);
        };
        let file = &mut self.file;
        let opened = self
            .open_pages
            .page(seal, page, |bytes| match file.as_mut() {
                Some(file) => file.open_page(slot, place_of(index), seal, page, bytes),
                None => Ok(()),
            });
        let page_bytes = opened.map_err(InputError::SpillUnreadable)?;
        let available = page_bytes.get(within_the_page..).unwrap_or_default();
        let copied = available.len().min(into.len());
        if let (Some(to), Some(from)) = (into.get_mut(..copied), available.get(..copied)) {
            to.copy_from_slice(from);
        }
        Ok(copied)
    }
}

fn chunk_of(at: u64) -> (usize, usize) {
    let index = at.checked_div(CHUNK_LENGTH).unwrap_or(0);
    let within = at.checked_rem(CHUNK_LENGTH).unwrap_or(0);
    (
        usize::try_from(index).unwrap_or(usize::MAX),
        usize::try_from(within).unwrap_or(0),
    )
}

fn place_of(index: usize) -> ChunkPlace {
    ChunkPlace {
        content: SpilledContent::Stack,
        chunk: u64::try_from(index).unwrap_or(u64::MAX),
    }
}

struct UnitBeingProduced {
    stack: Rc<RefCell<Stack>>,
    unit: UnitIndex,
    finished: bool,
}

impl Production for UnitBeingProduced {
    fn write(&mut self, bytes: &[u8]) -> Result<(), StoreError> {
        self.stack.borrow_mut().write(self.unit, bytes)
    }

    fn length(&self) -> u64 {
        self.stack
            .borrow()
            .units
            .get(self.unit.0)
            .map_or(0, |place| place.length)
    }

    fn finished(mut self: Box<Self>) -> Rc<dyn ObjectBytes> {
        self.finished = true;
        let mut stack = self.stack.borrow_mut();
        stack.finish();
        let place = stack.units.get(self.unit.0).copied().unwrap_or(UnitPlace {
            start: 0,
            length: 0,
            freed: false,
        });
        drop(stack);
        Rc::new(KeptUnit {
            stack: Rc::clone(&self.stack),
            unit: self.unit,
            start: place.start,
            length: place.length,
        })
    }
}

impl Drop for UnitBeingProduced {
    fn drop(&mut self) {
        if !self.finished {
            let mut stack = self.stack.borrow_mut();
            stack.finish();
            stack.free(self.unit);
        }
    }
}

struct KeptUnit {
    stack: Rc<RefCell<Stack>>,
    unit: UnitIndex,
    start: u64,
    length: u64,
}

impl ObjectBytes for KeptUnit {
    fn length(&self) -> u64 {
        self.length
    }

    fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        let wanted = u64::try_from(into.len()).unwrap_or(u64::MAX);
        let within = offset
            .checked_add(wanted)
            .is_some_and(|end| end <= self.length);
        if !within {
            return Err(InputError::BeyondTheEnd {
                offset,
                wanted,
                length: self.length,
            });
        }
        self.stack
            .borrow_mut()
            .read(self.start.saturating_add(offset), into)
    }
}

impl Drop for KeptUnit {
    fn drop(&mut self) {
        self.stack.borrow_mut().free(self.unit);
    }
}

#[cfg(test)]
mod tests;
