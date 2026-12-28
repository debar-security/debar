mod open_pages;
mod program_buffers;
mod slots;

use std::cell::{Cell, OnceCell, RefCell};
use std::rc::{Rc, Weak};
use std::sync::Arc;

use debar_formats::{
    ByteStore, ChargedRoom, Limit, ProducedBytesHeld, Production, ProgramBuffer, ProgramBuffers,
    StoreError, StoreFault,
};
use debar_matching::{DecodingWork, WorkMeter};
use debar_platform::input::{InputError, ObjectBytes};
use debar_platform::spill::{
    CHUNK_BYTES, ChunkPlace, PAGE_BYTES, PAGES_PER_CHUNK, PageInChunk, Seal, Slot, SpillFile,
    SpillReadError, SpilledContent,
};

use crate::byte_store::open_pages::OpenPages;
use crate::byte_store::program_buffers::BufferPages;
use crate::byte_store::slots::Slots;
use crate::peak_memory::widened;
use crate::process_spill::ProcessSpill;

pub const CHUNK_LENGTH: u64 = widened(CHUNK_BYTES);
const CHUNKS_IN_MEMORY_AT_THE_TOP: usize = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeptBytesSettings {
    pub most_held: Option<u64>,
    pub kept_bound: Option<u64>,
    pub refused_past: Option<u64>,
    pub most_buffer_bytes: Option<u64>,
    pub largest_buffer: Option<u64>,
    pub pages_kept_open: usize,
    pub most_chunks_spilled: Option<u64>,
}

#[derive(Clone)]
pub enum WhenMemoryIsFull {
    Spill(Arc<ProcessSpill>),
    Refuse(Limit),
}

pub struct KeptBytes {
    stack: OnceCell<Rc<SharedStack>>,
    when_full: WhenMemoryIsFull,
    settings: KeptBytesSettings,
    held: ProducedBytesHeld,
    work: RefCell<WorkMeter>,
}

struct SharedStack {
    itself: Weak<SharedStack>,
    stack: RefCell<Stack>,
    faulted: Cell<bool>,
}

impl KeptBytes {
    pub fn new(
        when_full: WhenMemoryIsFull,
        settings: KeptBytesSettings,
        held: &ProducedBytesHeld,
        work: WorkMeter,
    ) -> Self {
        Self {
            stack: OnceCell::new(),
            when_full,
            settings,
            held: held.clone(),
            work: RefCell::new(work),
        }
    }

    pub fn charge_to(&self, work: WorkMeter) -> WorkMeter {
        if let Some(stack) = self.stack.get() {
            stack.stack.borrow_mut().work = work.clone();
        }
        self.work.replace(work)
    }

    pub fn make_room_for_admitted(&self, bytes: u64) -> Result<(), StoreFault> {
        self.stack.get().map_or(Ok(()), |stack| {
            stack.stack.borrow_mut().give_back_memory(bytes)
        })
    }

    pub fn most_bytes_kept(&self) -> u64 {
        self.stack
            .get()
            .map_or(0, |stack| stack.stack.borrow().most_bytes_kept)
    }

    pub fn pages_opened_from_the_spill(&self) -> u64 {
        self.stack.get().map_or(0, |stack| {
            stack.stack.borrow().pages_opened_from_the_spill.get()
        })
    }

    pub fn take_fault(&self) -> Option<StoreFault> {
        let stack = self.stack.get()?;
        if !stack.faulted.replace(false) {
            return None;
        }
        stack.stack.borrow_mut().fault.take()
    }

    fn stack(&self) -> &Rc<SharedStack> {
        self.stack.get_or_init(|| {
            Rc::new_cyclic(|itself| SharedStack {
                itself: itself.clone(),
                faulted: Cell::new(false),
                stack: RefCell::new(Stack {
                    when_full: self.when_full.clone(),
                    spilled: None,
                    chunks: Vec::new(),
                    extent: 0,
                    most_bytes_kept: 0,
                    units: Vec::new(),
                    producing: false,
                    residence: Residence::HeldWhileThereIsRoom,
                    held: self.held.clone(),
                    work: self.work.borrow().clone(),
                    work_of_the_unit_produced: None,
                    pages_opened_from_the_spill: Cell::new(0),
                    settings: self.settings,
                    fault: None,
                    chunks_held: 0,
                    buffers: BufferPages::default(),
                    lowest_chunk_that_may_be_held: 0,
                    #[cfg(test)]
                    spills_fail_on_a_full_disk: false,
                    #[cfg(test)]
                    chunks_visited_giving_back: 0,
                }),
            })
        })
    }

    #[cfg(test)]
    fn chunk_spilled_and_read_back(&self, index: usize) -> Option<Vec<u8>> {
        let mut stack = self.stack.get()?.stack.borrow_mut();
        stack.spill_chunk(index).ok()?;
        stack.make_writable(index).ok()?;
        match stack.chunks.get(index) {
            Some(Chunk::InMemory { bytes, .. }) => Some(bytes.clone()),
            Some(Chunk::Spilled { .. }) | None => None,
        }
    }

    #[cfg(test)]
    fn chunks_spilled(&self) -> usize {
        self.stack.get().map_or(0, |stack| {
            stack
                .stack
                .borrow()
                .chunks
                .iter()
                .filter(|chunk| matches!(chunk, Chunk::Spilled { .. }))
                .count()
        })
    }

    #[cfg(test)]
    fn chunks_visited_giving_back(&self) -> u64 {
        self.stack
            .get()
            .map_or(0, |stack| stack.stack.borrow().chunks_visited_giving_back)
    }

    #[cfg(test)]
    fn failing_every_spill_on_a_full_disk(&self) {
        self.stack().stack.borrow_mut().spills_fail_on_a_full_disk = true;
    }

    #[cfg(test)]
    fn spills_succeeding_again(&self) {
        self.stack().stack.borrow_mut().spills_fail_on_a_full_disk = false;
    }

    #[cfg(test)]
    fn extent(&self) -> u64 {
        self.stack
            .get()
            .map_or(0, |stack| stack.stack.borrow().extent)
    }
}

impl Drop for KeptBytes {
    fn drop(&mut self) {
        if let Some(stack) = self.stack.get() {
            stack.stack.borrow_mut().spilled = None;
        }
    }
}

impl ByteStore for KeptBytes {
    fn produce(&self) -> Result<Box<dyn Production>, StoreError> {
        self.stack().produce(Residence::HeldWhileThereIsRoom, None)
    }

    fn produce_out_of_memory(&self) -> Result<Box<dyn Production>, StoreError> {
        self.stack()
            .produce(Residence::OutOfMemoryOnceSettled, None)
    }

    fn memory_it_can_give_back(&self) -> u64 {
        self.stack
            .get()
            .map_or(0, |stack| stack.stack.borrow().memory_it_can_give_back())
    }

    fn give_back_memory(&self, bytes: u64) {
        if let Some(stack) = self.stack.get() {
            stack.give_back_memory(bytes);
        }
    }
}

pub struct KeptBytesMeteredBy<'k> {
    pub kept: &'k KeptBytes,
    pub work: WorkMeter,
}

impl ByteStore for KeptBytesMeteredBy<'_> {
    fn produce(&self) -> Result<Box<dyn Production>, StoreError> {
        self.kept
            .stack()
            .produce(Residence::HeldWhileThereIsRoom, Some(self.work.clone()))
    }

    fn produce_out_of_memory(&self) -> Result<Box<dyn Production>, StoreError> {
        self.kept
            .stack()
            .produce(Residence::OutOfMemoryOnceSettled, Some(self.work.clone()))
    }

    fn memory_it_can_give_back(&self) -> u64 {
        self.kept.memory_it_can_give_back()
    }

    fn give_back_memory(&self, bytes: u64) {
        self.kept.give_back_memory(bytes);
    }
}

impl ProgramBuffers for KeptBytes {
    fn allocate(&self, length: u32) -> Result<ProgramBuffer, StoreError> {
        self.stack().stack.borrow_mut().allocate_buffer(length)
    }

    fn read(&self, buffer: ProgramBuffer, at: u32, into: &mut [u8]) -> Result<(), StoreError> {
        self.stack()
            .stack
            .borrow_mut()
            .read_buffer(buffer, at, into)
    }

    fn write(&self, buffer: ProgramBuffer, at: u32, bytes: &[u8]) -> Result<(), StoreError> {
        self.stack()
            .stack
            .borrow_mut()
            .write_buffer(buffer, at, bytes)
    }

    fn free_from(&self, first: ProgramBuffer) {
        if let Some(stack) = self.stack.get() {
            stack.stack.borrow_mut().free_buffers_from(first);
        }
    }
}

impl SharedStack {
    fn produce(
        &self,
        residence: Residence,
        metered_by: Option<WorkMeter>,
    ) -> Result<Box<dyn Production>, StoreError> {
        let Some(stack) = self.itself.upgrade() else {
            return Err(StoreError::Fault(StoreFault::ProducedWhileProducing));
        };
        let unit = self
            .stack
            .borrow_mut()
            .begin_a_unit(residence, metered_by)?;
        Ok(Box::new(UnitBeingProduced {
            stack,
            unit,
            finished: false,
            not_kept: None,
        }))
    }

    fn give_back_memory(&self, bytes: u64) {
        let optional = self.stack.borrow_mut().give_back_memory(bytes);
        drop(optional);
    }

    fn record_the_fault(&self, fault: StoreFault) {
        self.stack.borrow_mut().fault.get_or_insert(fault);
        self.faulted.set(true);
    }
}

struct Stack {
    when_full: WhenMemoryIsFull,
    spilled: Option<Box<Spilled>>,
    chunks: Vec<Chunk>,
    extent: u64,
    most_bytes_kept: u64,
    units: Vec<UnitPlace>,
    producing: bool,
    residence: Residence,
    held: ProducedBytesHeld,
    work: WorkMeter,
    work_of_the_unit_produced: Option<WorkMeter>,
    pages_opened_from_the_spill: Cell<u64>,
    settings: KeptBytesSettings,
    fault: Option<StoreFault>,
    chunks_held: u64,
    buffers: BufferPages,
    lowest_chunk_that_may_be_held: usize,
    #[cfg(test)]
    spills_fail_on_a_full_disk: bool,
    #[cfg(test)]
    chunks_visited_giving_back: u64,
}

struct Spilled {
    file: SpillFile,
    slots: Slots,
    open_pages: OpenPages,
}

enum Chunk {
    InMemory {
        bytes: Vec<u8>,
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Residence {
    HeldWhileThereIsRoom,
    OutOfMemoryOnceSettled,
}

impl Stack {
    fn begin_a_unit(
        &mut self,
        residence: Residence,
        metered_by: Option<WorkMeter>,
    ) -> Result<UnitIndex, StoreError> {
        if self.producing {
            return Err(StoreError::Fault(StoreFault::ProducedWhileProducing));
        }
        self.producing = true;
        self.residence = residence;
        self.work_of_the_unit_produced = metered_by;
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
        let kept = end.saturating_add(self.buffers.bytes_reserved_in_whole_chunks());
        if let Some(kept_bound) = self.settings.kept_bound
            && kept > kept_bound
        {
            return Err(StoreError::Fault(StoreFault::BoundExceeded { kept_bound }));
        }
        if self
            .settings
            .refused_past
            .is_some_and(|refused_past| kept > refused_past)
        {
            return Err(StoreError::Refused(Limit::SpillSpace));
        }
        self.work_of_producing()
            .charge_decoding(DecodingWork::Kept { bytes: written });
        let mut rest = bytes;
        while !rest.is_empty() {
            let (index, within) = chunk_of(self.extent);
            let Some(Chunk::InMemory { bytes: chunk, .. }) = self.chunks.get_mut(index) else {
                self.make_writable(index)?;
                continue;
            };
            chunk.resize(within, 0);
            let copied = CHUNK_BYTES.saturating_sub(within).min(rest.len());
            let (now, later) = rest.split_at(copied);
            chunk.extend_from_slice(now);
            rest = later;
            self.extent = self
                .extent
                .saturating_add(u64::try_from(copied).unwrap_or(u64::MAX));
            self.most_bytes_kept = self.most_bytes_kept.max(self.extent);
        }
        if let Some(place) = self.units.get_mut(unit.0) {
            place.length = place.length.saturating_add(written);
        }
        Ok(())
    }

    fn work_of_producing(&self) -> &WorkMeter {
        self.work_of_the_unit_produced
            .as_ref()
            .unwrap_or(&self.work)
    }

    fn settle_the_chunk_that_left_the_top(&mut self) -> Result<(), StoreError> {
        let Some(left_the_top) = self
            .chunks
            .len()
            .checked_sub(CHUNKS_IN_MEMORY_AT_THE_TOP.saturating_add(1))
        else {
            return Ok(());
        };
        if matches!(
            self.chunks.get(left_the_top),
            Some(Chunk::InMemory { held: None, .. })
        ) {
            self.settle(left_the_top)?;
        }
        Ok(())
    }

    fn settle(&mut self, index: usize) -> Result<(), StoreError> {
        let spilled_first = match self.residence {
            Residence::HeldWhileThereIsRoom => false,
            Residence::OutOfMemoryOnceSettled => self.room_to_spill_a_chunk(),
        };
        if !spilled_first && self.room_to_hold_a_chunk() {
            if let Some(Chunk::InMemory { held, .. }) = self.chunks.get_mut(index) {
                *held = Some(ChargedRoom::charged_to(&self.held, CHUNK_LENGTH));
                self.chunks_held = self.chunks_held.saturating_add(1);
                self.lowest_chunk_that_may_be_held = self.lowest_chunk_that_may_be_held.min(index);
            }
            return Ok(());
        }
        match self.when_full {
            WhenMemoryIsFull::Spill(_) => self.spill_chunk(index),
            WhenMemoryIsFull::Refuse(limit) => Err(self.refused_room(limit)),
        }
    }

    fn refused_room(&self, limit: Limit) -> StoreError {
        self.held.refuses_room();
        StoreError::Refused(limit)
    }

    fn spill_chunk(&mut self, index: usize) -> Result<(), StoreError> {
        if !self.room_to_spill_a_chunk() {
            return Err(StoreError::Refused(Limit::SpillSpace));
        }
        self.open_the_spill_file()?;
        if let Some(Chunk::InMemory { bytes, .. }) = self.chunks.get_mut(index) {
            bytes.resize(CHUNK_BYTES, 0);
        }
        let (Some(spilled), Some(Chunk::InMemory { bytes, held })) =
            (self.spilled.as_deref_mut(), self.chunks.get(index))
        else {
            return Ok(());
        };
        let slot = spilled.slots.take();
        let was_held = held.is_some();
        #[cfg(test)]
        let sealed = if self.spills_fail_on_a_full_disk {
            Err(debar_platform::spill::SpillWriteError::DiskFull {
                reason: std::io::Error::from(std::io::ErrorKind::StorageFull),
            })
        } else {
            spilled.file.seal_chunk(slot, place_of(index), bytes)
        };
        #[cfg(not(test))]
        let sealed = spilled.file.seal_chunk(slot, place_of(index), bytes);
        let seal = match sealed {
            Ok(seal) => seal,
            Err(error) => {
                spilled.slots.give_back(slot);
                return Err(StoreError::Fault(StoreFault::SpillNotWritten(error)));
            }
        };
        if let Some(chunk) = self.chunks.get_mut(index) {
            *chunk = Chunk::Spilled { slot, seal };
        }
        if was_held {
            self.chunks_held = self.chunks_held.saturating_sub(1);
        }
        Ok(())
    }

    fn memory_it_can_give_back(&self) -> u64 {
        match self.when_full {
            WhenMemoryIsFull::Spill(_) => self
                .chunks_held
                .min(self.chunks_the_spill_can_still_take())
                .saturating_mul(CHUNK_LENGTH),
            WhenMemoryIsFull::Refuse(_) => 0,
        }
    }

    fn give_back_memory(&mut self, bytes: u64) -> Result<(), StoreFault> {
        let mut given_back = 0u64;
        let mut index = self.lowest_chunk_that_may_be_held;
        while given_back < bytes && index < self.chunks.len() {
            #[cfg(test)]
            {
                self.chunks_visited_giving_back = self.chunks_visited_giving_back.saturating_add(1);
            }
            if matches!(
                self.chunks.get(index),
                Some(Chunk::InMemory { held: Some(_), .. })
            ) {
                let spilled = self.spill_chunk(index);
                if spilled.is_err() {
                    self.lowest_chunk_that_may_be_held = index;
                }
                match spilled {
                    Ok(()) => {}
                    Err(StoreError::Fault(fault)) => return Err(fault),
                    Err(StoreError::Refused(_)) => return Ok(()),
                }
                given_back = given_back.saturating_add(CHUNK_LENGTH);
            }
            index = index.saturating_add(1);
        }
        self.lowest_chunk_that_may_be_held = index;
        Ok(())
    }

    const fn limit_when_full(&self) -> Limit {
        match self.when_full {
            WhenMemoryIsFull::Spill(_) => Limit::MostProducedBytesHeld,
            WhenMemoryIsFull::Refuse(limit) => limit,
        }
    }

    fn room_charged_for_a_chunk(&mut self) -> Result<ChargedRoom, StoreError> {
        if !self.room_to_hold_a_chunk() {
            return Err(self.refused_room(self.limit_when_full()));
        }
        self.chunks_held = self.chunks_held.saturating_add(1);
        Ok(ChargedRoom::charged_to(&self.held, CHUNK_LENGTH))
    }

    fn room_to_spill_a_chunk(&self) -> bool {
        self.chunks_the_spill_can_still_take() > 0
    }

    fn chunks_the_spill_can_still_take(&self) -> u64 {
        let Some(most) = self.settings.most_chunks_spilled else {
            return u64::MAX;
        };
        self.spilled
            .as_deref()
            .map_or(most, |spilled| spilled.slots.left_within(most))
    }

    fn room_to_hold_a_chunk(&self) -> bool {
        self.settings.most_held.is_none_or(|most| {
            self.held
                .bytes()
                .checked_add(CHUNK_LENGTH)
                .is_some_and(|held| held <= most)
        })
    }

    fn open_the_spill_file(&mut self) -> Result<(), StoreError> {
        if self.spilled.is_some() {
            return Ok(());
        }
        let WhenMemoryIsFull::Spill(spill) = &self.when_full else {
            return Err(StoreError::Refused(self.limit_when_full()));
        };
        let file = spill.file_for_a_scan().map_err(StoreError::Fault)?;
        self.spilled = Some(Box::new(Spilled {
            file,
            slots: Slots::default(),
            open_pages: OpenPages::keeping(self.settings.pages_kept_open),
        }));
        Ok(())
    }

    fn make_writable(&mut self, index: usize) -> Result<(), StoreError> {
        match self.chunks.get(index) {
            None => {
                let held = match self.when_full {
                    WhenMemoryIsFull::Spill(_) => None,
                    WhenMemoryIsFull::Refuse(_) => Some(self.room_charged_for_a_chunk()?),
                };
                self.chunks.push(Chunk::InMemory {
                    bytes: Vec::with_capacity(CHUNK_BYTES),
                    held,
                });
                self.settle_the_chunk_that_left_the_top()
            }
            Some(&Chunk::Spilled { slot, seal }) => {
                let mut bytes = vec![0; CHUNK_BYTES];
                if let Some(spilled) = self.spilled.as_deref_mut() {
                    opened_from_the_spill(
                        self.work_of_the_unit_produced
                            .as_ref()
                            .unwrap_or(&self.work),
                        &self.pages_opened_from_the_spill,
                        PAGES_IN_A_CHUNK,
                        || {
                            spilled
                                .file
                                .open_chunk(slot, place_of(index), seal, &mut bytes)
                        },
                    )
                    .map_err(OpeningFailure::while_writing)?;
                    spilled.slots.give_back(slot);
                }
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
        self.residence = Residence::HeldWhileThereIsRoom;
        self.work_of_the_unit_produced = None;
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
                Chunk::Spilled { slot, .. } => {
                    if let Some(spilled) = self.spilled.as_deref_mut() {
                        spilled.slots.give_back(slot);
                    }
                }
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
        let Some(Spilled {
            file, open_pages, ..
        }) = self.spilled.as_deref_mut()
        else {
            return Ok(0);
        };
        let work = &self.work;
        let pages_opened = &self.pages_opened_from_the_spill;
        let mut opened_uncharged = Vec::new();
        let page_bytes: &[u8] = if work.charging() {
            open_pages
                .page(seal, page, |bytes| {
                    opened_from_the_spill(work, pages_opened, 1, || {
                        file.open_page(slot, place_of(index), seal, page, bytes)
                    })
                })
                .map_err(OpeningFailure::while_reading)?
        } else if let Some(open) = open_pages.already_open(seal, page) {
            open
        } else {
            opened_uncharged.resize(PAGE_BYTES, 0);
            opened_from_the_spill(work, pages_opened, 1, || {
                file.open_page(slot, place_of(index), seal, page, &mut opened_uncharged)
            })
            .map_err(OpeningFailure::while_reading)?;
            &opened_uncharged
        };
        let available = page_bytes.get(within_the_page..).unwrap_or_default();
        let copied = available.len().min(into.len());
        if let (Some(to), Some(from)) = (into.get_mut(..copied), available.get(..copied)) {
            to.copy_from_slice(from);
        }
        Ok(copied)
    }
}

const PAGES_IN_A_CHUNK: u64 = widened(PAGES_PER_CHUNK);

enum OpeningFailure {
    WorkSpent,
    Unreadable(SpillReadError),
}

impl OpeningFailure {
    fn while_reading(self) -> InputError {
        match self {
            Self::WorkSpent => InputError::WorkSpent,
            Self::Unreadable(error) => InputError::SpillUnreadable(error),
        }
    }

    fn while_writing(self) -> StoreError {
        match self {
            Self::WorkSpent => StoreError::Refused(Limit::ScanTime),
            Self::Unreadable(error) => StoreError::Fault(StoreFault::SpillUnreadable(error)),
        }
    }
}

fn opened_from_the_spill(
    work: &WorkMeter,
    pages_opened: &Cell<u64>,
    pages: u64,
    open: impl FnOnce() -> Result<(), SpillReadError>,
) -> Result<(), OpeningFailure> {
    work.charge_pages_opened_from_the_spill_within_the_budget(pages)
        .map_err(|_| OpeningFailure::WorkSpent)?;
    if work.charging() {
        pages_opened.set(pages_opened.get().saturating_add(pages));
    }
    open().map_err(OpeningFailure::Unreadable)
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
    stack: Rc<SharedStack>,
    unit: UnitIndex,
    finished: bool,
    not_kept: Option<StoreFault>,
}

impl Production for UnitBeingProduced {
    fn write(&mut self, bytes: &[u8]) -> Result<(), StoreError> {
        if self.not_kept.is_some() {
            return Ok(());
        }
        match self.stack.stack.borrow_mut().write(self.unit, bytes) {
            Err(StoreError::Fault(fault)) => {
                self.not_kept = Some(fault);
                Ok(())
            }
            written => written,
        }
    }

    fn length(&self) -> u64 {
        self.stack
            .stack
            .borrow()
            .units
            .get(self.unit.0)
            .map_or(0, |place| place.length)
    }

    fn read_back(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        let mut stack = self.stack.stack.borrow_mut();
        let place = stack.units.get(self.unit.0).copied();
        let wanted = u64::try_from(into.len()).unwrap_or(u64::MAX);
        let length = place.map_or(0, |place| place.length);
        let within = offset.checked_add(wanted).is_some_and(|end| end <= length);
        let Some(place) = place.filter(|_| within && self.not_kept.is_none()) else {
            return Err(InputError::BeyondTheEnd {
                offset,
                wanted,
                length,
            });
        };
        stack.read(place.start.saturating_add(offset), into)
    }

    fn kept_whole(&self) -> Result<(), &StoreFault> {
        self.not_kept.as_ref().map_or(Ok(()), Err)
    }

    fn finished(mut self: Box<Self>) -> Rc<dyn ObjectBytes> {
        self.finished = true;
        let mut stack = self.stack.stack.borrow_mut();
        stack.finish();
        let place = stack.units.get(self.unit.0).copied().unwrap_or(UnitPlace {
            start: 0,
            length: 0,
            freed: false,
        });
        drop(stack);
        let kept = self.not_kept.is_none();
        if let Some(fault) = self.not_kept.take() {
            self.stack.record_the_fault(fault);
        }
        Rc::new(KeptUnit {
            stack: Rc::clone(&self.stack),
            unit: self.unit,
            start: place.start,
            length: place.length,
            kept,
        })
    }
}

impl Drop for UnitBeingProduced {
    fn drop(&mut self) {
        if !self.finished {
            let mut stack = self.stack.stack.borrow_mut();
            stack.finish();
            stack.free(self.unit);
        }
    }
}

struct KeptUnit {
    stack: Rc<SharedStack>,
    unit: UnitIndex,
    start: u64,
    length: u64,
    kept: bool,
}

impl ObjectBytes for KeptUnit {
    fn length(&self) -> u64 {
        self.length
    }

    fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        let wanted = u64::try_from(into.len()).unwrap_or(u64::MAX);
        if !self.kept {
            return Err(InputError::BeyondTheEnd {
                offset,
                wanted,
                length: self.length,
            });
        }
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
            .stack
            .borrow_mut()
            .read(self.start.saturating_add(offset), into)
    }
}

impl Drop for KeptUnit {
    fn drop(&mut self) {
        self.stack.stack.borrow_mut().free(self.unit);
    }
}

#[cfg(test)]
mod tests;
