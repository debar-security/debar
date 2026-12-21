use std::collections::VecDeque;

use debar_formats::{ChargedRoom, Limit, StoreError, StoreFault};
use debar_platform::spill::{
    ChunkPlace, PAGE_BYTES, PAGES_PER_CHUNK, PageInChunk, Seal, Slot, SpilledContent,
};

use super::{CHUNK_LENGTH, OpeningFailure, Stack, opened_from_the_spill, widened};

pub const BUFFER_PAGES_KEPT_OPEN: usize = 16;
pub const PAGE_TABLE_BYTES_PER_PAGE: u64 = 32;
pub const SLOT_TABLE_BYTES_PER_CHUNK: u64 = widened(size_of::<Option<Slot>>());
pub const PAGE_LENGTH: u64 = widened(PAGE_BYTES);
pub const PAGES_IN_A_CHUNK: usize = PAGES_PER_CHUNK;

#[derive(Default)]
pub struct BufferPages {
    pages: Vec<BufferPage>,
    slots: Vec<Option<Slot>>,
    open_most_recent_first: VecDeque<usize>,
    pub(super) buffers: Vec<BufferPlace>,
    pub(super) planes: Vec<PlanePlace>,
    pub(super) pages_of_buffers: usize,
    pub(super) pages_of_planes: usize,
    pub(super) end_of_the_last_plane: Option<u64>,
}

#[derive(Clone, Copy)]
pub struct BufferPlace {
    pub first_page: usize,
    pub pages: usize,
}

#[derive(Clone, Copy)]
pub struct PlanePlace {
    pub first_byte: u64,
    pub length: u64,
    pub pages_added: usize,
}

enum BufferPage {
    Zero,
    Held {
        bytes: Box<[u8; PAGE_BYTES]>,
        _room: ChargedRoom,
    },
    Open {
        bytes: Box<[u8; PAGE_BYTES]>,
        sealed: Option<Seal>,
        written: bool,
    },
    Spilled {
        seal: Seal,
    },
}

const _: () = assert!(widened(size_of::<BufferPage>()) <= PAGE_TABLE_BYTES_PER_PAGE);

#[derive(Clone, Copy, PartialEq, Eq)]
enum Touch {
    Read,
    Write,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum TableGrowth {
    Amortised,
    Exact,
}

impl BufferPages {
    pub fn pages_reserved(&self) -> usize {
        self.pages.len()
    }

    fn bytes_reserved(&self) -> u64 {
        widened(self.pages.len()).saturating_mul(PAGE_LENGTH)
    }

    pub fn bytes_reserved_in_whole_chunks(&self) -> u64 {
        in_whole_chunks(self.bytes_reserved())
    }
}

fn place_of(page: usize) -> Result<(ChunkPlace, PageInChunk), StoreError> {
    let chunk = page.checked_div(PAGES_IN_A_CHUNK).unwrap_or(0);
    let within =
        PageInChunk::new(page.checked_rem(PAGES_IN_A_CHUNK).unwrap_or(0)).ok_or_else(not_held)?;
    Ok((
        ChunkPlace {
            content: SpilledContent::ProgramBuffers,
            chunk: widened(chunk),
        },
        within,
    ))
}

pub fn not_held() -> StoreError {
    StoreError::Fault(StoreFault::BufferNotHeld)
}

impl Stack {
    pub(super) fn reserve_pages(
        &mut self,
        more: usize,
        growth: TableGrowth,
    ) -> Result<usize, StoreError> {
        let first_page = self.buffers.pages.len();
        let reserved = first_page.checked_add(more).ok_or_else(not_held)?;
        let kept = self.extent.saturating_add(in_whole_chunks(
            widened(reserved).saturating_mul(PAGE_LENGTH),
        ));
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
        if growth == TableGrowth::Exact {
            self.buffers.pages.reserve_exact(more);
            let chunks = reserved.div_ceil(PAGES_IN_A_CHUNK);
            let slots = &mut self.buffers.slots;
            slots.reserve_exact(chunks.saturating_sub(slots.len()));
        }
        self.buffers
            .pages
            .extend(std::iter::repeat_with(|| BufferPage::Zero).take(more));
        Ok(first_page)
    }

    pub(super) fn free_pages_from(&mut self, cut: usize) {
        let pool = &mut self.buffers;
        let first_buffer_cut = pool.buffers.partition_point(|place| place.first_page < cut);
        let buffer_pages_freed = pool
            .buffers
            .drain(first_buffer_cut..)
            .fold(0usize, |freed, place| freed.saturating_add(place.pages));
        pool.pages_of_buffers = pool.pages_of_buffers.saturating_sub(buffer_pages_freed);
        let cut_byte = widened(cut).saturating_mul(PAGE_LENGTH);
        let first_plane_cut = pool
            .planes
            .partition_point(|place| place.first_byte < cut_byte);
        let plane_pages_freed = pool
            .planes
            .drain(first_plane_cut..)
            .fold(0usize, |freed, place| {
                freed.saturating_add(place.pages_added)
            });
        pool.pages_of_planes = pool.pages_of_planes.saturating_sub(plane_pages_freed);
        pool.end_of_the_last_plane = None;
        pool.pages.truncate(cut);
        pool.open_most_recent_first.retain(|page| *page < cut);
        let chunks_used = cut.div_ceil(PAGES_IN_A_CHUNK);
        let freed: Vec<Slot> = pool
            .slots
            .drain(chunks_used.min(pool.slots.len())..)
            .flatten()
            .collect();
        if let Some(spilled) = self.spilled.as_deref_mut() {
            for slot in freed {
                spilled.slots.give_back(slot);
            }
        }
    }

    pub(super) fn read_pages(&mut self, at: u64, into: &mut [u8]) -> Result<(), StoreError> {
        let mut at = usize::try_from(at).map_err(|_| not_held())?;
        let mut filled = 0usize;
        while let Some(rest) = into.get_mut(filled..).filter(|rest| !rest.is_empty()) {
            let page = at / PAGE_BYTES;
            let within = at % PAGE_BYTES;
            let taken = PAGE_BYTES.saturating_sub(within).min(rest.len());
            let to = rest.get_mut(..taken).ok_or_else(not_held)?;
            match self.touched(page, Touch::Read)? {
                Some(bytes) => {
                    to.copy_from_slice(
                        bytes
                            .get(within..within.saturating_add(taken))
                            .ok_or_else(not_held)?,
                    );
                }
                None => to.fill(0),
            }
            filled = filled.saturating_add(taken);
            at = at.checked_add(taken).ok_or_else(not_held)?;
        }
        Ok(())
    }

    pub(super) fn write_pages(&mut self, at: u64, bytes: &[u8]) -> Result<(), StoreError> {
        let mut at = usize::try_from(at).map_err(|_| not_held())?;
        let mut written = 0usize;
        while let Some(rest) = bytes.get(written..).filter(|rest| !rest.is_empty()) {
            let page = at / PAGE_BYTES;
            let within = at % PAGE_BYTES;
            let taken = PAGE_BYTES.saturating_sub(within).min(rest.len());
            let into = self
                .touched_mut(page)?
                .get_mut(within..within.saturating_add(taken))
                .ok_or_else(not_held)?;
            into.copy_from_slice(rest.get(..taken).ok_or_else(not_held)?);
            written = written.saturating_add(taken);
            at = at.checked_add(taken).ok_or_else(not_held)?;
        }
        Ok(())
    }

    fn touched(
        &mut self,
        page: usize,
        touch: Touch,
    ) -> Result<Option<&[u8; PAGE_BYTES]>, StoreError> {
        if matches!(self.buffers.pages.get(page), Some(BufferPage::Zero)) && touch == Touch::Read {
            return Ok(None);
        }
        self.make_resident(page, touch)?;
        match self.buffers.pages.get(page) {
            Some(BufferPage::Held { bytes, .. } | BufferPage::Open { bytes, .. }) => {
                Ok(Some(bytes))
            }
            Some(BufferPage::Zero | BufferPage::Spilled { .. }) | None => Err(not_held()),
        }
    }

    fn touched_mut(&mut self, page: usize) -> Result<&mut [u8; PAGE_BYTES], StoreError> {
        self.make_resident(page, Touch::Write)?;
        match self.buffers.pages.get_mut(page) {
            Some(BufferPage::Held { bytes, .. }) => Ok(bytes),
            Some(BufferPage::Open { bytes, written, .. }) => {
                *written = true;
                Ok(bytes)
            }
            Some(BufferPage::Zero | BufferPage::Spilled { .. }) | None => Err(not_held()),
        }
    }

    fn make_resident(&mut self, page: usize, touch: Touch) -> Result<(), StoreError> {
        match self.buffers.pages.get(page) {
            None => Err(not_held()),
            Some(BufferPage::Held { .. }) => Ok(()),
            Some(BufferPage::Open { .. }) => {
                self.buffers
                    .open_most_recent_first
                    .retain(|open| *open != page);
                self.buffers.open_most_recent_first.push_front(page);
                Ok(())
            }
            Some(BufferPage::Zero) => {
                let bytes = Box::new([0u8; PAGE_BYTES]);
                if self.room_to_hold_a_buffer_page() {
                    let room = ChargedRoom::charged_to(&self.held, PAGE_LENGTH);
                    self.set_page(page, BufferPage::Held { bytes, _room: room })
                } else {
                    self.open(page, bytes, None, touch)
                }
            }
            Some(&BufferPage::Spilled { seal }) => {
                let opened = self.opened_from_its_slot(page, seal)?;
                self.open(page, opened, Some(seal), touch)
            }
        }
    }

    fn set_page(&mut self, page: usize, state: BufferPage) -> Result<(), StoreError> {
        *self.buffers.pages.get_mut(page).ok_or_else(not_held)? = state;
        Ok(())
    }

    fn open(
        &mut self,
        page: usize,
        bytes: Box<[u8; PAGE_BYTES]>,
        sealed: Option<Seal>,
        touch: Touch,
    ) -> Result<(), StoreError> {
        while self.buffers.open_most_recent_first.len() >= BUFFER_PAGES_KEPT_OPEN {
            let Some(evicted) = self.buffers.open_most_recent_first.pop_back() else {
                break;
            };
            self.close(evicted)?;
        }
        self.set_page(
            page,
            BufferPage::Open {
                bytes,
                sealed,
                written: touch == Touch::Write || sealed.is_none(),
            },
        )?;
        self.buffers.open_most_recent_first.push_front(page);
        Ok(())
    }

    fn close(&mut self, page: usize) -> Result<(), StoreError> {
        let state = std::mem::replace(
            self.buffers.pages.get_mut(page).ok_or_else(not_held)?,
            BufferPage::Zero,
        );
        let closed = match state {
            BufferPage::Open {
                sealed: Some(seal),
                written: false,
                ..
            } => BufferPage::Spilled { seal },
            BufferPage::Open { bytes, .. } => BufferPage::Spilled {
                seal: self.sealed_in_its_place(page, &bytes)?,
            },
            other => other,
        };
        self.set_page(page, closed)
    }

    fn sealed_in_its_place(
        &mut self,
        page: usize,
        bytes: &[u8; PAGE_BYTES],
    ) -> Result<Seal, StoreError> {
        self.open_the_spill_file()?;
        let slot = self.slot_of(page)?;
        let (place, within) = place_of(page)?;
        let spilled = self.spilled.as_deref_mut().ok_or_else(not_held)?;
        spilled
            .file
            .seal_page(slot, place, within, bytes)
            .map_err(|error| StoreError::Fault(StoreFault::SpillNotWritten(error)))
    }

    fn slot_of(&mut self, page: usize) -> Result<Slot, StoreError> {
        let chunk = page / PAGES_IN_A_CHUNK;
        if self.buffers.slots.len() <= chunk {
            self.buffers.slots.resize(chunk.saturating_add(1), None);
        }
        if let Some(Some(slot)) = self.buffers.slots.get(chunk) {
            return Ok(*slot);
        }
        if self.chunks_the_spill_can_still_take() == 0 {
            return Err(StoreError::Refused(Limit::SpillSpace));
        }
        let spilled = self.spilled.as_deref_mut().ok_or_else(not_held)?;
        let slot = spilled.slots.take();
        let held = self.buffers.slots.get_mut(chunk).ok_or_else(not_held)?;
        *held = Some(slot);
        Ok(slot)
    }

    fn opened_from_its_slot(
        &mut self,
        page: usize,
        seal: Seal,
    ) -> Result<Box<[u8; PAGE_BYTES]>, StoreError> {
        let slot = self.slot_of(page)?;
        let (place, within) = place_of(page)?;
        let mut bytes = Box::new([0u8; PAGE_BYTES]);
        let spilled = self.spilled.as_deref_mut().ok_or_else(not_held)?;
        opened_from_the_spill(&self.work, &self.pages_opened_from_the_spill, 1, || {
            spilled
                .file
                .open_page(slot, place, seal, within, bytes.as_mut_slice())
        })
        .map_err(OpeningFailure::while_writing)?;
        Ok(bytes)
    }

    fn room_to_hold_a_buffer_page(&self) -> bool {
        self.settings.most_held.is_none_or(|most| {
            self.held
                .bytes()
                .checked_add(PAGE_LENGTH)
                .is_some_and(|held| held <= most)
        })
    }
}

pub fn in_whole_chunks(bytes: u64) -> u64 {
    bytes.div_ceil(CHUNK_LENGTH).saturating_mul(CHUNK_LENGTH)
}
