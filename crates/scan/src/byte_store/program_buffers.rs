use debar_formats::{
    ChargedRoom, Limit, PagesMoved, ProgramBuffer, StoreError, StoreFault, bytes_in_whole_pages,
};
use debar_platform::spill::{
    ChunkPlace, PAGE_BYTES, PAGES_PER_CHUNK, PageInChunk, Seal, Slot, SpilledContent,
};

use super::{Stack, widened};

pub const BUFFER_PAGES_KEPT_OPEN: usize = 16;
const PAGE_LENGTH: u64 = widened(PAGE_BYTES);
const PAGES_IN_A_CHUNK: usize = PAGES_PER_CHUNK;

#[derive(Default)]
pub struct BufferPages {
    buffers: Vec<BufferPlace>,
    pages: Vec<BufferPage>,
    slots: Vec<Option<Slot>>,
    open: Vec<OpenBufferPage>,
    touches: u64,
    touched_last: Option<usize>,
    moved: PagesMoved,
}

#[derive(Clone, Copy)]
struct OpenBufferPage {
    page: usize,
    touched: u64,
}

#[derive(Clone, Copy)]
struct BufferPlace {
    first_page: usize,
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

const _: () = assert!(size_of::<BufferPage>() <= 32);

#[derive(Clone, Copy, PartialEq, Eq)]
enum Touch {
    Read,
    Write,
}

impl BufferPages {
    fn bytes_reserved(&self) -> u64 {
        widened(self.pages.len()).saturating_mul(PAGE_LENGTH)
    }

    fn touch_the_open_page(&mut self, page: usize) {
        self.touches = self.touches.saturating_add(1);
        if let Some(open) = self.open.iter_mut().find(|open| open.page == page) {
            open.touched = self.touches;
            self.touched_last = Some(page);
        }
    }

    fn add_an_open_page(&mut self, page: usize) {
        self.touches = self.touches.saturating_add(1);
        self.open.push(OpenBufferPage {
            page,
            touched: self.touches,
        });
        self.touched_last = Some(page);
    }

    fn is_at_hand(&self, page: usize) -> bool {
        self.touched_last == Some(page)
            || matches!(self.pages.get(page), Some(BufferPage::Held { .. }))
    }

    fn take_the_page_untouched_longest(&mut self) -> Option<usize> {
        let (at, _) = self
            .open
            .iter()
            .enumerate()
            .min_by_key(|(_, open)| open.touched)?;
        self.touched_last = None;
        Some(self.open.swap_remove(at).page)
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

fn not_held() -> StoreError {
    StoreError::Fault(StoreFault::BufferNotHeld)
}

impl Stack {
    pub(super) fn allocate_buffer(&mut self, length: u32) -> Result<ProgramBuffer, StoreError> {
        if self
            .settings
            .largest_buffer
            .is_some_and(|largest| u64::from(length) > largest)
        {
            return Err(StoreError::Refused(Limit::LargestFile));
        }
        let whole_pages = bytes_in_whole_pages(length);
        let reserved = self.buffers.bytes_reserved().saturating_add(whole_pages);
        if self
            .settings
            .most_buffer_bytes
            .is_some_and(|most| reserved > most)
        {
            return Err(StoreError::Refused(Limit::ProgramBuffers));
        }
        let kept = self.extent.saturating_add(in_whole_chunks(reserved));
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
        let index = u32::try_from(self.buffers.buffers.len()).map_err(|_| not_held())?;
        let first_page = self.buffers.pages.len();
        let pages = usize::try_from(whole_pages / PAGE_LENGTH).map_err(|_| not_held())?;
        self.buffers.buffers.push(BufferPlace { first_page });
        self.buffers
            .pages
            .extend(std::iter::repeat_with(|| BufferPage::Zero).take(pages));
        Ok(ProgramBuffer(index))
    }

    pub(super) fn read_buffer(
        &mut self,
        buffer: ProgramBuffer,
        at: u32,
        into: &mut [u8],
    ) -> Result<PagesMoved, StoreError> {
        let first_page = self.first_page_of(buffer)?;
        let mut at = usize::try_from(at).map_err(|_| not_held())?;
        let mut filled = 0usize;
        while let Some(rest) = into.get_mut(filled..).filter(|rest| !rest.is_empty()) {
            let page = first_page.saturating_add(at / PAGE_BYTES);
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
            at = at.saturating_add(taken);
        }
        Ok(std::mem::take(&mut self.buffers.moved))
    }

    pub(super) fn write_buffer(
        &mut self,
        buffer: ProgramBuffer,
        at: u32,
        bytes: &[u8],
    ) -> Result<PagesMoved, StoreError> {
        let first_page = self.first_page_of(buffer)?;
        let mut at = usize::try_from(at).map_err(|_| not_held())?;
        let mut written = 0usize;
        while let Some(rest) = bytes.get(written..).filter(|rest| !rest.is_empty()) {
            let page = first_page.saturating_add(at / PAGE_BYTES);
            let within = at % PAGE_BYTES;
            let taken = PAGE_BYTES.saturating_sub(within).min(rest.len());
            let into = self
                .touched_mut(page)?
                .get_mut(within..within.saturating_add(taken))
                .ok_or_else(not_held)?;
            into.copy_from_slice(rest.get(..taken).ok_or_else(not_held)?);
            written = written.saturating_add(taken);
            at = at.saturating_add(taken);
        }
        Ok(std::mem::take(&mut self.buffers.moved))
    }

    pub(super) fn free_buffers_from(&mut self, first: ProgramBuffer) {
        let Some(place) = usize::try_from(first.0)
            .ok()
            .and_then(|index| self.buffers.buffers.get(index).copied())
        else {
            return;
        };
        self.buffers
            .buffers
            .truncate(usize::try_from(first.0).unwrap_or(usize::MAX));
        self.buffers.pages.truncate(place.first_page);
        self.buffers
            .open
            .retain(|open| open.page < place.first_page);
        self.buffers.touched_last = None;
        let chunks_used = place.first_page.div_ceil(PAGES_IN_A_CHUNK);
        let freed: Vec<Slot> = self
            .buffers
            .slots
            .drain(chunks_used.min(self.buffers.slots.len())..)
            .flatten()
            .collect();
        if let Some(spilled) = self.spilled.as_deref_mut() {
            for slot in freed {
                spilled.slots.give_back(slot);
            }
        }
    }

    fn first_page_of(&self, buffer: ProgramBuffer) -> Result<usize, StoreError> {
        usize::try_from(buffer.0)
            .ok()
            .and_then(|index| self.buffers.buffers.get(index))
            .map(|place| place.first_page)
            .ok_or_else(not_held)
    }

    fn touched(
        &mut self,
        page: usize,
        touch: Touch,
    ) -> Result<Option<&[u8; PAGE_BYTES]>, StoreError> {
        if !self.buffers.is_at_hand(page) {
            if matches!(self.buffers.pages.get(page), Some(BufferPage::Zero))
                && touch == Touch::Read
            {
                return Ok(None);
            }
            self.make_resident(page, touch)?;
        }
        match self.buffers.pages.get(page) {
            Some(BufferPage::Held { bytes, .. } | BufferPage::Open { bytes, .. }) => {
                Ok(Some(bytes))
            }
            Some(BufferPage::Zero | BufferPage::Spilled { .. }) | None => Err(not_held()),
        }
    }

    fn touched_mut(&mut self, page: usize) -> Result<&mut [u8; PAGE_BYTES], StoreError> {
        if !self.buffers.is_at_hand(page) {
            self.make_resident(page, Touch::Write)?;
        }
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
                self.buffers.touch_the_open_page(page);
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
        while self.buffers.open.len() >= BUFFER_PAGES_KEPT_OPEN {
            let Some(evicted) = self.buffers.take_the_page_untouched_longest() else {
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
        self.buffers.add_an_open_page(page);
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
        self.buffers.moved.sealed = self.buffers.moved.sealed.saturating_add(1);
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
        self.buffers.moved.opened = self.buffers.moved.opened.saturating_add(1);
        if self.work.charging() {
            self.pages_opened_from_the_spill
                .set(self.pages_opened_from_the_spill.get().saturating_add(1));
        }
        spilled
            .file
            .open_page(slot, place, seal, within, bytes.as_mut_slice())
            .map_err(|error| StoreError::Fault(StoreFault::SpillUnreadable(error)))?;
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

fn in_whole_chunks(bytes: u64) -> u64 {
    let chunk = super::CHUNK_LENGTH;
    bytes.div_ceil(chunk).saturating_mul(chunk)
}

#[cfg(test)]
mod tests;
