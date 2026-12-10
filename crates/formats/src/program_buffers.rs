use std::cell::RefCell;

use crate::byte_store::StoreError;
use crate::limits::Limit;

pub const BUFFER_PAGE_BYTES: u64 = 4096;
const PAGE: usize = 4096;
const _: () = assert!(BUFFER_PAGE_BYTES == 4096);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct ProgramBuffer(pub u32);

pub trait ProgramBuffers {
    fn allocate(&self, length: u32) -> Result<ProgramBuffer, StoreError>;

    fn read(&self, buffer: ProgramBuffer, at: u32, into: &mut [u8]) -> Result<(), StoreError>;

    fn write(&self, buffer: ProgramBuffer, at: u32, bytes: &[u8]) -> Result<(), StoreError>;

    fn free_from(&self, first: ProgramBuffer);
}

#[must_use]
pub fn bytes_in_whole_pages(length: u32) -> u64 {
    u64::from(length)
        .div_ceil(BUFFER_PAGE_BYTES)
        .saturating_mul(BUFFER_PAGE_BYTES)
}

pub struct ProgramBuffersInMemory {
    most_bytes: Option<u64>,
    buffers: RefCell<Vec<PagesInMemory>>,
}

struct PagesInMemory {
    length: u32,
    pages: Vec<Option<Box<[u8]>>>,
}

impl ProgramBuffersInMemory {
    #[must_use]
    pub fn bounded_by(most_bytes: Option<u64>) -> Self {
        Self {
            most_bytes,
            buffers: RefCell::new(Vec::new()),
        }
    }

    fn bytes_held(buffers: &[PagesInMemory]) -> u64 {
        buffers.iter().fold(0u64, |held, buffer| {
            held.saturating_add(bytes_in_whole_pages(buffer.length))
        })
    }
}

fn page_and_within(at: u64) -> (usize, usize) {
    (
        usize::try_from(at / BUFFER_PAGE_BYTES).unwrap_or(usize::MAX),
        usize::try_from(at % BUFFER_PAGE_BYTES).unwrap_or(0),
    )
}

fn beyond_the_buffer() -> StoreError {
    StoreError::Refused(Limit::ProgramBuffers)
}

impl ProgramBuffers for ProgramBuffersInMemory {
    fn allocate(&self, length: u32) -> Result<ProgramBuffer, StoreError> {
        let mut buffers = self.buffers.borrow_mut();
        let held = Self::bytes_held(&buffers).saturating_add(bytes_in_whole_pages(length));
        if self.most_bytes.is_some_and(|most| held > most) {
            return Err(StoreError::Refused(Limit::ProgramBuffers));
        }
        let pages = usize::try_from(bytes_in_whole_pages(length) / BUFFER_PAGE_BYTES)
            .map_err(|_| beyond_the_buffer())?;
        let index = u32::try_from(buffers.len()).map_err(|_| beyond_the_buffer())?;
        buffers.push(PagesInMemory {
            length,
            pages: (0..pages).map(|_| None).collect(),
        });
        Ok(ProgramBuffer(index))
    }

    fn read(&self, buffer: ProgramBuffer, at: u32, into: &mut [u8]) -> Result<(), StoreError> {
        let buffers = self.buffers.borrow();
        let held = buffers
            .get(usize::try_from(buffer.0).unwrap_or(usize::MAX))
            .ok_or_else(beyond_the_buffer)?;
        let mut at = u64::from(at);
        let mut filled = 0usize;
        while let Some(rest) = into.get_mut(filled..).filter(|rest| !rest.is_empty()) {
            let (page, within) = page_and_within(at);
            let taken = PAGE.saturating_sub(within).min(rest.len());
            let to = rest.get_mut(..taken).ok_or_else(beyond_the_buffer)?;
            match held.pages.get(page).ok_or_else(beyond_the_buffer)? {
                Some(bytes) => to.copy_from_slice(
                    bytes
                        .get(within..within.saturating_add(taken))
                        .ok_or_else(beyond_the_buffer)?,
                ),
                None => to.fill(0),
            }
            filled = filled.saturating_add(taken);
            at = at.saturating_add(u64::try_from(taken).unwrap_or(u64::MAX));
        }
        Ok(())
    }

    fn write(&self, buffer: ProgramBuffer, at: u32, bytes: &[u8]) -> Result<(), StoreError> {
        let mut buffers = self.buffers.borrow_mut();
        let held = buffers
            .get_mut(usize::try_from(buffer.0).unwrap_or(usize::MAX))
            .ok_or_else(beyond_the_buffer)?;
        let mut at = u64::from(at);
        let mut written = 0usize;
        while let Some(rest) = bytes.get(written..).filter(|rest| !rest.is_empty()) {
            let (page, within) = page_and_within(at);
            let taken = PAGE.saturating_sub(within).min(rest.len());
            let slot = held.pages.get_mut(page).ok_or_else(beyond_the_buffer)?;
            let page_bytes = slot.get_or_insert_with(|| vec![0; PAGE].into_boxed_slice());
            page_bytes
                .get_mut(within..within.saturating_add(taken))
                .ok_or_else(beyond_the_buffer)?
                .copy_from_slice(rest.get(..taken).ok_or_else(beyond_the_buffer)?);
            written = written.saturating_add(taken);
            at = at.saturating_add(u64::try_from(taken).unwrap_or(u64::MAX));
        }
        Ok(())
    }

    fn free_from(&self, first: ProgramBuffer) {
        self.buffers
            .borrow_mut()
            .truncate(usize::try_from(first.0).unwrap_or(usize::MAX));
    }
}
