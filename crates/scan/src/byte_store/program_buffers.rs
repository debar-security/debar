use debar_formats::{Limit, ProgramBuffer, StoreError, bytes_in_whole_pages};

use super::Stack;
use super::buffer_pages::{BufferPlace, PAGE_LENGTH, TableGrowth, not_held};
use super::widened;

impl Stack {
    pub(super) fn allocate_buffer(&mut self, length: u32) -> Result<ProgramBuffer, StoreError> {
        if self
            .settings
            .largest_buffer
            .is_some_and(|largest| u64::from(length) > largest)
        {
            return Err(StoreError::Refused(Limit::LargestFile));
        }
        let pages =
            usize::try_from(bytes_in_whole_pages(length) / PAGE_LENGTH).map_err(|_| not_held())?;
        let pages_of_buffers = self.buffers.pages_of_buffers.saturating_add(pages);
        if self
            .settings
            .most_buffer_bytes
            .is_some_and(|most| widened(pages_of_buffers).saturating_mul(PAGE_LENGTH) > most)
        {
            return Err(StoreError::Refused(Limit::ProgramBuffers));
        }
        let index = u32::try_from(self.buffers.buffers.len()).map_err(|_| not_held())?;
        let first_page = self.reserve_pages(pages, TableGrowth::Amortised)?;
        self.buffers.buffers.push(BufferPlace { first_page, pages });
        self.buffers.pages_of_buffers = pages_of_buffers;
        self.buffers.end_of_the_last_plane = None;
        Ok(ProgramBuffer(index))
    }

    pub(super) fn read_buffer(
        &mut self,
        buffer: ProgramBuffer,
        at: u32,
        into: &mut [u8],
    ) -> Result<(), StoreError> {
        let start = self.start_of(buffer)?;
        self.read_pages(start.saturating_add(u64::from(at)), into)
    }

    pub(super) fn write_buffer(
        &mut self,
        buffer: ProgramBuffer,
        at: u32,
        bytes: &[u8],
    ) -> Result<(), StoreError> {
        let start = self.start_of(buffer)?;
        self.write_pages(start.saturating_add(u64::from(at)), bytes)
    }

    pub(super) fn free_buffers_from(&mut self, first: ProgramBuffer) {
        if let Some(place) = self.place_of_buffer(first) {
            self.free_pages_from(place.first_page);
        }
    }

    fn place_of_buffer(&self, buffer: ProgramBuffer) -> Option<BufferPlace> {
        usize::try_from(buffer.0)
            .ok()
            .and_then(|index| self.buffers.buffers.get(index).copied())
    }

    fn start_of(&self, buffer: ProgramBuffer) -> Result<u64, StoreError> {
        let place = self.place_of_buffer(buffer).ok_or_else(not_held)?;
        Ok(widened(place.first_page).saturating_mul(PAGE_LENGTH))
    }
}

#[cfg(test)]
mod tests;
