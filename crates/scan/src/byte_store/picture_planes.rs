use debar_formats::{Limit, MOST_PLANE_BYTES_OF_A_PICTURE, PicturePlane, StoreError};

use super::Stack;
use super::buffer_pages::{
    PAGE_LENGTH, PAGE_TABLE_BYTES_PER_PAGE, PAGES_IN_A_CHUNK, PlanePlace,
    SLOT_TABLE_BYTES_PER_CHUNK, TableGrowth, in_whole_chunks, not_held,
};
use super::widened;

pub fn bookkeeping_held_for(pages_reserved: usize, plane_bytes: u64) -> u64 {
    let pages = widened(pages_reserved).saturating_add(plane_bytes.div_ceil(PAGE_LENGTH));
    let chunks = pages.div_ceil(widened(PAGES_IN_A_CHUNK));
    pages
        .saturating_mul(PAGE_TABLE_BYTES_PER_PAGE)
        .saturating_add(chunks.saturating_mul(SLOT_TABLE_BYTES_PER_CHUNK))
}

impl Stack {
    pub(super) fn allocate_planes(
        &mut self,
        lengths: &[u64],
    ) -> Result<Vec<PicturePlane>, StoreError> {
        let table_end = widened(self.buffers.pages_reserved()).saturating_mul(PAGE_LENGTH);
        let first_byte = self
            .buffers
            .end_of_the_last_plane
            .filter(|end| *end <= table_end)
            .unwrap_or(table_end);
        let places = planes_placed_from(first_byte, lengths)?;
        let end = places
            .last()
            .map_or(first_byte, |(start, length)| start.saturating_add(*length));
        let pages_added = usize::try_from(end.div_ceil(PAGE_LENGTH))
            .map_err(|_| StoreError::Refused(Limit::PictureMemory))?
            .saturating_sub(self.buffers.pages_reserved());
        let pages_of_planes = self.buffers.pages_of_planes.saturating_add(pages_added);
        if widened(pages_of_planes).saturating_mul(PAGE_LENGTH)
            > in_whole_chunks(MOST_PLANE_BYTES_OF_A_PICTURE)
        {
            return Err(StoreError::Refused(Limit::PictureMemory));
        }
        let first_index = self.buffers.planes.len();
        let indices = (0..places.len())
            .map(|offset| {
                first_index
                    .checked_add(offset)
                    .and_then(|index| u32::try_from(index).ok())
                    .map(PicturePlane)
                    .ok_or_else(not_held)
            })
            .collect::<Result<Vec<_>, _>>()?;
        self.reserve_pages(pages_added, TableGrowth::Exact)?;
        let mut pages_left_to_name = pages_added;
        self.buffers
            .planes
            .extend(places.iter().map(|&(first_byte, length)| {
                let named = std::mem::take(&mut pages_left_to_name);
                PlanePlace {
                    first_byte,
                    length,
                    pages_added: named,
                }
            }));
        self.buffers.pages_of_planes = pages_of_planes;
        self.buffers.end_of_the_last_plane = Some(end);
        Ok(indices)
    }

    pub(super) fn read_plane(
        &mut self,
        plane: PicturePlane,
        at: u64,
        into: &mut [u8],
    ) -> Result<(), StoreError> {
        let start = self.within_the_plane(plane, at, into.len())?;
        self.read_pages(start, into)
    }

    pub(super) fn write_plane(
        &mut self,
        plane: PicturePlane,
        at: u64,
        bytes: &[u8],
    ) -> Result<(), StoreError> {
        let start = self.within_the_plane(plane, at, bytes.len())?;
        self.write_pages(start, bytes)
    }

    pub(super) fn free_planes_from(&mut self, first: PicturePlane) {
        let Some(index) = usize::try_from(first.0)
            .ok()
            .filter(|index| *index < self.buffers.planes.len())
        else {
            return;
        };
        let freed =
            self.buffers
                .planes
                .drain(index..)
                .fold((None, 0usize), |(cut, pages), place| {
                    (
                        cut.or(Some(place.first_byte)),
                        pages.saturating_add(place.pages_added),
                    )
                });
        self.buffers.pages_of_planes = self.buffers.pages_of_planes.saturating_sub(freed.1);
        if let Some(first_byte) = freed.0 {
            let cut = usize::try_from(first_byte.div_ceil(PAGE_LENGTH)).unwrap_or(usize::MAX);
            self.free_pages_from(cut);
        }
    }

    fn within_the_plane(
        &self,
        plane: PicturePlane,
        at: u64,
        length: usize,
    ) -> Result<u64, StoreError> {
        let kept_at = usize::try_from(plane.0)
            .ok()
            .and_then(|index| self.buffers.planes.get(index))
            .ok_or_else(not_held)?;
        let fits = at
            .checked_add(widened(length))
            .is_some_and(|end| end <= kept_at.length);
        if !fits {
            return Err(not_held());
        }
        kept_at.first_byte.checked_add(at).ok_or_else(not_held)
    }
}

fn planes_placed_from(first_byte: u64, lengths: &[u64]) -> Result<Vec<(u64, u64)>, StoreError> {
    let mut next = first_byte;
    lengths
        .iter()
        .map(|length| {
            let start = next;
            next = start
                .checked_add(*length)
                .ok_or(StoreError::Refused(Limit::PictureMemory))?;
            Ok((start, *length))
        })
        .collect()
}

#[cfg(test)]
mod tests;
