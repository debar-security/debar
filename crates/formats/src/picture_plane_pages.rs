use std::cell::RefCell;

use debar_image_decoding::MOST_PLANE_BYTES_OF_A_PICTURE;

use crate::byte_store::{StoreError, StoreFault};
use crate::limits::Limit;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct PicturePlane(pub u32);

pub trait PicturePlanePages {
    fn allocate_planes(&self, lengths: &[u64]) -> Result<Vec<PicturePlane>, StoreError>;

    fn read_plane(&self, plane: PicturePlane, at: u64, into: &mut [u8]) -> Result<(), StoreError>;

    fn write_plane(&self, plane: PicturePlane, at: u64, bytes: &[u8]) -> Result<(), StoreError>;

    fn free_planes_from(&self, first: PicturePlane);

    fn memory_held_for(&self, plane_bytes: u64) -> u64;
}

#[derive(Default)]
pub struct PicturePlanePagesInMemory {
    planes: RefCell<Vec<Vec<u8>>>,
}

fn not_held() -> StoreError {
    StoreError::Fault(StoreFault::BufferNotHeld)
}

fn span_of(
    planes: &mut [Vec<u8>],
    plane: PicturePlane,
    at: u64,
    length: usize,
) -> Option<&mut [u8]> {
    let start = usize::try_from(at).ok()?;
    let end = start.checked_add(length)?;
    planes
        .get_mut(usize::try_from(plane.0).ok()?)?
        .get_mut(start..end)
}

impl PicturePlanePages for PicturePlanePagesInMemory {
    fn allocate_planes(&self, lengths: &[u64]) -> Result<Vec<PicturePlane>, StoreError> {
        let mut planes = self.planes.borrow_mut();
        let held = planes.iter().fold(0u64, |held, plane| {
            held.saturating_add(u64::try_from(plane.len()).unwrap_or(u64::MAX))
        });
        let asked = lengths
            .iter()
            .fold(0u64, |asked, length| asked.saturating_add(*length));
        if held.saturating_add(asked) > MOST_PLANE_BYTES_OF_A_PICTURE {
            return Err(StoreError::Refused(Limit::PictureMemory));
        }
        lengths
            .iter()
            .map(|length| {
                let length = usize::try_from(*length)
                    .map_err(|_| StoreError::Refused(Limit::PictureMemory))?;
                let index = u32::try_from(planes.len()).map_err(|_| not_held())?;
                planes.push(vec![0; length]);
                Ok(PicturePlane(index))
            })
            .collect()
    }

    fn read_plane(&self, plane: PicturePlane, at: u64, into: &mut [u8]) -> Result<(), StoreError> {
        let mut planes = self.planes.borrow_mut();
        into.copy_from_slice(span_of(&mut planes, plane, at, into.len()).ok_or_else(not_held)?);
        Ok(())
    }

    fn write_plane(&self, plane: PicturePlane, at: u64, bytes: &[u8]) -> Result<(), StoreError> {
        let mut planes = self.planes.borrow_mut();
        span_of(&mut planes, plane, at, bytes.len())
            .ok_or_else(not_held)?
            .copy_from_slice(bytes);
        Ok(())
    }

    fn free_planes_from(&self, first: PicturePlane) {
        self.planes
            .borrow_mut()
            .truncate(usize::try_from(first.0).unwrap_or(usize::MAX));
    }

    fn memory_held_for(&self, plane_bytes: u64) -> u64 {
        plane_bytes
    }
}
