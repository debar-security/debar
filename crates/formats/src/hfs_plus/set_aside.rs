use debar_platform::input::{InputError, ObjectBytes as _};

use crate::hfs_plus::volume::{HEADER_AT, HEADER_BYTES, Volume};
use crate::module::ObjectWindow;
use crate::object::Object;
use crate::repeated_byte::holds_more_than_one_byte_value;

#[derive(Debug, Clone, Copy)]
pub struct BytesSetAside {
    left: [ObjectWindow; 5],
    next: usize,
}

impl BytesSetAside {
    pub fn of(object: &Object<'_>, volume: &Volume) -> Result<Self, InputError> {
        let [header, spare_header] = headers_read(object, volume)?;
        let block_size = u64::from(volume.block_size);
        let volume_ends_at = volume.length();
        let header_ends_at = header.map_or(HEADER_AT, |header| header.end());
        let [spare_at, _] = volume.places_of_a_spare_header(object);
        let last_blocks_start_at = volume
            .block_holding(spare_at)
            .saturating_mul(block_size)
            .max(header_ends_at);
        let spare_starts_at = spare_at.max(last_blocks_start_at);
        let spare_ends_at = spare_header.map_or(spare_starts_at, |spare| spare.end());
        let between = |from: u64, to: u64| {
            let from = from.min(object.length());
            ObjectWindow {
                offset: from,
                length: to.min(object.length()).saturating_sub(from),
            }
        };
        Ok(Self {
            left: [
                between(0, HEADER_AT),
                between(
                    header_ends_at,
                    header_ends_at
                        .saturating_add(1)
                        .next_multiple_of(block_size)
                        .min(last_blocks_start_at.max(header_ends_at)),
                ),
                between(last_blocks_start_at, spare_starts_at),
                between(spare_ends_at.max(header_ends_at), volume_ends_at),
                between(volume_ends_at.max(header_ends_at), object.length()),
            ],
            next: 0,
        })
    }

    pub fn next(&mut self, object: &Object<'_>) -> Result<Option<ObjectWindow>, InputError> {
        while let Some(window) = self.left.get(self.next).copied() {
            self.next = self.next.saturating_add(1);
            if holds_more_than_one_byte_value(object, window)? {
                return Ok(Some(window));
            }
        }
        Ok(None)
    }
}

pub fn headers_read(
    object: &Object<'_>,
    volume: &Volume,
) -> Result<[Option<ObjectWindow>; 2], InputError> {
    let [spare_at, _] = volume.places_of_a_spare_header(object);
    Ok([
        header_read_at(object, volume, HEADER_AT)?,
        header_read_at(object, volume, spare_at)?,
    ])
}

fn header_read_at(
    object: &Object<'_>,
    volume: &Volume,
    at: u64,
) -> Result<Option<ObjectWindow>, InputError> {
    let is_read = Volume::at(object, at)?.is_some_and(|read| read.is_laid_out_as(volume));
    Ok(is_read.then(|| ObjectWindow {
        offset: at,
        length: u64::try_from(HEADER_BYTES).unwrap_or(0),
    }))
}

pub fn a_header_describes_another_volume(
    object: &Object<'_>,
    volume: &Volume,
) -> Result<bool, InputError> {
    for at in volume.places_of_a_spare_header(object) {
        if Volume::at(object, at)?.is_some_and(|read| !read.is_laid_out_as(volume)) {
            return Ok(true);
        }
    }
    Ok(false)
}

pub struct BytesLookedAt {
    of_one_value: Option<ObjectWindow>,
}

impl BytesLookedAt {
    pub const fn none() -> Self {
        Self { of_one_value: None }
    }

    pub fn hold_more_than_one_value(
        &mut self,
        object: &Object<'_>,
        window: ObjectWindow,
    ) -> Result<bool, InputError> {
        let is_known = self
            .of_one_value
            .is_some_and(|known| known.offset <= window.offset && window.end() <= known.end());
        if is_known || window.length == 0 {
            return Ok(false);
        }
        let holds_more = holds_more_than_one_byte_value(object, window)?;
        if !holds_more {
            self.of_one_value = Some(window);
        }
        Ok(holds_more)
    }
}
