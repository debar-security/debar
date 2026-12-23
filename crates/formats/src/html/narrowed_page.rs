use std::rc::Rc;

use debar_platform::input::{InputError, ObjectBytes};

use crate::object::Object;

const HIGH_BYTE_SHIFT: u32 = 4;

#[must_use]
pub const fn narrowed_unit(unit: u16) -> u8 {
    let [high, low] = unit.to_be_bytes();
    high.wrapping_shl(HIGH_BYTE_SHIFT).wrapping_add(low)
}

pub struct NarrowedPage<'o> {
    wide: Object<'o>,
}

impl<'o> NarrowedPage<'o> {
    pub fn of(wide: Object<'o>) -> Object<'o> {
        let work = wide.work();
        Object::read_through(Rc::new(Self { wide }), work)
    }

    fn read_narrowed(
        &self,
        offset: u64,
        into: &mut [u8],
        read: impl Fn(&Object<'o>, u64, &mut [u8]) -> Result<(), InputError>,
    ) -> Result<(), InputError> {
        let beyond_the_end = InputError::BeyondTheEnd {
            offset,
            wanted: into.length(),
            length: self.length(),
        };
        let (Some(wide_offset), Some(wide_length)) =
            (offset.checked_mul(2), into.len().checked_mul(2))
        else {
            return Err(beyond_the_end);
        };
        if offset
            .checked_add(into.length())
            .is_none_or(|end| end > self.length())
        {
            return Err(beyond_the_end);
        }
        let mut wide = vec![0u8; wide_length];
        read(&self.wide, wide_offset, &mut wide)?;
        for (narrow, unit) in into.iter_mut().zip(wide.as_chunks::<2>().0) {
            *narrow = narrowed_unit(u16::from_le_bytes(*unit));
        }
        Ok(())
    }
}

impl ObjectBytes for NarrowedPage<'_> {
    fn length(&self) -> u64 {
        self.wide.length() / 2
    }

    fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        self.read_narrowed(offset, into, ObjectBytes::read_at)
    }

    fn read_again_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        self.read_narrowed(offset, into, ObjectBytes::read_again_at)
    }

    fn start_over(&self) {
        self.wide.start_over();
    }
}
