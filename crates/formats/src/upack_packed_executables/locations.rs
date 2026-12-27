use debar_matching::UnpackingStep;

use crate::packed_executables::working_image::WorkingImage;

pub type Location = i128;

pub struct UpackImage<'w, 'o> {
    working: WorkingImage<'w, 'o>,
    size: u64,
}

impl<'w, 'o> UpackImage<'w, 'o> {
    pub fn over(working: WorkingImage<'w, 'o>, size: u32) -> Self {
        Self {
            working,
            size: u64::from(size),
        }
    }

    pub fn into_working(self) -> WorkingImage<'w, 'o> {
        self.working
    }

    pub const fn size(&self) -> u64 {
        self.size
    }

    pub fn contained(&mut self, at: Location, length: u64) -> Option<usize> {
        self.working.taken(UnpackingStep::AddressWrapped, 1)?;
        let residue = wrapped_to_the_address_space(at);
        let end = u128::from(residue).checked_add(u128::from(length))?;
        (length > 0 && length <= self.size && end <= u128::from(self.size))
            .then(|| usize::try_from(residue).ok())
            .flatten()
    }

    pub fn byte(&mut self, at: Location) -> Option<u8> {
        let index = self.contained(at, 1)?;
        self.working.bytes_mut().get(index).copied()
    }

    pub fn word(&mut self, at: Location) -> Option<u32> {
        let index = self.contained(at, 4)?;
        let field = self.working.bytes_mut().get(index..index.checked_add(4)?)?;
        Some(u32::from_le_bytes(field.try_into().ok()?))
    }

    pub fn signed_word(&mut self, at: Location) -> Option<i32> {
        self.word(at)
            .map(|word| i32::from_le_bytes(word.to_le_bytes()))
    }

    pub fn big_endian_word(&mut self, at: Location) -> Option<u32> {
        self.word(at).map(u32::swap_bytes)
    }

    pub fn put_word(&mut self, at: Location, value: u32) -> Option<()> {
        let index = self.contained(at, 4)?;
        self.working
            .bytes_mut()
            .get_mut(index..index.checked_add(4)?)?
            .copy_from_slice(&value.to_le_bytes());
        Some(())
    }

    pub fn put(&mut self, at: Location, byte: u8) -> Option<()> {
        let index = self.contained(at, 1)?;
        self.working.put(index, byte)
    }

    pub fn charge(&mut self, work: u64) -> Option<()> {
        self.working.charge(work)
    }

    pub fn work_ran_out(&self) -> bool {
        self.working.work_ran_out()
    }

    pub fn place(&mut self, at: u32, bytes: &[u8]) -> Option<()> {
        let at = usize::try_from(at).ok()?;
        self.working
            .bytes_mut()
            .get_mut(at..at.checked_add(bytes.len())?)?
            .copy_from_slice(bytes);
        self.charge(u64::try_from(bytes.len()).ok()?)
    }
}

const ADDRESS_SPACE: Location = 1 << 64;
const THIRTY_TWO_BITS: Location = 1 << 32;

pub fn wrapped_to_the_address_space(at: Location) -> u64 {
    u64::try_from(at.rem_euclid(ADDRESS_SPACE)).unwrap_or(u64::MAX)
}

pub fn before_in_memory(earlier: Location, later: Location) -> bool {
    wrapped_to_the_address_space(earlier).cast_signed()
        < wrapped_to_the_address_space(later).cast_signed()
}

pub fn cut_to_32_bits(value: Location) -> u32 {
    u32::try_from(value.rem_euclid(THIRTY_TWO_BITS)).unwrap_or(u32::MAX)
}

pub fn widened(value: u32) -> Location {
    Location::from(value)
}

pub fn widened_signed(value: i32) -> Location {
    Location::from(value)
}
