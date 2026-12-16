use debar_platform::input::InputError;

use crate::prefix_codes::{Decoded, PrefixCode};

const WINDOW_BITS: u32 = 24;
const WINDOW_MASK: u32 = 0x00ff_ffff;
const REGISTER_BYTES: usize = 4;
const BITS_IN_A_BYTE: u64 = 8;
const SMALL_VALUE_MASK: u32 = 0xff;

pub struct BlockBits<'c> {
    copy: &'c [u8],
    read: u64,
}

impl<'c> BlockBits<'c> {
    pub const fn over(copy: &'c [u8]) -> Self {
        Self { copy, read: 0 }
    }

    pub fn window(&self) -> Option<u32> {
        let first = usize::try_from(self.read.checked_div(BITS_IN_A_BYTE)?).ok()?;
        let held = self.copy.get(first..first.checked_add(REGISTER_BYTES)?)?;
        let register = u32::from_be_bytes(held.try_into().ok()?);
        let read_of_the_first = u32::try_from(self.read.checked_rem(BITS_IN_A_BYTE)?).ok()?;
        let unread_of_the_last = 8u32.checked_sub(read_of_the_first)?;
        Some(register.wrapping_shr(unread_of_the_last) & WINDOW_MASK)
    }

    pub fn consume(&mut self, count: u32) -> Option<()> {
        self.read = self.read.checked_add(u64::from(count))?;
        Some(())
    }

    pub fn wide(&mut self, count: u32) -> Option<u32> {
        let window = self.window()?;
        self.consume(count)?;
        Some(window.wrapping_shr(WINDOW_BITS.wrapping_sub(count)))
    }

    pub fn small(&mut self, count: u32) -> Option<u32> {
        Some(self.wide(count)? & SMALL_VALUE_MASK)
    }

    pub fn symbol(&mut self, code: &PrefixCode) -> Result<Option<u16>, InputError> {
        let Some(window) = self.window() else {
            return Ok(None);
        };
        let mut used = 0u32;
        let decoded = code.decode(|| {
            let Some(shift) = WINDOW_BITS.checked_sub(used.saturating_add(1)) else {
                return Ok(None);
            };
            used = used.saturating_add(1);
            Ok(Some(window.wrapping_shr(shift) & 1 == 1))
        })?;
        Ok(match decoded {
            Decoded::Symbol(symbol) => self.consume(used).map(|()| symbol),
            Decoded::NoSuchCode | Decoded::InputEnded => None,
        })
    }
}
