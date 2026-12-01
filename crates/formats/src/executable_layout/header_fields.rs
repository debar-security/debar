#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ByteOrder {
    Little,
    Big,
}

pub struct HeaderFields<'b> {
    bytes: &'b [u8],
    order: ByteOrder,
}

impl<'b> HeaderFields<'b> {
    pub const fn of(bytes: &'b [u8], order: ByteOrder) -> Self {
        Self { bytes, order }
    }

    pub fn u16_at(&self, at: usize) -> Option<u16> {
        let field = self.field::<2>(at)?;
        Some(match self.order {
            ByteOrder::Little => u16::from_le_bytes(field),
            ByteOrder::Big => u16::from_be_bytes(field),
        })
    }

    pub fn u32_at(&self, at: usize) -> Option<u32> {
        let field = self.field::<4>(at)?;
        Some(match self.order {
            ByteOrder::Little => u32::from_le_bytes(field),
            ByteOrder::Big => u32::from_be_bytes(field),
        })
    }

    pub fn u64_at(&self, at: usize) -> Option<u64> {
        let field = self.field::<8>(at)?;
        Some(match self.order {
            ByteOrder::Little => u64::from_le_bytes(field),
            ByteOrder::Big => u64::from_be_bytes(field),
        })
    }

    fn field<const WIDTH: usize>(&self, at: usize) -> Option<[u8; WIDTH]> {
        at.checked_add(WIDTH)
            .and_then(|end| self.bytes.get(at..end))
            .and_then(|found| <[u8; WIDTH]>::try_from(found).ok())
    }
}

pub const fn low_32_bits(value: u64) -> u32 {
    let [first, second, third, fourth, ..] = value.to_le_bytes();
    u32::from_le_bytes([first, second, third, fourth])
}
