use crate::big_endian::{big_endian_u32, big_endian_u64};
use crate::little_endian::Fields;

pub const ATTRIBUTE_NAME: [u8; 34] =
    *b"\0c\0o\0m\0.\0a\0p\0p\0l\0e\0.\0d\0e\0c\0m\0p\0f\0s";
pub const UNITS_IN_THE_NAME: u16 = 17;
pub const HEADER_BYTES: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CompressionHeader {
    pub method: u32,
    pub size: u64,
}

impl CompressionHeader {
    pub fn of(value: &[u8]) -> Option<Self> {
        if value.len() < HEADER_BYTES {
            return None;
        }
        if value.starts_with(b"fpmc") {
            let fields = Fields::of(value);
            return Some(Self {
                method: fields.u32_at(4),
                size: (u64::from(fields.u32_at(12)) << 32) | u64::from(fields.u32_at(8)),
            });
        }
        value.starts_with(b"cmpf").then(|| Self {
            method: big_endian_u32(value, 4),
            size: big_endian_u64(value, 8),
        })
    }
}
