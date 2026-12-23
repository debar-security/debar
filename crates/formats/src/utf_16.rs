pub const NOT_ASCII: u8 = 0x7f;

pub fn ascii_of(units: &[u8], unit: fn([u8; 2]) -> u16) -> Vec<u8> {
    units
        .as_chunks::<2>()
        .0
        .iter()
        .map(|bytes| ascii_of_one(unit(*bytes)))
        .collect()
}

pub fn ascii_of_one(unit: u16) -> u8 {
    u8::try_from(unit)
        .ok()
        .filter(u8::is_ascii)
        .unwrap_or(NOT_ASCII)
}
