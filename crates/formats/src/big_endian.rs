pub fn big_endian_u16(bytes: &[u8], at: usize) -> u16 {
    let mut field = [0u8; 2];
    if let Some(found) = at.checked_add(2).and_then(|end| bytes.get(at..end)) {
        field.copy_from_slice(found);
    }
    u16::from_be_bytes(field)
}

pub fn big_endian_u32(bytes: &[u8], at: usize) -> u32 {
    let mut field = [0u8; 4];
    if let Some(found) = at.checked_add(4).and_then(|end| bytes.get(at..end)) {
        field.copy_from_slice(found);
    }
    u32::from_be_bytes(field)
}

pub fn big_endian_u64(bytes: &[u8], at: usize) -> u64 {
    let mut field = [0u8; 8];
    if let Some(found) = at.checked_add(8).and_then(|end| bytes.get(at..end)) {
        field.copy_from_slice(found);
    }
    u64::from_be_bytes(field)
}
