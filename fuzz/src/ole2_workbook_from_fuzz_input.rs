const SECTOR_BYTES: usize = 512;
const SIGNATURE: [u8; 8] = [0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1];
const FREE: u32 = 0xffff_ffff;
const END_OF_CHAIN: u32 = 0xffff_fffe;
const FAT_SECTOR: u32 = 0xffff_fffd;
const NO_ENTRY: u32 = 0xffff_ffff;
const FAT_ENTRIES: usize = SECTOR_BYTES / 4;
const FIRST_STREAM_SECTOR: usize = 2;
const LARGEST_WORKBOOK: usize = (FAT_ENTRIES - FIRST_STREAM_SECTOR) * SECTOR_BYTES;
const ENTRY_BYTES: usize = 128;
const ROOT: u8 = 5;
const STREAM: u8 = 2;
const WORKBOOK_PREFIX: [u8; 32] = [
    0x09, 0x08, 0x10, 0x00, 0x00, 0x06, 0x05, 0x00, 0x2a, 0x1f, 0xcd, 0x07, 0, 0, 0, 0, 0, 0, 0, 0,
    0x85, 0x00, 0x08, 0x00, 0, 0, 0, 0, 0x01, 0x01, 0x00, 0x00,
];

fn put_u16(bytes: &mut [u8], at: usize, value: u16) {
    if let Some(field) = bytes.get_mut(at..at.saturating_add(2)) {
        field.copy_from_slice(&value.to_le_bytes());
    }
}

fn put_u32(bytes: &mut [u8], at: usize, value: u32) {
    if let Some(field) = bytes.get_mut(at..at.saturating_add(4)) {
        field.copy_from_slice(&value.to_le_bytes());
    }
}

fn entry(name: &str, kind: u8, child: u32, start: u32, size: usize) -> [u8; ENTRY_BYTES] {
    let mut entry = [0u8; ENTRY_BYTES];
    let units: Vec<u16> = name.encode_utf16().collect();
    for (index, unit) in units.iter().enumerate() {
        put_u16(&mut entry, index.saturating_mul(2), *unit);
    }
    let name_bytes = units.len().saturating_add(1).saturating_mul(2);
    put_u16(&mut entry, 0x40, u16::try_from(name_bytes).unwrap_or(0));
    if let Some(slot) = entry.get_mut(0x42) {
        *slot = kind;
    }
    put_u32(&mut entry, 0x44, NO_ENTRY);
    put_u32(&mut entry, 0x48, NO_ENTRY);
    put_u32(&mut entry, 0x4c, child);
    put_u32(&mut entry, 0x74, start);
    put_u32(&mut entry, 0x78, u32::try_from(size).unwrap_or(0));
    entry
}

#[must_use]
pub fn ole2_workbook_from(records: &[u8]) -> Vec<u8> {
    let mut workbook = WORKBOOK_PREFIX.to_vec();
    workbook.extend_from_slice(records);
    workbook.truncate(LARGEST_WORKBOOK);
    let stream_sectors = workbook.len().div_ceil(SECTOR_BYTES).max(1);
    let mut header = vec![0u8; SECTOR_BYTES];
    if let Some(signature) = header.get_mut(..SIGNATURE.len()) {
        signature.copy_from_slice(&SIGNATURE);
    }
    put_u16(&mut header, 0x18, 0x3e);
    put_u16(&mut header, 0x1a, 3);
    put_u16(&mut header, 0x1c, 0xfffe);
    put_u16(&mut header, 0x1e, 9);
    put_u16(&mut header, 0x20, 6);
    put_u32(&mut header, 0x2c, 1);
    put_u32(&mut header, 0x30, 1);
    put_u32(&mut header, 0x38, 0);
    put_u32(&mut header, 0x3c, END_OF_CHAIN);
    put_u32(&mut header, 0x44, END_OF_CHAIN);
    put_u32(&mut header, 0x4c, 0);
    for slot in 1usize..109 {
        put_u32(
            &mut header,
            slot.saturating_mul(4).saturating_add(0x4c),
            FREE,
        );
    }
    let mut fat = vec![0xffu8; SECTOR_BYTES];
    put_u32(&mut fat, 0, FAT_SECTOR);
    put_u32(&mut fat, 4, END_OF_CHAIN);
    for sector in 0..stream_sectors {
        let this = FIRST_STREAM_SECTOR.saturating_add(sector);
        let at = this.saturating_mul(4);
        let next = if sector.saturating_add(1) == stream_sectors {
            END_OF_CHAIN
        } else {
            u32::try_from(this.saturating_add(1)).unwrap_or(END_OF_CHAIN)
        };
        put_u32(&mut fat, at, next);
    }
    let mut directory = vec![0u8; SECTOR_BYTES];
    let root = entry("Root Entry", ROOT, 1, END_OF_CHAIN, 0);
    let stream = entry(
        "Workbook",
        STREAM,
        NO_ENTRY,
        u32::try_from(FIRST_STREAM_SECTOR).unwrap_or(END_OF_CHAIN),
        workbook.len(),
    );
    for (slot, bytes) in [root, stream].iter().enumerate() {
        if let Some(place) = directory.get_mut(
            slot.saturating_mul(ENTRY_BYTES)..slot.saturating_add(1).saturating_mul(ENTRY_BYTES),
        ) {
            place.copy_from_slice(bytes);
        }
    }
    workbook.resize(stream_sectors.saturating_mul(SECTOR_BYTES), 0);
    [header, fat, directory, workbook].concat()
}
