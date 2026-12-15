pub const RAR5_SETTINGS_BYTES: usize = 8;
const MOST_FILES: u8 = 8;
const COMMENT_PRESENT: u8 = 0x80;
const SHAPES: usize = 6;
const DECLARED_STEP: u64 = 1024;
const RAR5_MARKER: &[u8] = b"Rar!\x1a\x07\x01\x00";
const MAIN: u8 = 1;
const FILE: u8 = 2;
const SERVICE: u8 = 3;
const HAS_DATA: u8 = 0x02;
const SOLID: u64 = 0x40;
const BEST_METHOD: u64 = 5 << 7;
const DICTIONARY_SHIFT: u32 = 10;
const COMMENT_NAME: &[u8] = b"CMT";
const FILE_NAME: &[u8] = b"f";

fn number(mut value: u64) -> Vec<u8> {
    let mut bytes = Vec::new();
    loop {
        let low = u8::try_from(value & 0x7f).unwrap_or(0);
        value >>= 7;
        if value == 0 {
            bytes.push(low);
            return bytes;
        }
        bytes.push(low | 0x80);
    }
}

fn framed(header: &[u8]) -> Vec<u8> {
    let mut sized = number(u64::try_from(header.len()).unwrap_or(0));
    sized.extend_from_slice(header);
    let mut crc = flate2::Crc::new();
    crc.update(&sized);
    let mut block = crc.sum().to_le_bytes().to_vec();
    block.extend(sized);
    block
}

fn record(kind: u8, name: &[u8], packed: &[u8], declared: u64, compression: u64) -> Vec<u8> {
    let mut header = vec![kind, HAS_DATA];
    header.extend(number(u64::try_from(packed.len()).unwrap_or(0)));
    header.push(0);
    header.extend(number(declared));
    header.push(0x20);
    header.extend(number(compression));
    header.push(0);
    header.extend(number(u64::try_from(name.len()).unwrap_or(0)));
    header.extend_from_slice(name);
    let mut block = framed(&header);
    block.extend_from_slice(packed);
    block
}

#[must_use]
pub fn rar5_archive_from(settings: [u8; RAR5_SETTINGS_BYTES], packed: &[u8]) -> Vec<u8> {
    let [count, shapes @ .., declared_seed] = settings;
    let comment_present = count & COMMENT_PRESENT != 0;
    let files = count.checked_rem(MOST_FILES).unwrap_or(0).saturating_add(1);
    let records = files.saturating_add(u8::from(comment_present));
    let mut archive = RAR5_MARKER.to_vec();
    archive.extend(framed(&[MAIN, 0, 0]));
    let mut unplaced = packed;
    for index in 0..records {
        let records_left = usize::from(records.saturating_sub(index));
        let piece_length = unplaced.len().checked_div(records_left).unwrap_or(0);
        let (piece, after) = unplaced
            .split_at_checked(piece_length)
            .unwrap_or((unplaced, &[]));
        unplaced = after;
        let shape = shapes
            .get(usize::from(index) % SHAPES)
            .copied()
            .unwrap_or(0);
        let growing = if shape & 0x20 == 0 { 0 } else { index };
        let shift = u64::from((shape & 0x07).saturating_add(growing).min(0x0f));
        let solid = if shape & 0x10 == 0 { 0 } else { SOLID };
        let declared = u64::from(declared_seed.wrapping_add(index.wrapping_mul(37)))
            .saturating_mul(DECLARED_STEP);
        let compression = BEST_METHOD | (shift << DICTIONARY_SHIFT) | solid;
        let (kind, name) = if comment_present && index == 0 {
            (SERVICE, COMMENT_NAME)
        } else {
            (FILE, FILE_NAME)
        };
        archive.extend(record(kind, name, piece, declared, compression));
    }
    archive
}
