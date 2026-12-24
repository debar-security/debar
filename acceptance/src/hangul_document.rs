use std::io::Write;

pub const COMPRESSED: u32 = 0x1;
pub const PASSWORD: u32 = 0x2;
pub const DISTRIBUTED: u32 = 0x4;
pub const RIGHTS_MANAGED: u32 = 0x10;
pub const BYTES_BEFORE_THE_CIPHERED: usize = 260;
const SIGNATURE: &[u8] = b"HWP Document File";
const FLAGS_AT: usize = 36;
const HEADER_BYTES: usize = 256;
const VERSION: u32 = 0x0501_0100;
const PROPERTIES_TAG: u32 = 0x10;
const ITEM_COUNTS_TAG: u32 = 0x11;
const BINARY_ITEM_TAG: u32 = 0x12;
const FONT_TAG: u32 = 0x13;
const EMBEDDED: u16 = 0x1;
const NEVER_COMPRESSED: u16 = 0x20;

#[must_use]
pub fn header(flags: u32) -> Vec<u8> {
    let mut header = SIGNATURE.to_vec();
    header.resize(FLAGS_AT.saturating_sub(4), 0);
    header.extend(VERSION.to_le_bytes());
    header.extend(flags.to_le_bytes());
    header.resize(HEADER_BYTES, 0);
    header
}

#[must_use]
pub fn raw_deflate(contents: &[u8]) -> Vec<u8> {
    let mut encoder =
        flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
    encoder
        .write_all(contents)
        .and_then(|()| encoder.finish())
        .unwrap_or_default()
}

#[must_use]
pub fn zlib(contents: &[u8]) -> Vec<u8> {
    let mut encoder = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
    encoder
        .write_all(contents)
        .and_then(|()| encoder.finish())
        .unwrap_or_default()
}

#[must_use]
pub fn record(tag: u32, contents: &[u8]) -> Vec<u8> {
    let length = u32::try_from(contents.len()).unwrap_or(u32::MAX);
    [&(tag | (length << 20)).to_le_bytes()[..], contents].concat()
}

#[must_use]
pub fn binary_item(kind: u16, number: u16) -> Vec<u8> {
    record(
        BINARY_ITEM_TAG,
        &[
            &kind.to_le_bytes()[..],
            &number.to_le_bytes(),
            &[3, 0, 0x62, 0],
        ]
        .concat(),
    )
}

#[must_use]
pub fn document_information(items_never_compressed: &[u16]) -> Vec<u8> {
    let mut records = record(PROPERTIES_TAG, &[1; 26]);
    records.extend(record(ITEM_COUNTS_TAG, &[1; 72]));
    records.extend(record(
        BINARY_ITEM_TAG,
        &[EMBEDDED.to_le_bytes(), 0x7777u16.to_le_bytes()].concat(),
    ));
    for item in items_never_compressed {
        records.extend(binary_item(EMBEDDED | NEVER_COMPRESSED, *item));
    }
    records.extend(record(FONT_TAG, &[2; 40]));
    records
}

#[must_use]
pub fn key_record(seed: u32) -> ([u8; BYTES_BEFORE_THE_CIPHERED], [u8; 16]) {
    let mut random = seed;
    let mut next = move || {
        random = random.wrapping_mul(214_013).wrapping_add(2_531_011);
        (random >> 16) & 0x7fff
    };
    let mut mask = Vec::new();
    while mask.len() < 256 {
        let byte = u8::try_from(next() & 0xff).unwrap_or(0);
        let run = usize::try_from(next() & 0xf).unwrap_or(0).saturating_add(1);
        mask.extend(std::iter::repeat_n(byte, run));
    }
    let seeded = seed.to_le_bytes();
    let plain = (0u32..256).map(|at| u8::try_from(at.wrapping_mul(37) & 0x7f).unwrap_or(0));
    let mut record: Vec<u8> = plain.zip(&mask).map(|(byte, mask)| byte ^ mask).collect();
    record.splice(..seeded.len(), seeded);
    let hidden_at = seeded
        .len()
        .saturating_add(usize::try_from(seed & 0xf).unwrap_or(0));
    let mut key = [0u8; 16];
    for ((into, byte), mask) in key
        .iter_mut()
        .zip(record.iter().skip(hidden_at))
        .zip(mask.iter().skip(hidden_at))
    {
        *into = byte ^ mask;
    }
    let mut whole = [0u8; BYTES_BEFORE_THE_CIPHERED];
    for (into, byte) in whole
        .iter_mut()
        .zip([0x1c, 0, 0, 0x10].iter().chain(&record))
    {
        *into = *byte;
    }
    (whole, key)
}
