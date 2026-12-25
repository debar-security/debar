use std::io::Write as _;

use flate2::Compression;
use flate2::write::ZlibEncoder;

use crate::Outcome;

pub const WHERE_WORD_STARTS_THE_DATA: usize = 0x32;
pub const WHERE_EXCEL_STARTS_THE_DATA: usize = 0x22a;

const START_SAID_FROM: usize = 46;
const FIRST_BYTES: &[u8] = b"ActiveMime\0\0\x01\xf0\x04\0\0\0\xff\xff\xff\xff\0\0\x07\xf0";

pub fn active_mime_file(packed: &[u8]) -> Outcome<Vec<u8>> {
    active_mime_file_starting_its_data_at(WHERE_WORD_STARTS_THE_DATA, packed)
}

pub fn active_mime_file_starting_its_data_at(start: usize, packed: &[u8]) -> Outcome<Vec<u8>> {
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::best());
    encoder.write_all(packed)?;
    let data = encoder.finish()?;
    let mut file = header_saying_the_data_starts_at(start, data.len())?;
    file.extend_from_slice(&data);
    Ok(file)
}

pub fn header_saying_the_data_starts_at(start: usize, data_bytes: usize) -> Outcome<Vec<u8>> {
    let said = u32::try_from(start.saturating_sub(START_SAID_FROM))?;
    let mut header = [
        FIRST_BYTES,
        &u32::try_from(data_bytes)?.to_le_bytes(),
        &said.to_le_bytes(),
        &4u32.to_le_bytes(),
    ]
    .concat();
    header.resize(start, 0);
    Ok(header)
}
