use std::io::Write as _;

use flate2::Compression;
use flate2::write::ZlibEncoder;

use crate::Outcome;

pub const WHERE_WORD_STARTS_THE_DATA: usize = 0x32;
pub const WHERE_EXCEL_STARTS_THE_DATA: usize = 0x22a;
pub const MARK: &[u8] = b"ActiveMime";
pub const MACROS: u16 = 0xf007;
pub const MACROS_OF_EXCEL: u16 = 0xf006;
pub const MACROS_OF_POWERPOINT: u16 = 0xf008;

const START_OF_THE_FILE: u16 = 0xf001;
const END_OF_THE_FILE: u16 = 0xf00b;
const KEYS_AND_COMMANDS: u16 = 0xf00d;
const START_SAID_FROM: usize = 46;

pub fn active_mime_file(packed: &[u8]) -> Outcome<Vec<u8>> {
    active_mime_file_starting_its_data_at(WHERE_WORD_STARTS_THE_DATA, packed)
}

pub fn active_mime_file_starting_its_data_at(start: usize, packed: &[u8]) -> Outcome<Vec<u8>> {
    let filling = vec![0; start.saturating_sub(WHERE_WORD_STARTS_THE_DATA)];
    active_mime_file_of(&[macros(&filling, b"", &zlib(packed)?)?])
}

pub fn active_mime_file_of(records: &[Vec<u8>]) -> Outcome<Vec<u8>> {
    Ok([
        MARK,
        &record(START_OF_THE_FILE, &[0xff; 4])?,
        &records.concat(),
        &record(END_OF_THE_FILE, &[0x12, 0x34, 0x56, 0x78])?,
    ]
    .concat())
}

pub fn keys_and_commands() -> Outcome<Vec<u8>> {
    let contents = [
        [0x44, 1, 0, 0, 0x52, 0, 0, 0].as_slice(),
        "Project.NewMacros.Macro1"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect::<Vec<u8>>()
            .as_slice(),
    ]
    .concat();
    record(KEYS_AND_COMMANDS, &contents)
}

pub fn macros(filling: &[u8], signature: &[u8], data: &[u8]) -> Outcome<Vec<u8>> {
    let bytes_before_the_data = u32::try_from(
        WHERE_WORD_STARTS_THE_DATA
            .saturating_sub(START_SAID_FROM)
            .saturating_add(filling.len()),
    )?;
    record(
        MACROS,
        &[
            &bytes_before_the_data.to_le_bytes(),
            &4u32.to_le_bytes(),
            &u32::try_from(signature.len())?.to_le_bytes(),
            &[0; 4],
            signature,
            filling,
            &[0, 0x26, 0, 0],
            data,
        ]
        .concat(),
    )
}

pub fn zlib(packed: &[u8]) -> Outcome<Vec<u8>> {
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::best());
    encoder.write_all(packed)?;
    Ok(encoder.finish()?)
}

pub fn record(kind: u16, contents: &[u8]) -> Outcome<Vec<u8>> {
    Ok([
        &[0, 0],
        kind.to_le_bytes().as_slice(),
        &u32::try_from(contents.len())?.to_le_bytes(),
        contents,
    ]
    .concat())
}
