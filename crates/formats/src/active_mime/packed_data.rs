use debar_platform::input::{InputError, ObjectBytes};

use crate::byte_store::Production;
use crate::deflate_decoder::DeflateDecoder;
use crate::little_endian::{Fields, read_within};
use crate::module::{ModuleError, ObjectWindow};
use crate::object::Object;
use crate::unpacking::{Unpacking, UnpackingEnd};

const START_SAID_AT: u64 = 0x1e;
const START_SAID_FROM: u64 = 46;
const USUAL_STARTS: [u64; 2] = [0x32, 0x22a];
const FIRST_START_SOUGHT: u64 = 10;
const START_SOUGHT_WITHIN: u64 = 4 * 1024;
const READ_AT_ONCE: u64 = 16 * 1024;
const BYTES_SOUGHT_FOR_A_UNIT: u64 = 16;

pub struct PackedData {
    pub lies: ObjectWindow,
    pub ended: UnpackingEnd,
}

pub fn unpack_into(
    file: &Object<'_>,
    most_written: Option<u64>,
    production: &mut dyn Production,
) -> Result<Option<PackedData>, ModuleError> {
    let Some(start) = start_of_the_data(file)? else {
        return Ok(None);
    };
    let mut inflating = Unpacking::new(
        DeflateDecoder::zlib(file.work()),
        most_written,
        production,
        file.work(),
    );
    let mut piece = Vec::new();
    let mut at = start;
    while at < file.length() && !inflating.has_ended() {
        let length = file.length().saturating_sub(at).min(READ_AT_ONCE);
        piece.resize(usize::try_from(length).unwrap_or(0), 0);
        file.read_at(at, &mut piece)?;
        inflating.read(&piece)?;
        at = at.saturating_add(length);
    }
    let end = at.saturating_sub(inflating.input_after_the_end);
    Ok(Some(PackedData {
        lies: ObjectWindow {
            offset: start,
            length: end.saturating_sub(start),
        },
        ended: inflating.finish()?,
    }))
}

fn start_of_the_data(file: &Object<'_>) -> Result<Option<u64>, InputError> {
    let said = read_within(file, START_SAID_AT, 2)?
        .map(|said| u64::from(Fields::of(&said).u16_at(0)).saturating_add(START_SAID_FROM));
    for start in said.into_iter().chain(USUAL_STARTS) {
        if read_within(file, start, 2)?.is_some_and(|bytes| starts_a_zlib_stream(&bytes)) {
            return Ok(Some(start));
        }
    }
    let length = file.length().min(START_SOUGHT_WITHIN);
    file.work()
        .charge_within_the_budget(length.div_ceil(BYTES_SOUGHT_FOR_A_UNIT))?;
    let mut first_bytes = vec![0u8; usize::try_from(length).unwrap_or(0)];
    file.read_at(0, &mut first_bytes)?;
    let found = (FIRST_START_SOUGHT..length)
        .zip(
            first_bytes
                .windows(2)
                .skip(usize::try_from(FIRST_START_SOUGHT).unwrap_or(0)),
        )
        .find(|(_, bytes)| starts_a_zlib_stream(bytes));
    Ok(found.map(|(at, _)| at))
}

fn starts_a_zlib_stream(bytes: &[u8]) -> bool {
    let [method, flags] = *bytes else {
        return false;
    };
    method & 0x0f == 8
        && method >> 4 <= 7
        && flags & 0x20 == 0
        && u16::from_be_bytes([method, flags]).is_multiple_of(31)
}
