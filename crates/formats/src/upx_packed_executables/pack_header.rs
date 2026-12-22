use debar_platform::input::{InputError, ObjectBytes};

use crate::executable_layout::PackingSection;
use crate::little_endian::read_within;
use crate::upx_packed_executables::image_fields::u32_at;
use crate::upx_packed_executables::nrv_streams::NrvStream;

const MAGIC: &[u8; 4] = b"UPX!";
const SEARCHED_BEFORE_THE_PACKED_SECTION: u32 = 64;
const SEARCHED_BYTES: u64 = 1024;
const HEADER_BYTES: usize = 32;
const LEAST_VERSION_WITH_A_CHECKSUM: u8 = 10;
const VERSION_AT: usize = 4;
const FORMAT_AT: usize = 5;
const METHOD_AT: usize = 6;
const DECODED_LENGTH_AT: usize = 16;
const PACKED_LENGTH_AT: usize = 20;
const FILTER_AT: usize = 28;
const FILTER_MARK_AT: usize = 29;
const CHECKSUM_AT: usize = 31;
const CHECKSUM_MODULUS: u32 = 251;
const WIDE_WINDOWS_EXECUTABLE: u8 = 36;
const NRV2B: u8 = 2;
const NRV2D: u8 = 5;
const NRV2E: u8 = 8;
const LZMA: u8 = 14;
const NO_FILTER: u8 = 0;
const CALLS_AND_JUMPS: u8 = 0x46;
const CALLS_JUMPS_AND_CONDITIONAL_JUMPS: u8 = 0x49;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PackingMethod {
    Nrv(NrvStream),
    Lzma,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallFilter {
    None,
    CallsAndJumps { mark: u8 },
    CallsJumpsAndConditionalJumps { mark: u8 },
    Unknown,
}

pub struct PackHeader {
    pub method: PackingMethod,
    pub filter: CallFilter,
    pub decoded_length: u32,
    pub packed_length: u32,
    pub packed_data_at: u64,
}

pub fn pack_header(
    object: &dyn ObjectBytes,
    packed: &PackingSection,
) -> Result<Option<PackHeader>, InputError> {
    let searched_from = u64::from(
        packed
            .start
            .saturating_sub(SEARCHED_BEFORE_THE_PACKED_SECTION),
    );
    let searched_length = SEARCHED_BYTES.min(object.length().saturating_sub(searched_from));
    let Some(searched) = read_within(object, searched_from, searched_length)? else {
        return Ok(None);
    };
    let Some(found_at) = searched
        .windows(MAGIC.len())
        .position(|bytes| bytes == MAGIC)
    else {
        return Ok(None);
    };
    let Some(header) = searched
        .get(found_at..)
        .and_then(|rest| rest.first_chunk::<HEADER_BYTES>())
    else {
        return Ok(None);
    };
    if !describes_a_wide_executable(header) {
        return Ok(None);
    }
    let Some(header_at) = u64::try_from(found_at)
        .ok()
        .and_then(|at| searched_from.checked_add(at))
    else {
        return Ok(None);
    };
    Ok(fields_of(header, header_at))
}

fn describes_a_wide_executable(header: &[u8; HEADER_BYTES]) -> bool {
    let summed: u32 = header
        .get(MAGIC.len()..CHECKSUM_AT)
        .unwrap_or_default()
        .iter()
        .map(|byte| u32::from(*byte))
        .sum();
    header[VERSION_AT] >= LEAST_VERSION_WITH_A_CHECKSUM
        && header[FORMAT_AT] == WIDE_WINDOWS_EXECUTABLE
        && u32::from(header[CHECKSUM_AT]) == summed % CHECKSUM_MODULUS
}

fn fields_of(header: &[u8; HEADER_BYTES], header_at: u64) -> Option<PackHeader> {
    let method = match header[METHOD_AT] {
        NRV2B => PackingMethod::Nrv(NrvStream::TwoB),
        NRV2D => PackingMethod::Nrv(NrvStream::TwoD),
        NRV2E => PackingMethod::Nrv(NrvStream::TwoE),
        LZMA => PackingMethod::Lzma,
        _ => PackingMethod::Unknown,
    };
    let mark = header[FILTER_MARK_AT];
    let filter = match header[FILTER_AT] {
        NO_FILTER => CallFilter::None,
        CALLS_AND_JUMPS => CallFilter::CallsAndJumps { mark },
        CALLS_JUMPS_AND_CONDITIONAL_JUMPS => CallFilter::CallsJumpsAndConditionalJumps { mark },
        _ => CallFilter::Unknown,
    };
    Some(PackHeader {
        method,
        filter,
        decoded_length: u32_at(header, DECODED_LENGTH_AT)?,
        packed_length: u32_at(header, PACKED_LENGTH_AT)?,
        packed_data_at: header_at.checked_add(u64::try_from(HEADER_BYTES).ok()?)?,
    })
}
