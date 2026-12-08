use crate::module::ModuleError;
use crate::object::Object;
use crate::rar::headers::Format;
use crate::rar::present::bytes_present;

const MARKER_START: &[u8] = b"Rar!\x1a\x07";
const MARKER_LENGTH: u64 = 7;
const RAR4_LAST_BYTE: u8 = 0;
const RAR5_LAST_BYTE: u8 = 1;
const RAR5_EIGHTH_BYTE: u8 = 0;
const LATER_FORMAT_LAST_BYTES: std::ops::RangeInclusive<u8> = 2..=4;
const RAR14_MARKER: &[u8] = b"RE~^";
const RAR14_SELF_EXTRACTOR_MARK: &[u8] = b"RSFX";
const RAR14_SELF_EXTRACTOR_MARK_AT: usize = 28;
const SEARCH_STARTS_AT: u64 = 7;
const SEARCH_ENDS_AT: u64 = 2 * 1024 * 1024;
const SEARCH_BYTES: u64 = SEARCH_ENDS_AT - SEARCH_STARTS_AT;
const THE_REFERENCES_LAST_START: u64 = SEARCH_ENDS_AT - 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Opening {
    Archive { format: Format, blocks_at: u64 },
    PastTheReferencesSearch,
    Rar14,
    LaterFormat,
    CutShort,
    NotFound,
}

#[derive(Clone, Copy)]
enum Marker {
    Rar4,
    Rar5,
    LaterFormat,
    Rar14,
}

pub fn opening(object: &Object<'_>) -> Result<Opening, ModuleError> {
    let start = bytes_present(object, 0, MARKER_LENGTH)?;
    if let Some(marker) = marker_at_the_start(&start) {
        return finished(object, marker, 0);
    }
    let bytes = bytes_present(object, SEARCH_STARTS_AT, SEARCH_BYTES)?;
    for at in 0..bytes.len() {
        let rest = bytes.get(at..).unwrap_or_default();
        let found_at = SEARCH_STARTS_AT.saturating_add(u64::try_from(at).unwrap_or(u64::MAX));
        if let Some(marker) = whole_marker(rest) {
            return finished(object, marker, found_at);
        }
        if rest.starts_with(RAR14_MARKER) && rar14_counts_at(&bytes, found_at) {
            return Ok(Opening::Rar14);
        }
    }
    Ok(Opening::NotFound)
}

fn marker_at_the_start(start: &[u8]) -> Option<Marker> {
    if start.starts_with(RAR14_MARKER) {
        return Some(Marker::Rar14);
    }
    whole_marker(start)
}

fn whole_marker(bytes: &[u8]) -> Option<Marker> {
    if !bytes.starts_with(MARKER_START) {
        return None;
    }
    match *bytes.get(MARKER_START.len())? {
        RAR4_LAST_BYTE => Some(Marker::Rar4),
        RAR5_LAST_BYTE => Some(Marker::Rar5),
        last if LATER_FORMAT_LAST_BYTES.contains(&last) => Some(Marker::LaterFormat),
        _ => None,
    }
}

fn rar14_counts_at(searched: &[u8], found_at: u64) -> bool {
    if found_at == SEARCH_STARTS_AT {
        return true;
    }
    let mark_in_the_search = usize::try_from(SEARCH_STARTS_AT)
        .ok()
        .and_then(|start| RAR14_SELF_EXTRACTOR_MARK_AT.checked_sub(start));
    mark_in_the_search
        .and_then(|at| searched.get(at..))
        .is_some_and(|rest| rest.starts_with(RAR14_SELF_EXTRACTOR_MARK))
}

fn finished(object: &Object<'_>, marker: Marker, at: u64) -> Result<Opening, ModuleError> {
    if at > THE_REFERENCES_LAST_START && matches!(marker, Marker::Rar4 | Marker::Rar5) {
        return Ok(Opening::PastTheReferencesSearch);
    }
    Ok(match marker {
        Marker::Rar4 => Opening::Archive {
            format: Format::Rar4,
            blocks_at: at.saturating_add(MARKER_LENGTH),
        },
        Marker::Rar5 => {
            let eighth_at = at.saturating_add(MARKER_LENGTH);
            match bytes_present(object, eighth_at, 1)?.as_slice() {
                [RAR5_EIGHTH_BYTE] => Opening::Archive {
                    format: Format::Rar5,
                    blocks_at: eighth_at.saturating_add(1),
                },
                [] => Opening::CutShort,
                _ => Opening::LaterFormat,
            }
        }
        Marker::LaterFormat => Opening::LaterFormat,
        Marker::Rar14 => Opening::Rar14,
    })
}
