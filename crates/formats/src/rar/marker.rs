use debar_image::FoundBy;
use debar_platform::input::ObjectBytes;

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
const RAR14_SELF_EXTRACTOR_MARK_AT: u64 = 28;
const SEARCH_STARTS_AT: u64 = 7;
const SEARCH_ENDS_AT: u64 = 2 * 1024 * 1024;
const SEARCH_PIECE: u64 = 64 * 1024;
const PIECE_OVERLAP: u64 = MARKER_LENGTH - 1;
const LAST_REQUIRED_MARKER_START: u64 = SEARCH_ENDS_AT - 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Opening {
    Archive {
        format: Format,
        blocks_at: u64,
        found_by: FoundBy,
    },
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
    let marked_as_a_self_extractor = marked_as_a_rar14_self_extractor(object)?;
    let mut piece_at = SEARCH_STARTS_AT;
    while piece_at < SEARCH_ENDS_AT {
        let searched = SEARCH_PIECE.min(SEARCH_ENDS_AT.saturating_sub(piece_at));
        let read = searched
            .saturating_add(PIECE_OVERLAP)
            .min(SEARCH_ENDS_AT.saturating_sub(piece_at));
        let piece = bytes_present(object, piece_at, read)?;
        let candidates = usize::try_from(searched)
            .unwrap_or(usize::MAX)
            .min(piece.len());
        for at in 0..candidates {
            let rest = piece.get(at..).unwrap_or_default();
            let found_at = piece_at.saturating_add(u64::try_from(at).unwrap_or(u64::MAX));
            if let Some(marker) = whole_marker(rest) {
                return finished(object, marker, found_at);
            }
            if rest.starts_with(RAR14_MARKER)
                && (found_at == SEARCH_STARTS_AT || marked_as_a_self_extractor)
            {
                return Ok(Opening::Rar14);
            }
        }
        if piece.len() < usize::try_from(read).unwrap_or(usize::MAX) {
            break;
        }
        piece_at = piece_at.saturating_add(searched);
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

fn marked_as_a_rar14_self_extractor(object: &Object<'_>) -> Result<bool, ModuleError> {
    let mark = bytes_present(
        object,
        RAR14_SELF_EXTRACTOR_MARK_AT,
        ObjectBytes::length(RAR14_SELF_EXTRACTOR_MARK),
    )?;
    Ok(mark == RAR14_SELF_EXTRACTOR_MARK)
}

fn finished(object: &Object<'_>, marker: Marker, at: u64) -> Result<Opening, ModuleError> {
    let found_by = if at > LAST_REQUIRED_MARKER_START {
        FoundBy::DebarAlone
    } else {
        FoundBy::TheReference
    };
    Ok(match marker {
        Marker::Rar4 => Opening::Archive {
            format: Format::Rar4,
            blocks_at: at.saturating_add(MARKER_LENGTH),
            found_by,
        },
        Marker::Rar5 => {
            let eighth_at = at.saturating_add(MARKER_LENGTH);
            match bytes_present(object, eighth_at, 1)?.as_slice() {
                [RAR5_EIGHTH_BYTE] => Opening::Archive {
                    format: Format::Rar5,
                    blocks_at: eighth_at.saturating_add(1),
                    found_by,
                },
                [] => Opening::CutShort,
                _ => Opening::LaterFormat,
            }
        }
        Marker::LaterFormat => Opening::LaterFormat,
        Marker::Rar14 => Opening::Rar14,
    })
}

#[cfg(test)]
mod tests {
    use debar_matching::WorkMeter;

    use super::*;

    fn opened_with_a_marker_at(at: u64) -> Opening {
        let mut bytes = vec![b'x'; usize::try_from(at).unwrap()];
        bytes.extend_from_slice(MARKER_START);
        bytes.push(RAR4_LAST_BYTE);
        bytes.extend_from_slice(&[0; 16]);
        opening(&Object::held(bytes, WorkMeter::unlimited())).unwrap()
    }

    #[test]
    fn a_marker_across_the_end_of_a_piece_read_is_found_where_it_starts() {
        for at in [
            SEARCH_STARTS_AT + SEARCH_PIECE - 3,
            SEARCH_STARTS_AT + SEARCH_PIECE,
            SEARCH_STARTS_AT + 2 * SEARCH_PIECE - 1,
        ] {
            assert_eq!(
                opened_with_a_marker_at(at),
                Opening::Archive {
                    format: Format::Rar4,
                    blocks_at: at + MARKER_LENGTH,
                    found_by: FoundBy::TheReference,
                },
                "{at}"
            );
        }
    }

    #[test]
    fn a_marker_near_the_start_is_found_within_a_small_read_allowance() {
        let mut bytes = vec![b'x'; 100];
        bytes.extend_from_slice(MARKER_START);
        bytes.push(RAR4_LAST_BYTE);
        bytes.resize(3 * 1024 * 1024, b'x');
        let allowing_one_piece = WorkMeter::allowing(80);
        let opened = opening(&Object::held(bytes, allowing_one_piece)).unwrap();
        assert_eq!(
            opened,
            Opening::Archive {
                format: Format::Rar4,
                blocks_at: 107,
                found_by: FoundBy::TheReference,
            }
        );
    }
}
