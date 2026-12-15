use debar_platform::input::ObjectBytes;

use crate::module::ModuleError;
use crate::object::Object;
use crate::rar::headers::Format;
use crate::rar::present::bytes_present;

const MARKER_START: &[u8] = b"Rar!\x1a\x07";
const MARKER_LENGTH: u64 = 7;
const RAR5_MARKER_LENGTH: u64 = MARKER_LENGTH + 1;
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
pub enum Search {
    Opened(Opening),
    PastTheReferenceSearch(ArchiveMarker),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Opening {
    Archive { format: Format, blocks_at: u64 },
    LaterFormat,
    CutShort,
    NotFound,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArchiveMarker {
    format: Format,
    at: u64,
}

#[derive(Clone, Copy)]
enum Marker {
    Archive(Format),
    LaterFormat,
    Rar14,
}

impl Marker {
    const fn length(self) -> u64 {
        match self {
            Self::Archive(Format::Rar5) => RAR5_MARKER_LENGTH,
            Self::Archive(Format::Rar4 | Format::Rar14) | Self::LaterFormat | Self::Rar14 => {
                MARKER_LENGTH
            }
        }
    }
}

pub fn search(object: &Object<'_>) -> Result<Search, ModuleError> {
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
            if let Some(marker) = whole_marker(rest)
                .filter(|marker| found_at.saturating_add(marker.length()) <= SEARCH_ENDS_AT)
            {
                return finished(object, marker, found_at);
            }
            if rest.starts_with(RAR14_MARKER)
                && (found_at == SEARCH_STARTS_AT || marked_as_a_self_extractor)
            {
                return Ok(Search::Opened(Opening::Archive {
                    format: Format::Rar14,
                    blocks_at: found_at,
                }));
            }
        }
        if piece.len() < usize::try_from(read).unwrap_or(usize::MAX) {
            break;
        }
        piece_at = piece_at.saturating_add(searched);
    }
    Ok(Search::Opened(Opening::NotFound))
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
        RAR4_LAST_BYTE => Some(Marker::Archive(Format::Rar4)),
        RAR5_LAST_BYTE => Some(Marker::Archive(Format::Rar5)),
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

pub fn begins_with_a_rar14_self_extractor_mark(object: &Object<'_>) -> Result<bool, ModuleError> {
    let mark = bytes_present(object, 0, ObjectBytes::length(RAR14_SELF_EXTRACTOR_MARK))?;
    Ok(mark == RAR14_SELF_EXTRACTOR_MARK)
}

pub fn rar14_marker_after_a_self_extractor_mark(
    object: &Object<'_>,
) -> Result<Option<u64>, ModuleError> {
    let marker_length = ObjectBytes::length(RAR14_MARKER);
    let mut piece_at = ObjectBytes::length(RAR14_SELF_EXTRACTOR_MARK);
    while piece_at < object.length() {
        let piece = bytes_present(
            object,
            piece_at,
            SEARCH_PIECE.saturating_add(marker_length.saturating_sub(1)),
        )?;
        if let Some(found) = piece
            .windows(RAR14_MARKER.len())
            .position(|window| window == RAR14_MARKER)
        {
            return Ok(Some(
                piece_at.saturating_add(u64::try_from(found).unwrap_or(u64::MAX)),
            ));
        }
        piece_at = piece_at.saturating_add(SEARCH_PIECE);
    }
    Ok(None)
}

fn finished(object: &Object<'_>, marker: Marker, at: u64) -> Result<Search, ModuleError> {
    Ok(match marker {
        Marker::Archive(format) if at > LAST_REQUIRED_MARKER_START => {
            Search::PastTheReferenceSearch(ArchiveMarker { format, at })
        }
        Marker::Archive(format) => {
            Search::Opened(archive_opening(object, ArchiveMarker { format, at })?)
        }
        Marker::LaterFormat => Search::Opened(Opening::LaterFormat),
        Marker::Rar14 => Search::Opened(Opening::Archive {
            format: Format::Rar14,
            blocks_at: at,
        }),
    })
}

pub fn archive_opening(object: &Object<'_>, marker: ArchiveMarker) -> Result<Opening, ModuleError> {
    let ArchiveMarker { format, at } = marker;
    let after_the_marker = at.saturating_add(MARKER_LENGTH);
    Ok(match format {
        Format::Rar14 => Opening::Archive {
            format,
            blocks_at: at,
        },
        Format::Rar4 => Opening::Archive {
            format,
            blocks_at: after_the_marker,
        },
        Format::Rar5 => match bytes_present(object, after_the_marker, 1)?.as_slice() {
            [RAR5_EIGHTH_BYTE] => Opening::Archive {
                format,
                blocks_at: after_the_marker.saturating_add(1),
            },
            [] => Opening::CutShort,
            _ => Opening::LaterFormat,
        },
    })
}

#[cfg(test)]
mod tests {
    use debar_matching::WorkMeter;

    use super::*;

    fn opened_with_a_marker_at(at: u64) -> Search {
        let mut bytes = vec![b'x'; usize::try_from(at).unwrap()];
        bytes.extend_from_slice(MARKER_START);
        bytes.push(RAR4_LAST_BYTE);
        bytes.extend_from_slice(&[0; 16]);
        search(&Object::held(bytes, WorkMeter::unlimited())).unwrap()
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
                Search::Opened(Opening::Archive {
                    format: Format::Rar4,
                    blocks_at: at + MARKER_LENGTH,
                }),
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
        let opened = search(&Object::held(bytes, allowing_one_piece)).unwrap();
        assert_eq!(
            opened,
            Search::Opened(Opening::Archive {
                format: Format::Rar4,
                blocks_at: 107,
            })
        );
    }

    fn opened_with_a_marker_ending_at(at: u64, last_bytes: &[u8]) -> Search {
        let mut bytes = vec![b'x'; usize::try_from(at).unwrap()];
        bytes.extend_from_slice(MARKER_START);
        bytes.extend_from_slice(last_bytes);
        bytes.extend_from_slice(&[0; 16]);
        search(&Object::held(bytes, WorkMeter::unlimited())).unwrap()
    }

    #[test]
    fn a_rar14_marker_after_a_self_extractor_mark_is_found_across_pieces() {
        for at in [4, SEARCH_PIECE + 2, SEARCH_PIECE + 4, 3 * SEARCH_PIECE] {
            let mut bytes = RAR14_SELF_EXTRACTOR_MARK.to_vec();
            bytes.resize(usize::try_from(at).unwrap(), b'x');
            bytes.extend_from_slice(RAR14_MARKER);
            bytes.extend_from_slice(&[0; 16]);
            let object = Object::held(bytes, WorkMeter::unlimited());
            assert!(begins_with_a_rar14_self_extractor_mark(&object).unwrap());
            assert_eq!(
                rar14_marker_after_a_self_extractor_mark(&object).unwrap(),
                Some(at),
                "{at}"
            );
        }
        let mut cut = RAR14_SELF_EXTRACTOR_MARK.to_vec();
        cut.extend_from_slice(&RAR14_MARKER[..3]);
        let object = Object::held(cut, WorkMeter::unlimited());
        assert_eq!(
            rar14_marker_after_a_self_extractor_mark(&object).unwrap(),
            None
        );
    }

    #[test]
    fn a_marker_past_the_reference_s_search_lies_wholly_within_the_window() {
        let rar5 = [RAR5_LAST_BYTE, RAR5_EIGHTH_BYTE];
        let rar4 = [RAR4_LAST_BYTE];
        let last_rar5 = SEARCH_ENDS_AT - RAR5_MARKER_LENGTH;
        let last_rar4 = SEARCH_ENDS_AT - MARKER_LENGTH;

        assert_eq!(
            opened_with_a_marker_ending_at(last_rar5, &rar5),
            Search::PastTheReferenceSearch(ArchiveMarker {
                format: Format::Rar5,
                at: last_rar5,
            })
        );
        assert_eq!(
            opened_with_a_marker_ending_at(last_rar5.saturating_add(1), &rar5),
            Search::Opened(Opening::NotFound)
        );
        assert_eq!(
            opened_with_a_marker_ending_at(last_rar4, &rar4),
            Search::PastTheReferenceSearch(ArchiveMarker {
                format: Format::Rar4,
                at: last_rar4,
            })
        );
    }
}
