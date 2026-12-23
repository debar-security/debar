use debar_platform::input::{InputError, ObjectBytes};

use crate::little_endian::{Fields, read_within};
use crate::module::ObjectWindow;
use crate::object::Object;

const SIGNATURE: &[u8] = b"ITSF";
const VERSION_AT: usize = 4;
const HEADER_LENGTH_AT: usize = 8;
const FIRST_IDENTIFIER_AT: usize = 24;
const SECOND_IDENTIFIER_AT: usize = 40;
const FIRST_IDENTIFIER: [u8; 16] = [
    0x10, 0xfd, 0x01, 0x7c, 0xaa, 0x7b, 0xd0, 0x11, 0x9e, 0x0c, 0x00, 0xa0, 0xc9, 0x22, 0xe6, 0xec,
];
const SECOND_IDENTIFIER: [u8; 16] = [
    0x11, 0xfd, 0x01, 0x7c, 0xaa, 0x7b, 0xd0, 0x11, 0x9e, 0x0c, 0x00, 0xa0, 0xc9, 0x22, 0xe6, 0xec,
];
const MARKS_BYTES: usize = 56;
const MARKS_OF_A_HELP_FILE: usize = 2;
const PLACES_BYTES: u64 = 40;
const HEADER_BYTES: u64 = 96;
const HEADER_BYTES_BEFORE_VERSION_THREE: u64 = 88;
const SIZE_SECTION_AT: usize = 0;
const DIRECTORY_AT: usize = 16;
const CONTENT_AT: usize = 32;
const SIZE_SECTION_BYTES: u64 = 24;
const DECLARED_LENGTH_AT: usize = 8;
const DIRECTORY_HEADER_BYTES: u64 = 84;
const CHUNK_BYTES_AT: usize = 16;
const DENSITY_AT: usize = 20;
const INDEX_ROOT_AT: usize = 28;
const FIRST_LISTING_CHUNK_AT: usize = 32;
const LAST_LISTING_CHUNK_AT: usize = 36;
const CHUNKS_AT: usize = 44;
const FIRST_VERSION_SAYING_WHERE_CONTENT_STARTS: u32 = 3;
const HIGHEST_KNOWN_VERSION: u32 = 4;
const SMALLEST_CHUNK: u32 = 22;
const MOST_CHUNKS: u32 = 100_000;
const NO_INDEX: u32 = 0xffff_ffff;
const LARGEST_CHUNK: u32 = 8192;
pub const LARGEST_CHUNK_BYTES: usize = 8192;

pub struct Header {
    pub the_reference_opens_it: bool,
    pub chunk_bytes: u32,
    pub chunks: u32,
    pub density: u32,
    pub index_root: Option<u32>,
    pub first_listing_chunk: u32,
    pub last_listing_chunk: u32,
    pub chunks_at: u64,
    pub content_at: i64,
    structure: [ObjectWindow; 3],
}

pub enum HeaderRead {
    Holds(Header),
    Damaged,
    OfAnotherFile,
}

impl Header {
    pub fn chunk_at(&self, chunk: u32) -> u64 {
        self.chunks_at
            .saturating_add(u64::from(chunk).saturating_mul(u64::from(self.chunk_bytes)))
    }

    pub fn in_the_stored_section(&self, offset: u64) -> Option<u64> {
        let offset = i64::try_from(offset).ok()?;
        u64::try_from(self.content_at.checked_add(offset)?).ok()
    }

    pub fn each_window_beside_the_structure<E>(
        &self,
        file_length: u64,
        each: &mut dyn FnMut(ObjectWindow) -> Result<(), E>,
    ) -> Result<(), E> {
        let mut structure = self.structure;
        structure.sort_unstable_by_key(|window| window.offset);
        let mut at = 0;
        for window in structure.into_iter().filter(|window| window.length > 0) {
            if window.offset > at {
                each(ObjectWindow {
                    offset: at,
                    length: window.offset.saturating_sub(at),
                })?;
            }
            at = at.max(window.end());
        }
        if at < file_length {
            each(ObjectWindow {
                offset: at,
                length: file_length.saturating_sub(at),
            })?;
        }
        Ok(())
    }
}

pub fn header_of(file: &Object<'_>) -> Result<HeaderRead, InputError> {
    if !bears_the_marks_of_a_help_file(file)? {
        return Ok(HeaderRead::OfAnotherFile);
    }
    Ok(read(file)?.map_or(HeaderRead::Damaged, HeaderRead::Holds))
}

fn bears_the_marks_of_a_help_file(file: &Object<'_>) -> Result<bool, InputError> {
    let present = file
        .length()
        .min(u64::try_from(MARKS_BYTES).unwrap_or(u64::MAX));
    let Some(bytes) = read_within(file, 0, present)? else {
        return Ok(false);
    };
    if !bytes.starts_with(SIGNATURE) {
        return Ok(false);
    }
    let fields = Fields::of(&bytes);
    let holds = |at: usize, mark: &[u8]| {
        bytes
            .get(at..)
            .is_some_and(|onward| onward.starts_with(mark))
    };
    let marks = [
        (1..=HIGHEST_KNOWN_VERSION).contains(&fields.u32_at(VERSION_AT)),
        [HEADER_BYTES, HEADER_BYTES_BEFORE_VERSION_THREE]
            .contains(&u64::from(fields.u32_at(HEADER_LENGTH_AT))),
        holds(FIRST_IDENTIFIER_AT, &FIRST_IDENTIFIER),
        holds(SECOND_IDENTIFIER_AT, &SECOND_IDENTIFIER),
    ];
    Ok(marks.into_iter().filter(|mark| *mark).count() >= MARKS_OF_A_HELP_FILE)
}

fn read(file: &Object<'_>) -> Result<Option<Header>, InputError> {
    let marks_end = u64::try_from(MARKS_BYTES).unwrap_or(u64::MAX);
    let Some(marks) = read_within(file, 0, marks_end)? else {
        return Ok(None);
    };
    let identified_by = |second: [u8; 16]| {
        marks.get(FIRST_IDENTIFIER_AT..) == Some(&[FIRST_IDENTIFIER, second].concat())
    };
    let the_reference_opens_it = identified_by(SECOND_IDENTIFIER);
    if !the_reference_opens_it && !identified_by(FIRST_IDENTIFIER) {
        return Ok(None);
    }
    let version = Fields::of(&marks).u32_at(VERSION_AT);
    let Some(places) = read_within(file, marks_end, PLACES_BYTES)? else {
        return Ok(None);
    };
    let Ok(size_section_at) = u64::try_from(signed_at(&places, SIZE_SECTION_AT)) else {
        return Ok(None);
    };
    let Some(size_section) = read_within(file, size_section_at, SIZE_SECTION_BYTES)? else {
        return Ok(None);
    };
    let declared_length = signed_at(&size_section, DECLARED_LENGTH_AT);
    let Ok(directory_at) = u64::try_from(signed_at(&places, DIRECTORY_AT)) else {
        return Ok(None);
    };
    let Some(directory) = read_within(file, directory_at, DIRECTORY_HEADER_BYTES)? else {
        return Ok(None);
    };
    let fields = Fields::of(&directory);
    let chunk_bytes = fields.u32_at(CHUNK_BYTES_AT);
    let chunks = fields.u32_at(CHUNKS_AT);
    let chunks_at = directory_at.saturating_add(DIRECTORY_HEADER_BYTES);
    let says_where_content_starts = version >= FIRST_VERSION_SAYING_WHERE_CONTENT_STARTS;
    let content_at = if says_where_content_starts {
        signed_at(&places, CONTENT_AT)
    } else {
        i64::try_from(chunks_at)
            .unwrap_or(i64::MAX)
            .saturating_add(i64::from(chunk_bytes.wrapping_mul(chunks)))
    };
    let whole_chunks_present = file
        .length()
        .saturating_sub(chunks_at)
        .checked_div(u64::from(chunk_bytes))
        .unwrap_or(0)
        .min(u64::from(chunks));
    let header_bytes = if says_where_content_starts {
        HEADER_BYTES
    } else {
        HEADER_BYTES_BEFORE_VERSION_THREE
    };
    let size_section_follows_the_header = size_section_at == header_bytes;
    let header = Header {
        the_reference_opens_it,
        chunk_bytes,
        chunks,
        density: fields.u32_at(DENSITY_AT),
        index_root: Some(fields.u32_at(INDEX_ROOT_AT)).filter(|root| *root != NO_INDEX),
        first_listing_chunk: fields.u32_at(FIRST_LISTING_CHUNK_AT),
        last_listing_chunk: fields.u32_at(LAST_LISTING_CHUNK_AT),
        chunks_at,
        content_at,
        structure: [
            ObjectWindow {
                offset: 0,
                length: header_bytes,
            },
            ObjectWindow {
                offset: size_section_at,
                length: if size_section_follows_the_header {
                    SIZE_SECTION_BYTES
                } else {
                    0
                },
            },
            ObjectWindow {
                offset: directory_at,
                length: DIRECTORY_HEADER_BYTES
                    .saturating_add(u64::from(chunk_bytes).saturating_mul(whole_chunks_present)),
            },
        ],
    };
    let every_chunk = i64::from(chunk_bytes).saturating_mul(i64::from(chunks));
    let refused = content_at > declared_length
        || !(SMALLEST_CHUNK..=LARGEST_CHUNK).contains(&chunk_bytes)
        || !(1..=MOST_CHUNKS).contains(&chunks)
        || every_chunk > declared_length
        || header.first_listing_chunk > header.last_listing_chunk
        || header.index_root.is_some_and(|root| root >= chunks);
    Ok((!refused).then_some(header))
}

pub fn signed_at(bytes: &[u8], at: usize) -> i64 {
    let mut field = [0; 8];
    if let Some(found) = at.checked_add(8).and_then(|end| bytes.get(at..end)) {
        field.copy_from_slice(found);
    }
    i64::from_le_bytes(field)
}
