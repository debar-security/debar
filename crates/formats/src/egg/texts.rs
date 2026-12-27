use debar_matching::ByteWork;
use debar_platform::input::{InputError, ObjectBytes};

use crate::egg::as_the_reference_reads_it::{Comment, Name};
use crate::module::ObjectWindow;
use crate::object::Object;

const UNITS_FOR_A_TEXT: u64 = 64;
const READ_AT_ONCE: u64 = 64 * 1024;
const READ_BACK_AT_ONCE: u64 = 256;
const LARGEST_SIZE_IN_TWO_BYTES: u64 = 0xffff;
const SYSTEM_CODE_PAGE: u16 = 0;
const UTF_16_LITTLE_ENDIAN: u16 = 1200;
const UTF_8: u16 = 65001;
const FIRST_BYTE_BEYOND_ASCII: u8 = 0x80;
const CONTINUATION_MASK: u8 = 0b1100_0000;

pub struct TestedName {
    pub bytes: Vec<u8>,
    pub cut: bool,
}

pub fn text_of(archive: &Object<'_>, comment: Comment) -> Result<ObjectWindow, InputError> {
    archive.work().charge_within_the_budget(UNITS_FOR_A_TEXT)?;
    let stored = if comment.in_whole_characters {
        without_a_cut_character(archive, comment.stored)?
    } else {
        comment.stored
    };
    up_to_the_first_nul(archive, stored)
}

pub fn name_tested(archive: &Object<'_>, name: Name) -> Result<TestedName, InputError> {
    archive.work().charge_within_the_budget(UNITS_FOR_A_TEXT)?;
    let stored = match name.code_page {
        Some(SYSTEM_CODE_PAGE | UTF_8) => without_a_cut_character(archive, name.stored)?,
        Some(_) | None => name.stored,
    };
    let length = stored.length.min(LARGEST_SIZE_IN_TWO_BYTES);
    archive
        .work()
        .charge_bytes_within_the_budget(ByteWork::Decoded, length)?;
    let mut bytes = vec![0u8; usize::try_from(length).unwrap_or(0)];
    archive.read_at(stored.offset, &mut bytes)?;
    if name.code_page == Some(UTF_16_LITTLE_ENDIAN) {
        archive
            .work()
            .charge_bytes_within_the_budget(ByteWork::Decoded, length)?;
        bytes = from_utf_16(&bytes).unwrap_or(bytes);
    }
    if let Some(end) = memchr::memchr(0, &bytes) {
        bytes.truncate(end);
    }
    Ok(TestedName {
        bytes,
        cut: length < stored.length,
    })
}

fn from_utf_16(bytes: &[u8]) -> Option<Vec<u8>> {
    let (pairs, rest) = bytes.as_chunks::<2>();
    if !rest.is_empty() {
        return None;
    }
    let units = pairs.iter().map(|pair| u16::from_le_bytes(*pair));
    let converted: Result<String, _> = char::decode_utf16(units).collect();
    converted.ok().map(String::into_bytes)
}

fn up_to_the_first_nul(
    archive: &Object<'_>,
    stored: ObjectWindow,
) -> Result<ObjectWindow, InputError> {
    let mut piece = Vec::new();
    let mut at = stored.offset;
    while at < stored.end() {
        let length = stored.end().saturating_sub(at).min(READ_AT_ONCE);
        archive
            .work()
            .charge_bytes_within_the_budget(ByteWork::Searched, length)?;
        piece.resize(usize::try_from(length).unwrap_or(0), 0);
        archive.read_at(at, &mut piece)?;
        if let Some(found) = memchr::memchr(0, &piece) {
            let before = u64::try_from(found).unwrap_or(0);
            return Ok(ObjectWindow {
                offset: stored.offset,
                length: at.saturating_add(before).saturating_sub(stored.offset),
            });
        }
        at = at.saturating_add(length);
    }
    Ok(stored)
}

fn without_a_cut_character(
    archive: &Object<'_>,
    stored: ObjectWindow,
) -> Result<ObjectWindow, InputError> {
    let mut piece = Vec::new();
    let mut end = stored.end();
    while end > stored.offset {
        let start = end.saturating_sub(READ_BACK_AT_ONCE).max(stored.offset);
        let length = end.saturating_sub(start);
        archive
            .work()
            .charge_bytes_within_the_budget(ByteWork::Decoded, length)?;
        piece.resize(usize::try_from(length).unwrap_or(0), 0);
        archive.read_at(start, &mut piece)?;
        let first_of_all = start == stored.offset;
        let lead = piece
            .iter()
            .enumerate()
            .rev()
            .find(|(at, byte)| {
                **byte & CONTINUATION_MASK != FIRST_BYTE_BEYOND_ASCII || (first_of_all && *at == 0)
            })
            .map(|(at, byte)| (start.saturating_add(u64::try_from(at).unwrap_or(0)), *byte));
        let Some((lead_at, lead)) = lead else {
            end = start;
            continue;
        };
        let held = stored.end().saturating_sub(lead_at);
        let is_whole = if lead < FIRST_BYTE_BEYOND_ASCII {
            held == 1
        } else {
            u64::from(lead.leading_ones()) == held
        };
        return Ok(if is_whole {
            stored
        } else {
            ObjectWindow {
                offset: stored.offset,
                length: lead_at.saturating_sub(stored.offset),
            }
        });
    }
    Ok(stored)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use debar_matching::WorkMeter;

    use super::*;

    const KOREAN_EXTENDED: u16 = 949;

    fn whole(bytes: &[u8]) -> (Object<'static>, ObjectWindow) {
        let window = ObjectWindow {
            offset: 0,
            length: bytes.length(),
        };
        (Object::held(bytes.to_vec(), WorkMeter::unlimited()), window)
    }

    fn tested(bytes: &[u8], code_page: Option<u16>) -> Vec<u8> {
        let (archive, stored) = whole(bytes);
        name_tested(&archive, Name { stored, code_page })
            .unwrap()
            .bytes
    }

    fn comment_length(bytes: &[u8], in_whole_characters: bool) -> u64 {
        let (archive, stored) = whole(bytes);
        let comment = Comment {
            stored,
            in_whole_characters,
        };
        text_of(&archive, comment).unwrap().length
    }

    #[test]
    fn a_name_ends_at_its_first_nul() {
        assert_eq!(tested(b"one\0two", None), b"one");
        assert_eq!(tested(b"one\0two", Some(UTF_8)), b"one");
        assert_eq!(tested(b"", None), b"");
    }

    #[test]
    fn a_character_cut_at_the_end_of_a_name_in_utf_8_is_left_out() {
        for code_page in [Some(UTF_8), Some(SYSTEM_CODE_PAGE)] {
            assert_eq!(tested(b"name\xed\x95\x9c", code_page), b"name\xed\x95\x9c");
            assert_eq!(tested(b"name\xed\x95", code_page), b"name");
            assert_eq!(tested(b"name\xed", code_page), b"name");
        }
        assert_eq!(tested(b"name\xed\x95", None), b"name\xed\x95");
    }

    #[test]
    fn a_name_in_utf_16_is_tested_in_utf_8() {
        assert_eq!(
            tested(b"a\0\x5c\xd5", Some(UTF_16_LITTLE_ENDIAN)),
            b"a\xed\x95\x9c"
        );
        assert_eq!(tested(b"a\0b", Some(UTF_16_LITTLE_ENDIAN)), b"a");
        assert_eq!(
            tested(b"\x00\xd8", Some(UTF_16_LITTLE_ENDIAN)),
            b"",
            "half a pair is not converted"
        );
    }

    #[test]
    fn a_name_in_another_code_page_is_tested_as_stored() {
        assert_eq!(tested(b"\xc7\xd1", Some(KOREAN_EXTENDED)), b"\xc7\xd1");
    }

    #[test]
    fn a_name_longer_than_two_bytes_say_is_tested_as_far_as_that() {
        let long = vec![b'n'; 70_000];
        let (archive, stored) = whole(&long);
        let name = Name {
            stored,
            code_page: None,
        };
        let name = name_tested(&archive, name).unwrap();
        assert_eq!(name.bytes.length(), LARGEST_SIZE_IN_TWO_BYTES);
        assert!(name.cut);
    }

    #[test]
    fn a_comment_ends_at_its_first_nul_however_far_it_is() {
        let mut comment = vec![b'c'; 200_000];
        assert_eq!(comment_length(&comment, false), 200_000);
        if let Some(byte) = comment.get_mut(150_000) {
            *byte = 0;
        }
        assert_eq!(comment_length(&comment, false), 150_000);
    }

    #[test]
    fn continuation_bytes_alone_are_no_whole_character() {
        assert_eq!(comment_length(&[0x80; 1_000], true), 0);
        assert_eq!(comment_length(&[0x80; 1_000], false), 1_000);
    }
}
