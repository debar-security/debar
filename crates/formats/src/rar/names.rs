use crate::rar::packed_wide_names::unpacked_wide_name;

const LONGEST_NAME_PASSED: usize = 1_023;
pub const LONGEST_NAME_FIELD: usize = 8_191;
pub const LAST_ASCII: u32 = 0x7f;
pub const MARK_OF_RAW_BYTES: u32 = 0xfffe;
const CARRIED_RAW_BYTES: std::ops::RangeInclusive<u32> = 0xe080..=0xe0ff;
const RAW_BYTES_FROM: u32 = 0xe000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rar5Host {
    Windows,
    Other,
}

pub fn rar4_name(field: &[u8], unicode: bool) -> Vec<u8> {
    let field = field.get(..LONGEST_NAME_FIELD).unwrap_or(field);
    let narrow_end = field.iter().position(|byte| *byte == 0);
    let narrow = narrow_end.map_or(field, |end| field.get(..end).unwrap_or_default());
    let wide = narrow_end
        .filter(|_| unicode)
        .and_then(|end| field.get(end.saturating_add(1)..))
        .filter(|encoded| !encoded.is_empty())
        .map(|encoded| unpacked_wide_name(field, encoded))
        .filter(|wide| !wide.is_empty());
    let mut name = match wide {
        Some(wide) => {
            let characters: Vec<u32> = wide
                .into_iter()
                .map(u32::from)
                .take_while(|character| *character != 0)
                .map(rar4_separator)
                .collect();
            in_the_posix_locale(&characters)
        }
        None => narrow
            .iter()
            .map(|byte| if *byte == b'\\' { b'/' } else { *byte })
            .collect(),
    };
    name.truncate(LONGEST_NAME_PASSED);
    name
}

pub fn rar5_name(stored: &[u8], host: Rar5Host, version: Option<u64>) -> Vec<u8> {
    let mut characters: Vec<u32> = utf8_characters(stored);
    if host == Rar5Host::Windows {
        for character in &mut characters {
            if *character == u32::from(b'\\') {
                *character = u32::from(b'_');
            }
        }
    }
    if let Some(version) = version.filter(|version| *version != 0) {
        characters.push(u32::from(b';'));
        characters.extend(version.to_string().bytes().map(u32::from));
    }
    let mut name = in_the_posix_locale(&characters);
    name.truncate(LONGEST_NAME_PASSED);
    name
}

fn rar4_separator(character: u32) -> u32 {
    if character == u32::from(b'\\') {
        u32::from(b'/')
    } else {
        character
    }
}

fn in_the_posix_locale(characters: &[u32]) -> Vec<u8> {
    let characters = characters
        .iter()
        .copied()
        .take_while(|character| *character != 0);
    if characters
        .clone()
        .any(|character| character == MARK_OF_RAW_BYTES)
    {
        return characters
            .filter(|character| *character != MARK_OF_RAW_BYTES)
            .map(byte_carried_by)
            .collect();
    }
    characters
        .map_while(|character| {
            (character <= LAST_ASCII)
                .then(|| u8::try_from(character).ok())
                .flatten()
        })
        .collect()
}

pub fn byte_carried_by(character: u32) -> u8 {
    if character <= LAST_ASCII {
        return u8::try_from(character).unwrap_or(b'_');
    }
    if CARRIED_RAW_BYTES.contains(&character) {
        return u8::try_from(character.saturating_sub(RAW_BYTES_FROM)).unwrap_or(b'_');
    }
    b'_'
}

fn utf8_characters(bytes: &[u8]) -> Vec<u32> {
    String::from_utf8_lossy(bytes)
        .chars()
        .map(u32::from)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_rar4_name_turns_both_separators_into_slashes() {
        assert_eq!(
            rar4_name(b"dir\\sub/photo.exe", false),
            b"dir/sub/photo.exe"
        );
    }

    #[test]
    fn a_rar4_name_without_unicode_keeps_its_high_bytes_and_ends_at_a_nul() {
        assert_eq!(rar4_name(b"caf\xe9.txt\0rest", false), b"caf\xe9.txt");
    }

    #[test]
    fn a_rar4_unicode_name_is_cut_at_its_first_character_beyond_ascii() {
        let mut field = b"cafe.txt\0\0".to_vec();
        field.push(0b1010_1010);
        for unit in "caf\u{e9}".encode_utf16() {
            field.extend(unit.to_le_bytes());
        }
        assert_eq!(rar4_name(&field, true), b"caf");
    }

    #[test]
    fn a_rar4_unicode_name_copies_runs_from_the_narrow_name() {
        let mut field = b"a\\b.exe\0\0".to_vec();
        field.extend([0b1100_0000, 5]);
        assert_eq!(rar4_name(&field, true), b"a/b.exe");
    }

    #[test]
    fn a_rar4_unicode_flag_with_nothing_after_the_nul_uses_the_narrow_name() {
        assert_eq!(rar4_name(b"plain.txt\0", true), b"plain.txt");
    }

    #[test]
    fn a_rar5_name_from_windows_turns_backslashes_into_underscores() {
        assert_eq!(rar5_name(b"x\\y.txt", Rar5Host::Windows, None), b"x_y.txt");
        assert_eq!(rar5_name(b"u\\v.txt", Rar5Host::Other, None), b"u\\v.txt");
    }

    #[test]
    fn a_rar5_name_carries_its_file_version() {
        assert_eq!(rar5_name(b"v.txt", Rar5Host::Other, Some(3)), b"v.txt;3");
        assert_eq!(rar5_name(b"v.txt", Rar5Host::Other, Some(0)), b"v.txt");
    }

    #[test]
    fn a_rar5_name_is_cut_at_its_first_character_beyond_ascii() {
        assert_eq!(
            rar5_name("café.txt".as_bytes(), Rar5Host::Other, Some(2)),
            b"caf"
        );
    }

    #[test]
    fn a_name_holding_the_mark_of_raw_bytes_gives_them_back_and_is_not_cut() {
        assert_eq!(
            rar5_name("a\u{fffe}b".as_bytes(), Rar5Host::Other, None),
            b"ab"
        );
        assert_eq!(
            rar5_name("\u{e0e9}\u{e9}\u{fffe}x".as_bytes(), Rar5Host::Other, None),
            b"\xe9_x"
        );
        let mut field = b"ab\0\0".to_vec();
        field.push(0b1010_1000);
        for unit in "a\u{fffe}b".encode_utf16() {
            field.extend(unit.to_le_bytes());
        }
        assert_eq!(rar4_name(&field, true), b"ab");
    }

    #[test]
    fn a_name_of_raw_bytes_is_cut_to_the_longest_passed() {
        let long = format!("{}\u{fffe}", "m".repeat(2_000));
        assert_eq!(
            rar5_name(long.as_bytes(), Rar5Host::Other, None).len(),
            LONGEST_NAME_PASSED
        );
    }

    #[test]
    fn a_name_is_cut_to_the_longest_passed() {
        let long = vec![b'n'; 2_000];
        assert_eq!(rar4_name(&long, false).len(), LONGEST_NAME_PASSED);
        assert_eq!(
            rar5_name(&long, Rar5Host::Other, None).len(),
            LONGEST_NAME_PASSED
        );
    }
}
