const LONGEST_NAME_PASSED: usize = 1_023;
pub const LONGEST_NAME_FIELD: usize = 8_191;
const LONGEST_WIDE_NAME: usize = 2_048;
pub const LAST_ASCII: u32 = 0x7f;
pub const MAPPED_NAME_MARK: u32 = 0xfffe;
const MAPPED_BYTES: std::ops::RangeInclusive<u32> = 0xe080..=0xe0ff;
const MAPPED_BYTES_START: u32 = 0xe000;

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
        .map(|encoded| decoded_wide_name(field, encoded))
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
        .any(|character| character == MAPPED_NAME_MARK)
    {
        return characters
            .filter(|character| *character != MAPPED_NAME_MARK)
            .map(mapped_byte)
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

pub fn mapped_byte(character: u32) -> u8 {
    if character <= LAST_ASCII {
        return u8::try_from(character).unwrap_or(b'_');
    }
    if MAPPED_BYTES.contains(&character) {
        return u8::try_from(character.saturating_sub(MAPPED_BYTES_START)).unwrap_or(b'_');
    }
    b'_'
}

fn utf8_characters(bytes: &[u8]) -> Vec<u32> {
    String::from_utf8_lossy(bytes)
        .chars()
        .map(u32::from)
        .collect()
}

fn decoded_wide_name(field: &[u8], encoded: &[u8]) -> Vec<u16> {
    let mut bytes = encoded.iter().copied();
    let high = u16::from(bytes.next().unwrap_or(0));
    let mut wide: Vec<u16> = Vec::new();
    let mut flags = 0u8;
    let mut flags_left = 0u32;
    while wide.len() < LONGEST_WIDE_NAME {
        if flags_left == 0 {
            let Some(next) = bytes.next() else { break };
            flags = next;
            flags_left = 8;
        }
        flags_left = flags_left.saturating_sub(2);
        let command = flags.checked_shr(flags_left).unwrap_or(0) & 3;
        let unit = match command {
            0 => bytes.next().map(u16::from),
            1 => bytes.next().map(|low| u16::from(low) | (high << 8)),
            2 => bytes
                .next()
                .zip(bytes.next())
                .map(|(low, upper)| u16::from_le_bytes([low, upper])),
            _ => {
                let Some(run) = bytes.next() else { break };
                let correction = if run & 0x80 == 0 {
                    None
                } else {
                    let Some(correction) = bytes.next() else {
                        break;
                    };
                    Some(correction)
                };
                let count = usize::from(run & 0x7f).saturating_add(2);
                for _ in 0..count {
                    if wide.len() >= LONGEST_WIDE_NAME {
                        break;
                    }
                    let Some(&from_the_field) = field.get(wide.len()) else {
                        break;
                    };
                    wide.push(match correction {
                        Some(correction) => {
                            u16::from(from_the_field.wrapping_add(correction)) | (high << 8)
                        }
                        None => u16::from(from_the_field),
                    });
                }
                continue;
            }
        };
        match unit {
            Some(unit) => wide.push(unit),
            None => break,
        }
    }
    wide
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
    fn a_name_holding_the_mapping_mark_is_mapped_and_not_cut() {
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
    fn a_mapped_name_is_cut_to_the_longest_passed() {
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
