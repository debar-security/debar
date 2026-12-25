const VERSION_FOLLOWS: u8 = b';';
const BYTE_ORDER_MARKS: [[u8; 2]; 2] = [[0xff, 0xfe], [0xfe, 0xff]];
const NOT_A_CHARACTER: [u8; 3] = [0xef, 0xbf, 0xbd];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NamesStoredAs {
    Bytes,
    WideCharacters,
}

pub fn name_the_reference_matches(stored: &[u8], names: NamesStoredAs) -> Vec<u8> {
    let read = match names {
        NamesStoredAs::Bytes => stored.to_vec(),
        NamesStoredAs::WideCharacters => {
            let mut read = narrowed(stored);
            read.truncate(stored.len());
            read
        }
    };
    read.into_iter()
        .take_while(|byte| !matches!(*byte, 0 | VERSION_FOLLOWS))
        .collect()
}

fn narrowed(stored: &[u8]) -> Vec<u8> {
    let text = stored
        .strip_prefix(&BYTE_ORDER_MARKS[0])
        .or_else(|| stored.strip_prefix(&BYTE_ORDER_MARKS[1]))
        .unwrap_or(stored);
    let mut narrow = Vec::with_capacity(stored.len().saturating_mul(2));
    let mut units = text
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u16::from_be_bytes(*pair))
        .peekable();
    while let Some(unit) = units.next() {
        match unit {
            0..0x80 => narrow.extend(unit.to_le_bytes().first()),
            0x80..0x800 => narrow.extend([lead(0xc0, unit >> 6), follow(unit)]),
            0xd800..0xdc00 if units.peek().is_some() => {
                let high = unit.wrapping_sub(0xd800).wrapping_add(0x40);
                let low = units.next().unwrap_or(0).swap_bytes().wrapping_sub(0xdc00);
                narrow.extend([
                    lead(0xf0, high >> 8),
                    follow(high >> 2),
                    lead(0x80, ((high & 3) << 4) | ((low >> 6) & 0x0f)),
                    follow(low),
                ]);
            }
            0xd800..0xe000 => narrow.extend(NOT_A_CHARACTER),
            0x800..=u16::MAX => {
                narrow.extend([lead(0xe0, unit >> 12), follow(unit >> 6), follow(unit)]);
            }
        }
    }
    narrow
}

const fn low_byte(value: u16) -> u8 {
    let [low, _] = value.to_le_bytes();
    low
}

const fn lead(mark: u8, bits: u16) -> u8 {
    mark | low_byte(bits)
}

const fn follow(bits: u16) -> u8 {
    0x80 | low_byte(bits & 0x3f)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wide(text: &str) -> Vec<u8> {
        text.encode_utf16().flat_map(u16::to_be_bytes).collect()
    }

    fn joliet(stored: &[u8]) -> Vec<u8> {
        name_the_reference_matches(stored, NamesStoredAs::WideCharacters)
    }

    #[test]
    fn a_stored_name_ends_at_its_version_or_at_a_zero_byte() {
        for (stored, name) in [
            (&b"SETUP.EXE;1"[..], &b"SETUP.EXE"[..]),
            (b"A\0B;1", b"A"),
            (b"README", b"README"),
            (b";1", b""),
        ] {
            assert_eq!(
                name_the_reference_matches(stored, NamesStoredAs::Bytes),
                name
            );
        }
    }

    #[test]
    fn a_wide_name_becomes_utf_8_no_longer_than_it_was_stored() {
        assert_eq!(joliet(&wide("setup.exe;1")), b"setup.exe");
        assert_eq!(joliet(&wide("a\u{e9}.lnk")), "a\u{e9}.lnk".as_bytes());
        assert_eq!(joliet(&wide("\u{4e2d}\u{6587}")), [0xe4, 0xb8, 0xad, 0xe6]);
        assert_eq!(joliet(&wide("\u{1f4be}a")), [0xf0, 0x9f, 0x9b, 0x9c, b'a']);
    }

    #[test]
    fn half_of_a_pair_of_wide_characters_is_read_as_the_reference_reads_it() {
        assert_eq!(joliet(&[0xdc, 0x00, 0, b'a']), [0xef, 0xbf, 0xbd, b'a']);
        assert_eq!(joliet(&[0, b'a', 0xd8, 0x00]), [b'a', 0xef, 0xbf, 0xbd]);
        assert_eq!(joliet(&[0, b'a', 0]), b"a");
        assert_eq!(joliet(&[0xff, 0xfe, 0, b'a']), b"a");
    }
}
