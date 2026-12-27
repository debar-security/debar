use crate::beyond_ascii::CharacterSet;

const ESCAPE: u8 = 0x1b;
const SHIFT_OUT: u8 = 0x0e;
const SHIFT_IN: u8 = 0x0f;
const YEN_SIGN_PLACE: u8 = b'\\';
const OVERLINE_PLACE: u8 = b'~';

pub struct Iso2022 {
    names: &'static str,
    designations: &'static [(&'static [u8], Designated)],
    shifts: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Characters {
    Ascii,
    RomanOfJapan,
    Kana,
    Pairs,
}

#[derive(Clone, Copy)]
enum Designated {
    InUse(Characters),
    ShiftedTo,
    SecondSet,
    ThirdSet,
}

#[derive(Clone, Copy, Default)]
struct Designations {
    in_use: CharacterSet,
    shifted_to: CharacterSet,
    second: CharacterSet,
    third: CharacterSet,
}

const FOR_JAPANESE: &[(&[u8], Designated)] = &[
    (b"(B", Designated::InUse(Characters::Ascii)),
    (b"(J", Designated::InUse(Characters::RomanOfJapan)),
    (b"(I", Designated::InUse(Characters::Kana)),
    (b"$@", Designated::InUse(Characters::Pairs)),
    (b"$B", Designated::InUse(Characters::Pairs)),
    (b"$A", Designated::InUse(Characters::Pairs)),
    (b"$(C", Designated::InUse(Characters::Pairs)),
    (b"$(D", Designated::InUse(Characters::Pairs)),
    (b"$(O", Designated::InUse(Characters::Pairs)),
    (b"$(P", Designated::InUse(Characters::Pairs)),
    (b"$(Q", Designated::InUse(Characters::Pairs)),
    (b".A", Designated::SecondSet),
    (b".F", Designated::SecondSet),
];

const BEHIND_A_SHIFT: &[(&[u8], Designated)] = &[
    (b"$)A", Designated::ShiftedTo),
    (b"$)C", Designated::ShiftedTo),
    (b"$)E", Designated::ShiftedTo),
    (b"$)G", Designated::ShiftedTo),
    (b"$*H", Designated::SecondSet),
    (b"$+I", Designated::ThirdSet),
    (b"$+J", Designated::ThirdSet),
    (b"$+K", Designated::ThirdSet),
    (b"$+L", Designated::ThirdSet),
    (b"$+M", Designated::ThirdSet),
];

const ENCODINGS: [Iso2022; 2] = [
    Iso2022 {
        names: "CSISO2022JP CSISO2022JP2 ISO-2022-JP ISO-2022-JP-2 ISO-2022-JP-3 ISO2022JP ISO2022JP2",
        designations: FOR_JAPANESE,
        shifts: false,
    },
    Iso2022 {
        names: "CSISO2022CN CSISO2022KR ISO-2022-CN ISO-2022-CN-EXT ISO-2022-KR ISO2022CN \
                ISO2022CNEXT ISO2022KR",
        designations: BEHIND_A_SHIFT,
        shifts: true,
    },
];

impl Iso2022 {
    pub fn named(name: &str) -> Option<&'static Self> {
        ENCODINGS.iter().find(|encoding| {
            encoding
                .names
                .split(' ')
                .any(|known| known.eq_ignore_ascii_case(name))
        })
    }

    pub fn characters_of<'b>(&'static self, document: &'b [u8]) -> Iso2022Characters<'b> {
        Iso2022Characters {
            encoding: self,
            unread: document,
            in_use: Characters::Ascii,
            designations: Designations::default(),
        }
    }
}

pub struct Iso2022Characters<'b> {
    encoding: &'static Iso2022,
    unread: &'b [u8],
    in_use: Characters,
    designations: Designations,
}

impl Iso2022Characters<'_> {
    fn is_past_a_switch(&mut self) -> bool {
        match *self.unread {
            [ESCAPE, ref behind @ ..] => {
                let designated = self.encoding.designations.iter().zip(1..).find_map(
                    |((written, designated), number)| {
                        let unread = behind.strip_prefix(*written)?;
                        Some((unread, *designated, CharacterSet(number)))
                    },
                );
                let Some((unread, designated, set)) = designated else {
                    return false;
                };
                self.unread = unread;
                match designated {
                    Designated::InUse(characters) => {
                        self.in_use = characters;
                        self.designations.in_use = set;
                    }
                    Designated::ShiftedTo => self.designations.shifted_to = set,
                    Designated::SecondSet => self.designations.second = set,
                    Designated::ThirdSet => self.designations.third = set,
                }
                true
            }
            [SHIFT_OUT, ref behind @ ..] if self.encoding.shifts => {
                self.unread = behind;
                self.in_use = Characters::Pairs;
                true
            }
            [SHIFT_IN, ref behind @ ..] if self.encoding.shifts => {
                self.unread = behind;
                self.in_use = Characters::Ascii;
                true
            }
            _ => false,
        }
    }

    fn character(&self) -> Option<(Option<char>, usize)> {
        let set = if self.encoding.shifts {
            self.designations.shifted_to
        } else {
            self.designations.in_use
        };
        let single = |set: CharacterSet, byte: u8| Some(set.character(u16::from(byte)));
        let pair = |set: CharacterSet, first: u8, second: u8| {
            Some(set.character(u16::from_be_bytes([first, second])))
        };
        Some(match (self.in_use, self.unread) {
            (_, []) => return None,
            (_, [ESCAPE, shift @ (b'N' | b'O'), behind @ ..]) => {
                let set = if *shift == b'N' {
                    self.designations.second
                } else {
                    self.designations.third
                };
                match (self.encoding.shifts, behind) {
                    (false, [byte @ 0..=0x7f, ..]) if *shift == b'N' => (single(set, *byte), 3),
                    (true, [first, second @ 0x21..=0x7e, ..]) => (pair(set, *first, *second), 4),
                    _ => (None, 1),
                }
            }
            (Characters::Pairs, [first @ 0x21..=0x7e, second @ 0x21..=0x7e, ..]) => {
                (pair(set, *first, *second), 2)
            }
            (Characters::Pairs, [_, ..]) if self.encoding.shifts => (None, 1),
            (Characters::RomanOfJapan, [byte @ (YEN_SIGN_PLACE | OVERLINE_PLACE), ..])
            | (Characters::Kana, [byte @ 0x21..=0x5f, ..]) => (single(set, *byte), 1),
            (_, [ESCAPE] | [0x80..=0xff, ..])
            | (Characters::Pairs, [0x21..=0x7e, ..])
            | (Characters::Kana, [0x60..=0x7e, ..]) => (None, 1),
            (_, [byte, ..]) => (Some(char::from(*byte)), 1),
        })
    }
}

impl Iterator for Iso2022Characters<'_> {
    type Item = Option<char>;

    fn next(&mut self) -> Option<Self::Item> {
        while self.is_past_a_switch() {}
        let (character, length) = self.character()?;
        self.unread = self.unread.get(length..).unwrap_or_default();
        Some(character)
    }
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::Iso2022;

    fn read(encoding: &str, bytes: &[&[u8]]) -> Vec<Option<char>> {
        Iso2022::named(encoding)
            .into_iter()
            .flat_map(|encoding| encoding.characters_of(&bytes.concat()).collect::<Vec<_>>())
            .collect()
    }

    fn assert_apart_and_beyond_ascii(encoding: &str, texts: &[Vec<u8>]) {
        let mut seen = Vec::new();
        for text in texts {
            let read = read(encoding, &[text, b"\x1b(B\x0f<"]);
            let character = read[0];
            assert!(
                character.is_some_and(|character| !character.is_ascii()),
                "{encoding}: {text:x?} is {character:?}"
            );
            assert!(!seen.contains(&character), "{encoding}: {text:x?}");
            seen.push(character);
        }
    }

    #[test]
    fn the_characters_of_every_set_are_beyond_ascii_and_apart_from_one_another() {
        let in_use = ["$@", "$B", "$A", "$(C", "$(D", "$(O", "$(P", "$(Q", "(I"];
        let of_japan: Vec<Vec<u8>> = in_use
            .iter()
            .flat_map(|set| [b"<<", b"&<"].map(|text| [b"\x1b", set.as_bytes(), text].concat()))
            .chain([".A", ".F"].map(|set| [b"\x1b", set.as_bytes(), b"\x1bN<"].concat()))
            .chain([b"\x1b(J~".to_vec(), b"\x1b(J\\".to_vec()])
            .collect();
        assert_apart_and_beyond_ascii("ISO-2022-JP-2", &of_japan);

        let behind_a_shift: Vec<Vec<u8>> = ["$)A", "$)C", "$)E", "$)G"]
            .iter()
            .flat_map(|set| {
                [b"<<", b"&<"].map(|text| [b"\x1b", set.as_bytes(), b"\x0e", text].concat())
            })
            .chain([[b"\x1b", b"$*H".as_slice(), b"\x1bN<<"].concat()])
            .chain(
                ["$+I", "$+J", "$+K", "$+L", "$+M"]
                    .map(|set| [b"\x1b", set.as_bytes(), b"\x1bO<<"].concat()),
            )
            .collect();
        assert_apart_and_beyond_ascii("ISO-2022-CN-EXT", &behind_a_shift);
    }

    #[test]
    fn a_set_named_to_be_shifted_to_is_not_in_use_yet() {
        for set in ["$)A", "$*H", "$+I"] {
            let read = read("ISO-2022-CN-EXT", &[b"\x1b", set.as_bytes(), b"<"]);
            assert_eq!(read, [Some('<')], "{set}");
        }
        let within = read("ISO-2022-JP-2", &[b"\x1b$B<<\x1b.A<<\x1b(B<"]);
        assert_eq!(within[0], within[1]);
        assert_eq!(within[2], Some('<'));
    }
}
