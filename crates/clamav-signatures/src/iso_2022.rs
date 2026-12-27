use crate::beyond_ascii::CharacterSet;

const ESCAPE: u8 = 0x1b;
const SHIFT_OUT: u8 = 0x0e;
const SHIFT_IN: u8 = 0x0f;
const YEN_SIGN_PLACE: u8 = b'\\';
const OVERLINE_PLACE: u8 = b'~';
const YEN_SIGN: char = '\u{a5}';
const OVERLINE: char = '\u{203e}';
const FIRST_KANA: char = '\u{ff61}';

const CHARACTERS_OF_THE_SETS: &[u8] = include_bytes!("iso_2022.table");
const GREEK_CHARACTERS: usize = 96;
const FIRST_IN_A_PAIR: u8 = 0x21;
const PLACES_IN_A_PAIR: usize = 94;

const JIS_X_0208: CharacterSet = CharacterSet(1);
const GB_2312: CharacterSet = CharacterSet(2);
const KS_C_5601: CharacterSet = CharacterSet(3);
const JIS_X_0212: CharacterSet = CharacterSet(4);
const JIS_X_0213: CharacterSet = CharacterSet(5);
const JIS_X_0213_SECOND_PLANE: CharacterSet = CharacterSet(6);
const CNS_11643: CharacterSet = CharacterSet(7);
const ISO_IR_165: CharacterSet = CharacterSet(8);
const CNS_11643_SECOND_PLANE: CharacterSet = CharacterSet(9);
const CNS_11643_THIRD_PLANE: CharacterSet = CharacterSet(10);
const CNS_11643_FOURTH_PLANE: CharacterSet = CharacterSet(11);
const CNS_11643_FIFTH_PLANE: CharacterSet = CharacterSet(12);
const CNS_11643_SIXTH_PLANE: CharacterSet = CharacterSet(13);
const CNS_11643_SEVENTH_PLANE: CharacterSet = CharacterSet(14);

pub struct Iso2022 {
    names: &'static str,
    designations: &'static [(&'static [u8], Designated)],
    shifts: bool,
}

#[derive(Clone, Copy)]
enum Characters {
    Ascii,
    RomanOfJapan,
    Kana,
    Pairs(CharacterSet),
}

#[derive(Clone, Copy)]
enum OneByteSet {
    Latin,
    Greek,
}

#[derive(Clone, Copy)]
enum Designated {
    InUse(Characters),
    ShiftedTo(CharacterSet),
    OneByteBehindAnEscape(OneByteSet),
    PairBehindAnEscape(CharacterSet),
    PairBehindTheOtherEscape(CharacterSet),
}

const FOR_JAPANESE: &[(&[u8], Designated)] = &[
    (b"(B", Designated::InUse(Characters::Ascii)),
    (b"(J", Designated::InUse(Characters::RomanOfJapan)),
    (b"(I", Designated::InUse(Characters::Kana)),
    (b"$@", Designated::InUse(Characters::Pairs(JIS_X_0208))),
    (b"$B", Designated::InUse(Characters::Pairs(JIS_X_0208))),
    (b"$A", Designated::InUse(Characters::Pairs(GB_2312))),
    (b"$(C", Designated::InUse(Characters::Pairs(KS_C_5601))),
    (b"$(D", Designated::InUse(Characters::Pairs(JIS_X_0212))),
    (b"$(O", Designated::InUse(Characters::Pairs(JIS_X_0213))),
    (
        b"$(P",
        Designated::InUse(Characters::Pairs(JIS_X_0213_SECOND_PLANE)),
    ),
    (b"$(Q", Designated::InUse(Characters::Pairs(JIS_X_0213))),
    (b".A", Designated::OneByteBehindAnEscape(OneByteSet::Latin)),
    (b".F", Designated::OneByteBehindAnEscape(OneByteSet::Greek)),
];

const BEHIND_A_SHIFT: &[(&[u8], Designated)] = &[
    (b"$)A", Designated::ShiftedTo(GB_2312)),
    (b"$)C", Designated::ShiftedTo(KS_C_5601)),
    (b"$)E", Designated::ShiftedTo(ISO_IR_165)),
    (b"$)G", Designated::ShiftedTo(CNS_11643)),
    (
        b"$*H",
        Designated::PairBehindAnEscape(CNS_11643_SECOND_PLANE),
    ),
    (
        b"$+I",
        Designated::PairBehindTheOtherEscape(CNS_11643_THIRD_PLANE),
    ),
    (
        b"$+J",
        Designated::PairBehindTheOtherEscape(CNS_11643_FOURTH_PLANE),
    ),
    (
        b"$+K",
        Designated::PairBehindTheOtherEscape(CNS_11643_FIFTH_PLANE),
    ),
    (
        b"$+L",
        Designated::PairBehindTheOtherEscape(CNS_11643_SIXTH_PLANE),
    ),
    (
        b"$+M",
        Designated::PairBehindTheOtherEscape(CNS_11643_SEVENTH_PLANE),
    ),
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
            shifted_to: CharacterSet::default(),
            one_byte_behind_an_escape: None,
            pair_behind_an_escape: CNS_11643_SECOND_PLANE,
            pair_behind_the_other_escape: CharacterSet::default(),
        }
    }
}

pub struct Iso2022Characters<'b> {
    encoding: &'static Iso2022,
    unread: &'b [u8],
    in_use: Characters,
    shifted_to: CharacterSet,
    one_byte_behind_an_escape: Option<OneByteSet>,
    pair_behind_an_escape: CharacterSet,
    pair_behind_the_other_escape: CharacterSet,
}

impl Iso2022Characters<'_> {
    fn is_past_a_switch(&mut self) -> bool {
        match *self.unread {
            [ESCAPE, ref behind @ ..] => {
                let designated = self
                    .encoding
                    .designations
                    .iter()
                    .find_map(|(written, set)| Some((behind.strip_prefix(*written)?, *set)));
                let Some((unread, designated)) = designated else {
                    return false;
                };
                self.unread = unread;
                match designated {
                    Designated::InUse(characters) => self.in_use = characters,
                    Designated::ShiftedTo(set) => self.shifted_to = set,
                    Designated::OneByteBehindAnEscape(set) => {
                        self.one_byte_behind_an_escape = Some(set);
                    }
                    Designated::PairBehindAnEscape(set) => self.pair_behind_an_escape = set,
                    Designated::PairBehindTheOtherEscape(set) => {
                        self.pair_behind_the_other_escape = set;
                    }
                }
                true
            }
            [SHIFT_OUT, ref behind @ ..] if self.encoding.shifts => {
                self.unread = behind;
                self.in_use = Characters::Pairs(self.shifted_to);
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
        Some(match (self.in_use, self.unread) {
            (_, []) => return None,
            (_, [ESCAPE, escaped @ (b'N' | b'O'), behind @ ..]) if self.encoding.shifts => {
                let set = if *escaped == b'N' {
                    self.pair_behind_an_escape
                } else {
                    self.pair_behind_the_other_escape
                };
                match behind {
                    [first, second @ 0x21..=0x7e, ..] => (Some(of_a_pair(set, *first, *second)), 4),
                    _ => (None, 1),
                }
            }
            (_, [ESCAPE, b'N', byte, ..]) => {
                let set = self.one_byte_behind_an_escape;
                (set.and_then(|set| of_one_byte(set, *byte)), 3)
            }
            (Characters::Pairs(set), [first @ 0x21..=0x7e, second @ 0x21..=0x7e, ..]) => {
                (Some(of_a_pair(set, *first, *second)), 2)
            }
            (Characters::Pairs(_), [_, ..]) if self.encoding.shifts => (None, 1),
            (Characters::RomanOfJapan, [YEN_SIGN_PLACE, ..]) => (Some(YEN_SIGN), 1),
            (Characters::RomanOfJapan, [OVERLINE_PLACE, ..]) => (Some(OVERLINE), 1),
            (Characters::Kana, [byte @ 0x21..=0x5f, ..]) => (kana(*byte), 1),
            (_, [ESCAPE] | [0x80..=0xff, ..])
            | (Characters::Pairs(_), [0x21..=0x7e, ..])
            | (Characters::Kana, [0x60..=0x7e, ..]) => (None, 1),
            (_, [byte, ..]) => (Some(char::from(*byte)), 1),
        })
    }
}

fn kana(byte: u8) -> Option<char> {
    let place = u32::from(byte.checked_sub(FIRST_IN_A_PAIR)?);
    char::from_u32(u32::from(FIRST_KANA).checked_add(place)?)
}

fn of_one_byte(set: OneByteSet, byte: u8) -> Option<char> {
    match set {
        OneByteSet::Latin => Some(char::from(byte | 0x80)),
        OneByteSet::Greek => {
            let place = usize::from(byte.checked_sub(b' ')?);
            (place < GREEK_CHARACTERS)
                .then(|| in_the_table(place))
                .flatten()
        }
    }
}

fn of_a_pair(set: CharacterSet, first: u8, second: u8) -> char {
    known_in(set, first, second)
        .unwrap_or_else(|| set.character(u16::from_be_bytes([first, second])))
}

fn known_in(set: CharacterSet, first: u8, second: u8) -> Option<char> {
    let place = |byte: u8| {
        let place = usize::from(byte.checked_sub(FIRST_IN_A_PAIR)?);
        (place < PLACES_IN_A_PAIR).then_some(place)
    };
    let place = usize::from(set.0.checked_sub(1)?)
        .checked_mul(PLACES_IN_A_PAIR)?
        .checked_add(place(first)?)?
        .checked_mul(PLACES_IN_A_PAIR)?
        .checked_add(place(second)?)?;
    in_the_table(GREEK_CHARACTERS.checked_add(place)?)
}

fn in_the_table(place: usize) -> Option<char> {
    let (characters, _) = CHARACTERS_OF_THE_SETS.as_chunks::<2>();
    let character = u16::from_le_bytes(*characters.get(place)?);
    char::from_u32(u32::from(character)).filter(|character| *character != '\0')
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
mod tests {
    use super::Iso2022;

    fn read(encoding: &str, bytes: &[&[u8]]) -> Vec<Option<char>> {
        Iso2022::named(encoding)
            .into_iter()
            .flat_map(|encoding| encoding.characters_of(&bytes.concat()).collect::<Vec<_>>())
            .collect()
    }

    #[test]
    fn a_character_is_the_same_in_every_set_that_holds_it() {
        for (encoding, written) in [
            ("ISO-2022-JP", b"\x1b$@Cf".as_slice()),
            ("ISO-2022-JP", b"\x1b$BCf"),
            ("ISO-2022-JP-2", b"\x1b$AVP"),
            ("ISO-2022-JP-2", b"\x1b$(Cqi"),
            ("ISO-2022-JP-3", b"\x1b$(OCf"),
            ("ISO-2022-JP-3", b"\x1b$(QCf"),
            ("ISO-2022-KR", b"\x1b$)C\x0eqi\x0f"),
            ("ISO-2022-CN", b"\x1b$)A\x0eVP\x0f"),
            ("ISO-2022-CN", b"\x1b$)G\x0eDc\x0f"),
            ("ISO-2022-CN-EXT", b"\x1b$)E\x0eVP\x0f"),
        ] {
            let read = read(encoding, &[written]);
            assert_eq!(read, [Some('中')], "{encoding} {written:x?}");
        }
    }

    #[test]
    fn a_character_of_every_other_set_is_read() {
        for (encoding, written, character) in [
            ("ISO-2022-JP", b"\x1b(J\\".as_slice(), '¥'),
            ("ISO-2022-JP", b"\x1b(J~", '‾'),
            ("ISO-2022-JP-3", b"\x1b(I!", '｡'),
            ("ISO-2022-JP-3", b"\x1b(I_", '\u{ff9f}'),
            ("ISO-2022-JP-2", b"\x1b.A\x1bNi", 'é'),
            ("ISO-2022-JP-2", b"\x1b.F\x1bNa", 'α'),
            ("ISO-2022-JP-2", b"\x1b$(D0!", '丂'),
            ("ISO-2022-JP-3", b"\x1b$(P!\"", '丂'),
            ("ISO-2022-CN", b"\x1b$*H\x1bN!!", '乂'),
            ("ISO-2022-CN", b"\x1bN!!", '乂'),
            ("ISO-2022-CN-EXT", b"\x1b$+I\x1bO!!", '丨'),
            ("ISO-2022-CN-EXT", b"\x1b$+I\x1bOg*", '銰'),
            ("ISO-2022-CN-EXT", b"\x1b$+J\x1bO!\"", '乀'),
            ("ISO-2022-CN-EXT", b"\x1b$+J\x1bOn[", '䲜'),
            ("ISO-2022-CN-EXT", b"\x1b$+K\x1bO!A", '㕚'),
            ("ISO-2022-CN-EXT", b"\x1b$+K\x1bO|>", '䖇'),
            ("ISO-2022-CN-EXT", b"\x1b$+L\x1bO!#", '㐅'),
            ("ISO-2022-CN-EXT", b"\x1b$+L\x1bOd^", '䯯'),
            ("ISO-2022-CN-EXT", b"\x1b$+M\x1bO!N", '㗶'),
            ("ISO-2022-CN-EXT", b"\x1b$+M\x1bOe]", '䉹'),
        ] {
            assert_eq!(
                read(encoding, &[written]),
                [Some(character)],
                "{encoding} {written:x?}"
            );
        }
    }

    #[test]
    fn a_pair_without_a_character_of_two_bytes_stays_apart_from_every_other() {
        let sets = ["$+I", "$+J", "$+K", "$+L", "$+M"];
        let mut seen = Vec::new();
        for set in sets {
            for pair in [b"~}", b"~~", b"}~"] {
                let read = read(
                    "ISO-2022-CN-EXT",
                    &[b"\x1b", set.as_bytes(), b"\x1bO", pair],
                );
                assert!(!seen.contains(&read), "{set} {pair:x?}");
                seen.push(read);
            }
        }
    }

    #[test]
    fn a_set_named_to_be_shifted_to_is_not_in_use_yet() {
        for set in ["$)A", "$*H", "$+I"] {
            let read = read("ISO-2022-CN-EXT", &[b"\x1b", set.as_bytes(), b"<"]);
            assert_eq!(read, [Some('<')], "{set}");
        }
        let within = read("ISO-2022-JP-2", &[b"\x1b$BCf\x1b.ACf\x1b(B<"]);
        assert_eq!(within, [Some('中'), Some('中'), Some('<')]);
    }

    #[test]
    fn a_byte_outside_its_set_is_no_character() {
        for (encoding, written) in [
            ("ISO-2022-JP-2", b"\x1b.F\x1bN\x7f".as_slice()),
            ("ISO-2022-JP-2", b"\x1b.F\x1bN\x1f"),
            ("ISO-2022-JP-2", b"\x1b.F\x1bN\x80"),
            ("ISO-2022-JP-2", b"\x1bNi"),
            ("ISO-2022-JP-2", b"\x1b(I`"),
            ("ISO-2022-CN", b"\x1bN! "),
        ] {
            assert_eq!(
                read(encoding, &[written]).first(),
                Some(&None),
                "{written:x?}"
            );
        }
    }
}
