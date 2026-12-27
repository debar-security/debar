use std::char::REPLACEMENT_CHARACTER;

const ESCAPE: u8 = 0x1b;
const SHIFT_OUT: u8 = 0x0e;
const SHIFT_IN: u8 = 0x0f;
const YEN_SIGN_PLACE: u8 = b'\\';
const OVERLINE_PLACE: u8 = b'~';

pub struct Iso2022 {
    names: &'static str,
    designations: &'static [(&'static [u8], Characters)],
    shifts: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Characters {
    Ascii,
    RomanOfJapan,
    Kana,
    Pairs,
    BesideTheOnesInUse,
}

const FOR_JAPANESE: &[(&[u8], Characters)] = &[
    (b"(B", Characters::Ascii),
    (b"(J", Characters::RomanOfJapan),
    (b"(I", Characters::Kana),
    (b"$@", Characters::Pairs),
    (b"$B", Characters::Pairs),
    (b"$A", Characters::Pairs),
    (b"$(C", Characters::Pairs),
    (b"$(D", Characters::Pairs),
    (b"$(O", Characters::Pairs),
    (b"$(P", Characters::Pairs),
    (b"$(Q", Characters::Pairs),
    (b".A", Characters::BesideTheOnesInUse),
    (b".F", Characters::BesideTheOnesInUse),
];

const BEHIND_A_SHIFT: &[(&[u8], Characters)] = &[
    (b"$)A", Characters::BesideTheOnesInUse),
    (b"$)C", Characters::BesideTheOnesInUse),
    (b"$)E", Characters::BesideTheOnesInUse),
    (b"$)G", Characters::BesideTheOnesInUse),
    (b"$*H", Characters::BesideTheOnesInUse),
    (b"$+I", Characters::BesideTheOnesInUse),
    (b"$+J", Characters::BesideTheOnesInUse),
    (b"$+K", Characters::BesideTheOnesInUse),
    (b"$+L", Characters::BesideTheOnesInUse),
    (b"$+M", Characters::BesideTheOnesInUse),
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

    pub const fn characters_of<'b>(&'static self, document: &'b [u8]) -> Iso2022Characters<'b> {
        Iso2022Characters {
            encoding: self,
            unread: document,
            in_use: Characters::Ascii,
        }
    }
}

pub struct Iso2022Characters<'b> {
    encoding: &'static Iso2022,
    unread: &'b [u8],
    in_use: Characters,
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
                let Some((unread, set)) = designated else {
                    return false;
                };
                self.unread = unread;
                if set != Characters::BesideTheOnesInUse {
                    self.in_use = set;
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
        let beyond_ascii = Some(REPLACEMENT_CHARACTER);
        Some(match (self.in_use, self.unread) {
            (_, []) => return None,
            (_, [ESCAPE, b'N' | b'O', behind @ ..]) => match (self.encoding.shifts, behind) {
                (false, [0..=0x7f, ..]) => (beyond_ascii, 3),
                (true, [_, 0x21..=0x7e, ..]) => (beyond_ascii, 4),
                _ => (None, 1),
            },
            (Characters::Pairs, [0x21..=0x7e, 0x21..=0x7e, ..]) => (beyond_ascii, 2),
            (Characters::Pairs, [_, ..]) if self.encoding.shifts => (None, 1),
            (Characters::RomanOfJapan, [YEN_SIGN_PLACE | OVERLINE_PLACE, ..])
            | (Characters::Kana, [0x21..=0x5f, ..]) => (beyond_ascii, 1),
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
