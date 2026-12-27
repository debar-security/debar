use crate::ole2::codepages::four_byte_runs::{FOUR_BYTE_RUNS, UNDEFINED};
use crate::ole2::codepages::switching::Scheme;

const UNDEFINED_CELL: u16 = 0xffff;
const CELL_BYTES: usize = 2;
const CHARACTERS_IN_A_ROW: usize = 256;
const POSTAL_CODE_MARK_AT: (u8, u8) = (0xa2, 0xe8);
const GREEK_CODEPAGE: u16 = 28597;
const POSTAL_CODE_MARK: char = '\u{327e}';
const EUC_TRAILS: (u8, u8) = (0xa1, 0xfe);

static ONE_BYTE: &[u8] = include_bytes!("tables/one_byte.table");
const OTHER_ENCODINGS: usize = 17;
const ONE_BYTE_CODEPAGES: [u16; 58] = [
    37, 437, 500, 708, 775, 850, 852, 855, 857, 860, 861, 863, 864, 865, 866, 869, 870, 874, 875,
    1026, 1250, 1251, 1252, 1253, 1254, 1255, 1256, 1257, 1258, 10000, 20273, 20277, 20278, 20280,
    20284, 20285, 20290, 20297, 20420, 20423, 20424, 20866, 20871, 20880, 20905, 21025, 21866,
    28591, 28592, 28593, 28594, 28595, 28596, 28597, 28598, 28599, 28603, 28605,
];

static JIS_X_0208: Cells = Cells {
    characters: include_bytes!("tables/jis_x_0208.table"),
    leads: (0xa1, 0xf4),
    trails: EUC_TRAILS,
};
static JIS_X_0212: Cells = Cells {
    characters: include_bytes!("tables/jis_x_0212.table"),
    leads: (0xa1, 0xfe),
    trails: EUC_TRAILS,
};
static GB_2312: Cells = Cells {
    characters: include_bytes!("tables/gb2312.table"),
    leads: (0xa1, 0xf7),
    trails: EUC_TRAILS,
};
static GB_18030: Cells = Cells {
    characters: include_bytes!("tables/gb18030.table"),
    leads: (0x81, 0xfe),
    trails: (0x40, 0xfe),
};
static BIG_5: Cells = Cells {
    characters: include_bytes!("tables/big5.table"),
    leads: (0xa1, 0xf9),
    trails: (0x40, 0xfe),
};
static UNIFIED_HANGUL: Cells = Cells {
    characters: include_bytes!("tables/korean_unified_hangul.table"),
    leads: (0x81, 0xfd),
    trails: (0x41, 0xfe),
};
static JOHAB: Cells = Cells {
    characters: include_bytes!("tables/johab.table"),
    leads: (0x84, 0xf9),
    trails: (0x31, 0xfe),
};

pub static JIS_X_0213_FIRST_PLANE: Cells = Cells {
    characters: include_bytes!("tables/jis_x_0213_plane_1.table"),
    leads: (0x21, 0x7e),
    trails: (0x21, 0x7e),
};
pub static JIS_X_0213_SECOND_PLANE: Cells = Cells {
    characters: include_bytes!("tables/jis_x_0213_plane_2.table"),
    leads: (0x21, 0x7e),
    trails: (0x21, 0x7e),
};

pub struct Cells {
    characters: &'static [u8],
    leads: (u8, u8),
    trails: (u8, u8),
}

impl Cells {
    fn at(&self, lead: u8, trail: u8) -> Option<char> {
        char::from_u32(u32::from(self.unit_at(lead, trail)?))
    }

    pub fn unit_at(&self, lead: u8, trail: u8) -> Option<u16> {
        let (first_trail, last_trail) = self.trails;
        if lead > self.leads.1 || trail > last_trail {
            return None;
        }
        let row = usize::from(lead.checked_sub(self.leads.0)?);
        let column = usize::from(trail.checked_sub(first_trail)?);
        let columns = usize::from(last_trail.checked_sub(first_trail)?).checked_add(1)?;
        unit(
            self.characters,
            row.checked_mul(columns)?.checked_add(column)?,
        )
    }
}

fn cell(characters: &[u8], number: usize) -> Option<char> {
    char::from_u32(u32::from(unit(characters, number)?))
}

fn unit(characters: &[u8], number: usize) -> Option<u16> {
    let at = number.checked_mul(CELL_BYTES)?;
    let bytes = characters.get(at..at.checked_add(CELL_BYTES)?)?;
    let unit = u16::from_le_bytes(bytes.try_into().ok()?);
    (unit != UNDEFINED_CELL).then_some(unit)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Encoding {
    OneByte { row: usize },
    ShiftJis,
    EucJapanese,
    Gb2312,
    Gb18030,
    Big5,
    UnifiedHangul,
    EucKorean,
    Johab,
    Utf16 { big_endian: bool },
    Utf32 { big_endian: bool },
    Utf7,
    Switching(Scheme),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Read {
    Character(char),
    NeedsAnotherByte,
    NotDefined,
}

impl From<Option<char>> for Read {
    fn from(character: Option<char>) -> Self {
        character.map_or(Self::NotDefined, Self::Character)
    }
}

impl Encoding {
    pub fn of(codepage: u16) -> Option<Self> {
        Some(match codepage {
            932 => Self::ShiftJis,
            936 | 51936 => Self::Gb2312,
            949 => Self::UnifiedHangul,
            950 => Self::Big5,
            1200 => Self::Utf16 { big_endian: false },
            1201 => Self::Utf16 { big_endian: true },
            1361 => Self::Johab,
            12000 => Self::Utf32 { big_endian: false },
            12001 => Self::Utf32 { big_endian: true },
            20932 | 51932 => Self::EucJapanese,
            50220 => Self::Switching(Scheme::Japanese),
            50221 => Self::Switching(Scheme::JapaneseWithOtherLanguages),
            50222 => Self::Switching(Scheme::JapaneseOfTwoPlanes),
            50225 => Self::Switching(Scheme::Korean),
            51949 => Self::EucKorean,
            54936 => Self::Gb18030,
            65000 => Self::Utf7,
            _ => Self::OneByte {
                row: ONE_BYTE_CODEPAGES.binary_search(&codepage).ok()?,
            },
        })
    }

    pub const COUNT: usize = ONE_BYTE_CODEPAGES.len() + OTHER_ENCODINGS;

    pub fn number(self) -> usize {
        let among_the_others = match self {
            Self::OneByte { row } => return row,
            Self::ShiftJis => 0,
            Self::EucJapanese => 1,
            Self::Gb2312 => 2,
            Self::Gb18030 => 3,
            Self::Big5 => 4,
            Self::UnifiedHangul => 5,
            Self::EucKorean => 6,
            Self::Johab => 7,
            Self::Utf16 { big_endian: false } => 8,
            Self::Utf16 { big_endian: true } => 9,
            Self::Utf32 { big_endian: false } => 10,
            Self::Utf32 { big_endian: true } => 11,
            Self::Utf7 => 12,
            Self::Switching(Scheme::Japanese) => 13,
            Self::Switching(Scheme::JapaneseWithOtherLanguages) => 14,
            Self::Switching(Scheme::JapaneseOfTwoPlanes) => 15,
            Self::Switching(Scheme::Korean) => 16,
        };
        ONE_BYTE_CODEPAGES.len().saturating_add(among_the_others)
    }

    pub fn extends_ascii(self) -> bool {
        self.character(b"A") == Read::Character('A')
    }

    pub fn keeps_ascii_apart(self) -> bool {
        self.extends_ascii() && !matches!(self, Self::Utf7 | Self::Switching(_))
    }

    #[inline]
    pub fn whole_character(self, bytes: &[u8]) -> Option<(char, &[u8])> {
        if let Self::OneByte { row } = self {
            let (byte, rest) = bytes.split_first()?;
            return Some((one_byte_character(row, *byte)?, rest));
        }
        if bytes.first()?.is_ascii() {
            let (_, rest) = bytes.split_first()?;
            return match self.character(bytes.get(..1)?) {
                Read::Character(character) if self.keeps_ascii_apart() => Some((character, rest)),
                _ => None,
            };
        }
        let ([lead, trail], rest) = bytes.split_first_chunk()?;
        let character = match self {
            Self::ShiftJis if matches!(lead, 0x81..=0x9f | 0xe0..=0xef) => {
                shift_jis_cell(*lead, *trail)
            }
            Self::EucJapanese if *lead >= EUC_TRAILS.0 => JIS_X_0208.at(*lead, *trail),
            Self::Gb2312 => GB_2312.at(*lead, *trail),
            Self::Gb18030 if *trail >= GB_18030.trails.0 => GB_18030.at(*lead, *trail),
            Self::Big5 if *lead >= BIG_5.leads.0 => BIG_5.at(*lead, *trail),
            Self::UnifiedHangul => UNIFIED_HANGUL.at(*lead, *trail),
            Self::Johab => JOHAB.at(*lead, *trail),
            Self::EucKorean if *lead >= EUC_TRAILS.0 && *trail >= EUC_TRAILS.0 => {
                korean_character(*lead, *trail)
            }
            _ => None,
        };
        Some((character?, rest))
    }

    pub fn character(self, bytes: &[u8]) -> Read {
        match (self, bytes) {
            (_, []) => Read::NeedsAnotherByte,
            (Self::OneByte { row }, [byte, ..]) => one_byte_character(row, *byte).into(),
            (Self::ShiftJis, _) => shift_jis(bytes),
            (Self::EucJapanese, _) => euc_japanese(bytes),
            (Self::Gb2312, _) => ascii_or_two_bytes(bytes, &GB_2312),
            (Self::UnifiedHangul, _) => ascii_or_two_bytes(bytes, &UNIFIED_HANGUL),
            (Self::Big5, [0x80, ..]) => Read::Character('\u{80}'),
            (Self::Big5, _) => ascii_or_two_bytes(bytes, &BIG_5),
            (Self::Johab, [b'\\', ..]) => Read::Character('\u{20a9}'),
            (Self::Johab, _) => ascii_or_two_bytes(bytes, &JOHAB),
            (Self::EucKorean, _) => euc_korean(bytes),
            (Self::Gb18030, _) => gb_18030(bytes),
            (Self::Utf16 { big_endian }, _) => utf_16(bytes, big_endian),
            (Self::Utf32 { big_endian }, _) => utf_32(bytes, big_endian),
            (Self::Utf7 | Self::Switching(_), [byte, ..]) => {
                byte.is_ascii().then_some(char::from(*byte)).into()
            }
        }
    }
}

fn one_byte_character(row: usize, byte: u8) -> Option<char> {
    let start = row.checked_mul(CHARACTERS_IN_A_ROW)?;
    cell(ONE_BYTE, start.checked_add(usize::from(byte))?)
}

fn ascii_or_two_bytes(bytes: &[u8], cells: &Cells) -> Read {
    match bytes {
        [byte, ..] if byte.is_ascii() => Read::Character(char::from(*byte)),
        [lead, trail, ..] => cells.at(*lead, *trail).into(),
        _ => Read::NeedsAnotherByte,
    }
}

fn shift_jis(bytes: &[u8]) -> Read {
    match bytes {
        [b'\\', ..] => Read::Character('\u{a5}'),
        [b'~', ..] => Read::Character('\u{203e}'),
        [byte, ..] if byte.is_ascii() => Read::Character(char::from(*byte)),
        [byte @ 0xa1..=0xdf, ..] => halfwidth_katakana(*byte).into(),
        [0x80 | 0xa0 | 0xf0.., ..] => Read::NotDefined,
        [lead, trail, ..] => shift_jis_cell(*lead, *trail).into(),
        _ => Read::NeedsAnotherByte,
    }
}

fn shift_jis_cell(lead: u8, trail: u8) -> Option<char> {
    let pair_of_rows = match lead {
        0x81..=0x9f => lead.checked_sub(0x81)?,
        _ => lead.checked_sub(0xc1)?,
    };
    let first_row = pair_of_rows.checked_mul(2)?.checked_add(0xa1)?;
    let (row, column) = match trail {
        0x40..=0x7e => (first_row, trail.checked_sub(0x40)?),
        0x80..=0x9e => (first_row, trail.checked_sub(0x41)?),
        0x9f..=0xfc => (first_row.checked_add(1)?, trail.checked_sub(0x9f)?),
        _ => return None,
    };
    JIS_X_0208.at(row, column.checked_add(EUC_TRAILS.0)?)
}

pub fn roman_character(byte: u8) -> char {
    match byte {
        b'\\' => '\u{a5}',
        b'~' => '\u{203e}',
        _ => char::from(byte),
    }
}

pub fn japanese_character(lead: u8, trail: u8) -> Option<char> {
    JIS_X_0208.at(lead, trail)
}

pub fn japanese_supplementary_character(lead: u8, trail: u8) -> Option<char> {
    JIS_X_0212.at(lead, trail)
}

pub fn chinese_national_character(lead: u8, trail: u8) -> Option<char> {
    GB_2312.at(lead, trail)
}

pub fn korean_character(lead: u8, trail: u8) -> Option<char> {
    if (lead, trail) == POSTAL_CODE_MARK_AT {
        return Some(POSTAL_CODE_MARK);
    }
    UNIFIED_HANGUL.at(lead, trail)
}

pub fn greek_character(byte: u8) -> Option<char> {
    let row = ONE_BYTE_CODEPAGES.binary_search(&GREEK_CODEPAGE).ok()?;
    one_byte_character(row, byte)
}

pub fn halfwidth_katakana(byte: u8) -> Option<char> {
    let place = u32::from(byte.checked_sub(0xa1)?);
    (byte <= 0xdf)
        .then(|| char::from_u32(place.saturating_add(0xff61)))
        .flatten()
}

fn euc_japanese(bytes: &[u8]) -> Read {
    match bytes {
        [0x8e, katakana, ..] => halfwidth_katakana(*katakana).into(),
        [0x8f, lead, trail, ..] => JIS_X_0212.at(*lead, *trail).into(),
        [0x8e | 0x8f, ..] => Read::NeedsAnotherByte,
        [byte @ 0x80..=0x9f, ..] => Read::Character(char::from(*byte)),
        _ => ascii_or_two_bytes(bytes, &JIS_X_0208),
    }
}

fn euc_korean(bytes: &[u8]) -> Read {
    match bytes {
        [byte @ 0x80..=0x9f, ..] => Read::Character(char::from(*byte)),
        [0xa2, 0xe8, ..] => Read::Character(POSTAL_CODE_MARK),
        [0xa0, ..] | [0x80..=0xff, 0x00..=0xa0, ..] => Read::NotDefined,
        _ => ascii_or_two_bytes(bytes, &UNIFIED_HANGUL),
    }
}

fn gb_18030(bytes: &[u8]) -> Read {
    match bytes {
        [0x81..=0xfe, 0x30..=0x39] | [0x81..=0xfe, 0x30..=0x39, 0x81..=0xfe] => {
            Read::NeedsAnotherByte
        }
        [
            first @ 0x81..=0xfe,
            second @ 0x30..=0x39,
            third @ 0x81..=0xfe,
            fourth @ 0x30..=0x39,
            ..,
        ] => {
            let place = [
                (first, 0x81, 0u32),
                (second, 0x30, 10),
                (third, 0x81, 126),
                (fourth, 0x30, 10),
            ]
            .into_iter()
            .fold(0u32, |place, (byte, lowest, count)| {
                place
                    .saturating_mul(count)
                    .saturating_add(u32::from(byte.saturating_sub(lowest)))
            });
            of_four_bytes(place).into()
        }
        [0x81..=0xff, 0x30..=0x39, ..] => Read::NotDefined,
        _ => ascii_or_two_bytes(bytes, &GB_18030),
    }
}

fn of_four_bytes(place: u32) -> Option<char> {
    let run = FOUR_BYTE_RUNS
        .partition_point(|(start, _)| *start <= place)
        .checked_sub(1)?;
    let (start, first) = FOUR_BYTE_RUNS.get(run)?;
    if *first == UNDEFINED {
        return None;
    }
    char::from_u32(first.checked_add(place.checked_sub(*start)?)?)
}

fn utf_16(bytes: &[u8], big_endian: bool) -> Read {
    let unit = |pair: [u8; 2]| {
        if big_endian {
            u16::from_be_bytes(pair)
        } else {
            u16::from_le_bytes(pair)
        }
    };
    let units = match *bytes {
        [b0, b1] => [unit([b0, b1]), 0],
        [b0, b1, b2, b3] => [unit([b0, b1]), unit([b2, b3])],
        _ => return Read::NeedsAnotherByte,
    };
    match units {
        [high @ 0xd800..=0xdbff, low] if bytes.len() == 4 => char::decode_utf16([high, low])
            .next()
            .and_then(Result::ok)
            .into(),
        [0xd800..=0xdbff, _] => Read::NeedsAnotherByte,
        [one, _] => char::from_u32(u32::from(one)).into(),
    }
}

fn utf_32(bytes: &[u8], big_endian: bool) -> Read {
    let Ok(bytes) = <[u8; 4]>::try_from(bytes) else {
        return Read::NeedsAnotherByte;
    };
    char::from_u32(if big_endian {
        u32::from_be_bytes(bytes)
    } else {
        u32::from_le_bytes(bytes)
    })
    .into()
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::Encoding;

    #[test]
    fn every_encoding_has_a_number_of_its_own() {
        let encodings: Vec<Encoding> = (0..=u16::MAX).filter_map(Encoding::of).collect();
        let numbers: BTreeSet<usize> = encodings.iter().map(|encoding| encoding.number()).collect();
        assert_eq!(numbers, (0..Encoding::COUNT).collect());
    }
}
