#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SplittingRule {
    EachByteAlone,
    Utf8,
    Gb18030,
    EucJapanese,
    ShiftJis,
    Johab,
    DoubleByteChineseAndKorean,
    EveryHighByteLeadsAPair,
}

pub const EVERY_RULE: [SplittingRule; 8] = [
    SplittingRule::EachByteAlone,
    SplittingRule::Utf8,
    SplittingRule::Gb18030,
    SplittingRule::EucJapanese,
    SplittingRule::ShiftJis,
    SplittingRule::Johab,
    SplittingRule::DoubleByteChineseAndKorean,
    SplittingRule::EveryHighByteLeadsAPair,
];
pub const MOST_BYTES_OF_A_CHARACTER: usize = 4;

const UNITS_OF_A_SUPPLEMENTARY_CHARACTER: u64 = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CharacterTaken {
    pub bytes: usize,
    pub counted: u64,
}

const A_BYTE: CharacterTaken = CharacterTaken {
    bytes: 1,
    counted: 1,
};
const A_PAIR: CharacterTaken = CharacterTaken {
    bytes: 2,
    counted: 1,
};

impl SplittingRule {
    pub fn taken_from(self, high_byte_and_what_follows: &[u8]) -> CharacterTaken {
        match (self, high_byte_and_what_follows) {
            (Self::Utf8, bytes) => taken_as_utf_8(bytes),
            (
                Self::Gb18030,
                [
                    lead @ 0x81..=0xfe,
                    b'0'..=b'9',
                    0x81..=0xfe,
                    b'0'..=b'9',
                    ..,
                ],
            ) => CharacterTaken {
                bytes: 4,
                counted: if *lead < 0x90 {
                    1
                } else {
                    UNITS_OF_A_SUPPLEMENTARY_CHARACTER
                },
            },
            (Self::EucJapanese, [0x8f, 0xa1..=0xfe, 0xa1..=0xfe, ..]) => CharacterTaken {
                bytes: 3,
                counted: 1,
            },
            (Self::EucJapanese, [0x8e | 0xa1..=0xfe, _, ..])
            | (Self::ShiftJis, [0x81..=0x9f | 0xe0..=0xfc, _, ..])
            | (Self::Johab, [0x84..=0xd3 | 0xd8..=0xde | 0xe0..=0xf9, _, ..])
            | (Self::DoubleByteChineseAndKorean | Self::Gb18030, [0x81..=0xfe, _, ..])
            | (Self::EveryHighByteLeadsAPair, [_, _, ..]) => A_PAIR,
            _ => A_BYTE,
        }
    }

    pub fn takes_alike(self, bytes: &[u8], whole: CharacterTaken) -> bool {
        let mut left = whole;
        let mut rest = bytes;
        while left.bytes > 0 {
            if rest.first().is_none_or(u8::is_ascii) {
                return false;
            }
            let taken = self.taken_from(rest);
            let (Some(bytes_left), Some(counted_left)) = (
                left.bytes.checked_sub(taken.bytes),
                left.counted.checked_sub(taken.counted),
            ) else {
                return false;
            };
            left = CharacterTaken {
                bytes: bytes_left,
                counted: counted_left,
            };
            rest = rest.get(taken.bytes..).unwrap_or_default();
        }
        left.counted == 0
    }
}

fn taken_as_utf_8(bytes: &[u8]) -> CharacterTaken {
    let Some(chunk) = bytes.utf8_chunks().next() else {
        return A_BYTE;
    };
    chunk.valid().chars().next().map_or(
        CharacterTaken {
            bytes: chunk.invalid().len().max(1),
            counted: 1,
        },
        |character| CharacterTaken {
            bytes: character.len_utf8(),
            counted: u64::try_from(character.len_utf16()).unwrap_or(1),
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn split(rule: SplittingRule, text: &[u8]) -> Vec<(usize, u64)> {
        let mut rest = text;
        let mut characters = Vec::new();
        while let Some(first) = rest.first() {
            let taken = if first.is_ascii() {
                A_BYTE
            } else {
                rule.taken_from(rest)
            };
            characters.push((taken.bytes, taken.counted));
            rest = &rest[taken.bytes..];
        }
        characters
    }

    fn bytes_leading_a_pair(rule: SplittingRule) -> Vec<u8> {
        (0x80..=0xff)
            .filter(|lead| rule.taken_from(&[*lead, b'a']) == A_PAIR)
            .collect()
    }

    #[test]
    fn each_code_page_pairs_the_bytes_it_names_as_leading() {
        for (rule, leading) in [
            (SplittingRule::EachByteAlone, vec![]),
            (
                SplittingRule::ShiftJis,
                (0x81..=0x9f).chain(0xe0..=0xfc).collect::<Vec<u8>>(),
            ),
            (
                SplittingRule::Johab,
                (0x84..=0xd3)
                    .chain(0xd8..=0xde)
                    .chain(0xe0..=0xf9)
                    .collect(),
            ),
            (
                SplittingRule::DoubleByteChineseAndKorean,
                (0x81..=0xfe).collect(),
            ),
            (SplittingRule::Gb18030, (0x81..=0xfe).collect()),
            (
                SplittingRule::EucJapanese,
                [0x8e].into_iter().chain(0xa1..=0xfe).collect(),
            ),
            (
                SplittingRule::EveryHighByteLeadsAPair,
                (0x80..=0xff).collect(),
            ),
        ] {
            assert_eq!(bytes_leading_a_pair(rule), leading, "{rule:?}");
        }
    }

    #[test]
    fn a_character_of_more_than_two_bytes_counts_as_its_utf_16_units() {
        assert_eq!(
            split(SplittingRule::Utf8, "é€𝄞a".as_bytes()),
            [(2, 1), (3, 1), (4, 2), (1, 1)]
        );
        assert_eq!(
            split(SplittingRule::Utf8, b"\xe3\x81a\x81\xff"),
            [(2, 1), (1, 1), (1, 1), (1, 1)]
        );
        assert_eq!(
            split(SplittingRule::Gb18030, b"\x81\x30\x81\x30\x90\x30\x81\x30a"),
            [(4, 1), (4, 2), (1, 1)]
        );
        assert_eq!(
            split(SplittingRule::EucJapanese, b"\x8f\xa2\xaf\x8e\xb1\xa4\xa2"),
            [(3, 1), (2, 1), (2, 1)]
        );
    }

    #[test]
    fn rules_take_a_character_alike_where_they_cover_its_bytes_in_the_same_count() {
        let clef = "𝄞".as_bytes();
        let taken = SplittingRule::Utf8.taken_from(clef);
        assert!(SplittingRule::DoubleByteChineseAndKorean.takes_alike(clef, taken));
        assert!(!SplittingRule::EachByteAlone.takes_alike(clef, taken));
        let pair = b"\x81a";
        assert!(!SplittingRule::EachByteAlone.takes_alike(pair, A_PAIR));
        assert!(SplittingRule::ShiftJis.takes_alike(pair, A_PAIR));
    }
}
