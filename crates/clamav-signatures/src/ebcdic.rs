use crate::beyond_ascii::CharacterSet;
use crate::ebcdic_code_pages::{CODE_PAGES, MOST_COMMON};

const BEYOND_ASCII: u8 = 0x80;
const NO_CHARACTER: u8 = 0xff;

const DECLARATION: &[u8] = b"\x4c\x6f\xa7\x94";
const BEFORE_A_DECLARATION_IS_READ: &str = "EBCDIC-US";
const SINGLE_BYTES: CharacterSet = CharacterSet(0);
const PAIRS: CharacterSet = CharacterSet(1);
const SHIFT_OUT: u8 = 0x0e;
const SHIFT_IN: u8 = 0x0f;

pub struct CodePage {
    pub names: &'static str,
    pub other_ascii_characters: &'static [(u8, u8)],
    pub beyond_ascii: &'static [u8],
    pub without_a_character: &'static [u8],
    pub has_pairs: bool,
}

pub fn begins_with_a_declaration(document: &[u8]) -> bool {
    document.starts_with(DECLARATION)
}

impl CodePage {
    pub fn named(name: &str) -> Option<&'static Self> {
        CODE_PAGES.iter().find(|page| {
            page.names
                .split(' ')
                .any(|known| known.eq_ignore_ascii_case(name))
        })
    }

    pub fn before_a_declaration_is_read() -> Option<&'static Self> {
        Self::named(BEFORE_A_DECLARATION_IS_READ)
    }

    pub fn characters_of<'b>(&self, document: &'b [u8]) -> EbcdicCharacters<'b> {
        let mut characters = MOST_COMMON;
        let replacements = self
            .other_ascii_characters
            .iter()
            .copied()
            .chain(self.beyond_ascii.iter().map(|byte| (*byte, BEYOND_ASCII)))
            .chain(
                self.without_a_character
                    .iter()
                    .map(|byte| (*byte, NO_CHARACTER)),
            );
        for (byte, character) in replacements {
            if let Some(slot) = characters.get_mut(usize::from(byte)) {
                *slot = character;
            }
        }
        EbcdicCharacters {
            characters,
            unread: document,
            pairs: self.has_pairs.then_some(false),
        }
    }
}

pub struct EbcdicCharacters<'b> {
    characters: [u8; 256],
    unread: &'b [u8],
    pairs: Option<bool>,
}

impl EbcdicCharacters<'_> {
    fn single(&self, byte: u8) -> Option<char> {
        match self.characters.get(usize::from(byte)) {
            Some(&BEYOND_ASCII) => Some(SINGLE_BYTES.character(u16::from(byte))),
            Some(character) if character.is_ascii() => Some(char::from(*character)),
            _ => None,
        }
    }
}

impl Iterator for EbcdicCharacters<'_> {
    type Item = Option<char>;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            let (byte, behind) = self.unread.split_first()?;
            let (character, unread) = match (self.pairs, *byte, behind) {
                (Some(_), SHIFT_OUT, _) => {
                    self.pairs = Some(true);
                    self.unread = behind;
                    continue;
                }
                (Some(_), SHIFT_IN, _) => {
                    self.pairs = Some(false);
                    self.unread = behind;
                    continue;
                }
                (Some(true), 0x40..=0xfe, [second @ 0x40..=0xfe, behind @ ..]) => (
                    Some(PAIRS.character(u16::from_be_bytes([*byte, *second]))),
                    behind,
                ),
                (Some(true), ..) => (None, behind),
                _ => (self.single(*byte), behind),
            };
            self.unread = unread;
            return Some(character);
        }
    }
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use std::collections::BTreeSet;

    use super::CodePage;
    use crate::ebcdic_code_pages::CODE_PAGES;

    fn characters(page: &CodePage) -> Vec<Option<char>> {
        (0..=u8::MAX)
            .filter(|byte| !page.has_pairs || !matches!(byte, 0x0e | 0x0f))
            .map(|byte| page.characters_of(&[byte]).next().flatten())
            .collect()
    }

    #[test]
    fn no_two_bytes_of_a_code_page_are_the_same_character_beyond_ascii() {
        for page in &CODE_PAGES {
            let known: Vec<char> = characters(page)
                .into_iter()
                .flatten()
                .filter(|character| !character.is_ascii())
                .collect();
            let apart: BTreeSet<char> = known.iter().copied().collect();
            assert_eq!(apart.len(), known.len(), "{}", page.names);
        }
    }

    #[test]
    fn a_code_page_differs_from_the_most_common_one_where_its_table_says() {
        let read = |name: &str, byte: u8| {
            CodePage::named(name).and_then(|page| page.characters_of(&[byte]).next().flatten())
        };
        assert_eq!(read("IBM037", 0x7c), Some('@'));
        assert_eq!(read("cp1026", 0xae), Some('@'));
        assert!(read("CP1026", 0x7c).is_some_and(|character| !character.is_ascii()));
        assert_eq!(read("EBCDIC-US", 0x41), None);
        assert!(read("IBM037", 0x41).is_some());
    }

    #[test]
    fn a_pair_is_a_character_apart_from_every_other() {
        let read: Vec<Option<char>> = CodePage::named("CP1399")
            .into_iter()
            .flat_map(|page| page.characters_of(b"\x0e\x42\xc1\x42\xc2\x43\xc1\x0f\x42"))
            .collect();
        assert_eq!(read.len(), 4);
        assert_eq!(read.iter().flatten().collect::<BTreeSet<_>>().len(), 4);
    }
}
