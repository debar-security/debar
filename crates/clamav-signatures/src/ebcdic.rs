use std::char::REPLACEMENT_CHARACTER;

use crate::ebcdic_code_pages::{CODE_PAGES, MOST_COMMON};

const BEYOND_ASCII: u8 = 0x80;
const NO_CHARACTER: u8 = 0xff;

const DECLARATION: &[u8] = b"\x4c\x6f\xa7\x94";
const BEFORE_A_DECLARATION_IS_READ: &str = "EBCDIC-US";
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
            Some(&BEYOND_ASCII) => Some(REPLACEMENT_CHARACTER),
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
                (Some(true), 0x40..=0xfe, [0x40..=0xfe, behind @ ..]) => {
                    (Some(REPLACEMENT_CHARACTER), behind)
                }
                (Some(true), ..) => (None, behind),
                _ => (self.single(*byte), behind),
            };
            self.unread = unread;
            return Some(character);
        }
    }
}
