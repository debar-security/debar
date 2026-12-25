use crate::little_endian::Fields;

static JOINS: &[u8] = include_bytes!("tables/joins.table");
const BYTES_OF_THE_COUNTS: usize = 2;
const BYTES_NUMBERED: usize = 256;
const BYTES_OF_A_JOINED_LETTER: usize = 3;
const NUMBERS_NONE: u8 = 0;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Joins {
    at: usize,
    marks: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Letter {
    character: char,
    number: u8,
}

impl Letter {
    pub const fn character(self) -> char {
        self.character
    }

    pub const fn waits_for_a_mark(self) -> bool {
        self.number != NUMBERS_NONE
    }
}

impl Joins {
    pub fn numbered(block: u8) -> Option<Self> {
        let mut at = 0usize;
        for _ in 0..block {
            let letters = usize::from(*JOINS.get(at)?);
            at = Self::at(at)?
                .joined_at()
                .checked_add(letters.checked_mul(Self::at(at)?.bytes_of_a_letter())?)?;
        }
        Self::at(at)
    }

    fn at(at: usize) -> Option<Self> {
        let marks = usize::from(*JOINS.get(at.checked_add(1)?)?);
        Some(Self { at, marks })
    }

    const fn letters_at(self) -> usize {
        self.at.saturating_add(BYTES_OF_THE_COUNTS)
    }

    const fn marks_at(self) -> usize {
        self.letters_at().saturating_add(BYTES_NUMBERED)
    }

    const fn joined_at(self) -> usize {
        self.marks_at().saturating_add(BYTES_NUMBERED)
    }

    const fn bytes_of_a_letter(self) -> usize {
        self.marks.saturating_mul(BYTES_OF_A_JOINED_LETTER)
    }

    pub fn letter(self, byte: u8, character: char) -> Letter {
        Letter {
            character,
            number: number_of(byte, self.letters_at()),
        }
    }

    pub fn joined(self, letter: Letter, byte: u8) -> Option<Letter> {
        let row = usize::from(letter.number.checked_sub(1)?);
        let column = usize::from(number_of(byte, self.marks_at()).checked_sub(1)?);
        let at = self
            .joined_at()
            .saturating_add(row.saturating_mul(self.bytes_of_a_letter()))
            .saturating_add(column.saturating_mul(BYTES_OF_A_JOINED_LETTER));
        let character = char::from_u32(u32::from(Fields::of(JOINS).u16_at(at)))?;
        (character != '\0').then(|| Letter {
            character,
            number: JOINS
                .get(at.saturating_add(2))
                .copied()
                .unwrap_or(NUMBERS_NONE),
        })
    }
}

fn number_of(byte: u8, table_at: usize) -> u8 {
    JOINS
        .get(table_at.saturating_add(usize::from(byte)))
        .copied()
        .unwrap_or(NUMBERS_NONE)
}
