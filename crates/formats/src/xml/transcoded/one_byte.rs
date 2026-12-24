use memchr::memmem;

use crate::little_endian::Fields;
use crate::ole2::codepages::compositions::{hebrew_joined, vietnamese_joined};
use crate::xml::transcoded::Written;

static NAMES: &[u8] = include_bytes!("tables/names.table");
static ENCODINGS: &[u8] = include_bytes!("tables/one_byte.table");
const NAME_ENDS: u8 = b'|';
const BYTES_OF_THE_COUNT: usize = 2;
const BYTES_OF_AN_ENCODING: usize = 5;
const CHARACTERS_OF_A_HALF: usize = 128;
const NO_CHARACTER: u16 = 0xffff;
const THE_FIRST_OF_SEVERAL_BYTES: u16 = 0xfffe;
const TO_TWO_BYTES: u8 = 0x0e;
const TO_ONE_BYTE: u8 = 0x0f;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    EveryByteACharacter,
    HebrewLettersJoinPoints,
    AccentsStandBeforeLetters,
    ShiftsToTwoBytes,
    VietnameseLettersJoinTones,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OneByte {
    kind: Kind,
    low_half_at: usize,
    high_half_at: usize,
}

impl OneByte {
    pub fn named(name: &[u8]) -> Option<Self> {
        if !name
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
        {
            return None;
        }
        let between = [
            &[NAME_ENDS],
            name.to_ascii_lowercase().as_slice(),
            &[NAME_ENDS],
        ]
        .concat();
        let at = memmem::find(NAMES, &between)?;
        let encoding = memchr::memchr_iter(b'\n', NAMES.get(..at)?).count();
        Self::numbered(encoding)
    }

    fn numbered(encoding: usize) -> Option<Self> {
        let encodings = usize::from(Fields::of(ENCODINGS).u16_at(0));
        let halves_at =
            BYTES_OF_THE_COUNT.checked_add(encodings.checked_mul(BYTES_OF_AN_ENCODING)?)?;
        let at = BYTES_OF_THE_COUNT.checked_add(encoding.checked_mul(BYTES_OF_AN_ENCODING)?)?;
        let half_at = |number: u16| {
            usize::from(number)
                .checked_mul(CHARACTERS_OF_A_HALF)?
                .checked_mul(2)?
                .checked_add(halves_at)
        };
        Some(Self {
            kind: match ENCODINGS.get(at)? {
                0 => Kind::EveryByteACharacter,
                1 => Kind::HebrewLettersJoinPoints,
                2 => Kind::AccentsStandBeforeLetters,
                3 => Kind::ShiftsToTwoBytes,
                _ => Kind::VietnameseLettersJoinTones,
            },
            low_half_at: half_at(Fields::of(ENCODINGS).u16_at(at.checked_add(1)?))?,
            high_half_at: half_at(Fields::of(ENCODINGS).u16_at(at.checked_add(3)?))?,
        })
    }

    pub const fn every_character_is_known(self) -> bool {
        match self.kind {
            Kind::EveryByteACharacter
            | Kind::HebrewLettersJoinPoints
            | Kind::VietnameseLettersJoinTones => true,
            Kind::AccentsStandBeforeLetters | Kind::ShiftsToTwoBytes => false,
        }
    }

    pub const fn joins_letters(self) -> bool {
        matches!(
            self.kind,
            Kind::HebrewLettersJoinPoints | Kind::VietnameseLettersJoinTones
        )
    }

    fn joined(self, letter: char, mark: char) -> Option<char> {
        match self.kind {
            Kind::HebrewLettersJoinPoints => hebrew_joined(letter, mark),
            Kind::VietnameseLettersJoinTones => vietnamese_joined(letter, mark),
            Kind::EveryByteACharacter
            | Kind::AccentsStandBeforeLetters
            | Kind::ShiftsToTwoBytes => None,
        }
    }

    pub fn holds_ascii(self) -> bool {
        self.cell(b'<') == u16::from(b'<')
    }

    pub fn reads_alike(self, other: Self, bytes: &[u8]) -> bool {
        bytes
            .iter()
            .all(|byte| self.cell(*byte) == other.cell(*byte))
    }

    fn character(self, byte: u8) -> Option<char> {
        let cell = self.cell(byte);
        (cell != NO_CHARACTER)
            .then(|| char::from_u32(u32::from(cell)))
            .flatten()
    }

    fn cell(self, byte: u8) -> u16 {
        let half_at = if byte.is_ascii() {
            self.low_half_at
        } else {
            self.high_half_at
        };
        let at = half_at.saturating_add(usize::from(byte & 0x7f).saturating_mul(2));
        Fields::of(ENCODINGS).u16_at(at)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Step {
    BetweenCharacters,
    AfterAnAccent,
    AmongTwoBytes,
    AfterTheFirstOfTwo,
}

pub struct OneByteReading {
    encoding: OneByte,
    step: Step,
    held_letter: Option<char>,
    characters: Vec<Option<char>>,
}

impl OneByteReading {
    pub fn of(encoding: OneByte) -> Self {
        Self {
            encoding,
            step: Step::BetweenCharacters,
            held_letter: None,
            characters: (0..=u8::MAX).map(|byte| encoding.character(byte)).collect(),
        }
    }

    pub const fn is_between_characters(&self) -> bool {
        matches!(self.step, Step::BetweenCharacters | Step::AmongTwoBytes)
    }

    pub fn read_all(&mut self, piece: &[u8], written: &mut Written) {
        if self.encoding.kind == Kind::EveryByteACharacter {
            for byte in piece {
                match self.characters.get(usize::from(*byte)) {
                    Some(Some(character)) => written.character(*character),
                    Some(None) | None => written.malformed(),
                }
            }
        } else {
            for byte in piece {
                self.read(*byte, written);
            }
        }
    }

    fn read(&mut self, byte: u8, written: &mut Written) {
        self.step = match self.step {
            Step::BetweenCharacters => self.begun_by(byte, written),
            Step::AfterAnAccent if byte.is_ascii_alphabetic() || byte == b' ' => {
                written.a_character_not_known();
                Step::BetweenCharacters
            }
            Step::AfterAnAccent => {
                written.malformed();
                self.begun_by(byte, written)
            }
            Step::AmongTwoBytes if byte == TO_ONE_BYTE => Step::BetweenCharacters,
            Step::AmongTwoBytes if byte == TO_TWO_BYTES => Step::AmongTwoBytes,
            Step::AmongTwoBytes if matches!(byte, 0x40..=0xfe) => Step::AfterTheFirstOfTwo,
            Step::AfterTheFirstOfTwo if matches!(byte, 0x40..=0xfe) => {
                written.a_character_not_known();
                Step::AmongTwoBytes
            }
            Step::AfterTheFirstOfTwo if byte == TO_ONE_BYTE => {
                written.malformed();
                Step::BetweenCharacters
            }
            Step::AmongTwoBytes | Step::AfterTheFirstOfTwo => {
                written.malformed();
                Step::AmongTwoBytes
            }
        };
    }

    fn begun_by(&mut self, byte: u8, written: &mut Written) -> Step {
        match self.encoding.cell(byte) {
            NO_CHARACTER => {
                self.finish(written);
                written.malformed();
            }
            THE_FIRST_OF_SEVERAL_BYTES if self.encoding.kind == Kind::ShiftsToTwoBytes => {
                if byte == TO_TWO_BYTES {
                    return Step::AmongTwoBytes;
                }
            }
            THE_FIRST_OF_SEVERAL_BYTES => return Step::AfterAnAccent,
            character => match char::from_u32(u32::from(character)) {
                Some(character) => self.a_character(character, written),
                None => written.malformed(),
            },
        }
        Step::BetweenCharacters
    }

    fn a_character(&mut self, character: char, written: &mut Written) {
        if !self.encoding.joins_letters() {
            written.character(character);
            return;
        }
        if let Some(letter) = self.held_letter.take() {
            if let Some(joined) = self.encoding.joined(letter, character) {
                self.held_letter = Some(joined);
                return;
            }
            written.character(letter);
        }
        if character.is_alphabetic() {
            self.held_letter = Some(character);
        } else {
            written.character(character);
        }
    }

    pub fn finish(&mut self, written: &mut Written) {
        if let Some(letter) = self.held_letter.take() {
            written.character(letter);
        }
    }
}
