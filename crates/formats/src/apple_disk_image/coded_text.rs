use debar_platform::input::InputError;

use crate::apple_disk_image::list_characters::ListCharacters;
use crate::apple_disk_image::property_list::{ReferredTo, goes_on_a_name};

const BITS_IN_A_LETTER: u32 = 6;
const LETTERS_IN_A_GROUP: usize = 4;
const BYTES_IN_A_GROUP: usize = 3;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadAs {
    TheReferenceDoes,
    EverythingInTheElement,
}

pub struct CodedText<'o> {
    text: ListCharacters<'o>,
    read_as: ReadAs,
    held: [u8; BYTES_IN_A_GROUP],
    held_count: usize,
    held_at: usize,
    in_a_section: bool,
    ended: bool,
    read: Read,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Read {
    EveryLetter,
    SomeLetters,
    Refused,
}

enum Letter {
    Value(u32),
    Padding,
    End,
}

impl<'o> CodedText<'o> {
    pub const fn new(text: ListCharacters<'o>, read_as: ReadAs) -> Self {
        Self {
            text,
            read_as,
            held: [0; BYTES_IN_A_GROUP],
            held_count: 0,
            held_at: 0,
            in_a_section: false,
            ended: false,
            read: Read::EveryLetter,
        }
    }

    pub const fn was_refused(&self) -> bool {
        matches!(self.read, Read::Refused)
    }

    pub fn is_at_its_end(&mut self) -> Result<bool, InputError> {
        while self.held_at >= self.held_count && !self.ended {
            self.next_group()?;
        }
        Ok(self.held_at >= self.held_count)
    }

    pub fn rest_is_read_alike(&mut self) -> Result<bool, InputError> {
        let mut passed_over = [0u8; BYTES_IN_A_GROUP];
        while self.fill(&mut passed_over)? > 0 {}
        Ok(self.read == Read::EveryLetter)
    }

    pub fn fill(&mut self, into: &mut [u8]) -> Result<usize, InputError> {
        let mut written = 0usize;
        for slot in into {
            while self.held_at >= self.held_count && !self.ended {
                self.next_group()?;
            }
            let Some(byte) = self
                .held
                .get(self.held_at)
                .filter(|_| self.held_at < self.held_count)
            else {
                break;
            };
            *slot = *byte;
            self.held_at = self.held_at.saturating_add(1);
            written = written.saturating_add(1);
        }
        Ok(written)
    }

    fn next_group(&mut self) -> Result<(), InputError> {
        self.held_at = 0;
        self.held_count = 0;
        match self.read_as {
            ReadAs::TheReferenceDoes => self.next_group_of_four(),
            ReadAs::EverythingInTheElement => self.next_group_however_it_ends(),
        }
    }

    fn next_group_of_four(&mut self) -> Result<(), InputError> {
        if let Some(letters) = self.four_plain_letters() {
            self.hold(&letters, LETTERS_IN_A_GROUP);
            return Ok(());
        }
        let mut group = [None; LETTERS_IN_A_GROUP];
        for (count, slot) in group.iter_mut().enumerate() {
            *slot = match self.next_letter()? {
                Letter::Value(value) => Some(value),
                Letter::Padding => None,
                Letter::End => {
                    self.ended = true;
                    if count > 0 {
                        self.some_letters_are_passed_over();
                    }
                    return Ok(());
                }
            };
        }
        let whole = group
            .iter()
            .position(Option::is_none)
            .unwrap_or(LETTERS_IN_A_GROUP);
        if whole < 2 {
            self.read = Read::Refused;
        }
        self.hold(&group.map(|letter| letter.unwrap_or(0)), whole);
        if whole < LETTERS_IN_A_GROUP {
            self.ended = true;
            if group.iter().skip(whole).any(Option::is_some) {
                self.some_letters_are_passed_over();
            }
            self.look_for_letters_behind_the_padding()?;
        }
        Ok(())
    }

    fn next_group_however_it_ends(&mut self) -> Result<(), InputError> {
        if let Some(letters) = self.four_plain_letters() {
            self.hold(&letters, LETTERS_IN_A_GROUP);
            return Ok(());
        }
        let mut group = [0; LETTERS_IN_A_GROUP];
        let mut count = 0usize;
        for slot in &mut group {
            match self.next_letter()? {
                Letter::Value(value) => *slot = value,
                Letter::Padding => break,
                Letter::End => {
                    self.ended = true;
                    break;
                }
            }
            count = count.saturating_add(1);
        }
        self.hold(&group, count);
        Ok(())
    }

    fn four_plain_letters(&mut self) -> Option<[u32; LETTERS_IN_A_GROUP]> {
        let ahead = self.text.plain_bytes::<LETTERS_IN_A_GROUP>()?;
        let mut letters = [0u32; LETTERS_IN_A_GROUP];
        for (letter, byte) in letters.iter_mut().zip(ahead) {
            *letter = letter_value(byte)?;
        }
        self.text.pass_plain_bytes(LETTERS_IN_A_GROUP);
        Some(letters)
    }

    fn some_letters_are_passed_over(&mut self) {
        if self.read == Read::EveryLetter {
            self.read = Read::SomeLetters;
        }
    }

    fn look_for_letters_behind_the_padding(&mut self) -> Result<(), InputError> {
        loop {
            match self.next_letter()? {
                Letter::Value(_) => {
                    self.some_letters_are_passed_over();
                    return Ok(());
                }
                Letter::Padding => {}
                Letter::End => return Ok(()),
            }
        }
    }

    fn hold(&mut self, group: &[u32; LETTERS_IN_A_GROUP], letters: usize) {
        let bits = group
            .iter()
            .fold(0u32, |bits, letter| (bits << BITS_IN_A_LETTER) | letter);
        let [_, bytes @ ..] = bits.to_be_bytes();
        self.held = bytes;
        self.held_count = letters.saturating_sub(1);
    }

    fn next_letter(&mut self) -> Result<Letter, InputError> {
        loop {
            let Some(next) = self.text.peeked()? else {
                return Ok(Letter::End);
            };
            let ascii = match next.ascii {
                b'<' if !self.in_a_section => {
                    if self.read_as == ReadAs::TheReferenceDoes || !self.went_on_behind_markup()? {
                        return Ok(Letter::End);
                    }
                    continue;
                }
                b'&' if !self.in_a_section => match self.referred_to()? {
                    Some(referred) => referred,
                    None if self.read_as == ReadAs::TheReferenceDoes => return Ok(Letter::End),
                    None => continue,
                },
                b']' if self.in_a_section => {
                    self.in_a_section = !self.passed(b"]]>")?;
                    if self.in_a_section {
                        self.text.next()?;
                    }
                    continue;
                }
                ascii => {
                    self.text.pass_the_one_peeked();
                    ascii
                }
            };
            if ascii == b'=' {
                return Ok(Letter::Padding);
            }
            if let Some(value) = letter_value(ascii) {
                return Ok(Letter::Value(value));
            }
        }
    }

    fn went_on_behind_markup(&mut self) -> Result<bool, InputError> {
        if self.passed(b"<![CDATA[")? {
            self.in_a_section = true;
            return Ok(true);
        }
        for (opening, closing) in [(&b"<!--"[..], &b"-->"[..]), (b"<?", b"?>")] {
            if self.passed(opening)? {
                while !self.passed(closing)? {
                    if self.text.next()?.is_none() {
                        return Ok(false);
                    }
                }
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn passed(&mut self, wanted: &[u8]) -> Result<bool, InputError> {
        let first = self.text.peeked()?.map(|next| next.ascii);
        if first != wanted.first().copied() {
            return Ok(false);
        }
        let mut ahead = self.text.clone();
        for byte in wanted {
            if ahead.next()?.is_none_or(|next| next.ascii != *byte) {
                return Ok(false);
            }
        }
        for _ in wanted {
            self.text.next()?;
        }
        Ok(true)
    }

    fn referred_to(&mut self) -> Result<Option<u8>, InputError> {
        let mut ahead = self.text.clone();
        ahead.next()?;
        let mut name = ReferredTo::EMPTY;
        while let Some(next) = ahead.next()? {
            if next.ascii == b';' {
                let character = name.character();
                if character.is_none() && self.read_as == ReadAs::TheReferenceDoes {
                    return Ok(None);
                }
                self.text = ahead;
                return Ok(Some(character.unwrap_or(b' ')));
            }
            if next.ascii != b'#' && !goes_on_a_name(next.ascii) {
                break;
            }
            name.push(next.ascii);
        }
        self.text.next()?;
        Ok(None)
    }
}

const fn letter_value(byte: u8) -> Option<u32> {
    let value = match byte {
        b'A'..=b'Z' => byte.wrapping_sub(b'A'),
        b'a'..=b'z' => byte.wrapping_sub(b'a').wrapping_add(26),
        b'0'..=b'9' => byte.wrapping_sub(b'0').wrapping_add(52),
        b'+' => 62,
        b'/' => 63,
        _ => return None,
    };
    let [low, ..] = [value];
    Some(u32::from_be_bytes([0, 0, 0, low]))
}
