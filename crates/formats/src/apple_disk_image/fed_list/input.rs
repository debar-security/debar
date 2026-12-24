use std::ops::Range;
use std::rc::Rc;

use crate::apple_disk_image::fed_list::Stopped;
use crate::held_bytes::GrowingRoom;

const LONGEST_NAME: usize = 50_000;
pub const LONGEST_SYSTEM_LITERAL: usize = 51_195;
const LONGEST_PUBLIC_LITERAL: usize = 51_199;
const BYTES_IN_THE_LONGEST_CHARACTER: usize = 4;
const LETTERS_OF_A_NUMBER_READ_BEFORE_THE_REST_IS_FETCHED: u32 = 20;
const FIRST_NUMBER_BEHIND_THE_LAST_CHARACTER: u32 = 0x11_0000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Character {
    pub number: u32,
    pub length: usize,
}

impl Character {
    const NONE: Self = Self {
        number: 0,
        length: 0,
    };

    pub const fn is_allowed(self) -> bool {
        is_allowed(self.number)
    }

    pub fn is(self, byte: u8) -> bool {
        self.number == u32::from(byte)
    }
}

#[derive(Debug, Clone)]
pub struct Input {
    bytes: Rc<Vec<u8>>,
    at: usize,
}

impl Input {
    pub const fn of(bytes: Rc<Vec<u8>>) -> Self {
        Self { bytes, at: 0 }
    }

    pub fn byte(&self) -> u8 {
        self.byte_behind(0)
    }

    pub fn byte_behind(&self, passed: usize) -> u8 {
        let at = self.at.saturating_add(passed);
        self.bytes.get(at).copied().unwrap_or(0)
    }

    pub fn is_where(&self, other: &Self) -> bool {
        Rc::ptr_eq(&self.bytes, &other.bytes) && self.at == other.at
    }

    pub const fn at(&self) -> usize {
        self.at
    }

    pub fn left(&self) -> usize {
        self.bytes.len().saturating_sub(self.at)
    }

    pub fn length(&self) -> usize {
        self.bytes.len()
    }

    pub fn rest(&self) -> &[u8] {
        self.bytes.get(self.at..).unwrap_or_default()
    }

    pub fn bytes_in(&self, range: Range<usize>) -> &[u8] {
        self.bytes.get(range).unwrap_or_default()
    }

    pub fn starts_with(&self, word: &[u8]) -> bool {
        self.rest().starts_with(word)
    }

    pub fn pass(&mut self, count: usize) {
        self.at = self.at.saturating_add(count).min(self.bytes.len());
    }

    pub fn passed(&mut self, word: &[u8]) -> bool {
        let is_next = self.starts_with(word);
        if is_next {
            self.pass(word.len());
        }
        is_next
    }

    pub fn passed_or_ill_formed(&mut self, word: &[u8]) -> Result<(), Stopped> {
        if self.passed(word) {
            Ok(())
        } else {
            Err(Stopped::IllFormed)
        }
    }

    pub fn append(&mut self, more: &[u8], room: &mut GrowingRoom) -> Result<(), Stopped> {
        let bytes = Rc::make_mut(&mut self.bytes);
        held_with(bytes, room, more.len())?;
        bytes.extend_from_slice(more);
        Ok(())
    }

    pub fn forget_what_was_passed(&mut self) -> usize {
        let passed = self.at.min(self.bytes.len());
        Rc::make_mut(&mut self.bytes).drain(..passed);
        self.at = 0;
        passed
    }

    pub fn character(&mut self) -> Result<Character, Stopped> {
        let first = self.byte();
        if first >= 0x80 {
            return self.character_of_several_bytes();
        }
        if first == b'\r' {
            if self.byte_behind(1) == b'\n' {
                self.at = self.at.saturating_add(1);
            }
            return Ok(Character {
                number: u32::from(b'\n'),
                length: 1,
            });
        }
        if first == 0 {
            return if self.left() == 0 {
                Ok(Character::NONE)
            } else {
                Err(Stopped::IllFormed)
            };
        }
        Ok(Character {
            number: u32::from(first),
            length: 1,
        })
    }

    fn character_of_several_bytes(&self) -> Result<Character, Stopped> {
        let first = self.byte();
        let (length, held_in_the_first, lowest) = match first {
            0xc1..=0xdf => (2, first & 0x1f, 0x80),
            0xe0..=0xef => (3, first & 0x0f, 0x800),
            0xf0..=0xf7 => (4, first & 0x07, 0x1_0000),
            _ => return self.no_character_here(),
        };
        let mut number = u32::from(held_in_the_first);
        for passed in 1..length {
            let next = self.byte_behind(passed);
            if next & 0xc0 != 0x80 {
                return self.no_character_here();
            }
            number = (number << 6) | u32::from(next & 0x3f);
        }
        if number < lowest {
            return self.no_character_here();
        }
        allowed_or_ill_formed(number)?;
        Ok(Character { number, length })
    }

    fn no_character_here(&self) -> Result<Character, Stopped> {
        if self.left() < BYTES_IN_THE_LONGEST_CHARACTER {
            Ok(Character::NONE)
        } else {
            Err(Stopped::IllFormed)
        }
    }

    pub fn skip_spaces(&mut self) -> bool {
        let count = self
            .rest()
            .iter()
            .take_while(|byte| is_space(**byte))
            .count();
        self.pass(count);
        count > 0
    }

    fn name_of(
        &mut self,
        may_start: impl Fn(u32) -> bool,
        may_go_on: impl Fn(u32) -> bool,
    ) -> Result<Option<Range<usize>>, Stopped> {
        let mut next = self.character()?;
        let from = self.at;
        if !may_start(next.number) {
            return Ok(None);
        }
        let mut ends_at = from;
        while may_go_on(next.number) {
            self.pass(next.length);
            ends_at = self.at;
            next = self.character()?;
        }
        if ends_at.saturating_sub(from) > LONGEST_NAME {
            return Err(Stopped::IllFormed);
        }
        Ok(Some(from..ends_at))
    }

    pub fn name(&mut self) -> Result<Option<Range<usize>>, Stopped> {
        self.name_of(starts_a_name, goes_on_a_name)
    }

    pub fn name_or_ill_formed(&mut self) -> Result<Range<usize>, Stopped> {
        self.name()?.ok_or(Stopped::IllFormed)
    }

    pub fn name_token(&mut self) -> Result<Option<Range<usize>>, Stopped> {
        self.name_of(goes_on_a_name, goes_on_a_name)
    }

    fn name_without_a_colon(&mut self) -> Result<Option<Range<usize>>, Stopped> {
        let colon = u32::from(b':');
        self.name_of(
            |number| number != colon && starts_a_name(number),
            |number| number != colon && goes_on_a_name(number),
        )
    }

    pub fn qualified_name(&mut self) -> Result<Range<usize>, Stopped> {
        let Some(first) = self.name_without_a_colon()? else {
            return if self.byte() == b':' {
                self.name_or_ill_formed()
            } else {
                Err(Stopped::IllFormed)
            };
        };
        if !self.passed(b":") {
            return Ok(first);
        }
        let behind_the_colon = self.at;
        let ends_at = match self.name_without_a_colon()? {
            None => self.name_token()?.map(|token| token.end),
            Some(_) if self.passed(b":") => {
                let behind_the_second = self.at;
                Some(self.name()?.map_or(behind_the_second, |name| name.end))
            }
            Some(second) => Some(second.end),
        };
        Ok(first.start..ends_at.unwrap_or(behind_the_colon))
    }

    pub fn number_of_a_character(&mut self) -> Result<u32, Stopped> {
        let radix = if self.passed(b"&#x") {
            16
        } else {
            self.passed_or_ill_formed(b"&#")?;
            10
        };
        let mut number = 0u32;
        let mut read = 0u32;
        while self.byte() != b';' {
            read = if read > LETTERS_OF_A_NUMBER_READ_BEFORE_THE_REST_IS_FETCHED {
                0
            } else {
                read.saturating_add(1)
            };
            let next = self.byte();
            let may_be_a_letter = read < LETTERS_OF_A_NUMBER_READ_BEFORE_THE_REST_IS_FETCHED;
            let digit = char::from(next)
                .to_digit(radix)
                .filter(|_| next.is_ascii_digit() || may_be_a_letter)
                .ok_or(Stopped::IllFormed)?;
            number = number
                .saturating_mul(radix)
                .saturating_add(digit)
                .min(FIRST_NUMBER_BEHIND_THE_LAST_CHARACTER);
            self.pass(1);
            read = read.saturating_add(1);
        }
        self.pass(1);
        allowed_or_ill_formed(number)
    }

    pub fn number_of_a_character_in_a_value(&mut self) -> Result<u32, Stopped> {
        let radix = if self.passed(b"&#x") {
            16
        } else {
            self.passed_or_ill_formed(b"&#")?;
            10
        };
        let mut number = 0u32;
        while self.byte() != b';' {
            let digit = char::from(self.byte())
                .to_digit(radix)
                .ok_or(Stopped::IllFormed)?;
            number = number
                .saturating_mul(radix)
                .saturating_add(digit)
                .min(FIRST_NUMBER_BEHIND_THE_LAST_CHARACTER);
            self.pass(1);
        }
        self.pass(1);
        allowed_or_ill_formed(number)
    }

    pub fn text(&mut self) -> Result<(), Stopped> {
        let from = self.at;
        loop {
            let plain = self
                .rest()
                .iter()
                .take_while(|byte| is_plain_in_text(**byte))
                .count();
            self.pass(plain);
            if matches!(self.byte(), b'<' | b'&') {
                break;
            }
            if self.starts_with(b"]]>") {
                return Err(Stopped::IllFormed);
            }
            let next = self.character()?;
            if next.number == 0 {
                break;
            }
            self.pass_if_allowed(next)?;
        }
        if self.at == from {
            return Err(Stopped::IllFormed);
        }
        Ok(())
    }

    fn pass_if_allowed(&mut self, next: Character) -> Result<(), Stopped> {
        if !next.is_allowed() {
            return Err(Stopped::IllFormed);
        }
        self.pass(next.length);
        Ok(())
    }

    pub fn past(&mut self, ending: &[u8]) -> Result<(), Stopped> {
        while !self.starts_with(ending) {
            let next = self.character()?;
            self.pass_if_allowed(next)?;
        }
        self.pass(ending.len());
        Ok(())
    }

    pub fn comment(&mut self) -> Result<(), Stopped> {
        self.passed_or_ill_formed(b"<!--")?;
        self.past(b"--")?;
        self.passed_or_ill_formed(b">")
    }

    pub fn instruction_target(&mut self) -> Result<(), Stopped> {
        self.passed_or_ill_formed(b"<?")?;
        let target = self.name_or_ill_formed()?;
        if self.bytes_in(target).eq_ignore_ascii_case(b"xml") {
            return Err(Stopped::IllFormed);
        }
        Ok(())
    }

    pub fn instruction(&mut self) -> Result<(), Stopped> {
        self.instruction_target()?;
        if self.passed(b"?>") {
            return Ok(());
        }
        if !self.skip_spaces() {
            return Err(Stopped::IllFormed);
        }
        self.past(b"?>")
    }

    pub fn section_to(&mut self, end: usize, is_whole: bool) -> Result<(), Stopped> {
        let mut rest = self.rest().get(..end).unwrap_or_default();
        while let Some(first) = rest.first() {
            let length = match first {
                0..=0x7f => 1,
                0xc0..=0xdf => 2,
                0xe0..=0xef => 3,
                0xf0..=0xf7 => 4,
                _ => 0,
            };
            let Some((character, behind)) = rest.split_at_checked(length) else {
                if is_whole {
                    return Err(Stopped::IllFormed);
                }
                break;
            };
            if !number_in_a_section(character).is_some_and(is_allowed) {
                if !is_whole && rest.len() == end {
                    return Ok(());
                }
                return Err(Stopped::IllFormed);
            }
            rest = behind;
        }
        self.pass(end.saturating_sub(rest.len()));
        Ok(())
    }

    pub fn a_quote(&mut self) -> Result<u8, Stopped> {
        let quote = self.byte();
        if !matches!(quote, b'"' | b'\'') {
            return Err(Stopped::IllFormed);
        }
        self.pass(1);
        Ok(quote)
    }

    pub fn literal(&mut self, longest: usize) -> Result<Range<usize>, Stopped> {
        let quote = self.a_quote()?;
        let from = self.at;
        while !self.starts_with(&[quote]) {
            let next = self.character()?;
            self.pass_if_allowed(next)?;
        }
        self.end_of_a_literal(from, longest)
    }

    pub fn public_literal(&mut self) -> Result<Range<usize>, Stopped> {
        let quote = self.a_quote()?;
        let from = self.at;
        let held = self
            .rest()
            .iter()
            .take_while(|byte| **byte != quote && is_in_a_public_name(**byte))
            .count();
        self.pass(held);
        if self.byte() != quote {
            return Err(Stopped::IllFormed);
        }
        self.end_of_a_literal(from, LONGEST_PUBLIC_LITERAL)
    }

    fn end_of_a_literal(&mut self, from: usize, longest: usize) -> Result<Range<usize>, Stopped> {
        let to = self.at;
        if to.saturating_sub(from) > longest {
            return Err(Stopped::IllFormed);
        }
        self.pass(1);
        Ok(from..to)
    }
}

fn number_in_a_section(character: &[u8]) -> Option<u32> {
    let (first, following) = character.split_first()?;
    let held_in_the_first = match following.len() {
        0 => 0x7f,
        1 => 0x1f,
        2 => 0x0f,
        _ => 0x07,
    };
    following
        .iter()
        .try_fold(u32::from(first & held_in_the_first), |number, byte| {
            (byte & 0xc0 == 0x80).then(|| (number << 6) | u32::from(byte & 0x3f))
        })
}

pub fn held_with(bytes: &mut Vec<u8>, room: &mut GrowingRoom, more: usize) -> Result<(), Stopped> {
    let wanted = bytes.len().saturating_add(more);
    if wanted > bytes.capacity() {
        let wanted = wanted.max(bytes.capacity().saturating_mul(2));
        grow(room, wanted.saturating_sub(bytes.capacity()))?;
        bytes.reserve_exact(wanted.saturating_sub(bytes.len()));
    }
    Ok(())
}

pub fn grow(room: &mut GrowingRoom, bytes: usize) -> Result<(), Stopped> {
    if room.grown_by(u64::try_from(bytes).unwrap_or(u64::MAX)) {
        Ok(())
    } else {
        Err(Stopped::NoRoom)
    }
}

const fn allowed_or_ill_formed(number: u32) -> Result<u32, Stopped> {
    if is_allowed(number) {
        Ok(number)
    } else {
        Err(Stopped::IllFormed)
    }
}

pub const fn is_allowed(number: u32) -> bool {
    matches!(number, 0x9 | 0xa | 0xd | 0x20..=0xd7ff | 0xe000..=0xfffd | 0x1_0000..=0x10_ffff)
}

pub const fn is_space(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'\r' | b'\n')
}

const fn is_plain_in_text(byte: u8) -> bool {
    matches!(byte, b' '..=0x7f | b'\t' | b'\n') && !matches!(byte, b'<' | b'&' | b']')
}

const fn starts_a_name(number: u32) -> bool {
    matches!(number,
        0x3a | 0x41..=0x5a | 0x5f | 0x61..=0x7a
        | 0xc0..=0xd6 | 0xd8..=0xf6 | 0xf8..=0x2ff | 0x370..=0x37d | 0x37f..=0x1fff
        | 0x200c..=0x200d | 0x2070..=0x218f | 0x2c00..=0x2fef | 0x3001..=0xd7ff
        | 0xf900..=0xfdcf | 0xfdf0..=0xfffd | 0x1_0000..=0xe_ffff)
}

const fn goes_on_a_name(number: u32) -> bool {
    starts_a_name(number)
        || matches!(number,
            0x2d | 0x2e | 0x30..=0x39 | 0xb7 | 0x300..=0x36f | 0x203f..=0x2040)
}

const fn is_in_a_public_name(byte: u8) -> bool {
    byte.is_ascii_alphanumeric()
        || matches!(
            byte,
            b' ' | b'\r'
                | b'\n'
                | b'-'
                | b'\''
                | b'('
                | b')'
                | b'+'
                | b','
                | b'.'
                | b'/'
                | b':'
                | b'='
                | b'?'
                | b';'
                | b'!'
                | b'*'
                | b'#'
                | b'@'
                | b'$'
                | b'_'
                | b'%'
        )
}
