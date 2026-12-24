use debar_platform::input::{InputError, ObjectBytes};

use crate::object::Object;

const PIECE: usize = 512;
const UNITS_FOR_A_FIELD: u64 = 2;
const PADDING_READ_AT_ONCE: u64 = 4096;
const PADDING_COMPARED_FOR_A_UNIT: u64 = 32;
const UNITS_FOR_A_PIECE_OF_PADDING: u64 = 8;
const CHARACTERS_READ_AT_ONCE: u64 = 512;
const CHARACTERS_COMPARED_FOR_A_UNIT: u64 = 16;
const LAST_ROW_OF_TEXT_TOLD_FROM_ANY_FILE: u8 = 0x20;
const ONE_BYTE_WITH_A_WHOLE_NUMBER_AFTER_IT: u8 = 0x80;

pub enum Unread {
    Input(InputError),
    NotAsTheFormatHasIt,
    LeavesTheReferenceWithoutAnAnswer,
    TheSameTooOften,
    NoRoom,
}

pub type Read<T> = Result<T, Unread>;

impl From<InputError> for Unread {
    fn from(error: InputError) -> Self {
        Self::Input(error)
    }
}

pub fn room_was_found(found: bool) -> Read<()> {
    if found { Ok(()) } else { Err(Unread::NoRoom) }
}

pub fn holds(as_the_format_has_it: bool) -> Read<()> {
    if as_the_format_has_it {
        Ok(())
    } else {
        Err(Unread::NotAsTheFormatHasIt)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub struct Id {
    pub guid: [u8; 16],
    pub value: u32,
}

impl Id {
    pub fn is_nil(&self) -> bool {
        *self == Self::default()
    }
}

pub type CellId = (Id, Id);

pub struct Cursor<'a, 'o> {
    object: &'a Object<'o>,
    at: u64,
    end: u64,
    piece: [u8; PIECE],
    piece_starts_at: u64,
    piece_length: usize,
}

impl<'a, 'o> Cursor<'a, 'o> {
    pub fn between(object: &'a Object<'o>, start: u64, end: u64) -> Self {
        Self {
            object,
            at: start,
            end: end.min(object.length()),
            piece: [0; PIECE],
            piece_starts_at: start,
            piece_length: 0,
        }
    }

    pub const fn at(&self) -> u64 {
        self.at
    }

    pub const fn end(&self) -> u64 {
        self.end
    }

    pub const fn go_to(&mut self, at: u64) {
        self.at = at;
    }

    pub const fn left(&self) -> u64 {
        self.end.saturating_sub(self.at)
    }

    pub fn skip(&mut self, length: u64) -> Read<()> {
        holds(length <= self.left())?;
        self.at = self.at.saturating_add(length);
        Ok(())
    }

    fn held(&self, length: usize) -> Option<&[u8]> {
        let from = usize::try_from(self.at.checked_sub(self.piece_starts_at)?).ok()?;
        self.piece
            .get(..self.piece_length)?
            .get(from..from.checked_add(length)?)
    }

    fn peeked<const N: usize>(&mut self) -> Read<[u8; N]> {
        self.object
            .work()
            .charge_within_the_budget(UNITS_FOR_A_FIELD)?;
        let wanted = u64::try_from(N).unwrap_or(u64::MAX);
        holds(wanted <= self.left())?;
        let mut field = [0; N];
        if let Some(held) = self.held(N) {
            field.copy_from_slice(held);
            return Ok(field);
        }
        let length = usize::try_from(self.left()).map_or(PIECE, |left| left.min(PIECE));
        if let Some(into) = self.piece.get_mut(..length) {
            self.object.read_at(self.at, into)?;
        }
        self.piece_starts_at = self.at;
        self.piece_length = length;
        if let Some(held) = self.held(N) {
            field.copy_from_slice(held);
        }
        Ok(field)
    }

    pub fn take<const N: usize>(&mut self) -> Read<[u8; N]> {
        let field = self.peeked()?;
        self.at = self.at.saturating_add(u64::try_from(N).unwrap_or(u64::MAX));
        Ok(field)
    }

    pub fn next_byte(&mut self) -> Read<u8> {
        self.peeked::<1>().map(|[byte]| byte)
    }

    pub fn u8(&mut self) -> Read<u8> {
        self.take::<1>().map(|[byte]| byte)
    }

    pub fn u16(&mut self) -> Read<u16> {
        self.take().map(u16::from_le_bytes)
    }

    pub fn u32(&mut self) -> Read<u32> {
        self.take().map(u32::from_le_bytes)
    }

    pub fn u64(&mut self) -> Read<u64> {
        self.take().map(u64::from_le_bytes)
    }

    pub fn compact(&mut self) -> Read<u64> {
        let first = self.next_byte()?;
        if first == 0 {
            self.skip(1)?;
            return Ok(0);
        }
        if first == ONE_BYTE_WITH_A_WHOLE_NUMBER_AFTER_IT {
            self.skip(1)?;
            return self.u64();
        }
        let length = first.trailing_zeros().saturating_add(1);
        let mut field = [0; 8];
        let length_in_bytes = usize::try_from(length).unwrap_or(0);
        if self.left() >= 8 {
            field = self.peeked()?;
            for past in field.iter_mut().skip(length_in_bytes) {
                *past = 0;
            }
            self.skip(u64::from(length))?;
        } else {
            for byte in field.iter_mut().take(length_in_bytes) {
                *byte = self.u8()?;
            }
        }
        Ok(u64::from_le_bytes(field) >> length)
    }

    pub fn id(&mut self) -> Read<Id> {
        let first = self.u8()?;
        let value = match first {
            0 => return Ok(Id::default()),
            first if first & 0b111 == 0b100 => u32::from(first >> 3),
            first if first & 0b11_1111 == 0b10_0000 => {
                u32::from(self.u8()?) << 2 | u32::from(first >> 6)
            }
            first if first & 0b111_1111 == 0b100_0000 => {
                u32::from(self.u16()?) << 1 | u32::from(first >> 7)
            }
            0b1000_0000 => self.u32()?,
            _ => return Err(Unread::NotAsTheFormatHasIt),
        };
        Ok(Id {
            guid: self.take()?,
            value,
        })
    }

    pub fn cell(&mut self) -> Read<CellId> {
        Ok((self.id()?, self.id()?))
    }

    pub fn past_ids(&mut self) -> Read<()> {
        for _ in 0..self.compact()? {
            self.id()?;
        }
        Ok(())
    }

    pub fn past_cells(&mut self) -> Read<()> {
        for _ in 0..self.compact()? {
            self.cell()?;
        }
        Ok(())
    }

    pub fn past_a_serial_number(&mut self) -> Read<()> {
        if self.u8()? == 0 {
            Ok(())
        } else {
            self.skip(24)
        }
    }
}

pub fn is_text_of_two_byte_characters(object: &Object<'_>, start: u64, length: u64) -> Read<bool> {
    every_last_byte_is_at_most(
        object,
        start,
        length,
        2,
        LAST_ROW_OF_TEXT_TOLD_FROM_ANY_FILE,
    )
}

pub fn are_short_identities(object: &Object<'_>, start: u64, length: u64) -> Read<bool> {
    every_last_byte_is_at_most(object, start, length, 4, 0)
}

fn every_last_byte_is_at_most(
    object: &Object<'_>,
    start: u64,
    length: u64,
    apart: usize,
    most: u8,
) -> Read<bool> {
    let mut piece = Vec::new();
    let mut at = start;
    let end = start.saturating_add(length);
    while at < end {
        let length = end.saturating_sub(at).min(CHARACTERS_READ_AT_ONCE);
        object.work().charge_within_the_budget(
            length
                .div_ceil(CHARACTERS_COMPARED_FOR_A_UNIT)
                .saturating_add(UNITS_FOR_A_PIECE_OF_PADDING),
        )?;
        piece.resize(usize::try_from(length).unwrap_or(0), 0);
        object.read_at(at, &mut piece)?;
        if piece
            .iter()
            .skip(apart.saturating_sub(1))
            .step_by(apart)
            .any(|byte| *byte > most)
        {
            return Ok(false);
        }
        at = at.saturating_add(length);
    }
    Ok(true)
}

pub fn first_byte_set(object: &Object<'_>, start: u64, end: u64) -> Read<Option<u64>> {
    let mut piece = Vec::new();
    let mut at = start;
    while at < end {
        let length = end.saturating_sub(at).min(PADDING_READ_AT_ONCE);
        object.work().charge_within_the_budget(
            length
                .div_ceil(PADDING_COMPARED_FOR_A_UNIT)
                .saturating_add(UNITS_FOR_A_PIECE_OF_PADDING),
        )?;
        piece.resize(usize::try_from(length).unwrap_or(0), 0);
        object.read_at(at, &mut piece)?;
        if piece.iter().fold(0, |set, byte| set | byte) != 0 {
            let before = piece.iter().take_while(|byte| **byte == 0).count();
            return Ok(Some(at.saturating_add(u64::try_from(before).unwrap_or(0))));
        }
        at = at.saturating_add(length);
    }
    Ok(None)
}
