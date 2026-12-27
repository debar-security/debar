use debar_image::ObjectKind;
use debar_platform::input::{InputError, ObjectBytes};

use crate::object::Object;
use crate::utf_16::{NOT_ASCII, ascii_of};

const BYTES_OF_A_CHARACTER: u64 = 2;
const BYTE_ORDER_MARK: u16 = 0xfeff;
const CHARACTERS_THAT_SHOW_THEIR_WIDTH: usize = 2;
const CHARACTERS_READ_TOGETHER: usize = 4 * 1024;

pub struct OneByteACharacter<'o> {
    text: Object<'o>,
    unit: fn([u8; 2]) -> u16,
    starts_at: u64,
}

impl<'o> OneByteACharacter<'o> {
    pub fn of_a_text_typed(
        text: &Object<'o>,
        kind: ObjectKind,
    ) -> Result<Option<Self>, InputError> {
        if !matches!(
            kind,
            ObjectKind::TextUtf16LittleEndian | ObjectKind::TextUtf16BigEndian
        ) {
            return Ok(None);
        }
        let mut first = [0; 2];
        if text.length() >= BYTES_OF_A_CHARACTER {
            text.read_at(0, &mut first)?;
        }
        let unit = match first {
            [0xff, 0xfe] | [1..=0xff, 0] => u16::from_le_bytes,
            [0xfe, 0xff] | [0, 1..=0xff] => u16::from_be_bytes,
            _ if kind == ObjectKind::TextUtf16LittleEndian => u16::from_le_bytes,
            _ => u16::from_be_bytes,
        };
        let is_marked = unit(first) == BYTE_ORDER_MARK;
        Ok(Some(Self {
            text: text.clone(),
            unit,
            starts_at: if is_marked { BYTES_OF_A_CHARACTER } else { 0 },
        }))
    }

    pub fn has_characters_where_a_line_starts(&self, at: u64) -> Result<bool, InputError> {
        let from = at
            .saturating_sub(self.starts_at)
            .div_ceil(BYTES_OF_A_CHARACTER);
        let mut first = [0; CHARACTERS_THAT_SHOW_THEIR_WIDTH];
        if ObjectBytes::length(self) < from.saturating_add(ObjectBytes::length(&first[..])) {
            return Ok(false);
        }
        self.read_at(from, &mut first)?;
        Ok(first
            .iter()
            .all(|character| (1..NOT_ASCII).contains(character)))
    }

    pub const fn starts_at(&self) -> u64 {
        self.starts_at
    }
}

impl ObjectBytes for OneByteACharacter<'_> {
    fn length(&self) -> u64 {
        self.text.length().saturating_sub(self.starts_at) / BYTES_OF_A_CHARACTER
    }

    fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        let mut at = offset
            .saturating_mul(BYTES_OF_A_CHARACTER)
            .saturating_add(self.starts_at);
        for characters in into.chunks_mut(CHARACTERS_READ_TOGETHER) {
            let mut units = vec![0; characters.len().saturating_mul(2)];
            self.text.read_at(at, &mut units)?;
            characters.copy_from_slice(&ascii_of(&units, self.unit));
            at = at.saturating_add(ObjectBytes::length(units.as_slice()));
        }
        Ok(())
    }
}
