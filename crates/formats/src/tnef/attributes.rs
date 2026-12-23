use debar_platform::input::{InputError, ObjectBytes};

use crate::accounts::AfterTheWindow;
use crate::module::ObjectWindow;
use crate::object::Object;

pub const FIRST_ATTRIBUTE_AT: u64 = 6;
pub const CHECKSUM_BYTES: u64 = 2;
pub const LEVEL_OF_THE_MESSAGE: u8 = 1;
pub const LEVEL_OF_AN_ATTACHMENT: u8 = 2;
pub const UNITS_FOR_AN_ATTRIBUTE: u64 = 14;

pub const ATTACHED_DATA: u16 = 0x800f;
pub const ATTACHMENT_TITLE: u16 = 0x8010;
pub const MESSAGE_PROPERTIES: u16 = 0x9003;
pub const RECIPIENT_TABLE: u16 = 0x9004;
pub const ATTACHMENT_PROPERTIES: u16 = 0x9005;

const TRANSPORT_FILE_NAME: u16 = 0x9001;
pub const RENDERING: u16 = 0x9002;
const RENDERING_BYTES: u64 = 14;
const CODE_PAGES: u16 = 0x9007;
const CODE_PAGES_BYTES: u64 = 8;
const COUNT_BYTES: usize = 4;
const DATE_BYTES: u64 = 14;
const SHORT_BYTES: u64 = 2;
const LONG_BYTES: u64 = 4;

const TRIPLES: u16 = 0;
const STRING: u16 = 1;
const TEXT: u16 = 2;
const DATE: u16 = 3;
const SHORT: u16 = 4;
const LONG: u16 = 5;
const BYTES: u16 = 6;
const WORD: u16 = 7;
const DOUBLE_WORD: u16 = 8;

const HEADER_BYTES: usize = 9;
const BYTES_OF_A_LINE_END: usize = 2;
const BYTES_READ_AT_ONCE: u64 = 4096;
const BYTES_SUMMED_FOR_A_UNIT: u64 = 64;

pub struct Attribute {
    level: u8,
    pub tag: u16,
    pub kind: u16,
    pub value: ObjectWindow,
}

impl Attribute {
    pub const fn after_its_checksum(&self) -> u64 {
        self.value.end().saturating_add(CHECKSUM_BYTES)
    }

    fn is_one_the_format_has(&self, file: &Object<'_>) -> Result<bool, InputError> {
        if !self.has_the_size_of_its_kind() {
            return Ok(false);
        }
        let level = match (self.tag, self.kind) {
            (0x8000, TRIPLES)
            | (0x8004 | 0x8009..=0x800b, STRING)
            | (0x800c, TEXT)
            | (0x0006 | 0x0007 | 0x8005 | 0x8006 | 0x8020, DATE)
            | (0x0009 | 0x800d, SHORT)
            | (0x0008, LONG)
            | (0x0000..=0x0002 | 0x8007 | MESSAGE_PROPERTIES | RECIPIENT_TABLE, BYTES)
            | (0x0006 | 0x8008, WORD)
            | (0x9006, DOUBLE_WORD) => LEVEL_OF_THE_MESSAGE,
            (CODE_PAGES, BYTES) if self.value.length <= CODE_PAGES_BYTES => LEVEL_OF_THE_MESSAGE,
            (ATTACHMENT_TITLE, STRING)
            | (0x8012 | 0x8013, DATE)
            | (ATTACHED_DATA | 0x8011 | ATTACHMENT_PROPERTIES, BYTES) => LEVEL_OF_AN_ATTACHMENT,
            (RENDERING, BYTES) if self.value.length <= RENDERING_BYTES => LEVEL_OF_AN_ATTACHMENT,
            (TRANSPORT_FILE_NAME, BYTES) if !self.starts_with_a_count(file)? => {
                LEVEL_OF_AN_ATTACHMENT
            }
            _ => return Ok(false),
        };
        Ok(self.level == level)
    }

    fn starts_with_a_count(&self, file: &Object<'_>) -> Result<bool, InputError> {
        let mut start = [0; COUNT_BYTES];
        if self.value.length <= start.length() {
            return Ok(false);
        }
        file.read_at(self.value.offset, &mut start)?;
        Ok(start.contains(&0))
    }

    const fn has_the_size_of_its_kind(&self) -> bool {
        match self.kind {
            DATE | SHORT | LONG | DOUBLE_WORD => self.holds_one_number_or_date(),
            _ => true,
        }
    }

    pub const fn holds_one_number_or_date(&self) -> bool {
        matches!(
            (self.kind, self.value.length),
            (DATE, DATE_BYTES) | (SHORT | WORD, SHORT_BYTES) | (LONG | DOUBLE_WORD, LONG_BYTES)
        )
    }
}

pub enum AttributeAt {
    Whole(Attribute),
    CutShort(Attribute),
    NotAsTheFormatDefines(ObjectWindow),
    TheEnd,
}

pub fn attribute_at(file: &Object<'_>, at: u64) -> Result<AttributeAt, InputError> {
    file.work()
        .charge_within_the_budget(UNITS_FOR_AN_ATTRIBUTE)?;
    let left = file.length().saturating_sub(at);
    if left == 0 {
        return Ok(AttributeAt::TheEnd);
    }
    let mut header = [0; HEADER_BYTES];
    let present = usize::try_from(left)
        .unwrap_or(HEADER_BYTES)
        .min(HEADER_BYTES);
    if let Some(present) = header.get_mut(..present) {
        file.read_at(at, present)?;
    }
    let [level, t0, t1, k0, k1, length @ ..] = header;
    let is_a_level = level == LEVEL_OF_THE_MESSAGE || level == LEVEL_OF_AN_ATTACHMENT;
    if present < HEADER_BYTES || !is_a_level {
        return Ok(if only_fills_the_end(file, at, left)? {
            AttributeAt::TheEnd
        } else {
            AttributeAt::NotAsTheFormatDefines(ObjectWindow {
                offset: at,
                length: left,
            })
        });
    }
    let mut attribute = Attribute {
        level,
        tag: u16::from_le_bytes([t0, t1]),
        kind: u16::from_le_bytes([k0, k1]),
        value: ObjectWindow {
            offset: at.saturating_add(header.length()),
            length: u64::from(u32::from_le_bytes(length)),
        },
    };
    if attribute.after_its_checksum() <= file.length() {
        return Ok(AttributeAt::Whole(attribute));
    }
    let present = file.length().saturating_sub(attribute.value.offset);
    attribute.value.length = attribute.value.length.min(present);
    Ok(AttributeAt::CutShort(attribute))
}

pub fn is_as_the_format_defines(
    file: &Object<'_>,
    attribute: &Attribute,
) -> Result<bool, InputError> {
    Ok(attribute.is_one_the_format_has(file)? && has_its_own_checksum(file, attribute)?)
}

fn has_its_own_checksum(file: &Object<'_>, attribute: &Attribute) -> Result<bool, InputError> {
    let mut stated = [0; 2];
    file.read_at(attribute.value.end(), &mut stated)?;
    let mut sum = 0u16;
    each_piece_of(file, attribute.value, &mut |piece| {
        sum = piece
            .iter()
            .fold(sum, |sum, byte| sum.wrapping_add(u16::from(*byte)));
        AfterTheWindow::GoOn
    })?;
    Ok(sum == u16::from_le_bytes(stated))
}

fn only_fills_the_end(file: &Object<'_>, at: u64, length: u64) -> Result<bool, InputError> {
    let mut last = [0; BYTES_OF_A_LINE_END];
    let last_length = last.length().min(length);
    let before_the_last = length.saturating_sub(last_length);
    let kept = usize::try_from(last_length).unwrap_or(0);
    if let Some(last) = last.get_mut(..kept) {
        file.read_at(at.saturating_add(before_the_last), last)?;
    }
    if !last.iter().all(|byte| matches!(byte, b'\r' | b'\n' | 0)) {
        return Ok(false);
    }
    let mut is_zeros = true;
    let rest = ObjectWindow {
        offset: at,
        length: before_the_last,
    };
    each_piece_of(file, rest, &mut |piece| {
        is_zeros &= piece.iter().fold(0, |any, byte| any | byte) == 0;
        if is_zeros {
            AfterTheWindow::GoOn
        } else {
            AfterTheWindow::Stop
        }
    })?;
    Ok(is_zeros)
}

fn each_piece_of(
    file: &Object<'_>,
    window: ObjectWindow,
    each: &mut dyn FnMut(&[u8]) -> AfterTheWindow,
) -> Result<(), InputError> {
    let mut piece = Vec::new();
    let mut at = window.offset;
    while at < window.end() {
        let length = window.end().saturating_sub(at).min(BYTES_READ_AT_ONCE);
        piece.resize(usize::try_from(length).unwrap_or(0), 0);
        file.work()
            .charge_within_the_budget(length.div_ceil(BYTES_SUMMED_FOR_A_UNIT))?;
        file.read_at(at, &mut piece)?;
        if each(&piece) == AfterTheWindow::Stop {
            break;
        }
        at = at.saturating_add(length);
    }
    Ok(())
}
