use debar_platform::input::{InputError, ObjectBytes};

use crate::module::ObjectWindow;
use crate::object::Object;
use crate::tnef::attributes::{
    ATTACHED_DATA, ATTACHMENT_TITLE, CHECKSUM_BYTES, FIRST_ATTRIBUTE_AT, LEVEL_OF_AN_ATTACHMENT,
    LEVEL_OF_THE_MESSAGE, UNITS_FOR_AN_ATTRIBUTE,
};

const HEADER_BYTES: usize = 9;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JoinedFile {
    pub first: ObjectWindow,
    pub pieces: u64,
    pub length: u64,
}

impl JoinedFile {
    pub fn is(&self, attached: ObjectWindow) -> bool {
        self.pieces == 1 && self.first == attached
    }

    pub const fn each_piece(&self) -> Pieces {
        Pieces {
            next: Some(self.first),
            left: self.pieces,
        }
    }
}

pub struct Pieces {
    next: Option<ObjectWindow>,
    left: u64,
}

impl Pieces {
    pub fn next(&mut self, file: &Object<'_>) -> Result<Option<ObjectWindow>, InputError> {
        let Some(piece) = self.next.take() else {
            return Ok(None);
        };
        self.left = self.left.saturating_sub(1);
        let mut attributes = AttributesTheReferenceReads {
            at: piece.end().saturating_add(CHECKSUM_BYTES),
        };
        while self.left > 0 && self.next.is_none() {
            match attributes.next(file)? {
                Read::Data(data) => self.next = Some(data),
                Read::Title | Read::OfAnAttachment => {}
                Read::OfTheMessage | Read::TheEnd | Read::Refused => self.left = 0,
            }
        }
        Ok(Some(piece))
    }
}

pub struct FilesTheReferenceReads {
    attributes: Option<AttributesTheReferenceReads>,
}

impl FilesTheReferenceReads {
    pub fn of(file: &Object<'_>) -> Result<Self, InputError> {
        let mut attributes = AttributesTheReferenceReads::from_the_first();
        loop {
            match attributes.next(file)? {
                Read::TheEnd => {
                    return Ok(Self {
                        attributes: Some(AttributesTheReferenceReads::from_the_first()),
                    });
                }
                Read::Refused => return Ok(Self { attributes: None }),
                Read::OfTheMessage | Read::Title | Read::Data(_) | Read::OfAnAttachment => {}
            }
        }
    }

    pub fn next(&mut self, file: &Object<'_>) -> Result<Option<JoinedFile>, InputError> {
        let Some(attributes) = &mut self.attributes else {
            return Ok(None);
        };
        let mut joined: Option<JoinedFile> = None;
        let mut titled = false;
        loop {
            match attributes.next(file)? {
                Read::Title => titled = true,
                Read::Data(data) => {
                    let joined = joined.get_or_insert(JoinedFile {
                        first: data,
                        pieces: 0,
                        length: 0,
                    });
                    joined.pieces = joined.pieces.saturating_add(1);
                    joined.length = joined.length.saturating_add(data.length);
                }
                Read::OfAnAttachment => {}
                Read::OfTheMessage => {
                    if titled && joined.is_some() {
                        return Ok(joined);
                    }
                    joined = None;
                    titled = false;
                }
                Read::TheEnd | Read::Refused => {
                    self.attributes = None;
                    return Ok(joined);
                }
            }
        }
    }
}

struct AttributesTheReferenceReads {
    at: u64,
}

enum Read {
    OfTheMessage,
    Title,
    Data(ObjectWindow),
    OfAnAttachment,
    TheEnd,
    Refused,
}

impl AttributesTheReferenceReads {
    const fn from_the_first() -> Self {
        Self {
            at: FIRST_ATTRIBUTE_AT,
        }
    }

    fn next(&mut self, file: &Object<'_>) -> Result<Read, InputError> {
        loop {
            file.work()
                .charge_within_the_budget(UNITS_FOR_AN_ATTRIBUTE)?;
            let mut header = [0; HEADER_BYTES];
            let left = file.length().saturating_sub(self.at);
            let after_the_header = self.at.saturating_add(header.length());
            if left < header.length() {
                return Ok(Read::TheEnd);
            }
            file.read_at(self.at, &mut header)?;
            let [level, t0, t1, _, _, length @ ..] = header;
            if level == 0 {
                return Ok(Read::TheEnd);
            }
            let Ok(length) = u32::try_from(i32::from_le_bytes(length)) else {
                return Ok(Read::Refused);
            };
            self.at = after_the_header;
            if length == 0 {
                continue;
            }
            let value = ObjectWindow {
                offset: after_the_header,
                length: u64::from(length),
            };
            let is_known = level == LEVEL_OF_THE_MESSAGE || level == LEVEL_OF_AN_ATTACHMENT;
            if !is_known || value.end() > file.length() {
                return Ok(Read::Refused);
            }
            self.at = value.end().saturating_add(CHECKSUM_BYTES);
            return Ok(match u16::from_le_bytes([t0, t1]) {
                _ if level == LEVEL_OF_THE_MESSAGE => Read::OfTheMessage,
                ATTACHMENT_TITLE => Read::Title,
                ATTACHED_DATA => Read::Data(value),
                _ => Read::OfAnAttachment,
            });
        }
    }
}
