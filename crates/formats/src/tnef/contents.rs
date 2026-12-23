use debar_platform::input::InputError;

use crate::module::ObjectWindow;
use crate::object::Object;
use crate::tnef::attributes::{
    ATTACHED_DATA, ATTACHMENT_PROPERTIES, Attribute, AttributeAt, FIRST_ATTRIBUTE_AT,
    MESSAGE_PROPERTIES, RECIPIENT_TABLE, attribute_at, is_as_the_format_defines,
};
use crate::tnef::properties::{Properties, PropertyLists};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Content {
    AttachedFile(ObjectWindow),
    Value(ObjectWindow),
    RichText(ObjectWindow),
    NotAsTheFormatDefines(ObjectWindow),
    Damage,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Checksums {
    Compared,
    NotRead,
}

pub struct Contents {
    checksums: Checksums,
    at: u64,
    inside: Option<Inside>,
    ended: bool,
}

enum Inside {
    AnAttribute(Attribute),
    Properties(Properties),
}

impl Contents {
    pub const fn comparing_checksums() -> Self {
        Self::reading(Checksums::Compared)
    }

    pub const fn without_reading_checksums() -> Self {
        Self::reading(Checksums::NotRead)
    }

    const fn reading(checksums: Checksums) -> Self {
        Self {
            checksums,
            at: FIRST_ATTRIBUTE_AT,
            inside: None,
            ended: false,
        }
    }

    pub fn next(&mut self, file: &Object<'_>) -> Result<Option<Content>, InputError> {
        loop {
            let found = match self.inside.take() {
                Some(Inside::AnAttribute(attribute)) => self.content_of(&attribute),
                Some(Inside::Properties(mut properties)) => {
                    let found = properties.next(file)?;
                    if found.is_some() {
                        self.inside = Some(Inside::Properties(properties));
                    }
                    found
                }
                None if self.ended => return Ok(None),
                None => self.next_attribute(file)?,
            };
            if let Some(content) = found.and_then(Content::unless_empty) {
                return Ok(Some(content));
            }
        }
    }

    fn next_attribute(&mut self, file: &Object<'_>) -> Result<Option<Content>, InputError> {
        let (attribute, is_as_defined) = match attribute_at(file, self.at)? {
            AttributeAt::Whole(attribute) => {
                self.at = attribute.after_its_checksum();
                let is_as_defined = self.checksums == Checksums::NotRead
                    || is_as_the_format_defines(file, &attribute)?;
                (attribute, is_as_defined)
            }
            AttributeAt::CutShort(attribute) => {
                self.ended = true;
                (attribute, false)
            }
            AttributeAt::NotAsTheFormatDefines(rest) => {
                self.ended = true;
                return Ok(Some(Content::NotAsTheFormatDefines(rest)));
            }
            AttributeAt::TheEnd => {
                self.ended = true;
                return Ok(None);
            }
        };
        self.inside = Some(Inside::AnAttribute(attribute));
        Ok((!is_as_defined).then_some(Content::Damage))
    }

    fn content_of(&mut self, attribute: &Attribute) -> Option<Content> {
        let lists = match attribute.tag {
            MESSAGE_PROPERTIES | ATTACHMENT_PROPERTIES => PropertyLists::One,
            RECIPIENT_TABLE => PropertyLists::OneForEachRow,
            ATTACHED_DATA => return Some(Content::AttachedFile(attribute.value)),
            _ if attribute.holds_one_number_or_date() => return None,
            _ => return Some(Content::Value(attribute.value)),
        };
        self.inside = Some(Inside::Properties(Properties::of(attribute.value, lists)));
        None
    }
}

impl Content {
    fn unless_empty(self) -> Option<Self> {
        match self {
            Self::AttachedFile(window) | Self::Value(window) | Self::RichText(window) => {
                (window.length > 0).then_some(self)
            }
            Self::NotAsTheFormatDefines(window) if window.length == 0 => Some(Self::Damage),
            Self::NotAsTheFormatDefines(_) | Self::Damage => Some(self),
        }
    }
}
