use debar_platform::input::InputError;

use crate::module::ObjectWindow;
use crate::object::Object;
use crate::tnef::attributes::{
    ATTACHED_DATA, ATTACHMENT_PROPERTIES, Attribute, AttributeAt, FIRST_ATTRIBUTE_AT,
    MESSAGE_PROPERTIES, RECIPIENT_TABLE, RENDERING, attribute_at, is_as_the_format_defines,
};
use crate::tnef::macintosh_files::{Forks, forks_of, is_said_to_be_of_a_macintosh};
use crate::tnef::properties::{Properties, PropertyLists};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Content {
    AttachedFile(ObjectWindow),
    InsideAnAttachedFile(ObjectWindow),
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
    is_said_to_be_of_a_macintosh: bool,
}

enum Inside {
    AnAttribute(Attribute),
    AnAttachedFile(ObjectWindow),
    Forks(Forks),
    AFork(ObjectWindow),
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
            is_said_to_be_of_a_macintosh: false,
        }
    }

    pub fn next(&mut self, file: &Object<'_>) -> Result<Option<Content>, InputError> {
        loop {
            let found = match self.inside.take() {
                Some(Inside::AnAttribute(attribute)) => self.content_of(&attribute, file)?,
                Some(Inside::AnAttachedFile(attached)) => self.forks_of(attached, file)?,
                Some(Inside::Forks(forks)) => {
                    self.inside = Some(Inside::AFork(forks.resources));
                    Some(Content::InsideAnAttachedFile(forks.data))
                }
                Some(Inside::AFork(fork)) => Some(Content::InsideAnAttachedFile(fork)),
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

    fn forks_of(
        &mut self,
        attached: ObjectWindow,
        file: &Object<'_>,
    ) -> Result<Option<Content>, InputError> {
        let forks = forks_of(attached, file)?;
        let is_as_said = attached.length == 0
            || forks
                .as_ref()
                .is_some_and(|forks| forks.are_all_the_file_holds);
        self.inside = forks.map(Inside::Forks);
        let is_said_to_be_of_a_macintosh =
            std::mem::replace(&mut self.is_said_to_be_of_a_macintosh, false);
        Ok((is_said_to_be_of_a_macintosh && !is_as_said).then_some(Content::Damage))
    }

    fn content_of(
        &mut self,
        attribute: &Attribute,
        file: &Object<'_>,
    ) -> Result<Option<Content>, InputError> {
        let lists = match attribute.tag {
            MESSAGE_PROPERTIES | ATTACHMENT_PROPERTIES => PropertyLists::One,
            RECIPIENT_TABLE => PropertyLists::OneForEachRow,
            ATTACHED_DATA => {
                self.inside = Some(Inside::AnAttachedFile(attribute.value));
                return Ok(Some(Content::AttachedFile(attribute.value)));
            }
            RENDERING => {
                self.is_said_to_be_of_a_macintosh =
                    is_said_to_be_of_a_macintosh(attribute.value, file)?;
                return Ok(Some(Content::Value(attribute.value)));
            }
            _ if attribute.holds_one_number_or_date() => return Ok(None),
            _ => return Ok(Some(Content::Value(attribute.value))),
        };
        self.inside = Some(Inside::Properties(Properties::of(attribute.value, lists)));
        Ok(None)
    }
}

impl Content {
    fn unless_empty(self) -> Option<Self> {
        match self {
            Self::AttachedFile(window)
            | Self::InsideAnAttachedFile(window)
            | Self::Value(window)
            | Self::RichText(window) => (window.length > 0).then_some(self),
            Self::NotAsTheFormatDefines(window) if window.length == 0 => Some(Self::Damage),
            Self::NotAsTheFormatDefines(_) | Self::Damage => Some(self),
        }
    }
}
