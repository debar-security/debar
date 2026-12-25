use debar_platform::input::{InputError, ObjectBytes};

use crate::module::ObjectWindow;
use crate::xml::characters::{Broken, IN_DOUBLE_QUOTES, IN_SINGLE_QUOTES, pass_characters};
use crate::xml::names::{Name, NameHash, pass_a_name};
use crate::xml::strict::{
    Attribute, DEEPEST_ELEMENTS, Event, LONGEST_SHORT_VALUE_AS_WRITTEN, OpenElement, Place,
    ShortValue, StrictReader, Tag,
};

const MOST_ATTRIBUTES_OF_A_TAG: usize = 4_096;
const MOST_PREFIXES_IN_SCOPE: usize = 1_024;
const PREFIXES_COMPARED_FOR_A_UNIT: usize = 8;
const UNITS_FOR_AN_ATTRIBUTE: u64 = 18;
const PREFIX_OF_DECLARATIONS: NameHash = NameHash::of(b"xmlns");
const PREFIX_KNOWN_EVERYWHERE: NameHash = NameHash::of(b"xml");

impl StrictReader<'_> {
    pub(super) fn start_tag(
        &mut self,
        each_attribute: &mut dyn FnMut(&Attribute),
    ) -> Result<Event, Broken> {
        if self.place == Place::After || self.open.len() >= DEEPEST_ELEMENTS {
            return Err(Broken::Malformed);
        }
        let at = self.construct_at;
        self.bytes.pass(1);
        let name = pass_a_name(&mut self.bytes, self.encoding)?;
        let prefixes_before_it = self.prefixes.len();
        self.attribute_names.clear();
        let empty = loop {
            let parted = self.pass_spaces()?;
            match self.bytes.peek()? {
                Some(b'>') => {
                    self.bytes.pass(1);
                    break false;
                }
                Some(b'/') => {
                    if !self.bytes.pass_if_next(b"/>")? {
                        return Err(Broken::Malformed);
                    }
                    break true;
                }
                Some(_) if parted => {
                    let attribute = self.attribute()?;
                    each_attribute(&attribute);
                }
                Some(_) | None => return Err(Broken::Malformed),
            }
        };
        self.attribute_names.sort_unstable();
        if self
            .attribute_names
            .iter()
            .zip(self.attribute_names.iter().skip(1))
            .any(|(one, next)| one == next)
        {
            return Err(Broken::Malformed);
        }
        self.open.push(OpenElement {
            name: name.whole,
            prefixes_before_it,
        });
        self.place = Place::Inside;
        self.an_empty_element_is_open = empty;
        Ok(Event::Started {
            tag: Tag {
                name,
                at,
                ends_at: self.bytes.position(),
            },
            empty,
        })
    }

    pub fn is_declared(&self, name: &Name) -> Result<bool, InputError> {
        name.prefix
            .map_or(Ok(true), |prefix| self.is_a_declared_prefix(prefix))
    }

    pub fn is_a_declared_prefix(&self, prefix: NameHash) -> Result<bool, InputError> {
        let compared = self.prefixes.len().div_ceil(PREFIXES_COMPARED_FOR_A_UNIT);
        self.bytes
            .object()
            .work()
            .charge_within_the_budget(u64::try_from(compared).unwrap_or(u64::MAX))?;
        Ok(prefix == PREFIX_KNOWN_EVERYWHERE
            || prefix == PREFIX_OF_DECLARATIONS
            || self.prefixes.contains(&prefix))
    }

    pub(super) fn close_an_element(&mut self) -> Option<OpenElement> {
        let closed = self.open.pop()?;
        self.prefixes.truncate(closed.prefixes_before_it);
        if self.open.is_empty() {
            self.place = Place::After;
        }
        Some(closed)
    }

    pub(super) fn end_tag(&mut self) -> Result<Event, Broken> {
        let at = self.construct_at;
        self.bytes.pass(2);
        let name = pass_a_name(&mut self.bytes, self.encoding)?;
        self.pass_spaces()?;
        if !self.bytes.pass_if_next(b">")? {
            return Err(Broken::Malformed);
        }
        if self.open.last().is_none_or(|open| open.name != name.whole) {
            return Err(Broken::Malformed);
        }
        self.close_an_element();
        Ok(Event::Ended(Tag {
            name,
            at,
            ends_at: self.bytes.position(),
        }))
    }

    fn attribute(&mut self) -> Result<Attribute, Broken> {
        self.bytes
            .object()
            .work()
            .charge_within_the_budget(UNITS_FOR_AN_ATTRIBUTE)?;
        let name = pass_a_name(&mut self.bytes, self.encoding)?;
        self.pass_spaces()?;
        if !self.bytes.pass_if_next(b"=")? {
            return Err(Broken::Malformed);
        }
        self.pass_spaces()?;
        let stopping_at = match self.bytes.peek()? {
            Some(b'"') => IN_DOUBLE_QUOTES,
            Some(b'\'') => IN_SINGLE_QUOTES,
            Some(_) | None => return Err(Broken::Malformed),
        };
        self.bytes.pass(1);
        let from = self.bytes.position();
        loop {
            match pass_characters(&mut self.bytes, self.encoding, stopping_at)? {
                Some(b'&') => self.pass_a_reference()?,
                None | Some(b'<') => return Err(Broken::Malformed),
                Some(_) => break,
            }
        }
        let value = self.window_from(from)?;
        let short_value = self.short_value(value)?;
        self.bytes.pass(1);
        if self.attribute_names.len() >= MOST_ATTRIBUTES_OF_A_TAG {
            return Err(Broken::Malformed);
        }
        self.attribute_names.push(name.whole);
        self.note_a_declaration(&name, value)?;
        Ok(Attribute {
            name,
            value,
            short_value,
        })
    }

    fn note_a_declaration(&mut self, name: &Name, value: ObjectWindow) -> Result<(), Broken> {
        let declares = name.prefix == Some(PREFIX_OF_DECLARATIONS)
            || (name.prefix.is_none() && name.local_hash == PREFIX_OF_DECLARATIONS);
        if !declares || value.length == 0 {
            return Ok(());
        }
        if self.prefixes.len() >= MOST_PREFIXES_IN_SCOPE {
            return Err(Broken::Malformed);
        }
        self.prefixes.push(name.local_hash);
        Ok(())
    }

    fn short_value(&self, value: ObjectWindow) -> Result<ShortValue, InputError> {
        let Some(length) = usize::try_from(value.length)
            .ok()
            .filter(|length| *length <= LONGEST_SHORT_VALUE_AS_WRITTEN)
        else {
            return Ok(ShortValue::EMPTY);
        };
        if let Some(held) = self.bytes.held_between(value.offset, value.end()) {
            self.bytes.charge(ShortValue::units_for(held))?;
            return Ok(ShortValue::as_written(held, self.numbers));
        }
        let mut read = vec![0u8; length];
        self.bytes.object().read_at(value.offset, &mut read)?;
        self.bytes.charge(ShortValue::units_for(&read))?;
        Ok(ShortValue::as_written(&read, self.numbers))
    }
}
