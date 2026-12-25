use std::borrow::Cow;

use debar_platform::input::{InputError, ObjectBytes};

use crate::module::ObjectWindow;
use crate::xml::characters::{Broken, IN_DOUBLE_QUOTES, IN_SINGLE_QUOTES, pass_characters};
use crate::xml::names::{Name, NameHash, ShortText, pass_a_name};
use crate::xml::strict::{
    Addresses, Attribute, DEEPEST_ELEMENTS, Entities, Event, LONGEST_SHORT_VALUE_AS_WRITTEN,
    Namespaces, OpenElement, Place, ShortValue, StrictReader, Tag,
};

const MOST_ATTRIBUTES_OF_A_TAG: usize = 4_096;
const MOST_PREFIXES_IN_SCOPE: usize = 1_024;
const PREFIXES_COMPARED_FOR_A_UNIT: usize = 8;
const UNITS_FOR_AN_ATTRIBUTE: u64 = 18;
const PREFIX_OF_DECLARATIONS: NameHash = NameHash::of(b"xmlns");
const PREFIX_KNOWN_EVERYWHERE: NameHash = NameHash::of(b"xml");
const RESERVED_ADDRESSES: [&[u8]; 2] = [
    b"http://www.w3.org/XML/1998/namespace",
    b"http://www.w3.org/2000/xmlns/",
];
const SHORTEST_RESERVED_ADDRESS: u64 = 29;

type Address = ShortText<40>;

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
        Ok(prefix == PREFIX_KNOWN_EVERYWHERE || self.prefixes.contains(&prefix))
    }

    pub fn the_reference_reads_attributes_of(&self, prefix: NameHash) -> Result<bool, InputError> {
        Ok(prefix == PREFIX_OF_DECLARATIONS || self.is_a_declared_prefix(prefix)?)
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
        if !declares {
            return Ok(());
        }
        self.namespaces = Namespaces::SomeDeclared;
        if value.length == 0 {
            return Ok(());
        }
        if name.local_hash == PREFIX_KNOWN_EVERYWHERE
            || name.local_hash == PREFIX_OF_DECLARATIONS
            || self.is_a_reserved_address(value)?
        {
            return Ok(());
        }
        if self.prefixes.len() >= MOST_PREFIXES_IN_SCOPE {
            return Err(Broken::Malformed);
        }
        self.prefixes.push(name.local_hash);
        Ok(())
    }

    fn is_a_reserved_address(&mut self, value: ObjectWindow) -> Result<bool, InputError> {
        if value.length < SHORTEST_RESERVED_ADDRESS {
            return Ok(false);
        }
        let Some(written) = self.written(value)? else {
            self.addresses = Addresses::MayBeOthers;
            return Ok(false);
        };
        let holds_references = written.contains(&b'&');
        if !holds_references {
            return Ok(RESERVED_ADDRESSES.contains(&written.as_ref()));
        }
        self.bytes.charge(ShortValue::units_for(&written))?;
        let address = Address::as_written(&written, self.numbers);
        let is_reserved = RESERVED_ADDRESSES
            .iter()
            .any(|reserved| address.is(reserved));
        if self.entities != Entities::NoneDeclared {
            self.addresses = Addresses::MayBeOthers;
        }
        Ok(is_reserved)
    }

    fn short_value(&self, value: ObjectWindow) -> Result<ShortValue, InputError> {
        Ok(self.written(value)?.map_or(ShortValue::EMPTY, |written| {
            ShortValue::as_written(&written, self.numbers)
        }))
    }

    fn written(&self, value: ObjectWindow) -> Result<Option<Cow<'_, [u8]>>, InputError> {
        let Some(length) = usize::try_from(value.length)
            .ok()
            .filter(|length| *length <= LONGEST_SHORT_VALUE_AS_WRITTEN)
        else {
            return Ok(None);
        };
        if let Some(held) = self.bytes.held_between(value.offset, value.end()) {
            self.bytes.charge(ShortValue::units_for(held))?;
            return Ok(Some(Cow::Borrowed(held)));
        }
        let mut read = vec![0u8; length];
        self.bytes.object().read_at(value.offset, &mut read)?;
        self.bytes.charge(ShortValue::units_for(&read))?;
        Ok(Some(Cow::Owned(read)))
    }
}
