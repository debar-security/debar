pub mod prolog;
mod tags;

use debar_platform::input::{InputError, ObjectBytes};

use crate::memory_held::bytes_of;
use crate::module::ObjectWindow;
use crate::object::Object;
use crate::xml::bytes::{HELD_AT_ONCE, XmlBytes};
use crate::xml::characters::{
    Broken, Encoding, IN_A_COMMENT, IN_AN_INSTRUCTION, IN_CHARACTER_DATA, IN_TEXT, is_space,
    pass_characters, pass_spaces,
};
use crate::xml::names::{Name, NameHash, ShortText, pass_a_name};
use crate::xml::pushes::{
    SeenIn, aside_seen_in, push_of, reference_seen_in, tag_seen_in, text_seen_in,
};
use crate::xml::transcoded::Transcoded;

const DEEPEST_ELEMENTS: usize = 257;
const LONGEST_PIECE_OF_TEXT: u64 = 10_000_000;
const REFERENCE_LOOKED_FOR_IN: usize = 64;
const UNITS_FOR_A_CONSTRUCT: u64 = 16;
const UNITS_FOR_A_STOP: u64 = 5;
const UNITS_FOR_A_REFERENCE: u64 = 6;
const COMMENT_OPENS: &[u8] = b"<!--";
const CHARACTER_DATA_OPENS: &[u8] = b"<![CDATA[";
const CHARACTER_DATA_ENDS: &[u8] = b"]]>";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NumbersOfReferences {
    EndInASemicolon,
    MayLackTheirSemicolon,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Fault {
    pub construct_at: u64,
    pub at: u64,
    pub seen_in: SeenIn,
    pub construct: Construct,
}

#[derive(Debug, Clone, Copy)]
pub struct Tag {
    pub name: Name,
    pub at: u64,
    pub ends_at: u64,
}

pub struct Attribute {
    pub name: Name,
    pub value: ObjectWindow,
    pub short_value: ShortValue,
}

pub type ShortValue = ShortText<24>;

pub const LONGEST_SHORT_VALUE_AS_WRITTEN: usize = 512;
const BYTES_OF_A_SHORT_VALUE_READ_FOR_A_UNIT: usize = 12;

impl ShortValue {
    pub fn units_for(written: &[u8]) -> u64 {
        u64::try_from(
            written
                .len()
                .div_ceil(BYTES_OF_A_SHORT_VALUE_READ_FOR_A_UNIT),
        )
        .unwrap_or(u64::MAX)
    }
}

impl<const MOST: usize> ShortText<MOST> {
    pub fn as_written(written: &[u8], numbers: NumbersOfReferences) -> Self {
        let mut short = Self::EMPTY;
        let mut rest = written;
        while let Some(first) = rest.first() {
            if let Some(reference) = Reference::at_the_start_of(rest, numbers) {
                let mut encoded = [0u8; 4];
                for byte in reference.stands_for.encode_utf8(&mut encoded).bytes() {
                    short.push(byte);
                }
                rest = rest.get(reference.length..).unwrap_or_default();
            } else {
                short.push(if is_space(*first) { b' ' } else { *first });
                rest = rest.get(1..).unwrap_or_default();
            }
        }
        short
    }
}

#[derive(Debug, Clone, Copy)]
pub enum Event {
    Started { tag: Tag, empty: bool },
    Ended(Tag),
    Text,
    TextBesideMarkup,
    Finished,
    Broken(Fault),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Place {
    Before { a_document_type_was_read: bool },
    Inside,
    After,
}

#[derive(Debug, Clone, Copy)]
struct OpenElement {
    name: NameHash,
    prefixes_before_it: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Construct {
    Tag,
    Comment,
    Instruction,
    CharacterData,
    Text,
    Reference,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Entities {
    NoneDeclared,
    MayBeDeclared,
    MayHoldElements,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DocumentType {
    NoneRead,
    DeclaresNothing,
    DeclaresSomething,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Namespaces {
    NoneDeclared,
    SomeDeclared,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Addresses {
    Known,
    MayBeOthers,
}

impl Fault {
    pub const fn is_in_a_text(&self) -> bool {
        matches!(self.construct, Construct::Text | Construct::Reference)
    }
}

pub struct StrictReader<'o> {
    bytes: XmlBytes<'o>,
    encoding: Encoding,
    numbers: NumbersOfReferences,
    entities: Entities,
    place: Place,
    started: bool,
    open: Vec<OpenElement>,
    prefixes: Vec<NameHash>,
    attribute_names: Vec<NameHash>,
    construct_at: u64,
    construct: Construct,
    text_from: u64,
    an_empty_element_is_open: bool,
    namespaces: Namespaces,
    addresses: Addresses,
    is_read_by_the_reference: bool,
    outgrown: Option<Fault>,
    document_type: DocumentType,
}

impl<'o> StrictReader<'o> {
    pub fn after_the_declaration(
        object: Object<'o>,
        transcoded: Transcoded,
        numbers: NumbersOfReferences,
    ) -> Self {
        Self {
            started: true,
            encoding: transcoded.encoding,
            is_read_by_the_reference: transcoded.known_to_the_reference,
            ..Self::new(object, numbers)
        }
    }

    pub fn new(object: Object<'o>, numbers: NumbersOfReferences) -> Self {
        let length = object.length();
        Self {
            bytes: XmlBytes::new(object, 0, length),
            encoding: Encoding::Utf8,
            numbers,
            entities: Entities::NoneDeclared,
            place: Place::Before {
                a_document_type_was_read: false,
            },
            started: false,
            open: Vec::new(),
            prefixes: Vec::new(),
            attribute_names: Vec::new(),
            construct_at: 0,
            construct: Construct::Text,
            text_from: 0,
            an_empty_element_is_open: false,
            namespaces: Namespaces::NoneDeclared,
            addresses: Addresses::Known,
            is_read_by_the_reference: true,
            outgrown: None,
            document_type: DocumentType::NoneRead,
        }
    }

    pub const fn encoding(&self) -> Encoding {
        self.encoding
    }

    pub const fn is_read_by_the_reference(&self) -> bool {
        self.is_read_by_the_reference
    }

    pub const fn an_entity_may_hold_elements(&self) -> bool {
        matches!(self.entities, Entities::MayHoldElements)
    }

    pub const fn a_prefix_may_mean_another_address(&self) -> bool {
        matches!(self.addresses, Addresses::MayBeOthers)
    }

    pub const fn outgrew_the_reference(&mut self) -> Option<Fault> {
        self.outgrown.take()
    }

    pub fn position(&self) -> u64 {
        self.bytes.position()
    }

    pub fn bytes_held(&self) -> usize {
        self.bytes
            .bytes_held()
            .saturating_add(bytes_of::<OpenElement>(self.open.capacity()))
            .saturating_add(bytes_of::<NameHash>(self.prefixes.capacity()))
            .saturating_add(bytes_of::<NameHash>(self.attribute_names.capacity()))
    }

    pub fn into_bytes(self) -> XmlBytes<'o> {
        self.bytes
    }

    pub fn next_event(
        &mut self,
        each_attribute: &mut dyn FnMut(&Attribute),
    ) -> Result<Event, InputError> {
        if !self.started {
            self.started = true;
            if !self.pass_the_declaration()? {
                return Ok(Event::Broken(Fault {
                    construct_at: 0,
                    at: self.bytes.position(),
                    seen_in: SeenIn::Push(0),
                    construct: Construct::Instruction,
                }));
            }
        }
        self.bytes
            .object()
            .work()
            .charge_within_the_budget(UNITS_FOR_A_CONSTRUCT)?;
        if std::mem::take(&mut self.an_empty_element_is_open) {
            self.close_an_element();
        }
        self.construct_at = self.bytes.position();
        self.text_from = self.construct_at;
        self.construct = Construct::Text;
        match self.next_construct(each_attribute) {
            Ok(event) => Ok(event),
            Err(Broken::Input(error)) => Err(error),
            Err(Broken::Malformed) => self.fault().map(Event::Broken),
        }
    }

    fn fault(&mut self) -> Result<Fault, InputError> {
        Ok(Fault {
            construct_at: self.construct_at,
            at: self.bytes.position(),
            seen_in: self.fault_seen_in()?,
            construct: self.construct,
        })
    }

    fn fault_seen_in(&mut self) -> Result<SeenIn, InputError> {
        let fault_at = self.bytes.position();
        if fault_at >= self.bytes.ends_at() && self.construct != Construct::Tag {
            return Ok(SeenIn::TheEnd);
        }
        if self.place == Place::After && self.construct == Construct::Text {
            let next = fault_at.saturating_add(1);
            return Ok(if next < self.bytes.ends_at() {
                SeenIn::Push(push_of(next))
            } else {
                SeenIn::TheEnd
            });
        }
        let construct_at = self.construct_at;
        let bytes = &mut self.bytes;
        match self.construct {
            Construct::Tag => tag_seen_in(bytes, construct_at),
            Construct::Comment => aside_seen_in(bytes, fault_at, b'-'),
            Construct::Instruction => aside_seen_in(bytes, construct_at, b'?'),
            Construct::CharacterData => Ok(SeenIn::Push(push_of(fault_at))),
            Construct::Text => text_seen_in(bytes, self.text_from, fault_at),
            Construct::Reference => reference_seen_in(bytes, self.text_from, fault_at),
        }
    }

    fn next_construct(
        &mut self,
        each_attribute: &mut dyn FnMut(&Attribute),
    ) -> Result<Event, Broken> {
        let Some(first) = self.bytes.peek()? else {
            return if self.place == Place::After {
                Ok(Event::Finished)
            } else {
                Err(Broken::Malformed)
            };
        };
        if first != b'<' {
            return self.text();
        }
        self.construct = Construct::Tag;
        match self.bytes.at_least(2)?.get(1).copied() {
            Some(b'/') => self.end_tag(),
            Some(b'!') => self.comment_or_character_data(),
            Some(b'?') => self.instruction(),
            _ => self.start_tag(each_attribute),
        }
    }

    fn text(&mut self) -> Result<Event, Broken> {
        let from = self.construct_at;
        let blank = self.pass_spaces()? && matches!(self.bytes.peek()?, None | Some(b'<'));
        if self.place != Place::Inside && !blank {
            return Err(Broken::Malformed);
        }
        if !blank {
            self.pass_a_text()?;
        }
        self.window_from(from)?;
        Ok(Event::Text)
    }

    fn pass_a_text(&mut self) -> Result<(), Broken> {
        loop {
            match pass_characters(&mut self.bytes, self.encoding, IN_TEXT)? {
                None | Some(b'<') => return Ok(()),
                Some(b'&') => {
                    self.construct = Construct::Reference;
                    self.pass_a_reference()?;
                    self.construct = Construct::Text;
                    self.text_from = self.bytes.position();
                }
                Some(_) => {
                    if self
                        .bytes
                        .at_least(CHARACTER_DATA_ENDS.len())?
                        .starts_with(CHARACTER_DATA_ENDS)
                    {
                        return Err(Broken::Malformed);
                    }
                    self.pass_a_stop()?;
                }
            }
        }
    }

    fn pass_a_stop(&mut self) -> Result<(), InputError> {
        self.bytes.charge(UNITS_FOR_A_STOP)?;
        self.bytes.pass(1);
        Ok(())
    }

    fn window_from(&mut self, from: u64) -> Result<ObjectWindow, Broken> {
        let ends_at = self.bytes.position();
        let length = ends_at.saturating_sub(from);
        if length > LONGEST_PIECE_OF_TEXT && std::mem::take(&mut self.is_read_by_the_reference) {
            self.outgrown = Some(self.fault()?);
            self.bytes.go_to(ends_at);
        }
        Ok(ObjectWindow {
            offset: from,
            length,
        })
    }

    fn pass_spaces(&mut self) -> Result<bool, InputError> {
        pass_spaces(&mut self.bytes)
    }

    pub const fn a_document_type_was_read(&self) -> bool {
        !matches!(self.document_type, DocumentType::NoneRead)
    }

    pub const fn a_document_type_declares_something(&self) -> bool {
        matches!(self.document_type, DocumentType::DeclaresSomething)
    }

    pub const fn a_namespace_is_declared(&self) -> bool {
        matches!(self.namespaces, Namespaces::SomeDeclared)
    }

    fn comment_or_character_data(&mut self) -> Result<Event, Broken> {
        if self.bytes.pass_if_next(COMMENT_OPENS)? {
            self.construct = Construct::Comment;
            let from = self.bytes.position();
            loop {
                if pass_characters(&mut self.bytes, self.encoding, IN_A_COMMENT)?.is_none() {
                    return Err(Broken::Malformed);
                }
                if self.bytes.pass_if_next(b"-->")? {
                    self.window_from(from)?;
                    return Ok(Event::TextBesideMarkup);
                }
                if self.bytes.pass_if_next(b"--")? {
                    return Err(Broken::Malformed);
                }
                self.pass_a_stop()?;
            }
        }
        if self.place != Place::Inside {
            return self.document_type();
        }
        if !self.bytes.pass_if_next(CHARACTER_DATA_OPENS)? {
            return Err(Broken::Malformed);
        }
        self.construct = Construct::CharacterData;
        let from = self.bytes.position();
        loop {
            if pass_characters(&mut self.bytes, self.encoding, IN_CHARACTER_DATA)?.is_none() {
                return Err(Broken::Malformed);
            }
            if self.bytes.pass_if_next(CHARACTER_DATA_ENDS)? {
                self.window_from(from)?;
                return Ok(Event::TextBesideMarkup);
            }
            self.pass_a_stop()?;
        }
    }

    fn instruction(&mut self) -> Result<Event, Broken> {
        self.construct = Construct::Instruction;
        self.bytes.pass(2);
        let target = pass_a_name(&mut self.bytes, self.encoding)?;
        if target.prefix.is_none() && target.local.is_in_any_case(b"xml") {
            return Err(Broken::Malformed);
        }
        if !self.pass_spaces()? && self.bytes.peek()? != Some(b'?') {
            return Err(Broken::Malformed);
        }
        let from = self.bytes.position();
        loop {
            if pass_characters(&mut self.bytes, self.encoding, IN_AN_INSTRUCTION)?.is_none() {
                return Err(Broken::Malformed);
            }
            if self.bytes.pass_if_next(b"?>")? {
                self.window_from(from)?;
                return Ok(Event::TextBesideMarkup);
            }
            self.pass_a_stop()?;
        }
    }

    fn pass_a_reference(&mut self) -> Result<(), Broken> {
        self.bytes.charge(UNITS_FOR_A_REFERENCE)?;
        let read = Reference::next_in(&mut self.bytes, self.numbers)?;
        let length = match read {
            Some(reference) => reference.length,
            None if (self.entities != Entities::NoneDeclared) => {
                self.bytes.pass(1);
                pass_a_name(&mut self.bytes, self.encoding)?;
                1
            }
            None => return Err(Broken::Malformed),
        };
        self.bytes.pass(length);
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Reference {
    pub stands_for: char,
    pub length: usize,
}

impl Reference {
    pub fn next_in(
        bytes: &mut XmlBytes<'_>,
        numbers: NumbersOfReferences,
    ) -> Result<Option<Self>, InputError> {
        let mut wanted = REFERENCE_LOOKED_FOR_IN;
        loop {
            let ahead = bytes.at_least(wanted)?;
            if ahead.len() < wanted || !is_a_number_going_on(ahead) {
                return Ok(Self::at_the_start_of(ahead, numbers));
            }
            let held = ahead.len();
            wanted = held.saturating_add(REFERENCE_LOOKED_FOR_IN);
            if held >= HELD_AT_ONCE {
                return Ok(None);
            }
        }
    }

    pub fn at_the_start_of(text: &[u8], numbers: NumbersOfReferences) -> Option<Self> {
        let after = text.strip_prefix(b"&")?;
        if let Some(number) = after.strip_prefix(b"#") {
            return Self::of_a_number(number, numbers);
        }
        [
            (b"amp;".as_slice(), '&'),
            (b"lt;", '<'),
            (b"gt;", '>'),
            (b"quot;", '"'),
            (b"apos;", '\''),
        ]
        .into_iter()
        .find(|(name, _)| after.starts_with(name))
        .map(|(name, stands_for)| Self {
            stands_for,
            length: name.len().saturating_add(1),
        })
    }

    fn of_a_number(number: &[u8], numbers: NumbersOfReferences) -> Option<Self> {
        let (digits, radix, before) = match number.strip_prefix(b"x") {
            Some(digits) => (digits, 16, 3usize),
            None => (number, 10, 2),
        };
        let mut value = 0u32;
        let mut length = 0usize;
        for byte in digits {
            let Some(digit) = char::from(*byte).to_digit(radix) else {
                break;
            };
            value = value.saturating_mul(radix).saturating_add(digit);
            length = length.saturating_add(1);
        }
        let stands_for = char::from_u32(value).filter(|character| {
            matches!(
                character,
                '\t' | '\n' | '\r' | ' '..='\u{fffd}' | '\u{10000}'..
            )
        })?;
        let ended = digits.get(length) == Some(&b';');
        if length == 0 || (!ended && numbers == NumbersOfReferences::EndInASemicolon) {
            return None;
        }
        Some(Self {
            stands_for,
            length: before
                .saturating_add(length)
                .saturating_add(usize::from(ended)),
        })
    }
}

fn is_a_number_going_on(reference: &[u8]) -> bool {
    let Some(number) = reference.strip_prefix(b"&#") else {
        return false;
    };
    match number.strip_prefix(b"x") {
        Some(digits) => digits.iter().all(u8::is_ascii_hexdigit),
        None => number.iter().all(u8::is_ascii_digit),
    }
}
