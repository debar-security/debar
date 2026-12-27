use std::ops::Range;
use std::rc::Rc;

use crate::apple_disk_image::fed_list::Stopped;
use crate::apple_disk_image::fed_list::entities::{Entities, Kind, Referred, StandsFor, Within};
use crate::apple_disk_image::fed_list::input::{Input, held_with, is_allowed};
use crate::charged_list::ChargedList;
use crate::held_bytes::GrowingRoom;

const DEEPEST_ELEMENT: usize = 256;
const DEEPEST_ENTITY_READ_AS_CONTENT: u32 = 40;
const UNITS_FOR_AN_ATTRIBUTE_SORTED_AT_EACH_DEPTH: u64 = 4;
const NAMESPACE_OF_XML: &[u8] = b"http://www.w3.org/XML/1998/namespace";
const NAMESPACE_OF_NAMESPACES: &[u8] = b"http://www.w3.org/2000/xmlns/";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Met {
    AText,
    AnEntity,
}

pub struct StartTag {
    pub is_empty: bool,
    pub unknown_entities_in_attributes: u64,
}

pub struct OpenElements {
    names: Vec<u8>,
    ends: Vec<usize>,
    room: GrowingRoom,
    most: usize,
}

impl OpenElements {
    pub fn of_the_list(entities: &Entities) -> Self {
        Self {
            names: Vec::new(),
            ends: Vec::new(),
            room: entities.memory().growing_room(),
            most: DEEPEST_ELEMENT.saturating_add(1),
        }
    }

    fn of_an_entity(entities: &Entities) -> Self {
        Self {
            most: DEEPEST_ELEMENT,
            ..Self::of_the_list(entities)
        }
    }

    pub const fn count(&self) -> usize {
        self.ends.len()
    }

    fn last(&self) -> &[u8] {
        let from = self.ends.iter().rev().nth(1).copied().unwrap_or(0);
        self.names.get(from..).unwrap_or_default()
    }

    pub fn start_tag(
        &mut self,
        input: &mut Input,
        entities: &mut Entities,
        depth: u32,
        passed_before: u64,
    ) -> Result<StartTag, Stopped> {
        input.passed_or_ill_formed(b"<")?;
        let name = input.qualified_name()?;
        let unknown_entities_in_attributes = attributes(input, entities, depth, passed_before)?;
        let is_empty = input.passed(b"/>");
        if !is_empty {
            input.passed_or_ill_formed(b">")?;
        }
        if self.ends.len() >= self.most {
            return Err(Stopped::IllFormed);
        }
        if !is_empty {
            let name = input.bytes_in(name);
            held_with(&mut self.names, &mut self.room, name.len())?;
            self.names.extend_from_slice(name);
            self.ends.push(self.names.len());
        }
        Ok(StartTag {
            is_empty,
            unknown_entities_in_attributes,
        })
    }

    pub fn end_tag(&mut self, input: &mut Input) -> Result<(), Stopped> {
        input.passed_or_ill_formed(b"</")?;
        let name = input.qualified_name()?;
        if self.ends.is_empty() || input.bytes_in(name) != self.last() {
            return Err(Stopped::IllFormed);
        }
        self.ends.pop();
        self.names.truncate(self.ends.last().copied().unwrap_or(0));
        input.skip_spaces();
        input.passed_or_ill_formed(b">")
    }
}

fn attributes(
    input: &mut Input,
    entities: &mut Entities,
    depth: u32,
    passed_before: u64,
) -> Result<u64, Stopped> {
    let mut unknown_entities = 0u64;
    let mut names = ChargedList::within(entities.memory());
    input.skip_spaces();
    while is_followed_by_an_attribute(input) {
        let name = input.qualified_name()?;
        input.skip_spaces();
        input.passed_or_ill_formed(b"=")?;
        input.skip_spaces();
        let value = attribute_value(input, entities, depth, passed_before)?;
        unknown_entities = unknown_entities.saturating_add(value.unknown_entities);
        let is_kept = is_compared(input.bytes_in(name.clone()), input.bytes_in(value.written));
        if is_kept && !names.pushed(name) {
            return Err(Stopped::NoRoom);
        }
        let ends = input.byte() == b'>' || input.starts_with(b"/>");
        if !ends && !input.skip_spaces() {
            return Err(Stopped::IllFormed);
        }
    }
    let count = u64::try_from(names.len()).unwrap_or(u64::MAX);
    if count > 1 {
        entities.work().charge_within_the_budget(
            count
                .saturating_mul(u64::from(count.ilog2().saturating_add(1)))
                .saturating_mul(UNITS_FOR_AN_ATTRIBUTE_SORTED_AT_EACH_DEPTH),
        )?;
        names.sort_by_key(|name: &Range<usize>| input.bytes_in(name.clone()));
        let mut one_is_given_twice = false;
        names.join_neighbours(|before, next| {
            one_is_given_twice |= input.bytes_in(before.clone()) == input.bytes_in(next.clone());
            false
        });
        if one_is_given_twice {
            return Err(Stopped::IllFormed);
        }
    }
    Ok(unknown_entities)
}

fn is_followed_by_an_attribute(input: &Input) -> bool {
    let next = input.byte();
    next != b'>' && !input.starts_with(b"/>") && is_allowed(u32::from(next))
}

fn is_compared(name: &[u8], value: &[u8]) -> bool {
    let names_a_namespace_of_its_own =
        value == NAMESPACE_OF_XML || value == NAMESPACE_OF_NAMESPACES;
    if name == b"xmlns" {
        return !names_a_namespace_of_its_own;
    }
    match name.strip_prefix(b"xmlns:") {
        Some(b"xml" | b"xmlns") => false,
        Some(_) => !value.is_empty() && !names_a_namespace_of_its_own,
        None => true,
    }
}

pub struct AttributeValue {
    written: Range<usize>,
    unknown_entities: u64,
}

pub fn attribute_value(
    input: &mut Input,
    entities: &mut Entities,
    depth: u32,
    passed_before: u64,
) -> Result<AttributeValue, Stopped> {
    let quote = input.a_quote()?;
    let from = input.at();
    let mut unknown_entities = 0u64;
    loop {
        let next = input.character()?;
        if next.is(quote) {
            let written = from..input.at();
            input.pass(1);
            return Ok(AttributeValue {
                written,
                unknown_entities,
            });
        }
        if next.is(b'<') || !next.is_allowed() {
            return Err(Stopped::IllFormed);
        }
        if !next.is(b'&') {
            input.pass(next.length);
            continue;
        }
        if input.starts_with(b"&#") {
            input.number_of_a_character()?;
            continue;
        }
        match entity_referred_to(input, entities, Within::AnAttribute)? {
            Referred::NothingDeclared => unknown_entities = unknown_entities.saturating_add(1),
            Referred::Declared {
                name,
                stands_for: StandsFor::Text(text),
            } => {
                let deeper = depth.saturating_add(1);
                let read = read_with(input, passed_before);
                entities.check_in_an_attribute(&name, &text, deeper, read)?;
            }
            Referred::Declared { .. } | Referred::ACharacter => {}
        }
    }
}

fn read_with(input: &Input, passed_before: u64) -> u64 {
    u64::try_from(input.at())
        .unwrap_or(u64::MAX)
        .saturating_add(passed_before)
}

fn entity_referred_to(
    input: &mut Input,
    entities: &mut Entities,
    within: Within,
) -> Result<Referred, Stopped> {
    input.passed_or_ill_formed(b"&")?;
    let name = input.name_or_ill_formed()?;
    input.passed_or_ill_formed(b";")?;
    entities.declared(Kind::General, input.bytes_in(name), within)
}

pub fn reference(
    input: &mut Input,
    entities: &mut Entities,
    depth: u32,
    passed_before: u64,
) -> Result<Met, Stopped> {
    if input.starts_with(b"&#") {
        input.number_of_a_character()?;
        return Ok(Met::AText);
    }
    let referred = entity_referred_to(input, entities, Within::AnyOtherText)?;
    let Referred::Declared { name, stands_for } = referred else {
        return Ok(match referred {
            Referred::ACharacter => Met::AText,
            Referred::NothingDeclared | Referred::Declared { .. } => Met::AnEntity,
        });
    };
    let read = read_with(input, passed_before);
    if entities.is_checked(Kind::General, &name) {
        entities.is_referred_to_again(&name);
        return Ok(Met::AnEntity);
    }
    match stands_for {
        StandsFor::Text(text) => {
            let before = entities.content_is_read();
            if !text.is_empty() {
                balanced_content(&text, entities, depth.saturating_add(1))?;
            }
            entities.content_was_read(&name, before, read)?;
        }
        StandsFor::NoTextKnown | StandsFor::AnotherFormat => return Err(Stopped::IllFormed),
        StandsFor::AnotherFile => {}
    }
    Ok(Met::AnEntity)
}

fn balanced_content(
    text: &Rc<Vec<u8>>,
    entities: &mut Entities,
    depth: u32,
) -> Result<(), Stopped> {
    if depth > DEEPEST_ENTITY_READ_AS_CONTENT {
        return Err(Stopped::IllFormed);
    }
    entities.bytes_are_read(text.len())?;
    let depth = depth.saturating_add(1);
    let an_entity_was_open = std::mem::replace(&mut entities.an_entity_is_open, true);
    let mut open = OpenElements::of_an_entity(entities);
    let mut input = Input::of(Rc::clone(text));
    while input.left() > 0 {
        if input.starts_with(b"<?") {
            input.instruction()?;
        } else if input.passed(b"<![CDATA[") {
            input.past(b"]]>")?;
        } else if input.starts_with(b"<!--") {
            input.comment()?;
        } else if input.starts_with(b"</") {
            open.end_tag(&mut input)?;
        } else if input.starts_with(b"<") {
            open.start_tag(&mut input, entities, depth, 0)?;
            entities.an_element_started = true;
        } else if input.starts_with(b"&") {
            reference(&mut input, entities, depth, 0)?;
        } else {
            input.text()?;
        }
    }
    entities.an_entity_is_open = an_entity_was_open;
    if open.count() > 0 {
        return Err(Stopped::IllFormed);
    }
    Ok(())
}
