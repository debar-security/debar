use std::collections::BTreeMap;
use std::rc::Rc;

use debar_matching::WorkMeter;

use crate::apple_disk_image::fed_list::input::{Input, grow, held_with};
use crate::apple_disk_image::fed_list::{Stopped, UNITS_FOR_A_BYTE_READ};
use crate::held_bytes::{BoundedMemory, GrowingRoom};

const BYTES_LOOKED_AT_FOR_A_UNIT: u64 = 8;
const DEEPEST_ENTITY: u32 = 40;
const MOST_REFERENCES_TO_NO_ENTITY: u64 = 10_000;
const REFERENCES_BETWEEN_TWO_LOOKS_AT_THE_SUBSET: u64 = 1024;
const MOST_REFERENCES_FOR_EACH_BYTE_READ: u64 = 10;
const REFERENCES_TIMES: u64 = 3;
const LONGEST_VALUE_OF_ANY_AMPLITUDE: u64 = 1000;
const FIRST_LENGTH_LOOKED_AT: u64 = 201;
const LENGTH_ADDED_BETWEEN_LOOKS: u64 = 199;
const UNITS_FOR_AN_ENTITY_LOOKED_UP: u64 = 16;
const BYTES_HELD_BESIDE_AN_ENTITY: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Within {
    AnAttribute,
    AnyOtherText,
}

#[derive(Debug, Clone)]
pub enum StandsFor {
    Text(Rc<Vec<u8>>),
    NoTextKnown,
    AnotherFile,
    AnotherFormat,
}

#[derive(Debug, Clone, Copy)]
struct Expansion {
    height: u32,
    length: u64,
    references: u64,
}

struct Entity {
    stands_for: StandsFor,
    holds_markup: bool,
    checked_with: Option<u64>,
    has_nodes: bool,
    in_an_attribute: Option<Expansion>,
    in_any_other_text: Option<Expansion>,
    in_a_value: Option<InAValue>,
    _room: GrowingRoom,
}

#[derive(Clone)]
struct InAValue {
    height: u32,
    references: u64,
    text: Option<Rc<Value>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    General,
    Parameter,
}

#[derive(Debug, Clone)]
pub enum Referred {
    ACharacter,
    NothingDeclared,
    Declared {
        name: Vec<u8>,
        stands_for: StandsFor,
    },
}

#[derive(Debug, Clone, Copy)]
pub struct DeclaredElsewhere {
    pub in_an_external_subset: bool,
    pub by_parameters: bool,
}

pub struct Entities {
    work: WorkMeter,
    memory: BoundedMemory,
    general: BTreeMap<Vec<u8>, Entity>,
    parameters: BTreeMap<Vec<u8>, Entity>,
    pub stands_alone: bool,
    pub elsewhere: DeclaredElsewhere,
    pub an_entity_is_open: bool,
    pub an_element_started: bool,
    references: u64,
}

impl Entities {
    pub const fn none(work: WorkMeter, memory: BoundedMemory) -> Self {
        Self {
            work,
            memory,
            general: BTreeMap::new(),
            parameters: BTreeMap::new(),
            stands_alone: false,
            elsewhere: DeclaredElsewhere {
                in_an_external_subset: false,
                by_parameters: false,
            },
            an_entity_is_open: false,
            an_element_started: false,
            references: 0,
        }
    }

    pub const fn memory(&self) -> &BoundedMemory {
        &self.memory
    }

    pub const fn work(&self) -> &WorkMeter {
        &self.work
    }

    pub fn bytes_are_read(&self, count: usize) -> Result<(), Stopped> {
        let count = u64::try_from(count).unwrap_or(u64::MAX);
        self.work
            .charge_within_the_budget(count.saturating_mul(UNITS_FOR_A_BYTE_READ))?;
        Ok(())
    }

    pub fn bytes_are_looked_at(&self, count: usize) -> Result<(), Stopped> {
        let count = u64::try_from(count).unwrap_or(u64::MAX);
        self.work
            .charge_within_the_budget(count.div_ceil(BYTES_LOOKED_AT_FOR_A_UNIT))?;
        Ok(())
    }

    const fn of(&self, kind: Kind) -> &BTreeMap<Vec<u8>, Entity> {
        match kind {
            Kind::General => &self.general,
            Kind::Parameter => &self.parameters,
        }
    }

    const fn of_mut(&mut self, kind: Kind) -> &mut BTreeMap<Vec<u8>, Entity> {
        match kind {
            Kind::General => &mut self.general,
            Kind::Parameter => &mut self.parameters,
        }
    }

    pub fn declare(
        &mut self,
        kind: Kind,
        name: Vec<u8>,
        stands_for: StandsFor,
    ) -> Result<(), Stopped> {
        self.work
            .charge_within_the_budget(UNITS_FOR_AN_ENTITY_LOOKED_UP)?;
        if self.of(kind).contains_key(&name) {
            return Ok(());
        }
        let text = match &stands_for {
            StandsFor::Text(text) => text.capacity(),
            _ => 0,
        };
        let held = name
            .capacity()
            .saturating_add(text)
            .saturating_add(BYTES_HELD_BESIDE_AN_ENTITY);
        let mut room = self.memory.growing_room();
        grow(&mut room, held)?;
        let holds_markup = matches!(&stands_for, StandsFor::Text(text) if text.contains(&b'<'));
        let entity = Entity {
            stands_for,
            holds_markup,
            checked_with: None,
            has_nodes: false,
            in_an_attribute: None,
            in_any_other_text: None,
            in_a_value: None,
            _room: room,
        };
        self.of_mut(kind).insert(name, entity);
        Ok(())
    }

    pub fn declared(
        &mut self,
        kind: Kind,
        name: &[u8],
        within: Within,
    ) -> Result<Referred, Stopped> {
        if kind == Kind::General && stands_for_a_character(name) {
            return Ok(Referred::ACharacter);
        }
        self.references = self.references.saturating_add(1);
        self.work
            .charge_within_the_budget(UNITS_FOR_AN_ENTITY_LOOKED_UP)?;
        let Some(entity) = self.of(kind).get(name) else {
            let must_be_declared = self.stands_alone
                || self.an_entity_is_open
                || !(self.elsewhere.in_an_external_subset || self.elsewhere.by_parameters);
            return if must_be_declared || self.references > MOST_REFERENCES_TO_NO_ENTITY {
                Err(Stopped::IllFormed)
            } else {
                Ok(Referred::NothingDeclared)
            };
        };
        let may_be_referred_to = match (&entity.stands_for, within) {
            (StandsFor::AnotherFormat, _) | (StandsFor::AnotherFile, Within::AnAttribute) => false,
            (StandsFor::Text(_), Within::AnAttribute) => !entity.holds_markup,
            _ => true,
        };
        if !may_be_referred_to {
            return Err(Stopped::IllFormed);
        }
        Ok(Referred::Declared {
            name: name.to_vec(),
            stands_for: entity.stands_for.clone(),
        })
    }

    pub fn is_checked(&self, kind: Kind, name: &[u8]) -> bool {
        self.of(kind)
            .get(name)
            .is_some_and(|entity| entity.checked_with.is_some())
    }

    pub fn content_is_read(&mut self) -> u64 {
        std::mem::take(&mut self.references)
    }

    pub fn content_was_read(
        &mut self,
        name: &[u8],
        references_before: u64,
        read: u64,
    ) -> Result<(), Stopped> {
        let met = self.references.saturating_add(1);
        self.references = self.references.saturating_add(references_before);
        if let Some(entity) = self.general.get_mut(name) {
            entity.checked_with = Some(met);
            entity.has_nodes =
                matches!(&entity.stands_for, StandsFor::Text(text) if !text.is_empty());
        }
        are_not_too_many(met, read)
    }

    fn checked_with(&self, kind: Kind, name: &[u8]) -> u64 {
        self.of(kind)
            .get(name)
            .and_then(|entity| entity.checked_with)
            .unwrap_or(0)
    }

    pub fn is_referred_to_again(&mut self, name: &[u8]) {
        let more = self.checked_with(Kind::General, name);
        self.references = self.references.saturating_add(more);
    }

    fn check(
        &mut self,
        (kind, name): (Kind, &[u8]),
        text: &Rc<Vec<u8>>,
        within: Within,
        depth: u32,
        read: u64,
    ) -> Result<(), Stopped> {
        if self.is_checked(kind, name) {
            return Ok(());
        }
        self.set_checked_with(kind, name, 0);
        let before = self.references;
        self.expansion_of(text, within, depth, read)?;
        let met = self.references.saturating_sub(before).saturating_add(1);
        self.set_checked_with(kind, name, met);
        Ok(())
    }

    fn set_checked_with(&mut self, kind: Kind, name: &[u8], references: u64) {
        if let Some(entity) = self.of_mut(kind).get_mut(name) {
            entity.checked_with = Some(references);
        }
    }

    pub fn check_in_an_attribute(
        &mut self,
        name: &[u8],
        text: &Rc<Vec<u8>>,
        depth: u32,
        read: u64,
    ) -> Result<(), Stopped> {
        let has_nodes = self
            .general
            .get(name)
            .is_some_and(|entity| entity.has_nodes);
        self.references = self
            .references
            .saturating_add(1)
            .saturating_add(u64::from(has_nodes));
        self.check(
            (Kind::General, name),
            text,
            Within::AnAttribute,
            depth,
            read,
        )
    }

    pub fn check_a_parameter(
        &mut self,
        name: &[u8],
        text: &Rc<Vec<u8>>,
        depth: u32,
        read: u64,
        read_of_the_subset: u64,
    ) -> Result<(), Stopped> {
        self.check(
            (Kind::Parameter, name),
            text,
            Within::AnyOtherText,
            depth,
            read,
        )?;
        let is_a_time_to_look = self.references > MOST_REFERENCES_TO_NO_ENTITY
            && self
                .references
                .is_multiple_of(REFERENCES_BETWEEN_TWO_LOOKS_AT_THE_SUBSET);
        let most = read_of_the_subset.saturating_mul(MOST_REFERENCES_FOR_EACH_BYTE_READ);
        if is_a_time_to_look && self.references > most {
            return Err(Stopped::IllFormed);
        }
        are_not_too_many(self.checked_with(Kind::Parameter, name), read)
    }

    fn expanded(
        &mut self,
        name: &[u8],
        text: &Rc<Vec<u8>>,
        within: Within,
        depth: u32,
        read: u64,
    ) -> Result<Expansion, Stopped> {
        let known = self.general.get(name).and_then(|entity| match within {
            Within::AnAttribute => entity.in_an_attribute,
            Within::AnyOtherText => entity.in_any_other_text,
        });
        if let Some(known) = known {
            self.references = self.references.saturating_add(known.references);
            return if depth.saturating_add(known.height) > DEEPEST_ENTITY {
                Err(Stopped::IllFormed)
            } else {
                Ok(known)
            };
        }
        let expansion = self.expansion_of(text, within, depth, read)?;
        if let Some(entity) = self.general.get_mut(name) {
            match within {
                Within::AnAttribute => entity.in_an_attribute = Some(expansion),
                Within::AnyOtherText => entity.in_any_other_text = Some(expansion),
            }
        }
        Ok(expansion)
    }

    fn expansion_of(
        &mut self,
        text: &Rc<Vec<u8>>,
        within: Within,
        depth: u32,
        read: u64,
    ) -> Result<Expansion, Stopped> {
        if depth > DEEPEST_ENTITY {
            return Err(Stopped::IllFormed);
        }
        self.bytes_are_read(text.len())?;
        let before = self.references;
        let mut expansion = Expansion {
            height: 0,
            length: 0,
            references: 0,
        };
        let mut rest = Input::of(Rc::clone(text));
        while rest.left() > 0 {
            let plain = rest.rest().iter().take_while(|byte| **byte != b'&').count();
            rest.pass(plain);
            let mut added = u64::try_from(plain).unwrap_or(u64::MAX);
            if rest.starts_with(b"&#") {
                rest.number_of_a_character_in_a_value()?;
                added = added.saturating_add(1);
            } else if rest.passed(b"&") {
                let name = rest.name_or_ill_formed()?;
                rest.passed_or_ill_formed(b";")?;
                let name = rest.bytes_in(name).to_vec();
                let length = match self.declared(Kind::General, &name, within)? {
                    Referred::Declared {
                        stands_for: StandsFor::Text(text),
                        ..
                    } => {
                        let deeper = depth.saturating_add(1);
                        let entity = (Kind::General, name.as_slice());
                        self.check(entity, &text, within, deeper, read)?;
                        let met = self.checked_with(Kind::General, &name);
                        are_not_too_many(met, read)?;
                        self.references = self.references.saturating_add(met);
                        let nested = self.expanded(&name, &text, within, deeper, read)?;
                        expansion.height = expansion.height.max(nested.height.saturating_add(1));
                        self.has_not_grown_too_long(expansion.length, nested.length, read)?;
                        nested.length
                    }
                    Referred::Declared { .. } => u64::try_from(name.len()).unwrap_or(u64::MAX),
                    Referred::ACharacter => 1,
                    Referred::NothingDeclared => 0,
                };
                added = added.saturating_add(length);
            }
            expansion.length = expansion.length.saturating_add(added);
        }
        expansion.references = self.references.saturating_sub(before);
        Ok(expansion)
    }

    fn has_not_grown_too_long(&self, from: u64, by: u64, read: u64) -> Result<(), Stopped> {
        let to = from.saturating_add(by);
        let mut looked_at = FIRST_LENGTH_LOOKED_AT;
        while looked_at <= to {
            let is_met_now = looked_at > from && looked_at >= LONGEST_VALUE_OF_ANY_AMPLITUDE;
            let most = read.saturating_mul(MOST_REFERENCES_FOR_EACH_BYTE_READ);
            if is_met_now
                && (looked_at >= most || self.references.saturating_mul(REFERENCES_TIMES) >= most)
            {
                return Err(Stopped::IllFormed);
            }
            looked_at = looked_at
                .saturating_mul(2)
                .saturating_add(LENGTH_ADDED_BETWEEN_LOOKS);
        }
        Ok(())
    }

    pub fn value_of(
        &mut self,
        written: &Rc<Vec<u8>>,
        depth: u32,
        read: u64,
    ) -> Result<StandsFor, Stopped> {
        let (_, value) = self.value_written(written, depth, read)?;
        Ok(value.map_or(StandsFor::NoTextKnown, |mut value| {
            value.bytes.shrink_to_fit();
            StandsFor::Text(Rc::new(value.bytes))
        }))
    }

    fn value_of_a_parameter(
        &mut self,
        name: &[u8],
        text: &Rc<Vec<u8>>,
        depth: u32,
        read: u64,
    ) -> Result<InAValue, Stopped> {
        let known = self
            .parameters
            .get(name)
            .and_then(|entity| entity.in_a_value.clone());
        if let Some(known) = known {
            self.references = self.references.saturating_add(known.references);
            return if depth.saturating_add(known.height) > DEEPEST_ENTITY {
                Err(Stopped::IllFormed)
            } else {
                Ok(known)
            };
        }
        let before = self.references;
        let (height, value) = self.value_written(text, depth, read)?;
        let found = InAValue {
            height,
            references: self.references.saturating_sub(before),
            text: value.map(Rc::new),
        };
        if let Some(entity) = self.parameters.get_mut(name) {
            entity.in_a_value = Some(found.clone());
        }
        Ok(found)
    }

    fn value_written(
        &mut self,
        written: &Rc<Vec<u8>>,
        depth: u32,
        read: u64,
    ) -> Result<(u32, Option<Value>), Stopped> {
        if depth > DEEPEST_ENTITY {
            return Err(Stopped::IllFormed);
        }
        self.bytes_are_read(written.len())?;
        let mut value = Value {
            bytes: Vec::new(),
            room: self.memory.growing_room(),
        };
        let mut height = 0u32;
        let mut rest = Input::of(Rc::clone(written));
        while rest.left() > 0 {
            if rest.starts_with(b"&#") {
                let number = rest.number_of_a_character_in_a_value()?;
                let character = char::from_u32(number).ok_or(Stopped::IllFormed)?;
                value.add(character.encode_utf8(&mut [0; 4]).as_bytes())?;
            } else if rest.passed(b"%") {
                let name = rest.name_or_ill_formed()?;
                rest.passed_or_ill_formed(b";")?;
                let name = rest.bytes_in(name).to_vec();
                let referred = self.declared(Kind::Parameter, &name, Within::AnyOtherText)?;
                self.elsewhere.by_parameters = true;
                match referred {
                    Referred::Declared {
                        stands_for: StandsFor::Text(text),
                        ..
                    } => {
                        let deeper = depth.saturating_add(1);
                        self.check_a_parameter(&name, &text, deeper, read, u64::MAX)?;
                        let met = self.checked_with(Kind::Parameter, &name);
                        self.references = self.references.saturating_add(met);
                        let nested = self.value_of_a_parameter(&name, &text, deeper, read)?;
                        height = height.max(nested.height.saturating_add(1));
                        let Some(nested) = nested.text else {
                            return Ok((height, None));
                        };
                        self.has_not_grown_too_long(value.length(), nested.length(), read)?;
                        self.bytes_are_read(nested.bytes.len())?;
                        value.add(&nested.bytes)?;
                    }
                    Referred::Declared { .. } => return Ok((height, None)),
                    Referred::NothingDeclared | Referred::ACharacter => {}
                }
            } else {
                let plain = rest
                    .rest()
                    .iter()
                    .skip(1)
                    .take_while(|byte| !matches!(byte, b'&' | b'%'))
                    .count()
                    .saturating_add(1);
                value.add(rest.rest().get(..plain).unwrap_or_default())?;
                rest.pass(plain);
            }
        }
        Ok((height, Some(value)))
    }
}

struct Value {
    bytes: Vec<u8>,
    room: GrowingRoom,
}

impl Value {
    fn length(&self) -> u64 {
        u64::try_from(self.bytes.len()).unwrap_or(u64::MAX)
    }

    fn add(&mut self, more: &[u8]) -> Result<(), Stopped> {
        held_with(&mut self.bytes, &mut self.room, more.len())?;
        self.bytes.extend_from_slice(more);
        Ok(())
    }
}

const fn are_not_too_many(references: u64, read: u64) -> Result<(), Stopped> {
    if references.saturating_mul(REFERENCES_TIMES)
        >= read.saturating_mul(MOST_REFERENCES_FOR_EACH_BYTE_READ)
    {
        Err(Stopped::IllFormed)
    } else {
        Ok(())
    }
}

const fn stands_for_a_character(name: &[u8]) -> bool {
    matches!(name, b"amp" | b"lt" | b"gt" | b"quot" | b"apos")
}
