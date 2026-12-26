use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;

pub const MOST_ENTITIES_WITHIN_ONE_ANOTHER: usize = 40;
const LONGEST_VALUE: usize = 256;
const SPACES_KEPT_OF_A_RUN: &str = "  ";
const NAMESPACE_ATTRIBUTE_START: &str = "xmlns:";

pub enum Reference<'t> {
    Character(char),
    Entity(&'t str),
}

pub fn reference_at_the_start_of(text: &str) -> Option<(Reference<'_>, &str)> {
    let named = text.strip_prefix('&')?;
    let end = named.find(|character: char| {
        matches!(character, ';' | '&' | '<') || character.is_ascii_whitespace()
    })?;
    let (name, rest) = named.split_at_checked(end)?;
    let rest = rest.strip_prefix(';')?;
    if name.is_empty() {
        return None;
    }
    let reference = match name.strip_prefix('#') {
        Some(number) => Reference::Character(numbered(number)),
        None => predefined(name).map_or(Reference::Entity(name), Reference::Character),
    };
    Some((reference, rest))
}

fn numbered(number: &str) -> char {
    let value = match number.strip_prefix('x') {
        Some(hexadecimal) => u32::from_str_radix(hexadecimal, 16),
        None => number.parse(),
    };
    value
        .ok()
        .and_then(char::from_u32)
        .unwrap_or(char::REPLACEMENT_CHARACTER)
}

fn predefined(name: &str) -> Option<char> {
    match name {
        "lt" => Some('<'),
        "gt" => Some('>'),
        "amp" => Some('&'),
        "apos" => Some('\''),
        "quot" => Some('"'),
        _ => None,
    }
}

enum Entity<'t> {
    Declared(Cow<'t, str>),
    External,
    BeingExpanded,
    Expanded(Option<String>),
}

pub struct AttributeDeclaration<'t> {
    pub name: Cow<'t, str>,
    pub is_text: bool,
    pub default: Option<Cow<'t, str>>,
}

struct Attribute {
    is_text: bool,
    default: Option<String>,
}

#[derive(Default)]
struct Element<'t> {
    attributes: BTreeMap<Cow<'t, str>, Attribute>,
    given_prefixes: Option<GivenPrefixes>,
}

pub type GivenPrefixes = Rc<BTreeSet<String>>;

#[derive(Default)]
pub struct Definitions<'t> {
    entities: BTreeMap<Cow<'t, str>, Entity<'t>>,
    declarations: BTreeMap<Cow<'t, str>, Option<Rc<str>>>,
    elements: BTreeMap<Cow<'t, str>, Element<'t>>,
}

impl<'t> Definitions<'t> {
    pub fn define_entity(&mut self, name: Cow<'t, str>, literal: Option<Cow<'t, str>>) {
        self.entities
            .entry(name)
            .or_insert_with(|| literal.map_or(Entity::External, Entity::Declared));
    }

    pub fn define_parameter_entity(&mut self, name: Cow<'t, str>, literal: Option<&str>) {
        self.declarations.entry(name).or_insert_with(|| {
            literal
                .and_then(with_characters_for_their_numbers)
                .map(Rc::from)
        });
    }

    pub fn declarations_in(&self, parameter_entity: &str) -> Option<Rc<str>> {
        self.declarations.get(parameter_entity)?.clone()
    }

    pub fn define_attributes(
        &mut self,
        element: Cow<'t, str>,
        declarations: Vec<AttributeDeclaration<'t>>,
    ) {
        let mut defined = self.elements.remove(&element).unwrap_or_default();
        for AttributeDeclaration {
            name,
            is_text,
            default,
        } in declarations
        {
            if defined.attributes.contains_key(&name) {
                continue;
            }
            if default.is_some()
                && let Some(prefix) = name.strip_prefix(NAMESPACE_ATTRIBUTE_START)
            {
                Rc::make_mut(defined.given_prefixes.get_or_insert_default())
                    .insert(prefix.to_owned());
            }
            let default = default
                .and_then(|default| self.normalised(&default, is_text))
                .filter(|default| is_text || holds_tokens_only(default));
            defined
                .attributes
                .insert(name, Attribute { is_text, default });
        }
        self.elements.insert(element, defined);
    }

    pub fn prefixes_given_to(&self, element: &str) -> Option<GivenPrefixes> {
        self.elements.get(element)?.given_prefixes.clone()
    }

    pub fn attribute_value(
        &mut self,
        element: &str,
        attribute: &str,
        written: Option<&str>,
    ) -> Option<String> {
        let definition = self
            .elements
            .get(element)
            .and_then(|element| element.attributes.get(attribute));
        match written {
            Some(written) => {
                let is_text = definition.is_none_or(|definition| definition.is_text);
                self.normalised(written, is_text)
            }
            None => definition?.default.clone(),
        }
    }

    fn normalised(&mut self, literal: &str, is_text: bool) -> Option<String> {
        if is_text {
            return self.expanded(literal, 0);
        }
        let trimmed = literal.trim_matches(|character: char| character.is_ascii_whitespace());
        self.expanded(trimmed, 0)
            .map(|value| value.trim_matches(' ').to_owned())
    }

    fn expanded(&mut self, literal: &str, within: usize) -> Option<String> {
        let mut value = String::new();
        let mut rest = literal;
        loop {
            let at = rest.find('&').unwrap_or(rest.len());
            let (before, from_the_reference) = rest.split_at_checked(at)?;
            append(
                &mut value,
                before.chars().map(|character| {
                    if character.is_ascii_whitespace() {
                        ' '
                    } else {
                        character
                    }
                }),
            )?;
            if from_the_reference.is_empty() {
                return Some(value);
            }
            let (reference, after) = reference_at_the_start_of(from_the_reference)?;
            match reference {
                Reference::Character(character) => append(&mut value, [character])?,
                Reference::Entity(name) => {
                    let expansion = self.expansion_of(name, within.saturating_add(1))?;
                    append(&mut value, expansion.chars())?;
                }
            }
            rest = after;
        }
    }

    fn expansion_of(&mut self, name: &str, within: usize) -> Option<String> {
        if within > MOST_ENTITIES_WITHIN_ONE_ANOTHER {
            return None;
        }
        let entity = self.entities.get_mut(name)?;
        let expansion = match std::mem::replace(entity, Entity::BeingExpanded) {
            Entity::Declared(literal) => with_characters_for_their_numbers(&literal)
                .and_then(|literal| self.expanded(&literal, within)),
            Entity::Expanded(expansion) => expansion,
            Entity::External | Entity::BeingExpanded => None,
        };
        if let Some(entity) = self.entities.get_mut(name) {
            *entity = Entity::Expanded(expansion.clone());
        }
        expansion
    }
}

fn holds_tokens_only(value: &str) -> bool {
    value.chars().all(|character| {
        !character.is_ascii()
            || character.is_ascii_alphanumeric()
            || matches!(character, ' ' | '.' | '-' | '_' | ':')
    })
}

fn append(value: &mut String, characters: impl IntoIterator<Item = char>) -> Option<()> {
    for character in characters {
        if character == ' ' && value.ends_with(SPACES_KEPT_OF_A_RUN) {
            continue;
        }
        value.push(character);
        if value.len() > LONGEST_VALUE {
            return None;
        }
    }
    Some(())
}

fn with_characters_for_their_numbers(literal: &str) -> Option<String> {
    let mut value = String::new();
    let mut rest = literal;
    while let Some(at) = rest.find("&#") {
        let (before, from_the_reference) = rest.split_at_checked(at)?;
        value.push_str(before);
        let (reference, after) = reference_at_the_start_of(from_the_reference)?;
        if let Reference::Character(character) = reference {
            value.push(character);
        }
        rest = after;
    }
    value.push_str(rest);
    Some(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn value_of_entities_doubling(times: usize) -> Option<String> {
        let mut definitions = Definitions::default();
        definitions.define_entity("e0".into(), Some("x".into()));
        for doubling in 1..=times {
            let inner = doubling.saturating_sub(1);
            definitions.define_entity(
                format!("e{doubling}").into(),
                Some(format!("&e{inner};&e{inner};").into()),
            );
        }
        let written = format!("&e{times};");
        definitions.normalised(&written, true)
    }

    #[test]
    fn entities_that_multiply_give_no_value_longer_than_256_bytes() {
        assert_eq!(value_of_entities_doubling(8), Some("x".repeat(256)));
        let mut definitions = Definitions::default();
        assert_eq!(definitions.normalised(&"x".repeat(257), true), None);
        for times in 9..=12 {
            assert_eq!(value_of_entities_doubling(times), None);
        }
    }
}
