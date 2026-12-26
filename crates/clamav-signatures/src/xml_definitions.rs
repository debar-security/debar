use std::collections::BTreeMap;

const MOST_ENTITIES_WITHIN_ONE_ANOTHER: usize = 40;
const LONGEST_VALUE: usize = 256;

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
    Declared(&'t str),
    External,
    Expanded(Option<String>),
}

struct Attribute {
    is_text: bool,
    default: Option<String>,
}

#[derive(Default)]
pub struct Definitions<'t> {
    entities: BTreeMap<&'t str, Entity<'t>>,
    attributes: BTreeMap<(&'t str, &'t str), Attribute>,
}

impl<'t> Definitions<'t> {
    pub fn define_entity(&mut self, name: &'t str, literal: Option<&'t str>) {
        self.entities
            .entry(name)
            .or_insert(literal.map_or(Entity::External, Entity::Declared));
    }

    pub fn define_attribute(
        &mut self,
        element: &'t str,
        attribute: &'t str,
        is_text: bool,
        default: Option<&'t str>,
    ) {
        if self.attributes.contains_key(&(element, attribute)) {
            return;
        }
        let default = default.and_then(|default| self.normalised(default, is_text));
        self.attributes
            .insert((element, attribute), Attribute { is_text, default });
    }

    pub fn attribute_value(
        &mut self,
        element: &'t str,
        attribute: &'t str,
        written: Option<&'t str>,
    ) -> Option<String> {
        let definition = self.attributes.get(&(element, attribute));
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
            if value.len().saturating_add(before.len()) > LONGEST_VALUE {
                return None;
            }
            push_with_spaces(&mut value, before);
            if from_the_reference.is_empty() {
                return Some(value);
            }
            let (reference, after) = reference_at_the_start_of(from_the_reference)?;
            match reference {
                Reference::Character(character) => value.push(character),
                Reference::Entity(name) => {
                    value.push_str(&self.expansion_of(name, within.saturating_add(1))?);
                }
            }
            rest = after;
        }
    }

    fn expansion_of(&mut self, name: &str, within: usize) -> Option<String> {
        if within > MOST_ENTITIES_WITHIN_ONE_ANOTHER {
            return None;
        }
        let literal = match self.entities.get(name)? {
            Entity::Declared(literal) => *literal,
            Entity::External => return None,
            Entity::Expanded(value) => return value.clone(),
        };
        let expansion = with_characters_for_their_numbers(literal)
            .and_then(|literal| self.expanded(&literal, within));
        if let Some(entity) = self.entities.get_mut(name) {
            *entity = Entity::Expanded(expansion.clone());
        }
        expansion
    }
}

fn push_with_spaces(value: &mut String, text: &str) {
    value.extend(text.chars().map(|character| {
        if character.is_ascii_whitespace() {
            ' '
        } else {
            character
        }
    }));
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
