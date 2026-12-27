use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};

use crate::document_text::is_forbidden;
use crate::xml_markup::MarkupDamage;

pub const MOST_ENTITIES_WITHIN_ONE_ANOTHER: usize = 40;
const LONGEST_VALUE: usize = 256;
const SPACES_KEPT_OF_A_RUN: &str = "  ";
const REFERENCE: char = '&';
const NUMBER: char = '#';

#[derive(Clone, Copy)]
pub enum Piece<'t> {
    Text,
    Number(char),
    Predefined(char),
    Entity(&'t str),
    NoCharacter,
    NoReference,
}

pub struct Pieces<'t>(pub &'t str);

impl<'t> Iterator for Pieces<'t> {
    type Item = (Piece<'t>, &'t str);

    fn next(&mut self) -> Option<Self::Item> {
        let (piece, length) = match self.0.find(REFERENCE) {
            Some(0) => reference_at_the_start_of(self.0),
            Some(at) => (Piece::Text, at),
            None if self.0.is_empty() => return None,
            None => (Piece::Text, self.0.len()),
        };
        let (written, rest) = self.0.split_at_checked(length)?;
        self.0 = rest;
        Some((piece, written))
    }
}

pub fn reference_at_the_start_of(text: &str) -> (Piece<'_>, usize) {
    let named = text.get(REFERENCE.len_utf8()..).unwrap_or_default();
    let read = named
        .find(|character: char| {
            matches!(character, ';' | '&' | '<') || character.is_ascii_whitespace()
        })
        .and_then(|end| named.split_at_checked(end))
        .filter(|(_, rest)| rest.starts_with(';'))
        .and_then(|(name, _)| Some((piece_named(name)?, name.len().saturating_add("&;".len()))));
    match read {
        Some(reference) => reference,
        None if named.starts_with(NUMBER) => (Piece::NoCharacter, REFERENCE.len_utf8()),
        None => (Piece::NoReference, REFERENCE.len_utf8()),
    }
}

fn piece_named(name: &str) -> Option<Piece<'_>> {
    if name.starts_with(NUMBER) {
        return numbered(name).map(Piece::Number);
    }
    is_name(name).then(|| predefined(name).map_or(Piece::Entity(name), Piece::Predefined))
}

fn is_name(text: &str) -> bool {
    let is_part_of_one = |character: char| {
        !character.is_ascii()
            || character.is_ascii_alphanumeric()
            || matches!(character, '.' | '-' | '_' | ':')
    };
    text.starts_with(|first: char| {
        is_part_of_one(first) && !first.is_ascii_digit() && !matches!(first, '.' | '-')
    }) && text.chars().all(is_part_of_one)
}

fn numbered(name: &str) -> Option<char> {
    let number = name.strip_prefix(NUMBER)?;
    let value = match number.strip_prefix('x') {
        Some(hexadecimal) => u32::from_str_radix(hexadecimal, 16),
        None => number.parse(),
    };
    value
        .ok()
        .and_then(char::from_u32)
        .filter(|character| !is_forbidden(*character))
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

pub fn with_characters_for_references(text: &str) -> Result<String, MarkupDamage> {
    let mut resolved = String::new();
    for (piece, written) in Pieces(text) {
        match piece {
            Piece::Text | Piece::Entity(_) => resolved.push_str(written),
            Piece::Number(character) | Piece::Predefined(character) => resolved.push(character),
            Piece::NoCharacter | Piece::NoReference => {
                return Err(MarkupDamage::ReferenceNotWritten);
            }
        }
    }
    Ok(resolved)
}

pub enum Stated<T> {
    Here(T),
    Outside,
    NotWritten,
}

impl Stated<Cow<'_, str>> {
    pub fn with_characters_for_numbers(self) -> Self {
        let Self::Here(literal) = self else {
            return self;
        };
        if !literal.contains("&#") {
            return Self::Here(literal);
        }
        let mut value = String::new();
        for (piece, written) in Pieces(&literal) {
            match piece {
                Piece::Number(character) => value.push(character),
                Piece::NoCharacter => return Self::NotWritten,
                Piece::Text | Piece::Predefined(_) | Piece::Entity(_) | Piece::NoReference => {
                    value.push_str(written);
                }
            }
        }
        Self::Here(Cow::Owned(value))
    }
}

#[derive(Clone, Copy)]
enum NoValue {
    LongerThanAnyName,
    Damage(MarkupDamage),
}

impl From<MarkupDamage> for NoValue {
    fn from(damage: MarkupDamage) -> Self {
        Self::Damage(damage)
    }
}

enum Entity<'t> {
    Stated {
        text: Stated<Cow<'t, str>>,
        is_used_before: bool,
    },
    BeingExpanded,
    Expanded(Result<String, NoValue>),
}

impl Entity<'_> {
    const fn is_outside(&self) -> bool {
        matches!(
            self,
            Self::Stated {
                text: Stated::Outside,
                ..
            }
        )
    }
}

#[derive(Clone, Copy)]
enum Outside {
    HasNoValue,
    IsPassedOver,
}

pub struct Entities<'t> {
    named: BTreeMap<Cow<'t, str>, Entity<'t>>,
    is_standalone: bool,
    has_definitions_elsewhere: bool,
}

impl<'t> Entities<'t> {
    pub const fn of_a_document(is_standalone: bool) -> Self {
        Self {
            named: BTreeMap::new(),
            is_standalone,
            has_definitions_elsewhere: false,
        }
    }

    pub const fn expect_definitions_elsewhere(&mut self) {
        self.has_definitions_elsewhere = true;
    }

    pub const fn pass_over_one_not_declared(&self) -> Result<(), MarkupDamage> {
        if self.has_definitions_elsewhere && !self.is_standalone {
            Ok(())
        } else {
            Err(MarkupDamage::EntityNotDeclared)
        }
    }

    pub fn define(&mut self, name: Cow<'t, str>, stated: Stated<Cow<'t, str>>) {
        self.named.entry(name).or_insert(Entity::Stated {
            text: stated,
            is_used_before: false,
        });
    }

    pub fn use_those_in(&mut self, text: &str) {
        let mut used = entities_in(text);
        while let Some(name) = used.pop_first() {
            if let Some(Entity::Stated {
                text: Stated::Here(text),
                is_used_before,
            }) = self.named.get_mut(name.as_str())
                && !*is_used_before
            {
                *is_used_before = true;
                used.append(&mut entities_in(text));
            }
        }
    }

    pub fn without_the_undeclared<'l>(
        &self,
        literal: &'l str,
    ) -> Result<Cow<'l, str>, MarkupDamage> {
        if !literal.contains(REFERENCE) {
            return Ok(Cow::Borrowed(literal));
        }
        let mut value = String::new();
        for (piece, written) in Pieces(literal) {
            match piece {
                Piece::Entity(name) if !self.named.contains_key(name) => {
                    self.pass_over_one_not_declared()?;
                }
                Piece::NoCharacter | Piece::NoReference => {
                    return Err(MarkupDamage::ReferenceNotWritten);
                }
                Piece::Text | Piece::Number(_) | Piece::Predefined(_) | Piece::Entity(_) => {
                    value.push_str(written);
                }
            }
        }
        Ok(Cow::Owned(value))
    }

    pub fn value_a_name_may_have(
        &mut self,
        literal: &str,
        is_text: bool,
    ) -> Result<Option<String>, MarkupDamage> {
        let outside = Outside::HasNoValue;
        match self.expanded(without_spaces_around(literal, is_text), 0, outside) {
            Ok(value) if is_text => Ok(Some(value)),
            Ok(value) => Ok(Some(value.trim_matches(' ').to_owned())),
            Err(NoValue::LongerThanAnyName) => Ok(None),
            Err(NoValue::Damage(damage)) => Err(damage),
        }
    }

    fn expanded(
        &mut self,
        literal: &str,
        within: usize,
        outside: Outside,
    ) -> Result<String, NoValue> {
        let mut value = String::new();
        for (piece, written) in Pieces(literal) {
            match piece {
                Piece::Text => append(&mut value, written.chars().map(with_a_space_for_any))?,
                Piece::Number(character) | Piece::Predefined(character) => {
                    append(&mut value, [character])?;
                }
                Piece::Entity(name) => {
                    let expansion = self.expansion_of(name, within.saturating_add(1), outside)?;
                    append(&mut value, expansion.chars())?;
                }
                Piece::NoCharacter | Piece::NoReference => {
                    return Err(MarkupDamage::ReferenceNotWritten.into());
                }
            }
        }
        Ok(value)
    }

    fn expansion_of(
        &mut self,
        name: &str,
        within: usize,
        outside: Outside,
    ) -> Result<String, NoValue> {
        let Some(entity) = self.named.get_mut(name) else {
            self.pass_over_one_not_declared()?;
            return Ok(String::new());
        };
        if within > MOST_ENTITIES_WITHIN_ONE_ANOTHER {
            return Err(MarkupDamage::EntitiesTooDeep.into());
        }
        if entity.is_outside() && matches!(outside, Outside::IsPassedOver) {
            return Ok(String::new());
        }
        let expansion = match std::mem::replace(entity, Entity::BeingExpanded) {
            Entity::Stated {
                text,
                is_used_before,
            } => match text {
                Stated::Here(literal) if is_used_before => {
                    self.expanded(&literal, within, Outside::IsPassedOver)
                }
                Stated::Here(literal) => self.expanded(&literal, within, outside),
                Stated::Outside => Err(MarkupDamage::EntityOutside.into()),
                Stated::NotWritten => Err(MarkupDamage::DeclarationNotWritten.into()),
            },
            Entity::BeingExpanded => Err(MarkupDamage::EntitiesTooDeep.into()),
            Entity::Expanded(expansion) => expansion,
        };
        if let Some(entity) = self.named.get_mut(name) {
            *entity = Entity::Expanded(expansion.clone());
        }
        expansion
    }
}

pub fn without_spaces_around(literal: &str, is_text: bool) -> &str {
    if is_text {
        literal
    } else {
        literal.trim_matches(|character: char| character.is_ascii_whitespace())
    }
}

fn entities_in(text: &str) -> BTreeSet<String> {
    Pieces(text)
        .filter_map(|(piece, _)| match piece {
            Piece::Entity(name) => Some(name.to_owned()),
            _ => None,
        })
        .collect()
}

const fn with_a_space_for_any(character: char) -> char {
    if character.is_ascii_whitespace() {
        ' '
    } else {
        character
    }
}

fn append(value: &mut String, characters: impl IntoIterator<Item = char>) -> Result<(), NoValue> {
    for character in characters {
        if character == ' ' && value.ends_with(SPACES_KEPT_OF_A_RUN) {
            continue;
        }
        value.push(character);
        if value.len() > LONGEST_VALUE {
            return Err(NoValue::LongerThanAnyName);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn value_of_entities_doubling(times: usize) -> Option<String> {
        let mut entities = Entities::of_a_document(true);
        entities.define("e0".into(), Stated::Here("x".into()));
        for doubling in 1..=times {
            let inner = doubling.saturating_sub(1);
            entities.define(
                format!("e{doubling}").into(),
                Stated::Here(format!("&e{inner};&e{inner};").into()),
            );
        }
        let written = format!("&e{times};");
        entities
            .value_a_name_may_have(&written, true)
            .ok()
            .flatten()
    }

    #[test]
    fn entities_that_multiply_give_no_value_longer_than_256_bytes() {
        assert_eq!(value_of_entities_doubling(8), Some("x".repeat(256)));
        let long = "x".repeat(257);
        let mut entities = Entities::of_a_document(true);
        assert_eq!(entities.value_a_name_may_have(&long, true), Ok(None));
        for times in 9..=12 {
            assert_eq!(value_of_entities_doubling(times), None);
        }
    }
}
