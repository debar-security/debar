use std::borrow::Cow;
use std::rc::Rc;

use crate::xml_attributes::is_space;
use crate::xml_definitions::{AttributeDeclaration, Definitions};
use crate::xml_entities::{MOST_ENTITIES_WITHIN_ONE_ANOTHER, Stated};
use crate::xml_markup::{COMMENT, COMMENT_END, INSTRUCTION, INSTRUCTION_END, MarkupDamage};

const ENTITY_DECLARATION: &str = "<!ENTITY";
const ATTRIBUTE_DECLARATION: &str = "<!ATTLIST";
const OTHER_DECLARATION: &str = "<!";
const SYSTEM_IDENTIFIER: &str = "SYSTEM";
const PUBLIC_IDENTIFIER: &str = "PUBLIC";
const PARAMETER_ENTITY: &str = "%";
const LEAST_BYTES_ENTITIES_MAY_ADD: usize = 64 * 1024;
const THE_DEFINITION: MarkupDamage = MarkupDamage::EndsWithin("the document type definition");

pub struct DefinitionDamage {
    pub at: usize,
    pub damage: MarkupDamage,
}

pub fn read_type_definition<'t>(
    text: &'t str,
    definitions: &mut Definitions<'t>,
) -> Result<usize, DefinitionDamage> {
    let mut reader = DefinitionReader {
        document: text,
        at: 0,
        entities: Vec::new(),
        bytes_entities_may_add: text.len().max(LEAST_BYTES_ENTITIES_MAY_ADD),
        definitions,
    };
    match reader.read_all() {
        Ok(()) => Ok(reader.at),
        Err(damage) => Err(DefinitionDamage {
            at: reader.at,
            damage,
        }),
    }
}

struct EntityBeingRead {
    text: Rc<str>,
    at: usize,
}

struct DefinitionReader<'t, 'd> {
    document: &'t str,
    at: usize,
    entities: Vec<EntityBeingRead>,
    bytes_entities_may_add: usize,
    definitions: &'d mut Definitions<'t>,
}

enum Word<'t> {
    Plain(Cow<'t, str>),
    Quoted(Cow<'t, str>),
    End,
}

impl Word<'_> {
    fn is(&self, plain: &str) -> bool {
        matches!(self, Self::Plain(word) if word == plain)
    }
}

impl<'t> DefinitionReader<'t, '_> {
    fn read_all(&mut self) -> Result<(), MarkupDamage> {
        let mut literals_to_name_another = 0_u32;
        loop {
            match self.next_word()? {
                Word::End => return Ok(()),
                Word::Quoted(_) => {
                    if literals_to_name_another == 1 {
                        self.definitions.entities.expect_definitions_elsewhere();
                    }
                    literals_to_name_another = literals_to_name_another.saturating_sub(1);
                }
                Word::Plain(word) => match word.as_ref() {
                    "[" => self.read_declarations()?,
                    SYSTEM_IDENTIFIER => literals_to_name_another = 1,
                    PUBLIC_IDENTIFIER => literals_to_name_another = 2,
                    _ => {}
                },
            }
        }
    }

    fn read_declarations(&mut self) -> Result<(), MarkupDamage> {
        loop {
            self.skip_spaces();
            let rest = self.rest();
            if rest.starts_with(PARAMETER_ENTITY) {
                self.enter_the_entity_named_here()?;
            } else if rest.starts_with(COMMENT) {
                self.pass_over(COMMENT, COMMENT_END, "a comment")?;
            } else if rest.starts_with(INSTRUCTION) {
                self.pass_over(INSTRUCTION, INSTRUCTION_END, "a processing instruction")?;
            } else if rest.starts_with(ENTITY_DECLARATION) {
                self.move_by(ENTITY_DECLARATION.len());
                self.read_entity()?;
            } else if rest.starts_with(ATTRIBUTE_DECLARATION) {
                self.move_by(ATTRIBUTE_DECLARATION.len());
                self.read_attributes()?;
            } else if rest.starts_with(OTHER_DECLARATION) {
                self.move_by(OTHER_DECLARATION.len());
                self.pass_over_the_declaration()?;
            } else if rest.starts_with(']') && self.entities.is_empty() {
                self.move_by(1);
                return Ok(());
            } else if rest.is_empty() {
                return Err(THE_DEFINITION);
            } else {
                return Err(MarkupDamage::DeclarationNotWritten);
            }
        }
    }

    fn rest(&self) -> &str {
        match self.entities.last() {
            Some(entity) => entity.text.get(entity.at..),
            None => self.document.get(self.at..),
        }
        .unwrap_or_default()
    }

    fn move_by(&mut self, bytes: usize) {
        let at = match self.entities.last_mut() {
            Some(entity) => &mut entity.at,
            None => &mut self.at,
        };
        *at = at.saturating_add(bytes);
    }

    fn take(&mut self, bytes: usize) -> Cow<'t, str> {
        let taken = if self.entities.is_empty() {
            let rest = self.document.get(self.at..).unwrap_or_default();
            Cow::Borrowed(rest.get(..bytes).unwrap_or_default())
        } else {
            Cow::Owned(self.rest().get(..bytes).unwrap_or_default().to_owned())
        };
        self.move_by(bytes);
        taken
    }

    fn skip_spaces(&mut self) {
        loop {
            let rest = self.rest();
            let spaces = rest
                .len()
                .saturating_sub(rest.trim_start_matches(is_space).len());
            let is_read = spaces == rest.len();
            self.move_by(spaces);
            if !is_read || self.entities.pop().is_none() {
                return;
            }
        }
    }

    fn skip_to_the_next_word(&mut self) -> Result<(), MarkupDamage> {
        loop {
            self.skip_spaces();
            let names_an_entity = !self.entities.is_empty()
                && self
                    .rest()
                    .strip_prefix(PARAMETER_ENTITY)
                    .is_some_and(|named| !named.starts_with(is_space));
            if !names_an_entity {
                return Ok(());
            }
            self.enter_the_entity_named_here()?;
        }
    }

    fn enter_the_entity_named_here(&mut self) -> Result<(), MarkupDamage> {
        let (name, after) = parameter_entity_named_at_the_start_of(self.rest())
            .ok_or(MarkupDamage::DeclarationNotWritten)?;
        let length = self.rest().len().saturating_sub(after.len());
        let name = name.to_owned();
        let declarations = self.definitions.declarations_in(&name)?;
        self.move_by(length);
        if let Some(text) = declarations {
            if self.entities.len() >= MOST_ENTITIES_WITHIN_ONE_ANOTHER {
                return Err(MarkupDamage::EntitiesTooDeep);
            }
            self.count_as_added(text.len())?;
            self.entities.push(EntityBeingRead { text, at: 0 });
        }
        Ok(())
    }

    fn count_as_added(&mut self, bytes: usize) -> Result<(), MarkupDamage> {
        self.bytes_entities_may_add = self
            .bytes_entities_may_add
            .checked_sub(bytes)
            .ok_or(MarkupDamage::EntitiesTooLong)?;
        Ok(())
    }

    fn pass_over(
        &mut self,
        start: &str,
        end: &str,
        named: &'static str,
    ) -> Result<(), MarkupDamage> {
        let length = self
            .rest()
            .get(start.len()..)
            .and_then(|inside| inside.find(end))
            .ok_or(MarkupDamage::EndsWithin(named))?;
        self.move_by(start.len().saturating_add(length).saturating_add(end.len()));
        Ok(())
    }

    fn pass_over_the_declaration(&mut self) -> Result<(), MarkupDamage> {
        while !matches!(self.next_word()?, Word::End) {}
        Ok(())
    }

    fn read_entity(&mut self) -> Result<(), MarkupDamage> {
        self.skip_spaces();
        let is_of_parameters = self.rest().starts_with(PARAMETER_ENTITY)
            && self
                .rest()
                .get(PARAMETER_ENTITY.len()..)
                .is_some_and(|after| after.starts_with(is_space));
        if is_of_parameters {
            self.move_by(PARAMETER_ENTITY.len());
        }
        let Word::Plain(name) = self.next_word()? else {
            return Err(MarkupDamage::DeclarationNotWritten);
        };
        let stated = match self.next_word()? {
            Word::Quoted(literal) => self
                .with_parameter_entities(literal)?
                .with_characters_for_numbers(),
            Word::Plain(word) if matches!(word.as_ref(), SYSTEM_IDENTIFIER | PUBLIC_IDENTIFIER) => {
                Stated::Outside
            }
            Word::Plain(_) => Stated::NotWritten,
            Word::End => return Err(MarkupDamage::DeclarationNotWritten),
        };
        if is_of_parameters {
            self.definitions.define_parameter_entity(name, stated);
        } else {
            self.definitions.entities.define(name, stated);
        }
        self.pass_over_the_declaration()
    }

    fn with_parameter_entities(
        &mut self,
        literal: Cow<'t, str>,
    ) -> Result<Stated<Cow<'t, str>>, MarkupDamage> {
        if !literal.contains(PARAMETER_ENTITY) {
            Ok(Stated::Here(literal))
        } else if self.entities.is_empty() {
            Ok(Stated::NotWritten)
        } else {
            let value = self.with_those_within(&literal, 0)?;
            Ok(Stated::Here(Cow::Owned(value)))
        }
    }

    fn with_those_within(&mut self, literal: &str, within: usize) -> Result<String, MarkupDamage> {
        if !literal.contains(PARAMETER_ENTITY) {
            return Ok(literal.to_owned());
        }
        if within >= MOST_ENTITIES_WITHIN_ONE_ANOTHER {
            return Err(MarkupDamage::EntitiesTooDeep);
        }
        let mut value = String::new();
        let mut rest = literal;
        while let Some(at) = rest.find(PARAMETER_ENTITY) {
            let (before, from_the_name) = rest.split_at_checked(at).unwrap_or_default();
            value.push_str(before);
            let (name, after) = parameter_entity_named_at_the_start_of(from_the_name)
                .ok_or(MarkupDamage::DeclarationNotWritten)?;
            if let Some(text) = self.definitions.declarations_in(name)? {
                self.count_as_added(text.len())?;
                value.push_str(&self.with_those_within(&text, within.saturating_add(1))?);
            }
            rest = after;
        }
        value.push_str(rest);
        Ok(value)
    }

    fn read_attributes(&mut self) -> Result<(), MarkupDamage> {
        let Word::Plain(element) = self.next_word()? else {
            return Err(MarkupDamage::DeclarationNotWritten);
        };
        let mut declarations = Vec::new();
        loop {
            let name = match self.next_word()? {
                Word::End => {
                    self.definitions.define_attributes(element, declarations);
                    return Ok(());
                }
                Word::Plain(name) => name,
                Word::Quoted(_) => return Err(MarkupDamage::DeclarationNotWritten),
            };
            let is_text = self.read_attribute_type()?;
            let mut default = self.next_word()?;
            if default.is("#FIXED") {
                default = self.next_word()?;
            }
            let default = match default {
                Word::Quoted(value) => Some(value),
                Word::Plain(word) if matches!(word.as_ref(), "#REQUIRED" | "#IMPLIED") => None,
                Word::Plain(_) | Word::End => return Err(MarkupDamage::DeclarationNotWritten),
            };
            declarations.push(AttributeDeclaration {
                name,
                is_text,
                default,
            });
        }
    }

    fn read_attribute_type(&mut self) -> Result<bool, MarkupDamage> {
        let mut kind = self.next_word()?;
        if kind.is("NOTATION") {
            kind = self.next_word()?;
        }
        if !kind.is("(") {
            return match kind {
                Word::Plain(named) => Ok(named == "CDATA"),
                Word::Quoted(_) | Word::End => Err(MarkupDamage::DeclarationNotWritten),
            };
        }
        loop {
            match self.next_word()? {
                Word::Plain(choice) if choice == ")" => return Ok(false),
                Word::Plain(_) => {}
                Word::Quoted(_) | Word::End => return Err(MarkupDamage::DeclarationNotWritten),
            }
        }
    }

    fn next_word(&mut self) -> Result<Word<'t>, MarkupDamage> {
        self.skip_to_the_next_word()?;
        let rest = self.rest();
        match rest.chars().next().ok_or(THE_DEFINITION)? {
            '>' => {
                self.move_by(1);
                Ok(Word::End)
            }
            quote @ ('"' | '\'') => {
                let length = rest
                    .get(1..)
                    .and_then(|quoted| quoted.find(quote))
                    .ok_or(THE_DEFINITION)?;
                self.move_by(1);
                let literal = self.take(length);
                self.move_by(1);
                Ok(Word::Quoted(literal))
            }
            '(' | ')' | '|' | '[' | '%' => Ok(Word::Plain(self.take(1))),
            _ => {
                let length = rest.find(ends_a_word).unwrap_or(rest.len());
                Ok(Word::Plain(self.take(length)))
            }
        }
    }
}

fn parameter_entity_named_at_the_start_of(text: &str) -> Option<(&str, &str)> {
    let named = text.strip_prefix(PARAMETER_ENTITY)?;
    let end = named.find(|character| character == ';' || ends_a_word(character))?;
    let (name, rest) = named.split_at_checked(end)?;
    let after = rest.strip_prefix(';')?;
    (!name.is_empty()).then_some((name, after))
}

const fn ends_a_word(character: char) -> bool {
    is_space(character) || matches!(character, '>' | '"' | '\'' | '(' | ')' | '|' | '[')
}
