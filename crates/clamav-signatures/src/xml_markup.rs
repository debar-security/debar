use std::collections::BTreeMap;
use std::fmt;

use crate::xml_definitions::{Definitions, Reference, reference_at_the_start_of};

const MOST_ELEMENTS_WITHIN_ONE_ANOTHER: usize = 257;
const COMMENT: &str = "<!--";
const COMMENT_END: &str = "-->";
const LITERAL_TEXT: &str = "<![CDATA[";
const LITERAL_TEXT_END: &str = "]]>";
const INSTRUCTION: &str = "<?";
const INSTRUCTION_END: &str = "?>";
const TYPE_DEFINITION: &str = "<!DOCTYPE";
const ENTITY_DECLARATION: &str = "<!ENTITY";
const ATTRIBUTE_DECLARATION: &str = "<!ATTLIST";
const OTHER_DECLARATION: &str = "<!";
const NAMESPACE_ATTRIBUTE: &str = "xmlns";
const NAMESPACE_ATTRIBUTE_START: &str = "xmlns:";
const PREFIX_ALWAYS_DECLARED: &str = "xml";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MarkupDamage {
    EndsWithin(&'static str),
    NotMarkup,
    AttributeNotWritten,
    EndTagOfAnotherElement,
    DeclarationNotWritten,
    ElementsTooDeep,
}

impl fmt::Display for MarkupDamage {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EndsWithin(part) => write!(formatter, "the document ends within {part}"),
            Self::NotMarkup => formatter.write_str("a < that starts no markup"),
            Self::AttributeNotWritten => formatter.write_str("a tag with a malformed attribute"),
            Self::EndTagOfAnotherElement => {
                formatter.write_str("an end tag that does not close the element last opened")
            }
            Self::DeclarationNotWritten => {
                formatter.write_str("a malformed declaration in the document type definition")
            }
            Self::ElementsTooDeep => write!(
                formatter,
                "an element more than {MOST_ELEMENTS_WITHIN_ONE_ANOTHER} deep"
            ),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stopped {
    Damaged(usize, MarkupDamage),
    DefinitionNotRead,
}

#[derive(Clone, Copy)]
pub struct StartTag<'t> {
    pub local_name: &'t str,
    name: &'t str,
    attributes: &'t str,
}

pub enum Markup<'t> {
    Start(StartTag<'t>),
    End(&'t str),
    Text(&'t str),
    Other,
}

struct OpenElement<'t> {
    name: &'t str,
    prefixes: u32,
}

#[derive(Default)]
struct Prefixes<'t> {
    declared: Vec<&'t str>,
    in_scope: BTreeMap<&'t str, u32>,
}

impl<'t> Prefixes<'t> {
    fn declare(&mut self, prefix: &'t str) {
        self.declared.push(prefix);
        let declarations = self.in_scope.entry(prefix).or_insert(0);
        *declarations = declarations.saturating_add(1);
    }

    fn forget(&mut self, latest: u32) {
        for _ in 0..latest {
            if let Some(prefix) = self.declared.pop()
                && let Some(declarations) = self.in_scope.get_mut(prefix)
            {
                *declarations = declarations.saturating_sub(1);
                if *declarations == 0 {
                    self.in_scope.remove(prefix);
                }
            }
        }
    }

    fn local_name(&self, name: &'t str) -> &'t str {
        match name.split_once(':') {
            Some((prefix, local))
                if !local.is_empty()
                    && !local.contains(':')
                    && (prefix == PREFIX_ALWAYS_DECLARED || self.in_scope.contains_key(prefix)) =>
            {
                local
            }
            _ => name,
        }
    }
}

pub struct MarkupReader<'t> {
    text: &'t str,
    at: usize,
    open: Vec<OpenElement<'t>>,
    prefixes: Prefixes<'t>,
    definitions: Definitions<'t>,
}

impl<'t> MarkupReader<'t> {
    pub fn of(text: &'t str) -> Self {
        Self {
            text,
            at: 0,
            open: Vec::new(),
            prefixes: Prefixes::default(),
            definitions: Definitions::default(),
        }
    }

    pub fn next(&mut self) -> Result<Option<Markup<'t>>, Stopped> {
        let rest = self.rest();
        if rest.is_empty() {
            return self.end();
        }
        if !rest.starts_with('<') {
            let markup = self.text_or_entity(rest);
            return if self.rest().is_empty() {
                self.end()
            } else {
                Ok(Some(markup))
            };
        }
        let markup = if rest.starts_with(COMMENT) {
            self.pass_over(COMMENT, COMMENT_END, "a comment")?;
            Markup::Other
        } else if rest.starts_with(LITERAL_TEXT) {
            self.pass_over(LITERAL_TEXT, LITERAL_TEXT_END, "a CDATA section")?;
            Markup::Other
        } else if rest.starts_with(INSTRUCTION) {
            self.pass_over(INSTRUCTION, INSTRUCTION_END, "a processing instruction")?;
            Markup::Other
        } else if rest.starts_with(TYPE_DEFINITION) && self.open.is_empty() {
            self.read_type_definition()?;
            Markup::Other
        } else if let Some(name) = rest.strip_prefix("</") {
            self.end_tag(name)?
        } else {
            self.start_tag()?
        };
        Ok(Some(markup))
    }

    pub fn attribute(&mut self, tag: StartTag<'t>, name: &'static str) -> Option<String> {
        let written = Attributes(tag.attributes)
            .find(|(written, _)| *written == name)
            .map(|(_, value)| value);
        self.definitions.attribute_value(tag.name, name, written)
    }

    fn end(&self) -> Result<Option<Markup<'t>>, Stopped> {
        if self.open.is_empty() {
            Ok(None)
        } else {
            Err(self.damaged(MarkupDamage::EndsWithin("an element")))
        }
    }

    fn rest(&self) -> &'t str {
        self.text.get(self.at..).unwrap_or_default()
    }

    fn move_by(&mut self, bytes: usize) {
        self.at = self.at.saturating_add(bytes);
    }

    fn move_to(&mut self, rest: &'t str) {
        self.at = self.text.len().saturating_sub(rest.len());
    }

    fn damaged(&self, damage: MarkupDamage) -> Stopped {
        Stopped::Damaged(self.at, damage)
    }

    fn text_or_entity(&mut self, rest: &'t str) -> Markup<'t> {
        let mut unread = rest;
        let unread = loop {
            let Some(at) = unread.find(['<', '&']) else {
                break "";
            };
            unread = unread.get(at..).unwrap_or_default();
            unread = match reference_at_the_start_of(unread) {
                Some((Reference::Entity(_), after)) if unread.len() == rest.len() => {
                    self.move_to(after);
                    return Markup::Other;
                }
                Some((Reference::Character(_), after)) => after,
                None if unread.starts_with('&') => unread.strip_prefix('&').unwrap_or_default(),
                Some((Reference::Entity(_), _)) | None => break unread,
            };
        };
        let length = rest.len().saturating_sub(unread.len());
        self.move_by(length);
        Markup::Text(rest.get(..length).unwrap_or_default())
    }

    fn pass_over(&mut self, start: &str, end: &str, named: &'static str) -> Result<(), Stopped> {
        let inside = self.rest().get(start.len()..).unwrap_or_default();
        match inside.split_once(end) {
            Some((_, after)) => {
                self.move_to(after);
                Ok(())
            }
            None => Err(self.damaged(MarkupDamage::EndsWithin(named))),
        }
    }

    fn end_tag(&mut self, from_the_name: &'t str) -> Result<Markup<'t>, Stopped> {
        let Some((name, after)) = from_the_name.split_once('>') else {
            return Err(self.damaged(MarkupDamage::EndsWithin("a tag")));
        };
        let name = name.trim_end_matches(is_space);
        let Some(element) = self.open.pop_if(|element| element.name == name) else {
            return Err(self.damaged(MarkupDamage::EndTagOfAnotherElement));
        };
        let local_name = self.prefixes.local_name(name);
        self.prefixes.forget(element.prefixes);
        self.move_to(after);
        Ok(Markup::End(local_name))
    }

    fn start_tag(&mut self) -> Result<Markup<'t>, Stopped> {
        let named = self.rest().strip_prefix('<').unwrap_or_default();
        let (name, from_the_attributes) = name_at_the_start_of(named);
        if name.is_empty() || name.starts_with(['!', '&', '-', '.']) {
            return Err(self.damaged(MarkupDamage::NotMarkup));
        }
        if self.open.len() >= MOST_ELEMENTS_WITHIN_ONE_ANOTHER {
            return Err(self.damaged(MarkupDamage::ElementsTooDeep));
        }
        let mut attributes = Attributes(from_the_attributes);
        let mut prefixes = 0_u32;
        for (attribute, value) in attributes.by_ref() {
            if let Some(prefix) = attribute.strip_prefix(NAMESPACE_ATTRIBUTE_START)
                && !value.is_empty()
            {
                self.prefixes.declare(prefix);
                prefixes = prefixes.saturating_add(1);
            }
        }
        let after_the_attributes = attributes.0.trim_start_matches(is_space);
        let (is_empty, after) = if let Some(after) = after_the_attributes.strip_prefix("/>") {
            (true, after)
        } else if let Some(after) = after_the_attributes.strip_prefix('>') {
            (false, after)
        } else {
            return Err(self.damaged(if from_the_attributes.contains('>') {
                MarkupDamage::AttributeNotWritten
            } else {
                MarkupDamage::EndsWithin("a tag")
            }));
        };
        let tag = StartTag {
            local_name: self.prefixes.local_name(name),
            name,
            attributes: from_the_attributes,
        };
        if is_empty {
            self.prefixes.forget(prefixes);
        } else {
            self.open.push(OpenElement { name, prefixes });
        }
        self.move_to(after);
        Ok(Markup::Start(tag))
    }

    fn read_type_definition(&mut self) -> Result<(), Stopped> {
        self.move_by(TYPE_DEFINITION.len());
        loop {
            match self.next_word()? {
                Word::End => return Ok(()),
                Word::Plain("[") => self.read_internal_declarations()?,
                Word::Plain(_) | Word::Quoted(_) => {}
            }
        }
    }

    fn read_internal_declarations(&mut self) -> Result<(), Stopped> {
        loop {
            let rest = self.rest().trim_start_matches(is_space);
            self.move_to(rest);
            if rest.starts_with(']') {
                self.move_by(1);
                return Ok(());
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
            } else if rest.starts_with('%') {
                return Err(Stopped::DefinitionNotRead);
            } else if rest.is_empty() {
                return Err(self.damaged(MarkupDamage::EndsWithin("the document type definition")));
            } else {
                return Err(self.damaged(MarkupDamage::DeclarationNotWritten));
            }
        }
    }

    fn pass_over_the_declaration(&mut self) -> Result<(), Stopped> {
        while !matches!(self.next_word()?, Word::End) {}
        Ok(())
    }

    fn read_entity(&mut self) -> Result<(), Stopped> {
        if let Word::Plain(name) = self.next_word()?
            && name != "%"
        {
            match self.next_word()? {
                Word::Quoted(literal) => self.definitions.define_entity(name, Some(literal)),
                Word::Plain(_) => self.definitions.define_entity(name, None),
                Word::End => {
                    return Err(self.damaged(MarkupDamage::DeclarationNotWritten));
                }
            }
        }
        self.pass_over_the_declaration()
    }

    fn read_attributes(&mut self) -> Result<(), Stopped> {
        let Word::Plain(element) = self.next_word()? else {
            return Err(self.damaged(MarkupDamage::DeclarationNotWritten));
        };
        loop {
            let attribute = match self.next_word()? {
                Word::End => return Ok(()),
                Word::Plain(attribute) => attribute,
                Word::Quoted(_) => {
                    return Err(self.damaged(MarkupDamage::DeclarationNotWritten));
                }
            };
            let is_text = self.read_attribute_type()?;
            let default = match self.next_word()? {
                Word::Plain("#REQUIRED" | "#IMPLIED") => None,
                Word::Plain("#FIXED") => match self.next_word()? {
                    Word::Quoted(value) => Some(value),
                    Word::Plain(_) | Word::End => {
                        return Err(self.damaged(MarkupDamage::DeclarationNotWritten));
                    }
                },
                Word::Quoted(value) => Some(value),
                Word::Plain(_) | Word::End => {
                    return Err(self.damaged(MarkupDamage::DeclarationNotWritten));
                }
            };
            if default.is_some() && attribute.starts_with(NAMESPACE_ATTRIBUTE) {
                return Err(Stopped::DefinitionNotRead);
            }
            self.definitions
                .define_attribute(element, attribute, is_text, default);
        }
    }

    fn read_attribute_type(&mut self) -> Result<bool, Stopped> {
        let mut word = self.next_word()?;
        if matches!(word, Word::Plain("NOTATION")) {
            word = self.next_word()?;
        }
        match word {
            Word::Plain("(") => loop {
                match self.next_word()? {
                    Word::Plain(")") => return Ok(false),
                    Word::Plain(_) => {}
                    Word::Quoted(_) | Word::End => {
                        return Err(self.damaged(MarkupDamage::DeclarationNotWritten));
                    }
                }
            },
            Word::Plain(named) => Ok(named == "CDATA"),
            Word::Quoted(_) | Word::End => Err(self.damaged(MarkupDamage::DeclarationNotWritten)),
        }
    }

    fn next_word(&mut self) -> Result<Word<'t>, Stopped> {
        let rest = self.rest().trim_start_matches(is_space);
        self.move_to(rest);
        let Some(first) = rest.chars().next() else {
            return Err(self.damaged(MarkupDamage::EndsWithin("the document type definition")));
        };
        match first {
            '>' => {
                self.move_by(1);
                Ok(Word::End)
            }
            '"' | '\'' => {
                let quoted = rest.get(1..).unwrap_or_default();
                let Some((literal, after)) = quoted.split_once(first) else {
                    return Err(
                        self.damaged(MarkupDamage::EndsWithin("the document type definition"))
                    );
                };
                self.move_to(after);
                Ok(Word::Quoted(literal))
            }
            '(' | ')' | '|' | '[' | '%' => {
                self.move_by(1);
                Ok(Word::Plain(rest.get(..1).unwrap_or_default()))
            }
            _ => {
                let end = rest
                    .find(|character| {
                        is_space(character)
                            || matches!(character, '>' | '"' | '\'' | '(' | ')' | '|' | '[')
                    })
                    .unwrap_or(rest.len());
                self.move_by(end);
                Ok(Word::Plain(rest.get(..end).unwrap_or_default()))
            }
        }
    }
}

enum Word<'t> {
    Plain(&'t str),
    Quoted(&'t str),
    End,
}

struct Attributes<'t>(&'t str);

impl<'t> Iterator for Attributes<'t> {
    type Item = (&'t str, &'t str);

    fn next(&mut self) -> Option<Self::Item> {
        let (name, rest) = name_at_the_start_of(self.0.trim_start_matches(is_space));
        if name.is_empty() {
            return None;
        }
        let rest = rest.trim_start_matches(is_space).strip_prefix('=')?;
        let rest = rest.trim_start_matches(is_space);
        let quote = rest
            .chars()
            .next()
            .filter(|quote| matches!(quote, '"' | '\''))?;
        let quoted = rest.strip_prefix(quote)?;
        let (value, from_the_end) = quoted.split_at_checked(quoted.find([quote, '<'])?)?;
        self.0 = from_the_end.strip_prefix(quote)?;
        Some((name, value))
    }
}

fn name_at_the_start_of(text: &str) -> (&str, &str) {
    let end = text
        .find(|character| {
            is_space(character) || matches!(character, '/' | '>' | '=' | '<' | '"' | '\'')
        })
        .unwrap_or(text.len());
    text.split_at_checked(end).unwrap_or((text, ""))
}

const fn is_space(character: char) -> bool {
    matches!(character, ' ' | '\t' | '\n' | '\r')
}

pub fn resolved_text(text: &str) -> String {
    let mut resolved = String::new();
    let mut rest = text;
    while let Some(at) = rest.find('&') {
        resolved.push_str(rest.get(..at).unwrap_or_default());
        rest = rest.get(at..).unwrap_or_default();
        if let Some((Reference::Character(character), after)) = reference_at_the_start_of(rest) {
            resolved.push(character);
            rest = after;
        } else {
            resolved.push('&');
            rest = rest.strip_prefix('&').unwrap_or_default();
        }
    }
    resolved.push_str(rest);
    resolved
}
