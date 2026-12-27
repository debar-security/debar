use std::collections::BTreeMap;
use std::fmt;

use crate::xml_attributes::{Attributes, is_space, name_at_the_start_of};
use crate::xml_definitions::{Definitions, Element, ElementNumber, NAMESPACE_ATTRIBUTE_START};
use crate::xml_entities::{
    MOST_ENTITIES_WITHIN_ONE_ANOTHER, Piece, reference_at_the_start_of,
    with_characters_for_references,
};
use crate::xml_type_definition::read_type_definition;

const MOST_ELEMENTS_WITHIN_ONE_ANOTHER: usize = 257;
pub const COMMENT: &str = "<!--";
pub const COMMENT_END: &str = "-->";
const LITERAL_TEXT: &str = "<![CDATA[";
const LITERAL_TEXT_END: &str = "]]>";
pub const INSTRUCTION: &str = "<?";
pub const INSTRUCTION_END: &str = "?>";
const TYPE_DEFINITION: &str = "<!DOCTYPE";
const PREFIX_ALWAYS_DECLARED: &str = "xml";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MarkupDamage {
    EndsWithin(&'static str),
    NotMarkup,
    AttributeNotWritten,
    EndTagOfAnotherElement,
    DeclarationNotWritten,
    ReferenceNotWritten,
    EntityNotDeclared,
    EntityOutside,
    ElementsTooDeep,
    EntitiesTooDeep,
    EntitiesTooLong,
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
            Self::ReferenceNotWritten => {
                formatter.write_str("a & that starts no reference to a character or an entity")
            }
            Self::EntityNotDeclared => {
                formatter.write_str("an entity that nothing in the document declares")
            }
            Self::EntityOutside => {
                formatter.write_str("an attribute whose value stands outside the document")
            }
            Self::ElementsTooDeep => write!(
                formatter,
                "an element more than {MOST_ELEMENTS_WITHIN_ONE_ANOTHER} deep"
            ),
            Self::EntitiesTooDeep => write!(
                formatter,
                "an entity more than {MOST_ENTITIES_WITHIN_ONE_ANOTHER} deep"
            ),
            Self::EntitiesTooLong => formatter
                .write_str("parameter entities that add more text than the document may take"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Stopped {
    pub at: usize,
    pub damage: MarkupDamage,
}

#[derive(Clone, Copy)]
pub struct StartTag<'t> {
    at: usize,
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
    gives_prefixes: Option<ElementNumber>,
}

struct OpenGiver {
    opened_as: u64,
    element: ElementNumber,
}

#[derive(Default)]
struct Prefixes<'t> {
    declared: Vec<&'t str>,
    in_scope: BTreeMap<&'t str, u32>,
    givers: Vec<OpenGiver>,
    givers_opened: u64,
    latest_giver_known_not_to_give: BTreeMap<&'t str, u64>,
}

impl<'t> Prefixes<'t> {
    fn declare(&mut self, prefix: &'t str) {
        self.declared.push(prefix);
        let declarations = self.in_scope.entry(prefix).or_insert(0);
        *declarations = declarations.saturating_add(1);
    }

    fn open(&mut self, element: ElementNumber) {
        self.givers_opened = self.givers_opened.saturating_add(1);
        self.givers.push(OpenGiver {
            opened_as: self.givers_opened,
            element,
        });
    }

    fn forget(&mut self, latest: u32, giver: Option<ElementNumber>) {
        if giver.is_some() {
            self.givers.pop();
        }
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

    fn is_in_scope(&mut self, prefix: &'t str, definitions: &Definitions<'_>) -> bool {
        prefix == PREFIX_ALWAYS_DECLARED
            || self.in_scope.contains_key(prefix)
            || self.is_given(prefix, definitions)
    }

    fn is_given(&mut self, prefix: &'t str, definitions: &Definitions<'_>) -> bool {
        let Some(givers) = definitions.givers_of(prefix) else {
            return false;
        };
        let known = self
            .latest_giver_known_not_to_give
            .entry(prefix)
            .or_insert(0);
        let not_known = self
            .givers
            .partition_point(|giver| giver.opened_as <= *known);
        for giver in self.givers.iter().skip(not_known) {
            if givers.contains(&giver.element) {
                return true;
            }
            *known = giver.opened_as;
        }
        false
    }

    fn local_name(&mut self, name: &'t str, definitions: &Definitions<'_>) -> &'t str {
        match name.split_once(':') {
            Some((prefix, local))
                if !local.is_empty()
                    && !local.contains(':')
                    && self.is_in_scope(prefix, definitions) =>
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
    pub fn of(text: &'t str, is_standalone: bool) -> Self {
        Self {
            text,
            at: 0,
            open: Vec::new(),
            prefixes: Prefixes::default(),
            definitions: Definitions::of_a_document(is_standalone),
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

    pub fn attribute(
        &mut self,
        tag: StartTag<'t>,
        name: &'static str,
    ) -> Result<Option<String>, Stopped> {
        let mut attributes = Attributes {
            unread: tag.attributes,
        };
        let written = attributes
            .find(|(written, _)| *written == name)
            .map(|(_, value)| value);
        self.definitions
            .attribute_value(tag.name, name, written)
            .map_err(|damage| Stopped { at: tag.at, damage })
    }

    pub fn characters_of(&self, text: &'t str) -> Result<String, Stopped> {
        with_characters_for_references(text).map_err(|damage| Stopped {
            at: self.at.saturating_sub(text.len()),
            damage,
        })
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

    const fn damaged(&self, damage: MarkupDamage) -> Stopped {
        Stopped {
            at: self.at,
            damage,
        }
    }

    fn text_or_entity(&mut self, rest: &'t str) -> Markup<'t> {
        let mut length = 0_usize;
        loop {
            let unread = rest.get(length..).unwrap_or_default();
            let Some(at) = unread.find(['<', '&']) else {
                length = rest.len();
                break;
            };
            length = length.saturating_add(at);
            let unread = unread.get(at..).unwrap_or_default();
            if unread.starts_with('<') {
                break;
            }
            match reference_at_the_start_of(unread) {
                (Piece::Entity(_), reference) => {
                    if length > 0 {
                        break;
                    }
                    self.definitions
                        .entities
                        .use_those_in(unread.get(..reference).unwrap_or_default());
                    self.move_by(reference);
                    return Markup::Other;
                }
                (_, reference) => length = length.saturating_add(reference),
            }
        }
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
        let local_name = self.prefixes.local_name(name, &self.definitions);
        self.prefixes
            .forget(element.prefixes, element.gives_prefixes);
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
        let defined = self.definitions.of_the_element(name);
        let gives_prefixes = defined.and_then(Element::as_a_giver_of_prefixes);
        let mut attributes = Attributes {
            unread: from_the_attributes,
        };
        let mut prefixes = 0_u32;
        for (attribute, value) in attributes.by_ref() {
            if let Some(prefix) = attribute.strip_prefix(NAMESPACE_ATTRIBUTE_START)
                && self
                    .definitions
                    .declares_a_prefix(defined, attribute, value)
                    .map_err(|damage| self.damaged(damage))?
            {
                self.prefixes.declare(prefix);
                prefixes = prefixes.saturating_add(1);
            }
        }
        let after_the_attributes = attributes.unread.trim_start_matches(is_space);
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
        if let Some(giver) = gives_prefixes {
            self.prefixes.open(giver);
        }
        let tag = StartTag {
            at: self.at,
            local_name: self.prefixes.local_name(name, &self.definitions),
            name,
            attributes: from_the_attributes,
        };
        if is_empty {
            self.prefixes.forget(prefixes, gives_prefixes);
        } else {
            self.open.push(OpenElement {
                name,
                prefixes,
                gives_prefixes,
            });
        }
        self.move_to(after);
        Ok(Markup::Start(tag))
    }

    fn read_type_definition(&mut self) -> Result<(), Stopped> {
        self.move_by(TYPE_DEFINITION.len());
        match read_type_definition(self.rest(), &mut self.definitions) {
            Ok(length) => {
                self.move_by(length);
                Ok(())
            }
            Err(stopped) => {
                self.move_by(stopped.at);
                Err(self.damaged(stopped.damage))
            }
        }
    }
}
