use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;

use crate::xml_entities::{
    Entities, Stated, with_characters_for_references, without_spaces_around,
};
use crate::xml_markup::MarkupDamage;

pub const NAMESPACE_ATTRIBUTE_START: &str = "xmlns:";
const DECLARES_NO_PREFIX: &str = "xmlns:xmlns";
const NAMESPACES_OF_NO_OTHER_PREFIX: [&str; 2] = [
    "http://www.w3.org/XML/1998/namespace",
    "http://www.w3.org/2000/xmlns/",
];

pub struct AttributeDeclaration<'t> {
    pub name: Cow<'t, str>,
    pub is_text: bool,
    pub default: Option<Cow<'t, str>>,
}

enum DefaultValue {
    None,
    Stated(Result<String, MarkupDamage>),
    Read(Result<Option<String>, MarkupDamage>),
}

struct Attribute {
    is_text: bool,
    default: DefaultValue,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct ElementNumber(usize);

pub struct Element<'t> {
    number: ElementNumber,
    gives_a_prefix: bool,
    attributes: BTreeMap<Cow<'t, str>, Attribute>,
}

impl Element<'_> {
    pub fn as_a_giver_of_prefixes(&self) -> Option<ElementNumber> {
        self.gives_a_prefix.then_some(self.number)
    }
}

pub struct Definitions<'t> {
    pub entities: Entities<'t>,
    declarations: BTreeMap<Cow<'t, str>, Stated<Rc<str>>>,
    elements: BTreeMap<Cow<'t, str>, Element<'t>>,
    prefix_givers: BTreeMap<String, BTreeSet<ElementNumber>>,
}

impl<'t> Definitions<'t> {
    pub const fn of_a_document(is_standalone: bool) -> Self {
        Self {
            entities: Entities::of_a_document(is_standalone),
            declarations: BTreeMap::new(),
            elements: BTreeMap::new(),
            prefix_givers: BTreeMap::new(),
        }
    }

    pub fn define_parameter_entity(&mut self, name: Cow<'t, str>, stated: Stated<Cow<'t, str>>) {
        self.declarations
            .entry(name)
            .or_insert_with(|| match stated {
                Stated::Here(literal) => Stated::Here(Rc::from(literal)),
                Stated::Outside => Stated::Outside,
                Stated::NotWritten => Stated::NotWritten,
            });
    }

    pub fn declarations_in(
        &mut self,
        parameter_entity: &str,
    ) -> Result<Option<Rc<str>>, MarkupDamage> {
        match self.declarations.get(parameter_entity) {
            Some(Stated::Here(text)) => {
                self.entities.expect_definitions_elsewhere();
                Ok(Some(Rc::clone(text)))
            }
            Some(Stated::Outside) => Ok(None),
            Some(Stated::NotWritten) => Err(MarkupDamage::DeclarationNotWritten),
            None => self.entities.pass_over_one_not_declared().map(|()| None),
        }
    }

    pub fn define_attributes(
        &mut self,
        element: Cow<'t, str>,
        declarations: Vec<AttributeDeclaration<'t>>,
    ) {
        let number = ElementNumber(self.elements.len());
        let defined = self.elements.entry(element).or_insert_with(|| Element {
            number,
            gives_a_prefix: false,
            attributes: BTreeMap::new(),
        });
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
                defined.gives_a_prefix = true;
                self.prefix_givers
                    .entry(prefix.to_owned())
                    .or_default()
                    .insert(defined.number);
            }
            let default = default.map_or(DefaultValue::None, |default| {
                let stated = self.entities.without_the_undeclared(&default);
                self.entities.use_those_in(&default);
                DefaultValue::Stated(stated.map(Cow::into_owned))
            });
            defined
                .attributes
                .insert(name, Attribute { is_text, default });
        }
    }

    pub fn of_the_element(&self, name: &str) -> Option<&Element<'t>> {
        self.elements.get(name)
    }

    pub fn declares_a_prefix(
        &self,
        element: Option<&Element<'t>>,
        attribute: &str,
        written: &str,
    ) -> Result<bool, MarkupDamage> {
        let is_text = element
            .and_then(|element| element.attributes.get(attribute))
            .is_none_or(|defined| defined.is_text);
        let literal = self
            .entities
            .without_the_undeclared(without_spaces_around(written, is_text))?;
        let namespace = with_characters_for_references(&literal)?;
        let namespace = if is_text {
            &namespace
        } else {
            namespace.trim_matches(' ')
        };
        Ok(attribute != DECLARES_NO_PREFIX
            && !namespace.is_empty()
            && !NAMESPACES_OF_NO_OTHER_PREFIX.contains(&namespace))
    }

    pub fn givers_of(&self, prefix: &str) -> Option<&BTreeSet<ElementNumber>> {
        self.prefix_givers.get(prefix)
    }

    pub fn attribute_value(
        &mut self,
        element: &str,
        attribute: &str,
        written: Option<&str>,
    ) -> Result<Option<String>, MarkupDamage> {
        let defined = self
            .elements
            .get_mut(element)
            .and_then(|element| element.attributes.get_mut(attribute));
        let is_text = defined.as_ref().is_none_or(|defined| defined.is_text);
        if let Some(written) = written {
            return self.entities.value_a_name_may_have(written, is_text);
        }
        let Some(defined) = defined else {
            return Ok(None);
        };
        let value = match &defined.default {
            DefaultValue::None => return Ok(None),
            DefaultValue::Read(value) => return value.clone(),
            DefaultValue::Stated(Err(damage)) => Err(*damage),
            DefaultValue::Stated(Ok(literal)) => self
                .entities
                .value_a_name_may_have(literal, is_text)
                .map(|value| value.filter(|value| is_text || holds_tokens_only(value))),
        };
        defined.default = DefaultValue::Read(value.clone());
        value
    }
}

fn holds_tokens_only(value: &str) -> bool {
    value.chars().all(|character| {
        !character.is_ascii()
            || character.is_ascii_alphanumeric()
            || matches!(character, ' ' | '.' | '-' | '_' | ':')
    })
}
