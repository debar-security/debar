use std::ops::Range;
use std::rc::Rc;

use crate::apple_disk_image::fed_list::Stopped;
use crate::apple_disk_image::fed_list::entities::{Entities, Kind, Referred, StandsFor, Within};
use crate::apple_disk_image::fed_list::input::{
    Input, LONGEST_SYSTEM_LITERAL, held_with, is_space,
};
use crate::apple_disk_image::fed_list::markup::attribute_value;
use crate::apple_disk_image::fed_list::uri_reference::is_a_reference_with_a_fragment;

const MOST_OPEN_PARAMETERS: usize = 40;
const DEEPEST_GROUP: usize = 128;
const TYPES_OF_ATTRIBUTES: [&[u8]; 8] = [
    b"CDATA",
    b"IDREFS",
    b"IDREF",
    b"ID",
    b"ENTITY",
    b"ENTITIES",
    b"NMTOKENS",
    b"NMTOKEN",
];

struct ExternalNames {
    has_a_public_name: bool,
    system_name: Option<Range<usize>>,
}

impl ExternalNames {
    const fn are_given(&self) -> bool {
        self.has_a_public_name || self.system_name.is_some()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Group {
    opened_in: u64,
    separator: Option<u8>,
}

pub struct Subset<'e> {
    list: Input,
    passed_before: u64,
    parameters: Vec<(Input, u64)>,
    parameters_opened: u64,
    entities: &'e mut Entities,
}

pub fn document_type(
    input: Input,
    entities: &mut Entities,
    passed_before: u64,
) -> Result<Input, Stopped> {
    let mut subset = Subset::of(input, entities, passed_before);
    subset.list.passed_or_ill_formed(b"<!DOCTYPE")?;
    subset.list.skip_spaces();
    subset.list.name_or_ill_formed()?;
    subset.list.skip_spaces();
    let names = subset.external_names(true)?;
    subset.entities.has_an_external_subset = names.are_given();
    subset.list.skip_spaces();
    if subset.list.byte() != b'[' {
        subset.list.passed_or_ill_formed(b">")?;
    }
    Ok(subset.list)
}

pub fn internal_subset(
    input: Input,
    entities: &mut Entities,
    passed_before: u64,
) -> Result<Input, Stopped> {
    let mut subset = Subset::of(input, entities, passed_before);
    subset.list.passed_or_ill_formed(b"[")?;
    while !(subset.parameters.is_empty() && subset.list.byte() == b']') {
        subset.one_more()?;
    }
    subset.list.pass(1);
    subset.list.skip_spaces();
    subset.list.passed_or_ill_formed(b">")?;
    Ok(subset.list)
}

impl<'e> Subset<'e> {
    const fn of(list: Input, entities: &'e mut Entities, passed_before: u64) -> Self {
        Self {
            list,
            passed_before,
            parameters: Vec::new(),
            parameters_opened: 0,
            entities,
        }
    }

    fn input(&mut self) -> &mut Input {
        self.parameters
            .last_mut()
            .map_or(&mut self.list, |(input, _)| input)
    }

    fn opened_in(&self) -> u64 {
        self.parameters.last().map_or(0, |(_, number)| *number)
    }

    fn read(&self) -> u64 {
        match self.parameters.last() {
            Some((input, _)) => u64::try_from(input.at()).unwrap_or(u64::MAX),
            None => self.read_of_the_list(),
        }
    }

    fn read_of_the_list(&self) -> u64 {
        u64::try_from(self.list.at())
            .unwrap_or(u64::MAX)
            .saturating_add(self.passed_before)
    }

    fn read_of_all(&self) -> u64 {
        self.parameters
            .iter()
            .fold(self.read_of_the_list(), |read, (input, _)| {
                read.saturating_add(u64::try_from(input.at()).unwrap_or(u64::MAX))
            })
    }

    fn one_more(&mut self) -> Result<(), Stopped> {
        let before = self.input().clone();
        self.skip_spaces()?;
        self.declaration()?;
        self.parameter_referred_to()?;
        if self.input().is_where(&before) {
            return Err(Stopped::IllFormed);
        }
        Ok(())
    }

    fn skip_spaces(&mut self) -> Result<bool, Stopped> {
        let mut any = self.input().skip_spaces();
        let opens_parameters = !self.parameters.is_empty();
        while opens_parameters {
            let next = (self.input().byte(), self.input().byte_behind(1));
            if next.0 == b'%' && next.1 != 0 && !is_space(next.1) {
                self.parameter_referred_to()?;
            } else if next.0 != 0 || self.parameters.pop().is_none() {
                break;
            }
            any = true;
            self.input().skip_spaces();
        }
        Ok(any)
    }

    fn spaces_or_ill_formed(&mut self) -> Result<(), Stopped> {
        if self.skip_spaces()? {
            Ok(())
        } else {
            Err(Stopped::IllFormed)
        }
    }

    fn ends_where_it_began(&mut self, began_in: u64, ending: &[u8]) -> Result<(), Stopped> {
        if began_in != self.opened_in() {
            return Err(Stopped::IllFormed);
        }
        self.input().passed_or_ill_formed(ending)
    }

    fn parameter_referred_to(&mut self) -> Result<(), Stopped> {
        if !self.input().passed(b"%") {
            return Ok(());
        }
        let name = self.input().name_or_ill_formed()?;
        self.input().passed_or_ill_formed(b";")?;
        let name = self.input().bytes_in(name).to_vec();
        let referred = self
            .entities
            .declared(Kind::Parameter, &name, Within::AnyOtherText)?;
        match referred {
            Referred::Declared {
                stands_for: StandsFor::Text(text),
                ..
            } => {
                let (read, read_of_all) = (self.read(), self.read_of_all());
                self.entities
                    .check_a_parameter(&name, &text, 1, read, read_of_all)?;
                if self.parameters.len() >= MOST_OPEN_PARAMETERS {
                    return Err(Stopped::IllFormed);
                }
                self.entities.bytes_are_read(text.len())?;
                self.parameters_opened = self.parameters_opened.saturating_add(1);
                self.parameters
                    .push((Input::of(text), self.parameters_opened));
            }
            Referred::Declared { .. } => return Ok(()),
            Referred::NothingDeclared | Referred::ACharacter => {}
        }
        self.entities.refers_to_parameters = true;
        Ok(())
    }

    fn declaration(&mut self) -> Result<(), Stopped> {
        let began_in = self.opened_in();
        let input = self.input();
        if input.starts_with(b"<?") {
            return self.instruction(began_in);
        }
        if input.starts_with(b"<!--") {
            return input.comment();
        }
        if input.passed(b"<!ELEMENT") {
            return self.element(began_in);
        }
        if input.passed(b"<!ENTITY") {
            return self.entity(began_in);
        }
        if input.passed(b"<!ATTLIST") {
            return self.attributes(began_in);
        }
        if input.passed(b"<!NOTATION") {
            return self.notation(began_in);
        }
        Ok(())
    }

    fn instruction(&mut self, began_in: u64) -> Result<(), Stopped> {
        self.input().instruction_target()?;
        if self.input().passed(b"?>") {
            return Ok(());
        }
        self.spaces_or_ill_formed()?;
        self.input().past(b"?>")?;
        self.ends_where_it_began(began_in, b"")
    }

    fn external_names(
        &mut self,
        a_system_name_must_follow: bool,
    ) -> Result<ExternalNames, Stopped> {
        let mut names = ExternalNames {
            has_a_public_name: false,
            system_name: None,
        };
        if self.input().passed(b"SYSTEM") {
            self.spaces_or_ill_formed()?;
        } else if self.input().passed(b"PUBLIC") {
            self.spaces_or_ill_formed()?;
            self.input().public_literal()?;
            names.has_a_public_name = true;
            if a_system_name_must_follow {
                self.spaces_or_ill_formed()?;
            } else if !self.skip_spaces()? || !matches!(self.input().byte(), b'"' | b'\'') {
                return Ok(names);
            }
        } else {
            return Ok(names);
        }
        names.system_name = Some(self.input().literal(LONGEST_SYSTEM_LITERAL)?);
        Ok(names)
    }

    fn notation(&mut self, began_in: u64) -> Result<(), Stopped> {
        self.spaces_or_ill_formed()?;
        self.input().name_or_ill_formed()?;
        self.spaces_or_ill_formed()?;
        let names = self.external_names(false)?;
        self.skip_spaces()?;
        if !names.are_given() {
            return Err(Stopped::IllFormed);
        }
        self.ends_where_it_began(began_in, b">")
    }

    fn entity(&mut self, began_in: u64) -> Result<(), Stopped> {
        self.spaces_or_ill_formed()?;
        let kind = if self.input().passed(b"%") {
            self.spaces_or_ill_formed()?;
            Kind::Parameter
        } else {
            Kind::General
        };
        let name = self.input().name_or_ill_formed()?;
        let name = self.input().bytes_in(name).to_vec();
        self.spaces_or_ill_formed()?;
        let stands_for = if matches!(self.input().byte(), b'"' | b'\'') {
            self.value_of_an_entity()?
        } else {
            let names = self.external_names(true)?;
            if !names.are_given() {
                return Err(Stopped::IllFormed);
            }
            let input = self.input();
            if names
                .system_name
                .is_some_and(|name| is_a_reference_with_a_fragment(input.bytes_in(name)))
            {
                return Err(Stopped::IllFormed);
            }
            self.other_text(kind)?
        };
        let is_kept = !(kind == Kind::Parameter && matches!(stands_for, StandsFor::NoTextKnown));
        if is_kept {
            self.entities.declare(kind, name, stands_for)?;
        }
        self.skip_spaces()?;
        self.ends_where_it_began(began_in, b">")
    }

    fn other_text(&mut self, kind: Kind) -> Result<StandsFor, Stopped> {
        if kind == Kind::Parameter {
            return Ok(StandsFor::AnotherFile);
        }
        if self.input().byte() != b'>' {
            self.spaces_or_ill_formed()?;
        }
        if !self.input().passed(b"NDATA") {
            return Ok(StandsFor::AnotherFile);
        }
        self.spaces_or_ill_formed()?;
        self.input().name()?;
        Ok(StandsFor::AnotherFormat)
    }

    fn value_of_an_entity(&mut self) -> Result<StandsFor, Stopped> {
        let written = self.input().literal(usize::MAX)?;
        let is_in_a_parameter = !self.parameters.is_empty();
        let mut room = self.entities.memory().growing_room();
        let mut kept = Vec::new();
        let written = self.input().bytes_in(written);
        held_with(&mut kept, &mut room, written.len())?;
        let mut before = 0;
        for byte in written {
            match (before, *byte) {
                (b'\r', b'\n') => {}
                (_, b'\r') => kept.push(b'\n'),
                (_, other) => kept.push(other),
            }
            before = *byte;
        }
        let kept = Rc::new(kept);
        refers_only_to_entities(Input::of(Rc::clone(&kept)), is_in_a_parameter)?;
        let read = self.read();
        self.entities.value_of(&kept, 1, read)
    }

    fn attributes(&mut self, began_in: u64) -> Result<(), Stopped> {
        self.spaces_or_ill_formed()?;
        self.input().name_or_ill_formed()?;
        self.skip_spaces()?;
        while self.input().byte() != b'>' {
            self.input().name_or_ill_formed()?;
            self.spaces_or_ill_formed()?;
            self.type_of_an_attribute()?;
            self.spaces_or_ill_formed()?;
            self.default_of_an_attribute()?;
            if self.input().byte() != b'>' {
                self.spaces_or_ill_formed()?;
            }
        }
        self.ends_where_it_began(began_in, b">")
    }

    fn type_of_an_attribute(&mut self) -> Result<(), Stopped> {
        let input = self.input();
        if TYPES_OF_ATTRIBUTES.iter().any(|name| input.passed(name)) {
            return Ok(());
        }
        let lists_notations = input.passed(b"NOTATION");
        if lists_notations {
            self.spaces_or_ill_formed()?;
        }
        self.input().passed_or_ill_formed(b"(")?;
        loop {
            self.skip_spaces()?;
            let one = if lists_notations {
                self.input().name()?
            } else {
                self.input().name_token()?
            };
            if one.is_none() {
                return Err(Stopped::IllFormed);
            }
            self.skip_spaces()?;
            if !self.input().passed(b"|") {
                return self.input().passed_or_ill_formed(b")");
            }
        }
    }

    fn default_of_an_attribute(&mut self) -> Result<(), Stopped> {
        if self.input().passed(b"#REQUIRED") || self.input().passed(b"#IMPLIED") {
            return Ok(());
        }
        if self.input().passed(b"#FIXED") {
            self.spaces_or_ill_formed()?;
        }
        let (input, passed_before) = match self.parameters.last_mut() {
            Some((input, _)) => (input, 0),
            None => (&mut self.list, self.passed_before),
        };
        attribute_value(input, self.entities, 0, passed_before)?;
        Ok(())
    }

    fn element(&mut self, began_in: u64) -> Result<(), Stopped> {
        self.spaces_or_ill_formed()?;
        self.input().name_or_ill_formed()?;
        self.spaces_or_ill_formed()?;
        if !self.input().passed(b"EMPTY") && !self.input().passed(b"ANY") {
            self.content_of_an_element()?;
        }
        self.skip_spaces()?;
        self.ends_where_it_began(began_in, b">")
    }

    fn content_of_an_element(&mut self) -> Result<(), Stopped> {
        let opened_in = self.opened_in();
        self.input().passed_or_ill_formed(b"(")?;
        self.skip_spaces()?;
        if self.input().passed(b"#PCDATA") {
            self.mixed_content(opened_in)
        } else {
            self.groups(opened_in)
        }
    }

    fn mixed_content(&mut self, opened_in: u64) -> Result<(), Stopped> {
        self.skip_spaces()?;
        if self.input().byte() == b')' {
            self.ends_where_it_began(opened_in, b")")?;
            self.input().passed(b"*");
            return Ok(());
        }
        while self.input().passed(b"|") {
            self.skip_spaces()?;
            self.input().name_or_ill_formed()?;
            self.skip_spaces()?;
        }
        self.ends_where_it_began(opened_in, b")*")
    }

    fn groups(&mut self, opened_in: u64) -> Result<(), Stopped> {
        let mut open = vec![Group {
            opened_in,
            separator: None,
        }];
        loop {
            self.skip_spaces()?;
            let opened_in = self.opened_in();
            if self.input().passed(b"(") {
                if open.len() >= DEEPEST_GROUP {
                    return Err(Stopped::IllFormed);
                }
                open.push(Group {
                    opened_in,
                    separator: None,
                });
                continue;
            }
            self.input().name_or_ill_formed()?;
            self.pass_how_often();
            loop {
                self.skip_spaces()?;
                let Some(group) = open.last_mut() else {
                    return Ok(());
                };
                let next = self.input().byte();
                if next == b')' {
                    let opened_in = group.opened_in;
                    self.ends_where_it_began(opened_in, b")")?;
                    self.pass_how_often();
                    open.pop();
                    if open.is_empty() {
                        return Ok(());
                    }
                    continue;
                }
                let separates = matches!(next, b',' | b'|');
                if !separates || *group.separator.get_or_insert(next) != next {
                    return Err(Stopped::IllFormed);
                }
                self.input().pass(1);
                break;
            }
        }
    }

    fn pass_how_often(&mut self) {
        if matches!(self.input().byte(), b'?' | b'*' | b'+') {
            self.input().pass(1);
        }
    }
}

fn refers_only_to_entities(mut value: Input, may_refer_to_parameters: bool) -> Result<(), Stopped> {
    while value.left() > 0 {
        let plain = value
            .rest()
            .iter()
            .take_while(|byte| !matches!(byte, b'&' | b'%'))
            .count();
        value.pass(plain);
        if value.passed(b"&#") || value.left() == 0 {
            continue;
        }
        if value.byte() == b'%' && !may_refer_to_parameters {
            return Err(Stopped::IllFormed);
        }
        value.pass(1);
        value.name_or_ill_formed()?;
        value.passed_or_ill_formed(b";")?;
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Look {
    at: usize,
    quote: Option<u8>,
    in_a_comment: bool,
    has_ended: bool,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct EndOfTheSubset {
    from_its_start: Look,
    gone_on_with: Option<Look>,
}

impl EndOfTheSubset {
    pub const fn starts_again(&mut self) {
        self.gone_on_with = None;
    }

    pub fn is_in(&mut self, rest: &[u8]) -> bool {
        let looked = match self.gone_on_with {
            Some(look) => {
                self.from_its_start.waits_at_what_is_cut(rest);
                look.goes_on(rest)
            }
            None => {
                let looked = self.from_its_start.goes_on(rest);
                self.from_its_start.waits_at_what_is_cut(rest);
                looked
            }
        };
        self.gone_on_with = looked.quote.is_none().then_some(Look {
            in_a_comment: false,
            ..looked
        });
        looked.has_ended
    }
}

impl Look {
    fn waits_at_what_is_cut(&mut self, rest: &[u8]) {
        *self = self.gone_on_to(rest, true);
    }

    fn goes_on(self, rest: &[u8]) -> Self {
        self.gone_on_to(rest, false)
    }

    fn gone_on_to(mut self, rest: &[u8], waits_at_a_cut_mark: bool) -> Self {
        while !self.has_ended {
            let left = rest.get(self.at..).unwrap_or_default();
            if self.in_a_comment {
                let Some(ends) = left.windows(3).position(|bytes| bytes == b"-->") else {
                    self.at = self.at.max(rest.len().saturating_sub(3));
                    break;
                };
                self.at = self.at.saturating_add(ends).saturating_add(3);
                self.in_a_comment = false;
                continue;
            }
            if let Some(quote) = self.quote {
                let Some(ends) = left.iter().position(|byte| *byte == quote) else {
                    self.at = rest.len();
                    break;
                };
                self.at = self.at.saturating_add(ends).saturating_add(1);
                self.quote = None;
                continue;
            }
            match left {
                [] => break,
                [b'<', b'!', b'-', b'-', _, ..] => {
                    self.in_a_comment = true;
                    continue;
                }
                [b'<', ..] if waits_at_a_cut_mark && left.len() < 5 => break,
                [quote @ (b'"' | b'\''), ..] => self.quote = Some(*quote),
                [b']'] => break,
                [b']', b']', ..] => self.at = self.at.saturating_add(1),
                [b']', behind @ ..] => match behind.iter().find(|byte| !is_space(**byte)) {
                    Some(b'>') => self.has_ended = true,
                    Some(_) => {}
                    None => break,
                },
                _ => {}
            }
            self.at = self.at.saturating_add(1);
        }
        self
    }
}
