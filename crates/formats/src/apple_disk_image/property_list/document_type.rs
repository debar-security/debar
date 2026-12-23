use debar_platform::input::InputError;

use crate::apple_disk_image::list_characters::ListCharacters;
use crate::apple_disk_image::property_list::{
    PropertyList, goes_on_a_name, is_in_a_public_name, is_space, starts_a_name,
};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(super) struct DocumentType {
    lies_elsewhere_too: bool,
    holds_declarations: bool,
    declares_a_part: bool,
}

impl PropertyList<'_> {
    pub(super) fn entities_may_be_declared(&self) -> bool {
        self.document_type
            .is_some_and(|read| read.lies_elsewhere_too || read.holds_declarations)
    }

    pub(super) fn document_type(&mut self, starts_at: u64) -> Result<(), InputError> {
        let is_the_first = self.document_type.is_none() && !self.a_root_was_read;
        let starts_well = self.passes_word(b"DOCTYPE")? && self.names_what_it_describes()?;
        self.fault_in_this_token |= !starts_well || !is_the_first;
        self.document_type.get_or_insert_default();
        while let Some(next) = self.characters.next()? {
            match next.ascii {
                b'>' => return Ok(()),
                b'[' => {
                    self.document_type
                        .get_or_insert_default()
                        .holds_declarations = true;
                    self.declarations_within(starts_at)?;
                    self.skip_spaces()?;
                    self.fault_in_this_token |= !self.next_starts_a_word_with(b'>')?;
                }
                _ => self.fault_in_this_token = true,
            }
        }
        self.ended_early(starts_at);
        Ok(())
    }

    fn names_what_it_describes(&mut self) -> Result<bool, InputError> {
        if !self.skip_spaces()? || !self.passes_a_name()? {
            return Ok(false);
        }
        self.skip_spaces()?;
        if self.next_starts_a_word_with(b'P')? || self.next_starts_a_word_with(b'S')? {
            self.document_type
                .get_or_insert_default()
                .lies_elsewhere_too = true;
            if !self.passes_where_it_lies()? {
                return Ok(false);
            }
            self.skip_spaces()?;
        }
        Ok(self.next_starts_a_word_with(b'[')? || self.next_starts_a_word_with(b'>')?)
    }

    fn passes_where_it_lies(&mut self) -> Result<bool, InputError> {
        let is_public = self.next_starts_a_word_with(b'P')?;
        let word: &[u8] = if is_public { b"PUBLIC" } else { b"SYSTEM" };
        if !self.passes_word(word)? || !self.skip_spaces()? {
            return Ok(false);
        }
        if is_public && !(self.passes_quoted(is_in_a_public_name)? && self.skip_spaces()?) {
            return Ok(false);
        }
        self.passes_quoted(|_| true)
    }

    fn declarations_within(&mut self, starts_at: u64) -> Result<(), InputError> {
        let from = self.characters.at();
        loop {
            self.skip_spaces()?;
            let Some(next) = self.characters.next()? else {
                self.ended_early(starts_at);
                return Ok(());
            };
            self.fault_in_this_token |= !next.is_allowed;
            match next.ascii {
                b']' => {
                    self.fault_in_this_token |= !self.looks_ended_to_the_reference(from)?;
                    return Ok(());
                }
                b'%' => {
                    let is_whole = self.passes_a_name()? && self.next_is(b';')?;
                    let is_left_to_what_lies_elsewhere = self
                        .document_type
                        .is_some_and(|read| read.lies_elsewhere_too && !read.declares_a_part);
                    self.fault_in_this_token |= !is_whole || !is_left_to_what_lies_elsewhere;
                }
                b'<' => self.a_declaration_within(starts_at)?,
                _ => self.fault_in_this_token = true,
            }
        }
    }

    fn looks_ended_to_the_reference(&self, from: u64) -> Result<bool, InputError> {
        let end = self.characters.at();
        let mut declarations = self.characters.read_again_from(from);
        let mut quote = None;
        while let Some(next) = declarations.next()? {
            match (quote, next.ascii) {
                (Some(open), ascii) if ascii == open => quote = None,
                (None, b'"' | b'\'') => quote = Some(next.ascii),
                (None, b']') if declarations.at() >= end => return Ok(true),
                (None, b']') => {
                    let mut following = declarations.clone();
                    if following.next()?.is_some_and(|next| next.ascii == b']') {
                        declarations = following;
                        continue;
                    }
                    let mut following = declarations.clone();
                    while let Some(next) = following.next()? {
                        if next.ascii == b'>' {
                            return Ok(true);
                        }
                        if !is_space(next.ascii) {
                            return Ok(false);
                        }
                    }
                }
                (None, b'<') => pass_a_comment(&mut declarations)?,
                (Some(_) | None, _) => {}
            }
        }
        Ok(false)
    }

    fn a_declaration_within(&mut self, starts_at: u64) -> Result<(), InputError> {
        if self.next_is(b'?')? {
            self.instruction(starts_at)?;
            return Ok(());
        }
        if !self.next_is(b'!')? {
            self.fault_in_this_token = true;
            return Ok(());
        }
        if self.next_is(b'-')? {
            self.fault_in_this_token |= !self.next_is(b'-')?;
            return self.comment(starts_at, false);
        }
        let is_well_formed = self.passes_a_declaration()?;
        self.fault_in_this_token |= !is_well_formed;
        while !self.next_is(b'>')? {
            self.fault_in_this_token = true;
            if self.characters.next()?.is_none() {
                self.ended_early(starts_at);
                return Ok(());
            }
        }
        Ok(())
    }

    fn passes_a_declaration(&mut self) -> Result<bool, InputError> {
        let is_well_formed = if self.next_starts_a_word_with(b'A')? {
            self.passes_word(b"ATTLIST")?
                && self.passes_a_name_apart()?
                && self.passes_attributes()?
        } else if self.next_starts_a_word_with(b'N')? {
            self.passes_word(b"NOTATION")?
                && self.passes_a_name_apart()?
                && self.passes_notation()?
        } else {
            self.passes_word(b"E")?
                && if self.next_starts_a_word_with(b'L')? {
                    self.passes_word(b"LEMENT")?
                        && self.passes_a_name_apart()?
                        && self.passes_what_an_element_holds()?
                } else {
                    self.passes_word(b"NTITY")? && self.passes_an_entity()?
                }
        };
        self.skip_spaces()?;
        Ok(is_well_formed)
    }

    fn passes_a_name(&mut self) -> Result<bool, InputError> {
        let starts_well = self
            .characters
            .peeked()?
            .is_some_and(|next| starts_a_name(next.ascii));
        if starts_well {
            self.name()?;
        }
        Ok(starts_well)
    }

    fn passes_a_name_apart(&mut self) -> Result<bool, InputError> {
        Ok(self.skip_spaces()? && self.passes_a_name()?)
    }

    fn passes_an_entity(&mut self) -> Result<bool, InputError> {
        if !self.skip_spaces()? {
            return Ok(false);
        }
        let is_a_part = self.next_is(b'%')?;
        self.document_type.get_or_insert_default().declares_a_part |= is_a_part;
        if is_a_part && !self.skip_spaces()? {
            return Ok(false);
        }
        if !self.passes_a_name()? || !self.skip_spaces()? {
            return Ok(false);
        }
        if !self.next_starts_a_word_with(b'S')? && !self.next_starts_a_word_with(b'P')? {
            return self.passes_an_entity_s_value();
        }
        if !self.passes_where_it_lies()? {
            return Ok(false);
        }
        let spaced = self.skip_spaces()?;
        if is_a_part || !self.next_starts_a_word_with(b'N')? {
            return Ok(true);
        }
        Ok(spaced && self.passes_word(b"NDATA")? && self.passes_a_name_apart()?)
    }

    fn passes_an_entity_s_value(&mut self) -> Result<bool, InputError> {
        let Some(quote) = self.a_quote()? else {
            return Ok(false);
        };
        let mut is_well_formed = true;
        let mut in_a_reference = false;
        while !self.next_is(quote)? {
            let Some(next) = self.characters.next()? else {
                return Ok(false);
            };
            self.fault_in_this_token |= !next.is_allowed;
            is_well_formed &= next.ascii != b'%';
            if in_a_reference {
                in_a_reference = next.ascii != b';';
                is_well_formed &=
                    !in_a_reference || next.ascii == b'#' || goes_on_a_name(next.ascii);
            } else {
                in_a_reference = next.ascii == b'&';
            }
        }
        Ok(is_well_formed && !in_a_reference)
    }

    fn passes_notation(&mut self) -> Result<bool, InputError> {
        if !self.skip_spaces()? {
            return Ok(false);
        }
        if self.next_starts_a_word_with(b'S')? {
            return self.passes_where_it_lies();
        }
        if !self.passes_word(b"PUBLIC")?
            || !self.skip_spaces()?
            || !self.passes_quoted(is_in_a_public_name)?
        {
            return Ok(false);
        }
        if !self.skip_spaces()? || self.next_starts_a_word_with(b'>')? {
            return Ok(true);
        }
        self.passes_quoted(|_| true)
    }

    fn passes_what_an_element_holds(&mut self) -> Result<bool, InputError> {
        if !self.skip_spaces()? {
            return Ok(false);
        }
        if self.next_is(b'E')? {
            return self.passes_word(b"MPTY");
        }
        if self.next_is(b'A')? {
            return self.passes_word(b"NY");
        }
        let mut open = 0u64;
        let mut holds_a_name = false;
        while let Some(next) = self.characters.peeked()? {
            match next.ascii {
                b'(' => {
                    open = open.saturating_add(1);
                    holds_a_name = false;
                }
                b')' if holds_a_name => open = open.saturating_sub(1),
                _ if open == 0 => return Ok(false),
                b'|' | b',' | b'?' | b'*' | b'+' if holds_a_name => {}
                b'#' => {}
                ascii if goes_on_a_name(ascii) => holds_a_name = true,
                ascii if is_space(ascii) => {}
                _ => return Ok(false),
            }
            self.fault_in_this_token |= !next.is_allowed;
            self.characters.pass_the_one_peeked();
            if open == 0 {
                return Ok(self.next_is(b'?')?
                    || self.next_is(b'*')?
                    || self.next_is(b'+')?
                    || self.skip_spaces()?
                    || self.next_starts_a_word_with(b'>')?);
            }
        }
        Ok(false)
    }

    fn passes_attributes(&mut self) -> Result<bool, InputError> {
        let mut spaced = self.skip_spaces()?;
        while !self.next_starts_a_word_with(b'>')? {
            if !spaced || !self.passes_a_name()? || !self.skip_spaces()? {
                return Ok(false);
            }
            if !self.passes_what_an_attribute_holds()? || !self.skip_spaces()? {
                return Ok(false);
            }
            let is_said_by_a_word = self.next_is(b'#')?;
            if is_said_by_a_word && !self.passes_a_name()? {
                return Ok(false);
            }
            spaced = self.skip_spaces()?;
            let is_quoted =
                self.next_starts_a_word_with(b'"')? || self.next_starts_a_word_with(b'\'')?;
            if is_quoted {
                if !self.passes_quoted(|byte| byte != b'<')? {
                    return Ok(false);
                }
                spaced = self.skip_spaces()?;
            } else if !is_said_by_a_word {
                return Ok(false);
            }
        }
        Ok(true)
    }

    fn passes_what_an_attribute_holds(&mut self) -> Result<bool, InputError> {
        if self.next_is(b'(')? {
            return self.passes_a_list_of_names();
        }
        let is_a_notation = self.next_starts_a_word_with(b'N')?;
        if !self.passes_a_name()? {
            return Ok(false);
        }
        if !is_a_notation {
            return Ok(true);
        }
        let mut ahead = self.characters.clone();
        while ahead.peeked()?.is_some_and(|next| is_space(next.ascii)) {
            ahead.pass_the_one_peeked();
        }
        if ahead.peeked()?.is_none_or(|next| next.ascii != b'(') {
            return Ok(true);
        }
        self.skip_spaces()?;
        Ok(self.next_is(b'(')? && self.passes_a_list_of_names()?)
    }

    fn passes_a_list_of_names(&mut self) -> Result<bool, InputError> {
        loop {
            self.skip_spaces()?;
            let mut length = 0usize;
            while self
                .characters
                .peeked()?
                .is_some_and(|next| goes_on_a_name(next.ascii))
            {
                self.characters.pass_the_one_peeked();
                length = length.saturating_add(1);
            }
            self.skip_spaces()?;
            if length == 0 {
                return Ok(false);
            }
            if self.next_is(b')')? {
                return Ok(true);
            }
            if !self.next_is(b'|')? {
                return Ok(false);
            }
        }
    }
}

fn pass_a_comment(declarations: &mut ListCharacters<'_>) -> Result<(), InputError> {
    let mut ahead = declarations.clone();
    for wanted in *b"!--" {
        if ahead.next()?.is_none_or(|next| next.ascii != wanted) {
            return Ok(());
        }
    }
    let mut dashes = 0u32;
    while let Some(next) = ahead.next()? {
        match next.ascii {
            b'-' => dashes = dashes.saturating_add(1),
            b'>' if dashes >= 2 => break,
            _ => dashes = 0,
        }
    }
    *declarations = ahead;
    Ok(())
}
