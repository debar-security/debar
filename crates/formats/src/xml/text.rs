use debar_platform::input::InputError;

use crate::module::ObjectWindow;
use crate::object::Object;
use crate::xml::bytes::{HELD_AT_ONCE, XmlBytes};
use crate::xml::strict::{NumbersOfReferences, Reference};

const UNITS_FOR_A_STOP: u64 = 5;
const UNITS_FOR_A_REFERENCE: u64 = 3;
const MOST_BYTES_IN_A_CHARACTER: usize = 4;
const ESCAPED_CARRIAGE_RETURN: &[u8] = b"&#13;";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Asides {
    EndWhereTheyShould,
    EndAtTheNextTag,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Markup {
    IsPassedOver(Asides),
    IsText,
    EndsTheText,
}

pub struct TextOfAnElement<'o> {
    bytes: XmlBytes<'o>,
    markup: Markup,
    numbers: NumbersOfReferences,
    inside_character_data: bool,
}

impl<'o> TextOfAnElement<'o> {
    pub fn new(
        object: Object<'o>,
        window: ObjectWindow,
        markup: Markup,
        numbers: NumbersOfReferences,
    ) -> Self {
        Self {
            bytes: XmlBytes::new(object, window.offset, window.end()),
            markup,
            numbers,
            inside_character_data: false,
        }
    }

    pub fn most_bytes_held_for(window: ObjectWindow) -> u64 {
        window
            .length
            .min(u64::try_from(HELD_AT_ONCE).unwrap_or(u64::MAX))
    }

    pub fn position(&self) -> u64 {
        self.bytes.position()
    }

    pub fn each_piece<E: From<InputError>>(
        &mut self,
        each: &mut dyn FnMut(&[u8]) -> Result<(), E>,
    ) -> Result<(), E> {
        loop {
            let inside_character_data = self.inside_character_data;
            let rest = self.bytes.rest()?;
            if rest.is_empty() {
                return Ok(());
            }
            let plain = rest
                .iter()
                .position(|byte| match byte {
                    b'\r' => true,
                    b'<' | b'&' => !inside_character_data,
                    b']' => inside_character_data,
                    _ => false,
                })
                .unwrap_or(rest.len());
            if plain > 0 {
                each(rest.get(..plain).unwrap_or_default())?;
                self.bytes.pass(plain);
                continue;
            }
            match rest.first() {
                Some(b'\r') => self.a_line_end(each)?,
                Some(b'&') => self.a_reference(each)?,
                Some(b'<') => match self.markup {
                    Markup::EndsTheText => return Ok(()),
                    Markup::IsText => self.one_byte(b"<", each)?,
                    Markup::IsPassedOver(asides) => self.pass_an_aside(asides)?,
                },
                Some(_) | None => {
                    if self.bytes.pass_if_next(b"]]>")? {
                        self.inside_character_data = false;
                    } else {
                        self.one_byte(b"]", each)?;
                    }
                }
            }
        }
    }

    pub fn pass_the_markup(&mut self) -> Result<bool, InputError> {
        self.pass_an_aside(Asides::EndWhereTheyShould)?;
        if std::mem::take(&mut self.inside_character_data) {
            pass_until(&mut self.bytes, b"]]>", Asides::EndWhereTheyShould)?;
        }
        Ok(!self.bytes.is_at_the_end())
    }

    fn one_byte<E: From<InputError>>(
        &mut self,
        byte: &[u8],
        each: &mut dyn FnMut(&[u8]) -> Result<(), E>,
    ) -> Result<(), E> {
        self.bytes.pass(byte.len());
        each(byte)
    }

    fn a_line_end<E: From<InputError>>(
        &mut self,
        each: &mut dyn FnMut(&[u8]) -> Result<(), E>,
    ) -> Result<(), E> {
        self.bytes.pass(1);
        if self.bytes.peek()? == Some(b'\n') {
            return Ok(());
        }
        each(b"\n")
    }

    fn a_reference<E: From<InputError>>(
        &mut self,
        each: &mut dyn FnMut(&[u8]) -> Result<(), E>,
    ) -> Result<(), E> {
        self.bytes.charge(UNITS_FOR_A_REFERENCE)?;
        let Some(reference) = Reference::next_in(&mut self.bytes, self.numbers)? else {
            return self.one_byte(b"&", each);
        };
        self.bytes.pass(reference.length);
        if self.markup == Markup::IsText && reference.stands_for == '\r' {
            return each(ESCAPED_CARRIAGE_RETURN);
        }
        let mut encoded = [0u8; MOST_BYTES_IN_A_CHARACTER];
        each(reference.stands_for.encode_utf8(&mut encoded).as_bytes())
    }

    fn pass_an_aside(&mut self, asides: Asides) -> Result<(), InputError> {
        if self.bytes.pass_if_next(b"<![CDATA[")? {
            self.inside_character_data = asides == Asides::EndWhereTheyShould;
            return Ok(());
        }
        pass_an_aside(&mut self.bytes, asides)
    }
}

pub fn pass_an_aside(bytes: &mut XmlBytes<'_>, asides: Asides) -> Result<(), InputError> {
    if bytes.pass_if_next(b"<!--")? {
        return pass_until(bytes, b"-->", asides);
    }
    if bytes.pass_if_next(b"<?")? {
        return pass_until(bytes, b"?>", asides);
    }
    let is_a_tag = asides == Asides::EndWhereTheyShould
        && bytes
            .at_least(2)?
            .get(1)
            .is_some_and(|byte| *byte == b'/' || byte.is_ascii_alphabetic());
    if is_a_tag {
        return pass_until(bytes, b">", asides);
    }
    bytes.pass(1);
    Ok(())
}

fn pass_until(bytes: &mut XmlBytes<'_>, ends: &[u8], asides: Asides) -> Result<(), InputError> {
    loop {
        bytes.charge(UNITS_FOR_A_STOP)?;
        if bytes.pass_if_next(ends)? {
            return Ok(());
        }
        let rest = bytes.rest()?;
        if rest.is_empty() {
            return Ok(());
        }
        let first = ends.first().copied();
        let passed = rest
            .iter()
            .enumerate()
            .position(|(at, byte)| {
                (at > 0 && Some(*byte) == first)
                    || (*byte == b'<' && asides == Asides::EndAtTheNextTag)
            })
            .unwrap_or(rest.len());
        if passed == 0 {
            return Ok(());
        }
        bytes.pass(passed);
    }
}
