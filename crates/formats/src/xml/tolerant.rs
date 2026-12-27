use debar_platform::input::InputError;

use crate::module::ObjectWindow;
use crate::xml::bytes::XmlBytes;
use crate::xml::characters::{Broken, Encoding, is_space};
use crate::xml::names::{LONGEST_NAME, Name, pass_a_name, starts_a_name};
use crate::xml::strict::{
    Attribute, Event, LONGEST_SHORT_VALUE_AS_WRITTEN, NumbersOfReferences, ShortValue, Tag,
};
use crate::xml::text::{Asides, pass_an_aside};

const UNITS_FOR_A_CONSTRUCT: u64 = 16;
const UNITS_FOR_AN_ATTRIBUTE: u64 = 15;
const CHARACTER_DATA_OPENS: &[u8] = b"<![CDATA[";

pub struct TolerantReader<'o> {
    bytes: XmlBytes<'o>,
}

impl<'o> TolerantReader<'o> {
    pub fn going_on_from(position: u64, mut bytes: XmlBytes<'o>) -> Self {
        bytes.go_to(position);
        Self { bytes }
    }

    pub fn position(&self) -> u64 {
        self.bytes.position()
    }

    pub const fn bytes_held(&self) -> usize {
        self.bytes.bytes_held()
    }

    pub fn next_event(
        &mut self,
        each_attribute: &mut dyn FnMut(&Attribute),
    ) -> Result<Event, InputError> {
        self.bytes
            .object()
            .work()
            .charge_within_the_budget(UNITS_FOR_A_CONSTRUCT)?;
        let at = self.bytes.position();
        let Some(first) = self.bytes.peek()? else {
            return Ok(Event::Finished);
        };
        if first != b'<' {
            self.pass_a_text()?;
            return Ok(Event::Text);
        }
        match self.bytes.at_least(3)? {
            [_, b'/', named, ..] if starts_a_name(*named) => {
                self.bytes.pass(2);
                self.tag(at, &mut |_| {}).map(Event::Ended)
            }
            [_, named, ..] if starts_a_name(*named) => {
                self.bytes.pass(1);
                self.tag(at, each_attribute)
                    .map(|tag| Event::Started { tag, empty: false })
            }
            _ => {
                if !self.bytes.pass_if_next(CHARACTER_DATA_OPENS)? {
                    pass_an_aside(&mut self.bytes, Asides::EndAtTheNextTag)?;
                }
                Ok(Event::TextBesideMarkup)
            }
        }
    }

    fn pass_a_text(&mut self) -> Result<(), InputError> {
        self.pass_up_to(|byte| byte == b'<')
    }

    fn pass_up_to(&mut self, stop: impl Fn(u8) -> bool) -> Result<(), InputError> {
        loop {
            let rest = self.bytes.rest()?;
            if rest.is_empty() {
                return Ok(());
            }
            let held = rest.len();
            let passed = rest.iter().position(|byte| stop(*byte)).unwrap_or(held);
            self.bytes.pass(passed);
            if passed < held {
                return Ok(());
            }
        }
    }

    fn tag(
        &mut self,
        at: u64,
        each_attribute: &mut dyn FnMut(&Attribute),
    ) -> Result<Tag, InputError> {
        let name = match pass_a_name(&mut self.bytes, Encoding::HoldsAscii) {
            Ok(name) => name,
            Err(Broken::Input(error)) => return Err(error),
            Err(Broken::Malformed) => return self.tag_with_too_long_a_name(at),
        };
        let mut first_close = None;
        loop {
            self.pass_up_to(|byte| matches!(byte, b'<' | b'>') || starts_a_name(byte))?;
            match self.bytes.peek()? {
                Some(b'>') => {
                    self.bytes.pass(1);
                    break;
                }
                Some(b'<') | None => {
                    if let Some(close) = first_close {
                        self.bytes.go_to(close);
                    }
                    break;
                }
                Some(_) => self.attribute(&mut first_close, each_attribute)?,
            }
        }
        Ok(Tag {
            name,
            at,
            ends_at: self.bytes.position(),
        })
    }

    fn tag_with_too_long_a_name(&mut self, at: u64) -> Result<Tag, InputError> {
        self.bytes
            .go_to(at.saturating_add(1).saturating_add(LONGEST_NAME));
        self.pass_up_to(|byte| matches!(byte, b'<' | b'>'))?;
        Ok(Tag {
            name: Name::NONE,
            at,
            ends_at: self.bytes.position(),
        })
    }

    fn attribute(
        &mut self,
        first_close: &mut Option<u64>,
        each_attribute: &mut dyn FnMut(&Attribute),
    ) -> Result<(), InputError> {
        self.bytes
            .object()
            .work()
            .charge_within_the_budget(UNITS_FOR_AN_ATTRIBUTE)?;
        let name = match pass_a_name(&mut self.bytes, Encoding::HoldsAscii) {
            Ok(name) => name,
            Err(Broken::Input(error)) => return Err(error),
            Err(Broken::Malformed) => return Ok(()),
        };
        self.pass_up_to(|byte| !is_space(byte))?;
        if !self.bytes.pass_if_next(b"=")? {
            return Ok(());
        }
        self.pass_up_to(|byte| !is_space(byte))?;
        let quote = self
            .bytes
            .peek()?
            .filter(|byte| matches!(byte, b'"' | b'\''));
        if quote.is_some() {
            self.bytes.pass(1);
        }
        let from = self.bytes.position();
        let mut written = Vec::new();
        let ends = |byte: u8| {
            byte == b'<'
                || match quote {
                    Some(quote) => byte == quote,
                    None => byte == b'>' || is_space(byte),
                }
        };
        loop {
            let at = self.bytes.position();
            let rest = self.bytes.rest()?;
            if rest.is_empty() {
                break;
            }
            let ended = rest.iter().position(|byte| ends(*byte));
            let value = rest.get(..ended.unwrap_or(rest.len())).unwrap_or_default();
            let kept = LONGEST_SHORT_VALUE_AS_WRITTEN
                .saturating_add(1)
                .saturating_sub(written.len());
            written.extend(value.iter().take(kept));
            if first_close.is_none()
                && let Some(close) = memchr::memchr(b'>', value)
            {
                *first_close = Some(
                    at.saturating_add(u64::try_from(close).unwrap_or(u64::MAX))
                        .saturating_add(1),
                );
            }
            let passed = value.len();
            self.bytes.pass(passed);
            if ended.is_some() {
                break;
            }
        }
        let short_value = if written.len() > LONGEST_SHORT_VALUE_AS_WRITTEN {
            ShortValue::EMPTY
        } else {
            self.bytes.charge(ShortValue::units_for(&written))?;
            ShortValue::as_written(&written, NumbersOfReferences::MayLackTheirSemicolon)
        };
        each_attribute(&Attribute {
            name,
            value: ObjectWindow {
                offset: from,
                length: self.bytes.position().saturating_sub(from),
            },
            short_value,
        });
        if quote.is_some() && self.bytes.peek()? == quote {
            self.bytes.pass(1);
        }
        Ok(())
    }
}
