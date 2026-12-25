use crate::pdf::searchable::Searchable;
use crate::pdf::syntax::{Lexer, Token};
use crate::pdf::tokens::hex_value;

const HANDLER_KEY: &[u8] = b"/Filter";
const HANDLER_KEY_NAME: &[u8] = b"Filter";
const STANDARD_NAME: &[u8] = b"Standard";
const FARTHEST_ESCAPE_AFTER_THE_START_OF_THE_KEY: u64 = 16;
const KEY_AND_VALUE_READ_WITHIN: u64 = 128;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HandlerNamed {
    StandardAt(u64),
    TooFarFromItsKey,
}

pub struct StandardHandlers<'t, T: Searchable + ?Sized> {
    text: &'t T,
    keys_without_escapes: KeysWithoutEscapes,
    read_to: u64,
    last_key: Option<u64>,
}

enum KeysWithoutEscapes {
    NextAt(u64),
    NoMore,
}

impl KeysWithoutEscapes {
    fn from<T: Searchable + ?Sized>(text: &T, from: u64) -> Self {
        text.find(HANDLER_KEY, from, text.length())
            .map_or(Self::NoMore, Self::NextAt)
    }
}

impl<'t, T: Searchable + ?Sized> StandardHandlers<'t, T> {
    pub fn named_in(text: &'t T) -> Self {
        Self {
            text,
            keys_without_escapes: KeysWithoutEscapes::from(text, 0),
            read_to: 0,
            last_key: None,
        }
    }

    fn next_key(&mut self) -> Option<u64> {
        let next_without_escapes = match self.keys_without_escapes {
            KeysWithoutEscapes::NextAt(at) => at,
            KeysWithoutEscapes::NoMore => self.text.length(),
        };
        while let Some(escape) = self
            .text
            .find_byte(b'#', self.read_to, next_without_escapes)
        {
            self.read_to = escape.saturating_add(1);
            if let Some(at) = self.start_of_the_name_escaped_at(escape)
                && self.last_key.is_none_or(|last| at > last)
            {
                return Some(at);
            }
        }
        let KeysWithoutEscapes::NextAt(at) = self.keys_without_escapes else {
            return None;
        };
        self.read_to = at.saturating_add(Searchable::length(HANDLER_KEY));
        self.keys_without_escapes = KeysWithoutEscapes::from(self.text, self.read_to);
        Some(at)
    }

    fn start_of_the_name_escaped_at(&self, escape: u64) -> Option<u64> {
        let is_an_escape = (1..=2).all(|digit| {
            self.text
                .byte(escape.saturating_add(digit))
                .and_then(hex_value)
                .is_some()
        });
        if !is_an_escape {
            return None;
        }
        (1..=FARTHEST_ESCAPE_AFTER_THE_START_OF_THE_KEY)
            .map_while(|back| escape.checked_sub(back))
            .find(|at| self.text.byte(*at) == Some(b'/'))
    }

    fn handler_named_by_the_key_at(&self, key: u64) -> Option<HandlerNamed> {
        let end = key.saturating_add(KEY_AND_VALUE_READ_WITHIN);
        let mut lexer = Lexer::within(self.text, key, end);
        if !matches!(lexer.next(), Ok(Some(Token::Name(name))) if name.is(HANDLER_KEY_NAME)) {
            return None;
        }
        let value = lexer.next();
        if lexer.at() >= end && end < self.text.length() {
            return Some(HandlerNamed::TooFarFromItsKey);
        }
        matches!(value, Ok(Some(Token::Name(name))) if name.is(STANDARD_NAME))
            .then_some(HandlerNamed::StandardAt(key))
    }
}

impl<T: Searchable + ?Sized> Iterator for StandardHandlers<'_, T> {
    type Item = HandlerNamed;

    fn next(&mut self) -> Option<HandlerNamed> {
        loop {
            let key = self.next_key()?;
            self.last_key = Some(key);
            if let Some(named) = self.handler_named_by_the_key_at(key) {
                return Some(named);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{HandlerNamed, StandardHandlers};

    fn named_in(text: &[u8]) -> Vec<HandlerNamed> {
        StandardHandlers::named_in(text).collect()
    }

    #[test]
    fn a_standard_handler_is_found_however_its_name_and_key_are_spelt() {
        for text in [
            "<< /Filter /Standard >>",
            "<< /Filter/Standard>>",
            "<< /Filter %a comment\n /Standard >>",
            "<< /Fi#6cter /Standard >>",
            "<< /#46#69#6c#74#65#72 /Standard >>",
            "<< /Filter /St#61ndard >>",
        ] {
            assert_eq!(
                named_in(text.as_bytes()),
                [HandlerNamed::StandardAt(3)],
                "{text}"
            );
        }
        assert_eq!(
            named_in(b"/Filt#65r /Standard /Filter /Standard /Filte#72 /Standard"),
            [0, 20, 38].map(HandlerNamed::StandardAt)
        );
    }

    #[test]
    fn a_name_that_is_no_standard_handler_is_passed_over() {
        for text in [
            "<< /Filter /FlateDecode >>",
            "<< /Filter [/Standard] >>",
            "<< /S /Standard >>",
            "<< /Filters /Standard >>",
            "<< /Filter /StandardEncoding >>",
            "<< /Fi#6gter /Standard >>",
        ] {
            assert_eq!(named_in(text.as_bytes()), [], "{text}");
        }
    }

    #[test]
    fn a_handler_too_far_from_its_key_to_be_read_is_told() {
        let blanks = " ".repeat(200);
        let text = format!("/Filter{blanks}/Standard");
        assert_eq!(named_in(text.as_bytes()), [HandlerNamed::TooFarFromItsKey]);
    }
}
