use crate::pdf::searchable::Searchable;
use crate::pdf::syntax::lexer::{EndsInsideAToken, Lexer, Token, Word};
use crate::pdf::syntax::stream_dictionary::{
    is_the_rest_of_a_reference, skip_the_rest_of, skip_to_the_close,
};
use crate::pdf::tokens::is_digit;

const DEEPEST_VALUE: usize = 3;
const WORDS_OF_THE_FORMAT: [&[u8]; 4] = [b"true", b"false", b"null", b"R"];
const WHITE_SPACE_TO_SOME_PROGRAMS_ONLY: u8 = 0;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Given {
    InPlace(Token),
    ByReference,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Entry {
    pub given: Given,
    pub at: u64,
    pub end: u64,
}

pub fn entries_read_alike<T: Searchable + ?Sized, const KEYS: usize>(
    text: &T,
    at: u64,
    keys: [&[u8]; KEYS],
) -> Option<[Option<Entry>; KEYS]> {
    let mut entries = [None; KEYS];
    each_entry_read_alike(text, at, &mut |key, entry| {
        let sought = keys.iter().zip(&mut entries).find(|(name, _)| key.is(name));
        let is_given_twice = sought.is_some_and(|(_, place)| place.replace(entry).is_some());
        (!is_given_twice).then_some(())
    })?;
    Some(entries)
}

pub fn each_entry_read_alike<T: Searchable + ?Sized>(
    text: &T,
    at: u64,
    each: &mut dyn FnMut(&Word, Entry) -> Option<()>,
) -> Option<()> {
    let mut tokens = TokensReadAlike {
        text,
        lexer: Lexer::within(text, at, text.length()),
        last_at: at,
    };
    if tokens.next()? != Token::DictionaryOpen {
        return None;
    }
    loop {
        match tokens.next()? {
            Token::DictionaryClose => return Some(()),
            Token::Name(key) => {
                let entry = tokens.value()?;
                each(&key, entry)?;
            }
            _ => return None,
        }
    }
}

pub fn dictionary_walked_in<T: Searchable + ?Sized>(
    text: &T,
    at: u64,
    end: u64,
    each: &mut dyn FnMut(&Word, Entry),
) -> bool {
    let mut lexer = Lexer::within(text, at, end);
    lexer.next() == Ok(Some(Token::DictionaryOpen)) && walked_to_its_close(&mut lexer, each).is_ok()
}

fn walked_to_its_close<T: Searchable + ?Sized>(
    lexer: &mut Lexer<'_, T>,
    each: &mut dyn FnMut(&Word, Entry),
) -> Result<(), EndsInsideAToken> {
    loop {
        let key = match lexer.next()?.ok_or(EndsInsideAToken)? {
            Token::DictionaryClose => return Ok(()),
            Token::Name(key) => key,
            Token::DictionaryOpen | Token::ArrayOpen => {
                skip_to_the_close(lexer)?;
                continue;
            }
            Token::ArrayClose | Token::Count(_) | Token::Keyword(_) | Token::Text => continue,
        };
        lexer.skip_white_space_and_comments();
        let at = lexer.at();
        let token = lexer.next()?.ok_or(EndsInsideAToken)?;
        let given = match token {
            Token::DictionaryClose => return Ok(()),
            Token::Count(_) if is_the_rest_of_a_reference(lexer)? => Given::ByReference,
            token => {
                skip_the_rest_of(Some(token), lexer)?;
                Given::InPlace(token)
            }
        };
        let end = lexer.at();
        each(&key, Entry { given, at, end });
    }
}

struct TokensReadAlike<'t, T: Searchable + ?Sized> {
    text: &'t T,
    lexer: Lexer<'t, T>,
    last_at: u64,
}

impl<T: Searchable + ?Sized> TokensReadAlike<'_, T> {
    fn next(&mut self) -> Option<Token> {
        let before = self.lexer.at();
        self.lexer.skip_white_space_and_comments();
        self.last_at = self.lexer.at();
        let is_set_apart_for_all = self
            .text
            .find_byte(WHITE_SPACE_TO_SOME_PROGRAMS_ONLY, before, self.last_at)
            .is_none();
        let token = self.lexer.next().ok()??;
        let is_of_the_format = match token {
            Token::Text => matches!(self.text.byte(self.last_at)?, b'(' | b'<'),
            Token::Keyword(word) => is_a_word_of_the_format(&word) || is_a_number(&word),
            _ => true,
        };
        (is_set_apart_for_all && is_of_the_format).then_some(token)
    }

    fn value(&mut self) -> Option<Entry> {
        let token = self.next()?;
        let at = self.last_at;
        let given = match token {
            Token::Count(_) if self.is_the_rest_of_a_reference() => Given::ByReference,
            Token::DictionaryOpen | Token::ArrayOpen => {
                self.passes_to_the_close_of(token)?;
                Given::InPlace(token)
            }
            Token::Name(_) | Token::Count(_) | Token::Keyword(_) | Token::Text => {
                Given::InPlace(token)
            }
            Token::DictionaryClose | Token::ArrayClose => return None,
        };
        Some(Entry {
            given,
            at,
            end: self.lexer.at(),
        })
    }

    fn is_the_rest_of_a_reference(&mut self) -> bool {
        let before = self.lexer.at();
        let is_the_rest = matches!(self.next(), Some(Token::Count(_)))
            && matches!(self.next(), Some(Token::Keyword(keyword)) if keyword.is(b"R"));
        if !is_the_rest {
            self.lexer.go_back_to(before);
        }
        is_the_rest
    }

    fn passes_to_the_close_of(&mut self, opened: Token) -> Option<()> {
        let mut open = vec![opened];
        while let Some(innermost) = open.last() {
            match (self.next()?, innermost) {
                (Token::DictionaryClose, Token::DictionaryOpen)
                | (Token::ArrayClose, Token::ArrayOpen) => {
                    open.pop();
                }
                (Token::DictionaryClose | Token::ArrayClose, _) => return None,
                (token @ (Token::DictionaryOpen | Token::ArrayOpen), _) => {
                    if open.len() >= DEEPEST_VALUE {
                        return None;
                    }
                    open.push(token);
                }
                (Token::Name(_) | Token::Count(_) | Token::Keyword(_) | Token::Text, _) => {}
            }
        }
        Some(())
    }
}

fn is_a_word_of_the_format(word: &Word) -> bool {
    WORDS_OF_THE_FORMAT
        .iter()
        .any(|of_the_format| word.is(of_the_format))
}

fn is_a_number(word: &Word) -> bool {
    let Some(text) = word.text() else {
        return false;
    };
    let unsigned = text.strip_prefix(b"-").or(text.strip_prefix(b"+"));
    let digits_and_points = unsigned.unwrap_or(text);
    let points = digits_and_points.iter().filter(|byte| **byte == b'.');
    points.count() < digits_and_points.len().min(2)
        && digits_and_points
            .iter()
            .all(|byte| *byte == b'.' || is_digit(*byte))
}

#[cfg(test)]
mod tests {
    use super::{DEEPEST_VALUE, Given, entries_read_alike};

    type ValueRead<'d> = Option<(bool, &'d [u8])>;

    fn values_of_a_and_b(dictionary: &[u8]) -> Option<[ValueRead<'_>; 2]> {
        let entries = entries_read_alike(dictionary, 0, [b"A", b"B"])?;
        Some(entries.map(|entry| {
            let entry = entry?;
            let range = usize::try_from(entry.at).ok()?..usize::try_from(entry.end).ok()?;
            let value = dictionary.get(range).unwrap_or_default();
            Some((entry.given == Given::ByReference, value))
        }))
    }

    #[test]
    fn a_value_is_the_one_its_key_has_in_the_dictionary_itself() {
        for (dictionary, expected) in [
            ("<<>>", [None, None]),
            ("<</A 5/B -5>>", [Some((false, "5")), Some((false, "-5"))]),
            (
                "<</A 5 0 R/B[5 0 R]>>",
                [Some((true, "5 0 R")), Some((false, "[5 0 R]"))],
            ),
            (
                "<</#41<</B 1>>/C(/B 1)%/B 1\n/B(a)>>",
                [Some((false, "<</B 1>>")), Some((false, "(a)"))],
            ),
            ("<</C/A/D/B>>", [None, None]),
            ("<</AB 1/C 1/C 2>>/A 1", [None, None]),
            ("<</C[-.5 +1. -3 true null]/D false>>", [None, None]),
        ] {
            let read = values_of_a_and_b(dictionary.as_bytes());
            let expected = expected.map(|entry| {
                entry.map(|(is_a_reference, value)| (is_a_reference, value.as_bytes()))
            });
            assert_eq!(read, Some(expected), "{dictionary}");
        }
    }

    #[test]
    fn a_dictionary_programs_may_read_in_two_ways_is_none() {
        for dictionary in [
            "<</A 1/A 1>>",
            "<</A 1/#41 1>>",
            "<</A>>",
            "<</C ]/A 1>>",
            "<</A 5 0>>",
            "<</A 1",
            "<</A(1>>",
            "<</C[>>]/A 1>>",
            "<</C<<]/A 1/C[>>>>",
            "<</C )/A 1>>",
            "<</C[}]/A 1>>",
            "<</C +-/A 1>>",
            "<</C ./A 1>>",
            "<</C 1.2.3/A 1>>",
            "<</C[other]/A 1>>",
            "<</C\0 1/A 1>>",
            "<<1/A 1>>",
            "[/A 1]",
            "",
        ] {
            assert_eq!(
                values_of_a_and_b(dictionary.as_bytes()),
                None,
                "{dictionary}"
            );
        }
    }

    #[test]
    fn a_value_is_passed_only_so_deep() {
        for (deep, is_read) in [(DEEPEST_VALUE, true), (DEEPEST_VALUE + 1, false)] {
            let dictionary = format!("<</C{}{}>>", "[".repeat(deep), "]".repeat(deep));
            assert_eq!(
                values_of_a_and_b(dictionary.as_bytes()).is_some(),
                is_read,
                "{deep}"
            );
        }
    }
}
