use crate::pdf::searchable::Searchable;
use crate::pdf::syntax::lexer::{EndsInsideAToken, Lexer, Token, Word};
use crate::pdf::syntax::stream_dictionary::{is_the_rest_of_a_reference, skip_to_the_close};

const KEYWORD_OF_A_TABLE: &[u8] = b"xref";
const KEYWORD_OF_A_TRAILER: &[u8] = b"trailer";
const KEYWORD_OF_AN_OBJECT: &[u8] = b"obj";
const DIGITS_OF_AN_OFFSET: u64 = 10;
const DIGITS_OF_A_GENERATION: u64 = 5;
const KEYS_GIVEN_ONCE: [&[u8]; 10] = [
    b"Encrypt",
    b"Root",
    b"Size",
    b"Prev",
    b"XRefStm",
    b"W",
    b"Index",
    b"Filter",
    b"DecodeParms",
    b"Length",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ObjectName {
    pub number: u64,
    pub generation: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Placed {
    At { offset: u64, generation: u64 },
    InAnObjectStream,
    Nowhere,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Trailer {
    pub encryption: Option<ObjectName>,
    pub root: Option<ObjectName>,
    pub size: Option<u64>,
    pub previous: Option<u64>,
    pub stream_beside: Option<u64>,
}

pub fn count_alone_at<T: Searchable + ?Sized>(text: &T, at: u64) -> Option<u64> {
    let mut lexer = Lexer::within(text, at, text.length());
    let digits = lexer
        .passes_white_space()
        .then(|| lexer.digits_alone())
        .flatten()?;
    lexer.passes_white_space().then_some(digits.count)
}

pub fn object_beginning_at<T: Searchable + ?Sized>(
    text: &T,
    offset: u64,
) -> Option<(ObjectName, u64)> {
    let mut lexer = Lexer::within(text, offset, text.length());
    lexer.passes_white_space();
    let name = object_name(&mut lexer, KEYWORD_OF_AN_OBJECT)?;
    Some((name, lexer.at()))
}

fn object_name<T: Searchable + ?Sized>(
    lexer: &mut Lexer<'_, T>,
    keyword: &[u8],
) -> Option<ObjectName> {
    let number = lexer.digits_alone()?.count;
    lexer.skip_white_space_and_comments();
    let generation = lexer.digits_alone()?.count;
    lexer.skip_white_space_and_comments();
    (lexer.takes(keyword) && lexer.a_word_ends_here()).then_some(ObjectName { number, generation })
}

pub fn rows_of_the_table_at<T: Searchable + ?Sized>(
    text: &T,
    at: u64,
    take: &mut dyn FnMut(u64, Placed),
) -> Option<u64> {
    let mut lexer = Lexer::within(text, at, text.length());
    lexer.passes_white_space();
    if !lexer.takes(KEYWORD_OF_A_TABLE) || !lexer.passes_white_space() {
        return None;
    }
    while !lexer.takes(KEYWORD_OF_A_TRAILER) {
        let first = lexer.digits_alone()?.count;
        if !lexer.taken(b' ') {
            return None;
        }
        let rows = lexer.digits_alone()?.count;
        if !lexer.passes_white_space() {
            return None;
        }
        for row in 0..rows {
            take(first.checked_add(row)?, row_of_a_table(&mut lexer)?);
        }
    }
    Some(lexer.at())
}

fn row_of_a_table<T: Searchable + ?Sized>(lexer: &mut Lexer<'_, T>) -> Option<Placed> {
    let offset = lexer.digits_alone()?;
    let is_set_apart = lexer.taken(b' ');
    let generation = lexer.digits_alone()?;
    let is_as_long_as_the_format_says =
        offset.how_many == DIGITS_OF_AN_OFFSET && generation.how_many == DIGITS_OF_A_GENERATION;
    if !is_as_long_as_the_format_says || !is_set_apart || !lexer.taken(b' ') {
        return None;
    }
    let placed = if lexer.taken(b'n') {
        Placed::At {
            offset: offset.count,
            generation: generation.count,
        }
    } else if lexer.taken(b'f') {
        Placed::Nowhere
    } else {
        return None;
    };
    lexer.passes_white_space().then_some(placed)
}

pub fn trailer_at<T: Searchable + ?Sized>(text: &T, at: u64) -> Option<Trailer> {
    let mut lexer = Lexer::within(text, at, text.length());
    if lexer.next() != Ok(Some(Token::DictionaryOpen)) {
        return None;
    }
    let mut trailer = Trailer::default();
    let mut given = [false; KEYS_GIVEN_ONCE.len()];
    loop {
        match lexer.next() {
            Ok(Some(Token::DictionaryClose)) => return Some(trailer),
            Ok(Some(Token::Name(key))) if !is_given_again(&key, &mut given) => {
                entry(&key, &mut lexer, &mut trailer)?;
            }
            _ => return None,
        }
    }
}

pub fn names_a_root_or_an_encryption<T: Searchable + ?Sized>(text: &T, at: u64) -> bool {
    let mut lexer = Lexer::within(text, at, text.length());
    if lexer.next() != Ok(Some(Token::DictionaryOpen)) {
        return false;
    }
    loop {
        match lexer.next() {
            Ok(Some(Token::Name(key))) if key.is(b"Root") || key.is(b"Encrypt") => return true,
            Ok(Some(Token::Name(_))) => {
                if passes_a_value(&mut lexer) != Ok(Some(())) {
                    return false;
                }
            }
            Ok(Some(Token::Count(_) | Token::Keyword(_) | Token::Text)) => {}
            _ => return false,
        }
    }
}

fn is_given_again(key: &Word, given: &mut [bool; KEYS_GIVEN_ONCE.len()]) -> bool {
    KEYS_GIVEN_ONCE
        .iter()
        .zip(given)
        .find(|(once, _)| key.is(once))
        .is_some_and(|(_, given)| std::mem::replace(given, true))
}

fn entry<T: Searchable + ?Sized>(
    key: &Word,
    lexer: &mut Lexer<'_, T>,
    trailer: &mut Trailer,
) -> Option<()> {
    let reference = |lexer: &mut Lexer<'_, T>| {
        lexer.skip_white_space_and_comments();
        object_name(lexer, b"R")
    };
    let count = |lexer: &mut Lexer<'_, T>| {
        lexer.skip_white_space_and_comments();
        lexer.digits_alone().map(|digits| digits.count)
    };
    if key.is(b"Encrypt") {
        trailer.encryption = Some(reference(lexer)?);
    } else if key.is(b"Root") {
        trailer.root = Some(reference(lexer)?);
    } else if key.is(b"Size") {
        trailer.size = Some(count(lexer)?);
    } else if key.is(b"Prev") {
        trailer.previous = Some(count(lexer)?);
    } else if key.is(b"XRefStm") {
        trailer.stream_beside = Some(count(lexer)?);
    } else {
        passes_a_value(lexer).ok()??;
    }
    Some(())
}

fn passes_a_value<T: Searchable + ?Sized>(
    lexer: &mut Lexer<'_, T>,
) -> Result<Option<()>, EndsInsideAToken> {
    match lexer.next()? {
        Some(Token::Count(_)) => {
            is_the_rest_of_a_reference(lexer)?;
        }
        Some(Token::DictionaryOpen | Token::ArrayOpen) => skip_to_the_close(lexer)?,
        Some(Token::Name(_) | Token::Keyword(_) | Token::Text) => {}
        Some(Token::DictionaryClose | Token::ArrayClose) | None => return Ok(None),
    }
    Ok(Some(()))
}

#[cfg(test)]
mod tests {
    use super::{
        ObjectName, Placed, Trailer, count_alone_at, names_a_root_or_an_encryption,
        object_beginning_at, rows_of_the_table_at, trailer_at,
    };

    const fn named(number: u64, generation: u64) -> ObjectName {
        ObjectName { number, generation }
    }

    #[test]
    fn a_trailer_names_only_what_its_own_dictionary_does() {
        for (dictionary, encryption, previous) in [
            ("<</Encrypt 5 0 R/Prev 9>>", Some(named(5, 0)), Some(9)),
            ("<</Encr#79pt 5 1 R /Info 2 0 R>>", Some(named(5, 1)), None),
            ("<</Info /Encrypt/Prev 5>>", None, Some(5)),
            ("<</Info <</Encrypt 5 0 R>> >>", None, None),
            ("<</Info (/Encrypt 5 0 R)/ID[<00><00>]>>", None, None),
            ("<<%/Encrypt 5 0 R\n/Count -4 /On true>>", None, None),
        ] {
            let expected = Trailer {
                encryption,
                previous,
                ..Trailer::default()
            };
            assert_eq!(
                trailer_at(dictionary.as_bytes(), 0),
                Some(expected),
                "{dictionary}"
            );
        }
        let other_keys = b"<</Root 1 0 R/Size 9/XRefStm 40>>".as_slice();
        let expected = Trailer {
            root: Some(named(1, 0)),
            size: Some(9),
            stream_beside: Some(40),
            ..Trailer::default()
        };
        assert_eq!(trailer_at(other_keys, 0), Some(expected));
    }

    #[test]
    fn a_trailer_programs_may_read_in_two_ways_is_none() {
        for dictionary in [
            "<</Encrypt 5 0 R/Encrypt 6 0 R>>",
            "<</Encrypt 5 0 R/Encr#79pt 6 0 R>>",
            "<</Prev 5/Prev 6>>",
            "<</W[1 2 1]/W[1 2 1]>>",
            "<</Encrypt 5 0 R",
            "<<(text)/Encrypt 5 0 R>>",
            "<</Encrypt <</V 1>> >>",
            "<</Encrypt 5 0 obj>>",
            "<</Encrypt 5. 0 R>>",
            "<</Encrypt +5 0 R>>",
            "<</Encrypt 5 0 Rx>>",
            "<</Prev 5.0>>",
            "<</Size 5 0 R>>",
            "<</Info 5 0 R 6>>",
            "<</Info>>",
            "5",
        ] {
            assert_eq!(trailer_at(dictionary.as_bytes(), 0), None, "{dictionary}");
        }
    }

    #[test]
    fn a_root_or_an_encryption_is_named_by_a_key_of_the_dictionary_itself() {
        for (dictionary, is_named) in [
            ("<</Prev 5 0 R/Root 1 0 R>>", true),
            ("<</Title 5 x /R#6fot 1 0 R>>", true),
            ("<</Encrypt 5 0 R", true),
            ("<</Title (/Root)/Parent 5 0 R>>", false),
            ("<</Title /Root/Kids[<</Root 1 0 R>>]>>", false),
            ("[/Root 1 0 R]", false),
        ] {
            assert_eq!(
                names_a_root_or_an_encryption(dictionary.as_bytes(), 0),
                is_named,
                "{dictionary}"
            );
        }
    }

    #[test]
    fn a_table_is_read_only_as_the_format_lays_it_out() {
        let rows_of = |table: &str| {
            let mut rows = Vec::new();
            rows_of_the_table_at(table.as_bytes(), 0, &mut |number, placed| {
                rows.push((number, placed));
            })
            .map(|_| rows)
        };
        let placed = Placed::At {
            offset: 9,
            generation: 2,
        };
        assert_eq!(
            rows_of(
                "xref\n0 2\n0000000000 65535 f \n0000000009 00002 n \n7 1\n0000000009 00002 n \ntrailer"
            ),
            Some(vec![(0, Placed::Nowhere), (1, placed), (7, placed)])
        );
        assert_eq!(rows_of("\r\n xref 7 0 trailer"), Some(Vec::new()));
        for table in [
            "xref 1 1 0000000009 00002 n",
            "xref 1 2 0000000009 00002 n trailer",
            "xref 1 1 0000000009 00002 n 0000000009 00002 n trailer",
            "xref 1 1 000000009 00002 n trailer",
            "xref 1 1 0000000009 0002 n trailer",
            "xref 1 1 0000000009  00002 n trailer",
            "xref 1 1 0000000009 00002 x trailer",
            "xref 1 1 0000000009 00002 ntrailer",
            "xref 1 1 0000000009 00002 n %\ntrailer",
            "xref 1  0 trailer",
            "xref 1 0trailer",
            "xref1 0 trailer",
            "+xref 1 0 trailer",
            "trailer",
        ] {
            assert_eq!(rows_of(table), None, "{table}");
        }
    }

    #[test]
    fn a_count_stands_alone_between_white_space() {
        assert_eq!(count_alone_at(b"\r\n512\n%%EOF".as_slice(), 0), Some(512));
        for text in [
            "512\n",
            "\n512",
            "\n512.\n",
            "\n+512\n",
            "\n%\n512\n",
            "\n512%\n",
            "\n99999999999999999999\n",
        ] {
            assert_eq!(count_alone_at(text.as_bytes(), 0), None, "{text}");
        }
    }

    #[test]
    fn an_object_begins_where_its_number_does_or_at_the_white_space_before_it() {
        for (text, value) in [("5 1 obj<<", 7), ("\n5 1 obj<<", 8), (" \r\n5 1 obj<<", 10)] {
            let object = Some((named(5, 1), value));
            assert_eq!(object_beginning_at(text.as_bytes(), 0), object, "{text}");
        }
        for text in ["%\n5 1 obj", "5 1 object", "+5 1 obj", "5 1 R", "51 obj"] {
            assert_eq!(object_beginning_at(text.as_bytes(), 0), None, "{text}");
        }
    }
}
