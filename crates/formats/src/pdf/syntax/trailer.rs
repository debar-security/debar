use crate::pdf::searchable::Searchable;
use crate::pdf::syntax::lexer::{EndsInsideAToken, Lexer, Token, Word};
use crate::pdf::syntax::listed_objects::{ObjectName, passed_a_table};
use crate::pdf::syntax::stream_dictionary::skip_a_value;

const KEYWORD: &[u8] = b"trailer";
const ENCRYPTION: &[u8] = b"Encrypt";
const PREVIOUS_SECTION: &[u8] = b"Prev";
const STREAM_BESIDE_A_TABLE: &[u8] = b"XRefStm";
const KEYS_GIVEN_ONCE: [&[u8]; 8] = [
    ENCRYPTION,
    PREVIOUS_SECTION,
    STREAM_BESIDE_A_TABLE,
    b"W",
    b"Index",
    b"Filter",
    b"DecodeParms",
    b"Length",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Trailer {
    pub encryption: Option<ObjectName>,
    pub previous: Option<u64>,
    pub refers_to_a_stream_too: bool,
}

pub fn trailer_after_a_table<T: Searchable + ?Sized>(text: &T, at: u64) -> Option<Trailer> {
    let mut lexer = Lexer::within(text, at, text.length());
    passed_a_table(&mut lexer, &mut |_| true)?;
    lexer.skip_white_space_and_comments();
    lexer
        .takes(KEYWORD)
        .then(|| dictionary(&mut lexer).ok().flatten())
        .flatten()
}

pub fn trailer_at<T: Searchable + ?Sized>(text: &T, at: u64) -> Option<Trailer> {
    dictionary(&mut Lexer::within(text, at, text.length()))
        .ok()
        .flatten()
}

fn dictionary<T: Searchable + ?Sized>(
    lexer: &mut Lexer<'_, T>,
) -> Result<Option<Trailer>, EndsInsideAToken> {
    if lexer.next()? != Some(Token::DictionaryOpen) {
        return Ok(None);
    }
    let mut trailer = Trailer::default();
    let mut given = [false; KEYS_GIVEN_ONCE.len()];
    loop {
        match lexer.next()?.ok_or(EndsInsideAToken)? {
            Token::DictionaryClose => return Ok(Some(trailer)),
            Token::Name(key) => {
                if is_given_again(&key, &mut given) {
                    return Ok(None);
                }
                entry(&key, lexer, &mut trailer)?;
            }
            Token::Count(_) | Token::Keyword(_) => {}
            Token::DictionaryOpen | Token::ArrayOpen | Token::ArrayClose | Token::Text => {
                return Ok(None);
            }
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
) -> Result<(), EndsInsideAToken> {
    let before = lexer.at();
    if key.is(ENCRYPTION) {
        trailer.encryption = reference(lexer)?;
    } else if key.is(PREVIOUS_SECTION) {
        trailer.previous = match lexer.next()? {
            Some(Token::Count(at)) => Some(at),
            _ => None,
        };
    } else if key.is(STREAM_BESIDE_A_TABLE) {
        trailer.refers_to_a_stream_too = true;
    }
    lexer.go_back_to(before);
    skip_a_value(lexer)
}

fn reference<T: Searchable + ?Sized>(
    lexer: &mut Lexer<'_, T>,
) -> Result<Option<ObjectName>, EndsInsideAToken> {
    let Some(Token::Count(number)) = lexer.next()? else {
        return Ok(None);
    };
    let Some(Token::Count(generation)) = lexer.next()? else {
        return Ok(None);
    };
    Ok(match lexer.next()? {
        Some(Token::Keyword(word)) if word.is(b"R") => Some(ObjectName { number, generation }),
        _ => None,
    })
}

#[cfg(test)]
mod tests {
    use super::{Trailer, trailer_after_a_table, trailer_at};
    use crate::pdf::syntax::listed_objects::ObjectName;

    fn naming(encryption: Option<(u64, u64)>, previous: Option<u64>) -> Trailer {
        Trailer {
            encryption: encryption.map(|(number, generation)| ObjectName { number, generation }),
            previous,
            refers_to_a_stream_too: false,
        }
    }

    #[test]
    fn a_trailer_names_the_encryption_its_own_dictionary_does() {
        for (dictionary, expected) in [
            ("<</Encrypt 5 0 R/Prev 9>>", naming(Some((5, 0)), Some(9))),
            ("<</Encr#79pt 5 1 R /Size 9>>", naming(Some((5, 1)), None)),
            ("<</Root 1 0 R>>", naming(None, None)),
            ("<</Info /Encrypt 5 0 R>>", naming(None, None)),
            ("<</Info <</Encrypt 5 0 R>> >>", naming(None, None)),
            ("<</Info (/Encrypt 5 0 R)>>", naming(None, None)),
            ("<<%/Encrypt 5 0 R\n>>", naming(None, None)),
            ("<</Encrypt <</V 1>> >>", naming(None, None)),
            ("<</Encrypt 5 0 obj>>", naming(None, None)),
        ] {
            assert_eq!(
                trailer_at(dictionary.as_bytes(), 0),
                Some(expected),
                "{dictionary}"
            );
        }
        let beside_a_stream = trailer_at(b"<</XRefStm 4>>".as_slice(), 0);
        assert!(beside_a_stream.is_some_and(|trailer| trailer.refers_to_a_stream_too));
    }

    #[test]
    fn a_trailer_that_can_be_read_two_ways_is_none() {
        for dictionary in [
            "<</Encrypt 5 0 R/Encrypt 6 0 R>>",
            "<</Encrypt 5 0 R/Encr#79pt 6 0 R>>",
            "<</Prev 5/Prev 6>>",
            "<</W[1 2 1]/W[1 2 1]>>",
            "<</Encrypt 5 0 R",
            "<<(text)/Encrypt 5 0 R>>",
            "5",
        ] {
            assert_eq!(trailer_at(dictionary.as_bytes(), 0), None, "{dictionary}");
        }
    }

    #[test]
    fn a_tables_trailer_follows_its_last_row() {
        let table: &[u8] = b"xref\n0 1\n0000000000 65535 f \ntrailer\n<</Encrypt 5 0 R>>";
        assert_eq!(
            trailer_after_a_table(table, 0),
            Some(naming(Some((5, 0)), None))
        );
        for text in ["xref 0 0 <<>>", "trailer <<>>", "xref 0 1 trailer"] {
            assert_eq!(trailer_after_a_table(text.as_bytes(), 0), None, "{text}");
        }
    }
}
