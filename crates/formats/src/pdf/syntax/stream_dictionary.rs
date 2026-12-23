use crate::pdf::filters::Prediction;
use crate::pdf::objects::{Filter, MOST_FILTERS, object_id};
use crate::pdf::searchable::Searchable;
use crate::pdf::syntax::lexer::{EndsInsideAToken, Lexer, Token, Word};
use crate::pdf::syntax::object_stream::ObjectsHeld;

const FILTER_NAMES: [(&[u8], &[u8], Filter); 10] = [
    (b"FlateDecode", b"Fl", Filter::Flate),
    (b"LZWDecode", b"LZW", Filter::Lzw),
    (b"ASCIIHexDecode", b"AHx", Filter::AsciiHex),
    (b"ASCII85Decode", b"A85", Filter::Ascii85),
    (b"RunLengthDecode", b"RL", Filter::RunLength),
    (b"DCTDecode", b"DCT", Filter::Dct),
    (b"JBIG2Decode", b"JBIG2Decode", Filter::Dct),
    (b"CCITTFaxDecode", b"CCF", Filter::Fax),
    (b"JPXDecode", b"JPXDecode", Filter::Jpx),
    (b"Crypt", b"Crypt", Filter::Crypt),
];

const KINDS: [(&[u8], Holds); 4] = [
    (b"EmbeddedFile", Holds::AnEmbeddedFile),
    (b"Image", Holds::AnImage),
    (b"ObjStm", Holds::Objects),
    (b"XRef", Holds::CrossReferences),
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Holds {
    #[default]
    Unsaid,
    AnEmbeddedFile,
    AnImage,
    Objects,
    CrossReferences,
    SomethingElse,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unsettled {
    Damaged,
    NotBuilt,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamLength {
    Given(u64),
    GivenBy(u32),
    NotGiven,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FilterRead {
    pub filter: Filter,
    pub prediction: Option<Prediction>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamDictionary {
    pub length: StreamLength,
    pub filters: Vec<FilterRead>,
    pub holds: Holds,
    pub names_its_own_cipher: bool,
    pub objects_held: Option<ObjectsHeld>,
    pub unsettled: Option<Unsettled>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Named {
    Known(Filter),
    By(u32),
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
struct Parameters {
    prediction: Prediction,
    lengthens_codes_late: bool,
    names_a_cipher: bool,
    held_by: Option<u32>,
}

#[derive(Default)]
struct Entries {
    length: Option<StreamLength>,
    filters: Option<Vec<Named>>,
    parameters: Vec<Parameters>,
    first_object_at: Option<u64>,
    objects: Option<u64>,
    holds: Holds,
    disputed: bool,
}

pub fn after_its_opening<T: Searchable + ?Sized>(
    lexer: &mut Lexer<'_, T>,
    object_at: &dyn Fn(u32) -> Option<u64>,
    page_content: &dyn Fn(u32),
    text: &T,
) -> Result<StreamDictionary, EndsInsideAToken> {
    let mut entries = Entries::default();
    loop {
        match lexer.next()?.ok_or(EndsInsideAToken)? {
            Token::DictionaryClose => break,
            Token::Name(key) if key.is(b"Contents") => {
                references_from(lexer, page_content)?;
            }
            Token::Name(key) => entry(&key, lexer, &mut entries)?,
            Token::DictionaryOpen | Token::ArrayOpen => skip_to_the_close(lexer)?,
            Token::ArrayClose | Token::Count(_) | Token::Keyword(_) | Token::Text => {}
        }
    }
    Ok(entries.resolved(&Referred { object_at, text }))
}

pub fn references_from<T: Searchable + ?Sized>(
    lexer: &mut Lexer<'_, T>,
    each: &dyn Fn(u32),
) -> Result<(), EndsInsideAToken> {
    let before = lexer.at();
    match lexer.next()? {
        Some(Token::Count(number)) => {
            if let Some(id) = rest_of_a_reference(number, lexer)? {
                each(id);
            }
        }
        Some(Token::ArrayOpen) => loop {
            match lexer.next()?.ok_or(EndsInsideAToken)? {
                Token::ArrayClose => break,
                Token::Count(number) => {
                    if let Some(id) = rest_of_a_reference(number, lexer)? {
                        each(id);
                    }
                }
                token => skip_the_rest_of(Some(token), lexer)?,
            }
        },
        _ => {
            lexer.go_back_to(before);
            skip_a_value(lexer)?;
        }
    }
    Ok(())
}

fn entry<T: Searchable + ?Sized>(
    key: &Word,
    lexer: &mut Lexer<'_, T>,
    entries: &mut Entries,
) -> Result<(), EndsInsideAToken> {
    if key.is(b"Length") {
        let length = match lexer.next()? {
            Some(Token::Count(count)) => rest_of_a_reference(count, lexer)?
                .map_or(StreamLength::Given(count), StreamLength::GivenBy),
            token => return skip_the_rest_of(token, lexer),
        };
        entries.length.get_or_insert(length);
    } else if key.is(b"Filter") {
        let filters = filters_named(lexer)?;
        entries.disputed |= entries
            .filters
            .as_ref()
            .is_some_and(|first| *first != filters);
        entries.filters = Some(filters);
    } else if key.is(b"DecodeParms") || key.is(b"DP") {
        entries.parameters = every_parameters(lexer)?;
    } else if key.is(b"First") || key.is(b"N") {
        let before = lexer.at();
        if let Some(Token::Count(count)) = lexer.next()? {
            let held = if key.is(b"N") {
                &mut entries.objects
            } else {
                &mut entries.first_object_at
            };
            *held = Some(count);
        } else {
            lexer.go_back_to(before);
            skip_a_value(lexer)?;
        }
    } else if key.is(b"Type") || key.is(b"Subtype") {
        let before = lexer.at();
        match lexer.next()? {
            Some(Token::Name(kind)) => {
                let known = KINDS.iter().find(|(name, _)| kind.is(name));
                if let Some((_, holds)) = known {
                    if entries.holds != Holds::AnEmbeddedFile {
                        entries.holds = *holds;
                    }
                } else if key.is(b"Type") && entries.holds == Holds::Unsaid {
                    entries.holds = Holds::SomethingElse;
                }
            }
            _ => lexer.go_back_to(before),
        }
    } else {
        skip_a_value(lexer)?;
    }
    Ok(())
}

fn skip_a_value<T: Searchable + ?Sized>(lexer: &mut Lexer<'_, T>) -> Result<(), EndsInsideAToken> {
    let before = lexer.at();
    match lexer.next()? {
        Some(Token::DictionaryClose) => {
            lexer.go_back_to(before);
            Ok(())
        }
        token => skip_the_rest_of(token, lexer),
    }
}

fn skip_the_rest_of<T: Searchable + ?Sized>(
    token: Option<Token>,
    lexer: &mut Lexer<'_, T>,
) -> Result<(), EndsInsideAToken> {
    match token {
        Some(Token::DictionaryOpen | Token::ArrayOpen) => skip_to_the_close(lexer),
        _ => Ok(()),
    }
}

fn skip_to_the_close<T: Searchable + ?Sized>(
    lexer: &mut Lexer<'_, T>,
) -> Result<(), EndsInsideAToken> {
    let mut open = 1u64;
    while open > 0 {
        match lexer.next()?.ok_or(EndsInsideAToken)? {
            Token::DictionaryOpen | Token::ArrayOpen => open = open.saturating_add(1),
            Token::DictionaryClose | Token::ArrayClose => open = open.saturating_sub(1),
            Token::Name(_) | Token::Count(_) | Token::Keyword(_) | Token::Text => {}
        }
    }
    Ok(())
}

fn rest_of_a_reference<T: Searchable + ?Sized>(
    number: u64,
    lexer: &mut Lexer<'_, T>,
) -> Result<Option<u32>, EndsInsideAToken> {
    let before = lexer.at();
    if let Some(Token::Count(generation)) = lexer.next()?
        && let Some(Token::Keyword(keyword)) = lexer.next()?
        && keyword.is(b"R")
    {
        return Ok(Some(object_id(number, generation)));
    }
    lexer.go_back_to(before);
    Ok(None)
}

fn filter_named(name: &Word) -> Named {
    FILTER_NAMES
        .iter()
        .find(|(whole, short, _)| name.is(whole) || name.is(short))
        .map_or(Named::Unknown, |(_, _, filter)| Named::Known(*filter))
}

fn filters_named<T: Searchable + ?Sized>(
    lexer: &mut Lexer<'_, T>,
) -> Result<Vec<Named>, EndsInsideAToken> {
    let before = lexer.at();
    let mut filters = Vec::new();
    match lexer.next()? {
        Some(Token::Name(name)) => filters.push(filter_named(&name)),
        Some(Token::Count(number)) => {
            filters.push(rest_of_a_reference(number, lexer)?.map_or(Named::Unknown, Named::By));
        }
        Some(Token::ArrayOpen) => loop {
            let named = match lexer.next()?.ok_or(EndsInsideAToken)? {
                Token::ArrayClose => break,
                Token::Name(name) => filter_named(&name),
                Token::Count(number) => {
                    rest_of_a_reference(number, lexer)?.map_or(Named::Unknown, Named::By)
                }
                Token::Keyword(word) if word.is(b"null") => continue,
                token => {
                    skip_the_rest_of(Some(token), lexer)?;
                    Named::Unknown
                }
            };
            if filters.len() < MOST_FILTERS {
                filters.push(named);
            } else {
                filters.fill(Named::Unknown);
            }
        },
        Some(Token::Keyword(word)) if word.is(b"null") => {}
        _ => {
            lexer.go_back_to(before);
            skip_a_value(lexer)?;
            filters.push(Named::Unknown);
        }
    }
    Ok(filters)
}

fn every_parameters<T: Searchable + ?Sized>(
    lexer: &mut Lexer<'_, T>,
) -> Result<Vec<Parameters>, EndsInsideAToken> {
    let before = lexer.at();
    let mut every = Vec::new();
    match lexer.next()? {
        Some(Token::ArrayOpen) => loop {
            let parameters = match lexer.next()?.ok_or(EndsInsideAToken)? {
                Token::ArrayClose => break,
                Token::DictionaryOpen => parameters_after_their_opening(lexer)?,
                Token::Count(number) => Parameters {
                    held_by: rest_of_a_reference(number, lexer)?,
                    ..Parameters::default()
                },
                token => {
                    skip_the_rest_of(Some(token), lexer)?;
                    Parameters::default()
                }
            };
            if every.len() < MOST_FILTERS {
                every.push(parameters);
            }
        },
        Some(Token::DictionaryOpen) => every.push(parameters_after_their_opening(lexer)?),
        Some(Token::Count(number)) => every.push(Parameters {
            held_by: rest_of_a_reference(number, lexer)?,
            ..Parameters::default()
        }),
        _ => {
            lexer.go_back_to(before);
            skip_a_value(lexer)?;
        }
    }
    Ok(every)
}

fn parameters_after_their_opening<T: Searchable + ?Sized>(
    lexer: &mut Lexer<'_, T>,
) -> Result<Parameters, EndsInsideAToken> {
    let mut parameters = Parameters::default();
    loop {
        let key = match lexer.next()?.ok_or(EndsInsideAToken)? {
            Token::DictionaryClose => return Ok(parameters),
            Token::Name(key) => key,
            token => {
                skip_the_rest_of(Some(token), lexer)?;
                continue;
            }
        };
        let before = lexer.at();
        let value = match lexer.next()? {
            Some(Token::Count(value)) => value,
            Some(Token::Name(cipher)) => {
                parameters.names_a_cipher |= key.is(b"Name") && !cipher.is(b"Identity");
                continue;
            }
            _ => {
                lexer.go_back_to(before);
                skip_a_value(lexer)?;
                continue;
            }
        };
        let prediction = &mut parameters.prediction;
        if key.is(b"Predictor") {
            prediction.predictor = value;
        } else if key.is(b"Colors") {
            prediction.colours = value;
        } else if key.is(b"BitsPerComponent") {
            prediction.bits_per_component = value;
        } else if key.is(b"Columns") {
            prediction.columns = value;
        } else if key.is(b"EarlyChange") {
            parameters.lengthens_codes_late = value == 0;
        }
    }
}

struct Referred<'r, T: Searchable + ?Sized> {
    object_at: &'r dyn Fn(u32) -> Option<u64>,
    text: &'r T,
}

impl<T: Searchable + ?Sized> Referred<'_, T> {
    const READ_OF_AN_OBJECT: u64 = 1024;

    fn lexer(&self, id: u32) -> Option<Lexer<'_, T>> {
        let at = (self.object_at)(id)?;
        Some(Lexer::within(
            self.text,
            at,
            at.saturating_add(Self::READ_OF_AN_OBJECT),
        ))
    }

    fn filters(&self, id: u32) -> Option<Vec<Named>> {
        filters_named(&mut self.lexer(id)?).ok()
    }

    fn parameters(&self, id: u32) -> Option<Parameters> {
        let mut lexer = self.lexer(id)?;
        match lexer.next() {
            Ok(Some(Token::DictionaryOpen)) => parameters_after_their_opening(&mut lexer).ok(),
            Ok(Some(Token::Keyword(word))) if word.is(b"null") => Some(Parameters::default()),
            _ => None,
        }
    }
}

impl Entries {
    fn resolved<T: Searchable + ?Sized>(self, referred: &Referred<'_, T>) -> StreamDictionary {
        let mut unsettled = self.disputed.then_some(Unsettled::Damaged);
        let mut filters = Vec::new();
        for named in self.filters.unwrap_or_default() {
            match named {
                Named::Known(filter) => filters.push(filter),
                Named::Unknown => unsettled = Some(Unsettled::NotBuilt),
                Named::By(id) => {
                    let held = referred.filters(id).unwrap_or_else(|| vec![Named::Unknown]);
                    for named in held {
                        match named {
                            Named::Known(filter) if filters.len() < MOST_FILTERS => {
                                filters.push(filter);
                            }
                            Named::Known(_) | Named::Unknown | Named::By(_) => {
                                unsettled = Some(Unsettled::NotBuilt);
                            }
                        }
                    }
                }
            }
        }
        let names_its_own_cipher = filters.contains(&Filter::Crypt);
        let mut read = Vec::with_capacity(filters.len());
        for (position, filter) in filters.into_iter().enumerate() {
            let given = self.parameters.get(position).copied().unwrap_or_default();
            let parameters = match given.held_by {
                None => Some(given),
                Some(id) => referred.parameters(id),
            };
            if filter == Filter::Crypt {
                if parameters.is_none_or(|parameters| parameters.names_a_cipher) {
                    unsettled = Some(Unsettled::NotBuilt);
                }
                continue;
            }
            let takes_parameters = matches!(filter, Filter::Flate | Filter::Lzw);
            let settled = parameters.filter(|parameters| {
                (filter != Filter::Lzw || !parameters.lengthens_codes_late)
                    && parameters.prediction.can_be_undone()
            });
            if takes_parameters && settled.is_none() {
                unsettled = Some(Unsettled::NotBuilt);
            }
            read.push(FilterRead {
                filter,
                prediction: settled
                    .map(|parameters| parameters.prediction)
                    .filter(|prediction| takes_parameters && prediction.changes_the_data()),
            });
        }
        StreamDictionary {
            length: self.length.unwrap_or(StreamLength::NotGiven),
            filters: read,
            holds: self.holds,
            names_its_own_cipher,
            objects_held: self
                .first_object_at
                .zip(self.objects)
                .filter(|_| self.holds == Holds::Objects)
                .map(|(first, count)| ObjectsHeld { first, count }),
            unsettled,
        }
    }
}
