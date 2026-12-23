use crate::pdf::filters::Prediction;
use crate::pdf::objects::{Filter, MOST_FILTERS, object_id};
use crate::pdf::searchable::Searchable;
use crate::pdf::syntax::lexer::{EndsInsideAToken, KEY_OF_AN_ATTACHED_FILE, Lexer, Token, Word};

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
    pub unsettled: Option<Unsettled>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Named {
    Known(Filter),
    By(u32),
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Value {
    Count(u64),
    HeldBy(u32),
    Unread,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
struct Parameters {
    predictor: Option<Value>,
    colours: Option<Value>,
    bits_per_component: Option<Value>,
    columns: Option<Value>,
    changes_codes_early: Option<Value>,
    names_a_cipher: bool,
    held_by: Option<u32>,
}

pub const CLAIMANTS_TOLD_APART: usize = 8;

pub struct Claimants {
    pub starts: Vec<u64>,
    pub settled_by_a_table: bool,
}

impl Claimants {
    pub const fn none() -> Self {
        Self {
            starts: Vec::new(),
            settled_by_a_table: true,
        }
    }
}

#[derive(Default)]
struct Entries {
    length: Option<StreamLength>,
    filters: Option<Vec<Named>>,
    parameters: Option<Vec<Parameters>>,
    parameters_by_the_short_key: Option<Vec<Parameters>>,
    file_named_as_a_filter: Option<Vec<Named>>,
    holds: Holds,
    disputed: bool,
}

pub fn after_its_opening<T: Searchable + ?Sized>(
    lexer: &mut Lexer<'_, T>,
    objects_numbered: &dyn Fn(u32) -> Claimants,
    text: &T,
) -> Result<StreamDictionary, EndsInsideAToken> {
    let mut entries = Entries::default();
    loop {
        match lexer.next()?.ok_or(EndsInsideAToken)? {
            Token::DictionaryClose => break,
            Token::Name(key) => entry(&key, lexer, &mut entries)?,
            Token::DictionaryOpen | Token::ArrayOpen => skip_to_the_close(lexer)?,
            Token::ArrayClose | Token::Count(_) | Token::Keyword(_) | Token::Text => {}
        }
    }
    Ok(entries.resolved(&Referred {
        objects_numbered,
        text,
    }))
}

fn entry<T: Searchable + ?Sized>(
    key: &Word,
    lexer: &mut Lexer<'_, T>,
    entries: &mut Entries,
) -> Result<(), EndsInsideAToken> {
    if key.is(b"Length") {
        let length = match value(lexer)? {
            Some(Value::Count(count)) => StreamLength::Given(count),
            Some(Value::HeldBy(id)) => StreamLength::GivenBy(id),
            Some(Value::Unread) | None => return Ok(()),
        };
        entries.disputed |= entries.length.is_some_and(|first| first != length);
        entries.length = Some(length);
    } else if key.is(b"Filter") {
        let filters = filters_named(lexer)?;
        entries.disputed |= entries
            .filters
            .as_ref()
            .is_some_and(|first| *first != filters);
        entries.filters = Some(filters);
    } else if key.is(b"DecodeParms") {
        entries.parameters = Some(every_parameters(lexer)?);
    } else if key.is(b"DP") {
        entries.parameters_by_the_short_key = Some(every_parameters(lexer)?);
    } else if key.is(b"F") {
        let filters = filters_named(lexer)?;
        if filters.iter().all(|named| matches!(named, Named::Known(_))) {
            entries.file_named_as_a_filter = Some(filters);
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

fn value<T: Searchable + ?Sized>(
    lexer: &mut Lexer<'_, T>,
) -> Result<Option<Value>, EndsInsideAToken> {
    let before = lexer.at();
    match lexer.next()? {
        Some(Token::Count(count)) => {
            let held_by = rest_of_a_reference(count, lexer)?;
            Ok(Some(held_by.map_or(Value::Count(count), Value::HeldBy)))
        }
        Some(Token::Keyword(word)) if word.is(b"null") => Ok(None),
        _ => {
            lexer.go_back_to(before);
            skip_a_value(lexer)?;
            Ok(Some(Value::Unread))
        }
    }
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

pub fn skip_to_the_close<T: Searchable + ?Sized>(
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
        if key.is(b"Predictor") {
            parameters.predictor = value(lexer)?;
        } else if key.is(b"Colors") {
            parameters.colours = value(lexer)?;
        } else if key.is(b"BitsPerComponent") {
            parameters.bits_per_component = value(lexer)?;
        } else if key.is(b"Columns") {
            parameters.columns = value(lexer)?;
        } else if key.is(b"EarlyChange") {
            parameters.changes_codes_early = value(lexer)?;
        } else if key.is(b"Name") {
            let before = lexer.at();
            if let Some(Token::Name(cipher)) = lexer.next()? {
                parameters.names_a_cipher |= !cipher.is(b"Identity");
            } else {
                lexer.go_back_to(before);
                skip_a_value(lexer)?;
            }
        } else {
            skip_a_value(lexer)?;
        }
    }
}

struct Referred<'r, T: Searchable + ?Sized> {
    objects_numbered: &'r dyn Fn(u32) -> Claimants,
    text: &'r T,
}

enum Held<V> {
    Agreed(V),
    Disputed(V),
}

impl<T: Searchable + ?Sized> Referred<'_, T> {
    const READ_OF_AN_OBJECT: u64 = 1024;

    fn held<V: PartialEq>(
        &self,
        id: u32,
        read: impl Fn(&mut Lexer<'_, T>) -> Option<V>,
    ) -> Option<Held<V>> {
        let claimants = (self.objects_numbered)(id);
        let mut values = claimants.starts.iter().map(|at| {
            let end = at.saturating_add(Self::READ_OF_AN_OBJECT);
            read(&mut Lexer::within(self.text, *at, end))
        });
        let first = values.next()?;
        let agreed = claimants.settled_by_a_table
            || claimants.starts.len() < CLAIMANTS_TOLD_APART && values.all(|other| other == first);
        first.map(|value| {
            if agreed {
                Held::Agreed(value)
            } else {
                Held::Disputed(value)
            }
        })
    }

    fn filters(&self, id: u32) -> Option<Held<Vec<Named>>> {
        self.held(id, |lexer| filters_named(lexer).ok())
    }

    fn parameters(&self, id: u32) -> Option<Held<Parameters>> {
        self.held(id, |lexer| match lexer.next() {
            Ok(Some(Token::DictionaryOpen)) => parameters_after_their_opening(lexer).ok(),
            Ok(Some(Token::Keyword(word))) if word.is(b"null") => Some(Parameters::default()),
            _ => None,
        })
    }

    fn count(&self, id: u32) -> Option<Held<u64>> {
        self.held(id, count_alone)
    }
}

fn count_alone<T: Searchable + ?Sized>(lexer: &mut Lexer<'_, T>) -> Option<u64> {
    match value(lexer) {
        Ok(Some(Value::Count(count))) => Some(count),
        Ok(Some(Value::HeldBy(_) | Value::Unread) | None) | Err(EndsInsideAToken) => None,
    }
}

pub fn count_held_at<T: Searchable + ?Sized>(text: &T, start: u64) -> Option<u64> {
    count_alone(&mut Lexer::within(text, start, text.length()))
}

#[derive(Default)]
struct Settling {
    unsettled: Option<Unsettled>,
}

impl Settling {
    fn not_built(&mut self) {
        self.unsettled = Some(Unsettled::NotBuilt);
    }

    fn agreed<V>(&mut self, held: Option<Held<V>>) -> Option<V> {
        match held {
            Some(Held::Agreed(value)) => Some(value),
            Some(Held::Disputed(value)) => {
                self.unsettled.get_or_insert(Unsettled::Damaged);
                Some(value)
            }
            None => {
                self.not_built();
                None
            }
        }
    }

    fn number<T: Searchable + ?Sized>(
        &mut self,
        value: Option<Value>,
        otherwise: u64,
        referred: &Referred<'_, T>,
    ) -> u64 {
        match value {
            None => otherwise,
            Some(Value::Count(count)) => count,
            Some(Value::HeldBy(id)) => self.agreed(referred.count(id)).unwrap_or(otherwise),
            Some(Value::Unread) => {
                self.not_built();
                otherwise
            }
        }
    }

    fn filters<T: Searchable + ?Sized>(
        &mut self,
        named: Vec<Named>,
        referred: &Referred<'_, T>,
    ) -> Vec<Filter> {
        let mut filters = Vec::with_capacity(named.len());
        for named in named {
            let held = match named {
                Named::By(id) => self.agreed(referred.filters(id)).unwrap_or_default(),
                Named::Known(_) | Named::Unknown => vec![named],
            };
            for named in held {
                match named {
                    Named::Known(filter) if filters.len() < MOST_FILTERS => filters.push(filter),
                    Named::Known(_) | Named::Unknown | Named::By(_) => self.not_built(),
                }
            }
        }
        filters
    }

    fn prediction<T: Searchable + ?Sized>(
        &mut self,
        filter: Filter,
        parameters: &Parameters,
        referred: &Referred<'_, T>,
    ) -> Option<Prediction> {
        let otherwise = Prediction::default();
        let prediction = Prediction {
            predictor: self.number(parameters.predictor, otherwise.predictor, referred),
            colours: self.number(parameters.colours, otherwise.colours, referred),
            bits_per_component: self.number(
                parameters.bits_per_component,
                otherwise.bits_per_component,
                referred,
            ),
            columns: self.number(parameters.columns, otherwise.columns, referred),
        };
        let codes_lengthen_late =
            filter == Filter::Lzw && self.number(parameters.changes_codes_early, 1, referred) == 0;
        if codes_lengthen_late || !prediction.can_be_undone() {
            self.not_built();
            return None;
        }
        prediction.changes_the_data().then_some(prediction)
    }
}

impl Entries {
    fn resolved<T: Searchable + ?Sized>(self, referred: &Referred<'_, T>) -> StreamDictionary {
        let mut settling = Settling {
            unsettled: self.disputed.then_some(Unsettled::Damaged),
        };
        let named = self
            .filters
            .filter(|filters| !filters.is_empty())
            .or(self.file_named_as_a_filter)
            .unwrap_or_default();
        let filters = settling.filters(named, referred);
        let names_its_own_cipher = filters.contains(&Filter::Crypt);
        let given = self
            .parameters
            .or(self.parameters_by_the_short_key)
            .unwrap_or_default();
        let mut read = Vec::with_capacity(filters.len());
        for (position, filter) in filters.into_iter().enumerate() {
            let given = given.get(position).copied().unwrap_or_default();
            let takes_parameters = matches!(filter, Filter::Flate | Filter::Lzw);
            let parameters = match given.held_by {
                Some(id) if takes_parameters || filter == Filter::Crypt => {
                    settling.agreed(referred.parameters(id))
                }
                Some(_) | None => Some(given),
            };
            if filter == Filter::Crypt {
                if parameters.is_none_or(|parameters| parameters.names_a_cipher) {
                    settling.not_built();
                }
                continue;
            }
            let prediction = parameters
                .filter(|_| takes_parameters)
                .and_then(|parameters| settling.prediction(filter, &parameters, referred));
            read.push(FilterRead { filter, prediction });
        }
        StreamDictionary {
            length: self.length.unwrap_or(StreamLength::NotGiven),
            filters: read,
            holds: self.holds,
            names_its_own_cipher,
            unsettled: settling.unsettled,
        }
    }
}

pub fn attached_files<T: Searchable + ?Sized>(
    text: &T,
    start: u64,
    end: u64,
    each: &mut dyn FnMut(u32),
) {
    let mut lexer = Lexer::within(text, start, end);
    while let Ok(Some(token)) = lexer.next() {
        let Token::Name(key) = token else {
            continue;
        };
        if key.is(KEY_OF_AN_ATTACHED_FILE) && references_in_a_value(&mut lexer, each).is_err() {
            return;
        }
    }
}

fn references_in_a_value<T: Searchable + ?Sized>(
    lexer: &mut Lexer<'_, T>,
    each: &mut dyn FnMut(u32),
) -> Result<(), EndsInsideAToken> {
    let before = lexer.at();
    let mut open = 0u64;
    loop {
        match lexer.next()?.ok_or(EndsInsideAToken)? {
            Token::DictionaryOpen | Token::ArrayOpen => open = open.saturating_add(1),
            Token::DictionaryClose | Token::ArrayClose if open == 0 => {
                lexer.go_back_to(before);
                return Ok(());
            }
            Token::DictionaryClose | Token::ArrayClose => open = open.saturating_sub(1),
            Token::Count(number) => {
                if let Some(id) = rest_of_a_reference(number, lexer)? {
                    each(id);
                }
            }
            Token::Name(_) | Token::Keyword(_) | Token::Text => {}
        }
        if open == 0 {
            return Ok(());
        }
    }
}
