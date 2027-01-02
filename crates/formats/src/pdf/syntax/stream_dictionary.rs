use crate::pdf::crypt_filters_of_the_format::{CryptFilterNamed, CryptFiltersOfTheFormat};
use crate::pdf::filters::Prediction;
use crate::pdf::objects::{Filter, MOST_FILTERS};
use crate::pdf::searchable::Searchable;
use crate::pdf::syntax::choices::{ALTERNATIVES_TOLD_APART, Choices, told_apart};
use crate::pdf::syntax::lexer::{EndsInsideAToken, Lexer, Token, Word};
use crate::pdf::syntax::object_reader::{NumberedObjects, STREAM, WereAllFound};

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

const KEYS_OF_PARAMETERS: [&[u8]; 5] = [
    b"Predictor",
    b"Colors",
    b"BitsPerComponent",
    b"Columns",
    b"EarlyChange",
];

const KEY_OF_AN_ATTACHED_FILE: &[u8] = b"EF";
const SPELLINGS_OF_THE_KEY_OF_AN_ATTACHED_FILE: [&[u8]; 3] = [b"/EF", b"/E#46", b"/#45"];

const KEY_OF_THE_FIRST_MEMBER: &[u8] = b"First";
const KEY_OF_THE_WIDTHS_OF_ROWS: [&[u8]; 8] = [
    b"/W[", b"/W ", b"/W\r", b"/W\n", b"/W\t", b"/W\x0c", b"/W\0", b"/W%",
];
const ESCAPED_LETTERS_OF_THOSE_KEYS: [&[u8]; 6] = [b"#46", b"#57", b"#69", b"#72", b"#73", b"#74"];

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
pub struct FilterRead {
    pub filter: Filter,
    pub prediction: Option<Prediction>,
    pub crypt_filter: Option<CryptFilterNamed>,
}

const _: () = assert!(size_of::<FilterRead>() == size_of::<(Filter, Option<Prediction>)>());

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamDictionary {
    pub filters: Vec<FilterRead>,
    pub holds: Holds,
    pub names_its_own_cipher: bool,
    pub gives_the_first_member: bool,
    pub lays_out_rows: bool,
    pub first_members_at: Vec<u64>,
    pub unsettled: Option<Unsettled>,
}

impl StreamDictionary {
    pub fn bytes_held_beside_it(&self) -> u64 {
        let filters = self
            .filters
            .capacity()
            .saturating_mul(size_of::<FilterRead>());
        let first_members = self
            .first_members_at
            .capacity()
            .saturating_mul(size_of::<u64>());
        u64::try_from(filters.saturating_add(first_members)).unwrap_or(u64::MAX)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Named {
    Known(Filter),
    By(u32),
    Nothing,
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
    crypt_filter: Option<Word>,
    held_by: Option<u32>,
    unread: bool,
    one_is_given_twice: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
struct FiltersGiven {
    in_order: Vec<Named>,
    is_a_list: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
struct ParametersGiven {
    in_order: Vec<Parameters>,
    is_a_list: bool,
}

impl Parameters {
    const UNREAD: Self = Self {
        predictor: None,
        colours: None,
        bits_per_component: None,
        columns: None,
        changes_codes_early: None,
        names_a_cipher: false,
        crypt_filter: None,
        held_by: None,
        unread: true,
        one_is_given_twice: false,
    };

    fn is_given(&mut self, key: &Word, given: Option<Value>) {
        let parameter = if key.is(b"Predictor") {
            &mut self.predictor
        } else if key.is(b"Colors") {
            &mut self.colours
        } else if key.is(b"BitsPerComponent") {
            &mut self.bits_per_component
        } else if key.is(b"Columns") {
            &mut self.columns
        } else {
            &mut self.changes_codes_early
        };
        self.one_is_given_twice |= parameter.is_some() && *parameter != given;
        *parameter = given;
    }

    const fn held_by(reference: Option<Value>) -> Self {
        match reference {
            Some(Value::HeldBy(number)) => Self {
                held_by: Some(number),
                unread: false,
                ..Self::UNREAD
            },
            Some(Value::Count(_) | Value::Unread) | None => Self::UNREAD,
        }
    }
}

#[derive(Debug, Default)]
pub struct Entries {
    lengths: Vec<Value>,
    first_members_at: Vec<Value>,
    gives_the_first_member: bool,
    lays_out_rows: bool,
    filters: Vec<FiltersGiven>,
    parameters: Vec<ParametersGiven>,
    parameters_under_the_short_key: Vec<ParametersGiven>,
    file_named_as_a_filter: Option<FiltersGiven>,
    holds: Holds,
    keys_beyond_those_told_apart: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NamesOfCryptFilters {
    PassedOver,
    Told,
}

pub struct Counts {
    pub stated: Vec<u64>,
    pub are_all_told_apart: bool,
    pub are_all_found: bool,
    pub each_is_a_count: bool,
}

pub fn entries_after_the_opening<T: Searchable + ?Sized>(
    lexer: &mut Lexer<'_, T>,
    crypt_filters: NamesOfCryptFilters,
) -> Result<Entries, EndsInsideAToken> {
    let mut entries = Entries::default();
    loop {
        match lexer.next()?.ok_or(EndsInsideAToken)? {
            Token::DictionaryClose => return Ok(entries),
            Token::Name(key) => entry(&key, lexer, crypt_filters, &mut entries)?,
            Token::DictionaryOpen | Token::ArrayOpen => skip_to_the_close(lexer)?,
            Token::ArrayClose | Token::Count(_) | Token::Keyword(_) | Token::Text => {}
        }
    }
}

fn entry<T: Searchable + ?Sized>(
    key: &Word,
    lexer: &mut Lexer<'_, T>,
    crypt_filters: NamesOfCryptFilters,
    entries: &mut Entries,
) -> Result<(), EndsInsideAToken> {
    if key.is(b"Length") {
        if let Some(length) = value(lexer)? {
            entries.keys_beyond_those_told_apart |=
                told_apart(&mut entries.lengths, length).is_err();
        }
    } else if key.is(b"W") {
        entries.lays_out_rows = true;
        skip_a_value(lexer)?;
    } else if key.is(KEY_OF_THE_FIRST_MEMBER) {
        entries.gives_the_first_member = true;
        if let Some(first) = value(lexer)?.filter(|first| *first != Value::Unread) {
            entries.keys_beyond_those_told_apart |=
                told_apart(&mut entries.first_members_at, first).is_err();
        }
    } else if key.is(b"Filter") {
        let filters = filters_named(lexer)?;
        entries.keys_beyond_those_told_apart |= told_apart(&mut entries.filters, filters).is_err();
    } else if key.is(b"DecodeParms") {
        let parameters = every_parameters(lexer, crypt_filters)?;
        entries.keys_beyond_those_told_apart |=
            told_apart(&mut entries.parameters, parameters).is_err();
    } else if key.is(b"DP") {
        let parameters = every_parameters(lexer, crypt_filters)?;
        entries.keys_beyond_those_told_apart |=
            told_apart(&mut entries.parameters_under_the_short_key, parameters).is_err();
    } else if key.is(b"F") {
        let filters = filters_named(lexer)?;
        if filters
            .in_order
            .iter()
            .all(|named| matches!(named, Named::Known(_) | Named::By(_) | Named::Nothing))
        {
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
            let reference = rest_of_a_reference(count, lexer)?;
            Ok(Some(reference.unwrap_or(Value::Count(count))))
        }
        Some(Token::Keyword(word)) if word.is(b"null") => Ok(None),
        _ => {
            lexer.go_back_to(before);
            skip_a_value(lexer)?;
            Ok(Some(Value::Unread))
        }
    }
}

pub fn skip_a_value<T: Searchable + ?Sized>(
    lexer: &mut Lexer<'_, T>,
) -> Result<(), EndsInsideAToken> {
    let before = lexer.at();
    match lexer.next()? {
        Some(Token::DictionaryClose) => {
            lexer.go_back_to(before);
            Ok(())
        }
        token => skip_the_rest_of(token, lexer),
    }
}

pub fn skip_the_rest_of<T: Searchable + ?Sized>(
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
) -> Result<Option<Value>, EndsInsideAToken> {
    Ok(is_the_rest_of_a_reference(lexer)?
        .then(|| u32::try_from(number).map_or(Value::Unread, Value::HeldBy)))
}

pub fn is_the_rest_of_a_reference<T: Searchable + ?Sized>(
    lexer: &mut Lexer<'_, T>,
) -> Result<bool, EndsInsideAToken> {
    let before = lexer.at();
    if let Some(Token::Count(_)) = lexer.next()?
        && let Some(Token::Keyword(keyword)) = lexer.next()?
        && keyword.is(b"R")
    {
        return Ok(true);
    }
    lexer.go_back_to(before);
    Ok(false)
}

impl Named {
    const fn by(reference: Option<Value>) -> Self {
        match reference {
            Some(Value::HeldBy(number)) => Self::By(number),
            Some(Value::Count(_) | Value::Unread) | None => Self::Unknown,
        }
    }
}

fn filter_named(name: &Word) -> Named {
    FILTER_NAMES
        .iter()
        .find(|(whole, short, _)| name.is(whole) || name.is(short))
        .map_or(Named::Unknown, |(_, _, filter)| Named::Known(*filter))
}

fn filters_named<T: Searchable + ?Sized>(
    lexer: &mut Lexer<'_, T>,
) -> Result<FiltersGiven, EndsInsideAToken> {
    let before = lexer.at();
    let mut filters = Vec::new();
    let mut is_a_list = false;
    match lexer.next()? {
        Some(Token::Name(name)) => filters.push(filter_named(&name)),
        Some(Token::Count(number)) => {
            filters.push(Named::by(rest_of_a_reference(number, lexer)?));
        }
        Some(Token::ArrayOpen) => loop {
            is_a_list = true;
            let named = match lexer.next()?.ok_or(EndsInsideAToken)? {
                Token::ArrayClose => break,
                Token::Name(name) => filter_named(&name),
                Token::Count(number) => Named::by(rest_of_a_reference(number, lexer)?),
                Token::Keyword(word) if word.is(b"null") => Named::Nothing,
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
    Ok(FiltersGiven {
        in_order: filters,
        is_a_list,
    })
}

fn every_parameters<T: Searchable + ?Sized>(
    lexer: &mut Lexer<'_, T>,
    crypt_filters: NamesOfCryptFilters,
) -> Result<ParametersGiven, EndsInsideAToken> {
    let before = lexer.at();
    let mut every = Vec::new();
    let mut is_a_list = false;
    match lexer.next()? {
        Some(Token::ArrayOpen) => loop {
            is_a_list = true;
            let parameters = match lexer.next()?.ok_or(EndsInsideAToken)? {
                Token::ArrayClose => break,
                Token::DictionaryOpen => parameters_after_their_opening(lexer, crypt_filters)?,
                Token::Count(number) => Parameters::held_by(rest_of_a_reference(number, lexer)?),
                token => {
                    skip_the_rest_of(Some(token), lexer)?;
                    Parameters::default()
                }
            };
            if every.len() < MOST_FILTERS {
                every.push(parameters);
            }
        },
        Some(Token::DictionaryOpen) => {
            every.push(parameters_after_their_opening(lexer, crypt_filters)?);
        }
        Some(Token::Count(number)) => {
            every.push(Parameters::held_by(rest_of_a_reference(number, lexer)?));
        }
        _ => {
            lexer.go_back_to(before);
            skip_a_value(lexer)?;
        }
    }
    Ok(ParametersGiven {
        in_order: every,
        is_a_list,
    })
}

fn parameters_after_their_opening<T: Searchable + ?Sized>(
    lexer: &mut Lexer<'_, T>,
    crypt_filters: NamesOfCryptFilters,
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
        if KEYS_OF_PARAMETERS.iter().any(|known| key.is(known)) {
            let given = value(lexer)?;
            parameters.is_given(&key, given);
        } else if key.is(b"Name") {
            let before = lexer.at();
            if let Some(Token::Name(cipher)) = lexer.next()? {
                parameters.names_a_cipher |= !cipher.is(b"Identity");
                if crypt_filters == NamesOfCryptFilters::Told {
                    parameters.crypt_filter = Some(cipher);
                }
            } else {
                lexer.go_back_to(before);
                skip_a_value(lexer)?;
            }
        } else {
            skip_a_value(lexer)?;
        }
    }
}

fn parameters_without_names_of_crypt_filters<'t>(
    lexer: &mut Lexer<'t, dyn Searchable + 't>,
) -> Result<Option<Parameters>, EndsInsideAToken> {
    parameters_alone(lexer, NamesOfCryptFilters::PassedOver)
}

fn parameters_with_names_of_crypt_filters<'t>(
    lexer: &mut Lexer<'t, dyn Searchable + 't>,
) -> Result<Option<Parameters>, EndsInsideAToken> {
    parameters_alone(lexer, NamesOfCryptFilters::Told)
}

fn parameters_alone<'t>(
    lexer: &mut Lexer<'t, dyn Searchable + 't>,
    crypt_filters: NamesOfCryptFilters,
) -> Result<Option<Parameters>, EndsInsideAToken> {
    Ok(match lexer.next()? {
        Some(Token::DictionaryOpen) => Some(parameters_after_their_opening(lexer, crypt_filters)?),
        Some(Token::Keyword(word)) if word.is(b"null") => Some(Parameters::default()),
        Some(Token::Count(_) | Token::ArrayOpen) => Some(Parameters::UNREAD),
        _ => None,
    })
}

fn filters_alone<'t>(
    lexer: &mut Lexer<'t, dyn Searchable + 't>,
) -> Result<Option<FiltersGiven>, EndsInsideAToken> {
    let before = lexer.at();
    let names_filters = match lexer.next()? {
        Some(Token::Name(_) | Token::ArrayOpen | Token::Count(_)) => true,
        Some(Token::Keyword(word)) => word.is(b"null"),
        _ => false,
    };
    if !names_filters {
        return Ok(None);
    }
    lexer.go_back_to(before);
    filters_named(lexer).map(Some)
}

pub fn count_held_at<T: Searchable + ?Sized>(text: &T, start: u64) -> Option<u64> {
    match value(&mut Lexer::within(text, start, text.length())) {
        Ok(Some(Value::Count(count))) => Some(count),
        Ok(Some(Value::HeldBy(_) | Value::Unread) | None) | Err(EndsInsideAToken) => None,
    }
}

type ReadAlone<V> =
    for<'l, 't> fn(&'l mut Lexer<'t, dyn Searchable + 't>) -> Result<Option<V>, EndsInsideAToken>;

struct Resolving<'r> {
    numbered: &'r dyn NumberedObjects,
    choices: &'r mut Choices,
    crypt_filters: Option<&'r CryptFiltersOfTheFormat>,
    unsettled: Option<Unsettled>,
}

impl Resolving<'_> {
    fn not_built(&mut self) {
        self.unsettled = Some(Unsettled::NotBuilt);
    }

    fn held_by<V: PartialEq + Default>(&mut self, number: u32, read: ReadAlone<V>) -> V {
        let mut told_apart_values = Vec::new();
        let mut one_is_no_such_value = false;
        let mut each_is_told_apart = true;
        let were_all_found = self
            .numbered
            .each_value(number, &mut |text, start| match read(&mut Lexer::within(
                text,
                start,
                text.length(),
            )) {
                Ok(Some(value)) => {
                    each_is_told_apart &= told_apart(&mut told_apart_values, value).is_ok();
                }
                Ok(None) | Err(EndsInsideAToken) => one_is_no_such_value = true,
            });
        if told_apart_values.is_empty() {
            self.not_built();
            return V::default();
        }
        if one_is_no_such_value {
            each_is_told_apart &= told_apart(&mut told_apart_values, V::default()).is_ok();
        }
        if !each_is_told_apart || were_all_found == WereAllFound::No {
            self.unsettled.get_or_insert(Unsettled::Damaged);
        }
        self.choices.one_of(told_apart_values).unwrap_or_default()
    }

    fn number(&mut self, given: Option<Value>, otherwise: u64) -> u64 {
        let given = match given {
            Some(Value::HeldBy(number)) => self.held_by(number, |lexer| {
                Ok(match value(lexer)? {
                    Some(Value::Unread) => None,
                    readable => Some(readable),
                })
            }),
            given => given,
        };
        match given {
            None => otherwise,
            Some(Value::Count(count)) => count,
            Some(Value::HeldBy(_) | Value::Unread) => {
                self.not_built();
                otherwise
            }
        }
    }

    fn filters(&mut self, given: FiltersGiven) -> (Vec<Option<Filter>>, bool) {
        let mut is_a_list = given.is_a_list;
        let mut filters = Vec::with_capacity(given.in_order.len());
        for named in given.in_order {
            let held = match named {
                Named::By(number) => {
                    let held = self.held_by(number, filters_alone);
                    is_a_list |= held.is_a_list;
                    if held.in_order.is_empty() {
                        vec![Named::Nothing]
                    } else {
                        held.in_order
                    }
                }
                Named::Known(_) | Named::Nothing | Named::Unknown => vec![named],
            };
            for named in held {
                match named {
                    Named::Nothing if filters.len() < MOST_FILTERS => filters.push(None),
                    Named::Known(filter) if filters.len() < MOST_FILTERS => {
                        filters.push(Some(filter));
                    }
                    Named::Known(_) | Named::Nothing | Named::Unknown | Named::By(_) => {
                        self.not_built();
                    }
                }
            }
        }
        (filters, is_a_list)
    }

    fn parameters(&mut self, given: Parameters) -> Parameters {
        let read = match given.held_by {
            Some(number) if self.crypt_filters.is_some() => {
                self.held_by(number, parameters_with_names_of_crypt_filters)
            }
            Some(number) => self.held_by(number, parameters_without_names_of_crypt_filters),
            None => given,
        };
        if read.one_is_given_twice {
            self.unsettled.get_or_insert(Unsettled::Damaged);
        }
        if read.unread {
            self.not_built();
        }
        read
    }

    fn prediction(&mut self, filter: Filter, parameters: &Parameters) -> Option<Prediction> {
        let otherwise = Prediction::default();
        let prediction = Prediction {
            predictor: self.number(parameters.predictor, otherwise.predictor),
            colours: self.number(parameters.colours, otherwise.colours),
            bits_per_component: self
                .number(parameters.bits_per_component, otherwise.bits_per_component),
            columns: self.number(parameters.columns, otherwise.columns),
        };
        let codes_lengthen_late =
            filter == Filter::Lzw && self.number(parameters.changes_codes_early, 1) == 0;
        if codes_lengthen_late || !prediction.can_be_undone() {
            self.not_built();
            return None;
        }
        prediction.changes_the_data().then_some(prediction)
    }

    fn parameters_of_each(
        &mut self,
        filters: usize,
        are_a_list: bool,
        entries: &Entries,
    ) -> Vec<Parameters> {
        let mut every_one_given = entries.parameters.clone();
        if every_one_given.is_empty() {
            every_one_given.push(ParametersGiven::default());
        }
        every_one_given.extend_from_slice(&entries.parameters_under_the_short_key);
        let given = self.choices.one_of(every_one_given).unwrap_or_default();
        if given.in_order.is_empty() || given.is_a_list == are_a_list {
            return given.in_order;
        }
        let of_every_filter = match given.in_order.as_slice() {
            [one] if filters > 1 => Some(vec![*one; filters]),
            _ => None,
        };
        let mut meant = vec![given.in_order];
        meant.extend(of_every_filter);
        meant.push(Vec::new());
        self.choices.one_of(meant).unwrap_or_default()
    }

    fn first_members_at(&mut self, entries: &Entries) -> Vec<u64> {
        let counts = counts_of(&entries.first_members_at, self.numbered);
        if !counts.are_all_told_apart || !counts.are_all_found || !counts.each_is_a_count {
            self.unsettled.get_or_insert(Unsettled::Damaged);
        }
        counts.stated
    }

    fn dictionary(&mut self, entries: &Entries) -> StreamDictionary {
        let named = self
            .choices
            .one_of(entries.filters.clone())
            .unwrap_or_default();
        let (mut filters, mut are_a_list) = self.filters(named);
        if let Some(named) = &entries.file_named_as_a_filter
            && filters.iter().all(Option::is_none)
        {
            (filters, are_a_list) = self.filters(named.clone());
        }
        let names_its_own_cipher = filters.contains(&Some(Filter::Crypt));
        let given = if filters.is_empty() {
            Vec::new()
        } else {
            self.parameters_of_each(filters.len(), are_a_list, entries)
        };
        let mut read = Vec::with_capacity(filters.len());
        for (position, filter) in filters.into_iter().enumerate() {
            let Some(filter) = filter else {
                continue;
            };
            let given = given.get(position).copied().unwrap_or_default();
            match filter {
                Filter::Crypt => {
                    let parameters = self.parameters(given);
                    if parameters.names_a_cipher {
                        self.not_built();
                        read.extend(self.crypt_filters.map(|listed| FilterRead {
                            filter,
                            prediction: None,
                            crypt_filter: Some(listed.named(parameters.crypt_filter.as_ref())),
                        }));
                    }
                }
                Filter::Flate | Filter::Lzw => {
                    let parameters = self.parameters(given);
                    let prediction = self.prediction(filter, &parameters);
                    read.push(FilterRead {
                        filter,
                        prediction,
                        crypt_filter: None,
                    });
                }
                _ => read.push(FilterRead {
                    filter,
                    prediction: None,
                    crypt_filter: None,
                }),
            }
        }
        StreamDictionary {
            filters: read,
            holds: entries.holds,
            names_its_own_cipher,
            gives_the_first_member: entries.gives_the_first_member,
            lays_out_rows: entries.lays_out_rows,
            first_members_at: self.first_members_at(entries),
            unsettled: self.unsettled,
        }
    }
}

fn counts_of(values: &[Value], numbered: &dyn NumberedObjects) -> Counts {
    let mut stated = Vec::new();
    let mut are_all_told_apart = true;
    let mut each_is_a_count = true;
    let mut are_all_found = true;
    for value in values {
        match value {
            Value::Count(count) => are_all_told_apart &= told_apart(&mut stated, *count).is_ok(),
            Value::HeldBy(number) => {
                let mut one_is_held = false;
                let were_all_found = numbered.each_count(*number, &mut |count| {
                    one_is_held = true;
                    if let Some(count) = count {
                        are_all_told_apart &= told_apart(&mut stated, count).is_ok();
                    } else {
                        each_is_a_count = false;
                    }
                });
                are_all_found &= were_all_found == WereAllFound::Yes;
                each_is_a_count &= one_is_held;
            }
            Value::Unread => each_is_a_count = false,
        }
    }
    Counts {
        stated,
        are_all_told_apart,
        are_all_found,
        each_is_a_count,
    }
}

impl Entries {
    pub fn lengths(&self, numbered: &dyn NumberedObjects) -> Counts {
        counts_of(&self.lengths, numbered)
    }

    pub fn read_by_each_claimant(
        &self,
        numbered: &dyn NumberedObjects,
        crypt_filters: Option<&CryptFiltersOfTheFormat>,
    ) -> Vec<StreamDictionary> {
        let lengths_disagree = self.lengths.len() > 1;
        let mut choices = Choices::default();
        let mut dictionaries = Vec::new();
        let mut combinations = 0usize;
        loop {
            let mut resolving = Resolving {
                numbered,
                choices: &mut choices,
                crypt_filters,
                unsettled: (lengths_disagree || self.keys_beyond_those_told_apart)
                    .then_some(Unsettled::Damaged),
            };
            let dictionary = resolving.dictionary(self);
            combinations = combinations.saturating_add(1);
            let mut each_is_told_apart = told_apart(&mut dictionaries, dictionary).is_ok();
            if !choices.next_combination() {
                return dictionaries;
            }
            each_is_told_apart &= combinations < ALTERNATIVES_TOLD_APART;
            if !each_is_told_apart {
                for dictionary in &mut dictionaries {
                    dictionary.unsettled.get_or_insert(Unsettled::Damaged);
                }
                return dictionaries;
            }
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
                if is_the_rest_of_a_reference(lexer)? {
                    each(lowest_bits_of(number));
                }
            }
            Token::Name(_) | Token::Keyword(_) | Token::Text => {}
        }
        if open == 0 {
            return Ok(());
        }
    }
}

const BYTES_COUNTED_FOR_A_REFERENCE_FOLLOWED: u64 = 8;

pub fn objects_referred_to<T: Searchable + ?Sized>(
    text: &T,
    start: u64,
    each: &mut dyn FnMut(u32),
) {
    if !begins_a_stream(&mut Lexer::within(text, start, text.length())) {
        let _ = references_in_a_value(
            &mut Lexer::within(text, start, text.length()),
            &mut |number| {
                text.count_bytes_examined(BYTES_COUNTED_FOR_A_REFERENCE_FOLLOWED);
                each(number);
            },
        );
    }
}

fn begins_a_stream<T: Searchable + ?Sized>(lexer: &mut Lexer<'_, T>) -> bool {
    let ends =
        matches!(lexer.next(), Ok(Some(Token::DictionaryOpen))) && skip_to_the_close(lexer).is_ok();
    lexer.skip_white_space_and_comments();
    ends && lexer.takes(STREAM)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemberAt {
    pub number: u32,
    pub at: u64,
}

pub fn each_member_listed<T: Searchable + ?Sized>(
    text: &T,
    first: u64,
    take: &mut dyn FnMut(MemberAt) -> bool,
) -> bool {
    let mut listed = Lexer::within(text, 0, text.length());
    loop {
        listed.skip_white_space_and_comments();
        let ends_at = listed.at();
        let Ok(Some(Token::Count(number))) = listed.next() else {
            return ends_at >= first;
        };
        let Ok(Some(Token::Count(offset))) = listed.next() else {
            return ends_at >= first;
        };
        let at = first.saturating_add(offset);
        if at < text.length()
            && !take(MemberAt {
                number: lowest_bits_of(number),
                at,
            })
        {
            return false;
        }
    }
}

pub fn lowest_bits_of(number: u64) -> u32 {
    let [first, second, third, fourth, ..] = number.to_le_bytes();
    u32::from_le_bytes([first, second, third, fourth])
}

pub fn may_hold_members_or_rows<T: Searchable + ?Sized>(text: &T) -> bool {
    holds_one_of(text, &[KEY_OF_THE_FIRST_MEMBER])
        || holds_one_of(text, &KEY_OF_THE_WIDTHS_OF_ROWS)
        || holds_one_of(text, &ESCAPED_LETTERS_OF_THOSE_KEYS)
}

pub fn each_attached_file_named_in<T: Searchable + ?Sized>(text: &T, each: &mut dyn FnMut(u32)) {
    for written in SPELLINGS_OF_THE_KEY_OF_AN_ATTACHED_FILE {
        let mut from = 0;
        while let Some(at) = text.find(written, from, text.length()) {
            from = at.saturating_add(1);
            let mut lexer = Lexer::within(text, at, text.length());
            if let Ok(Some(Token::Name(key))) = lexer.next()
                && key.is(KEY_OF_AN_ATTACHED_FILE)
            {
                let _ = references_in_a_value(&mut lexer, &mut |number| {
                    text.count_bytes_examined(BYTES_COUNTED_FOR_A_REFERENCE_FOLLOWED);
                    each(number);
                });
            }
        }
    }
}

fn holds_one_of<T: Searchable + ?Sized>(text: &T, sought: &[&[u8]]) -> bool {
    sought
        .iter()
        .any(|sought| text.find(sought, 0, text.length()).is_some())
}
