use std::rc::Rc;

use crate::context::LzwStreams;
use crate::pdf::crypt_filters_of_the_format::CryptFiltersOfTheFormat;
use crate::pdf::objects::Filter;
use crate::pdf::searchable::Searchable;
use crate::pdf::syntax::choices::told_apart;
use crate::pdf::syntax::lexer::{EndsInsideAToken, Lexer, Token, is_delimiter};
use crate::pdf::syntax::stream_dictionary::{
    Counts, Entries, NamesOfCryptFilters, StreamDictionary, Unsettled, entries_after_the_opening,
    skip_to_the_close,
};
use crate::pdf::tokens::{
    END_OF_A_STREAM, FEWEST_LETTERS_OF_A_KEYWORD_CUT_SHORT, is_structure_space,
};

pub const STREAM: &[u8] = b"stream";
const END_OF_AN_OBJECT: &[u8] = b"endobj";
const LINE_END_BYTES: u64 = 2;
const END_OF_HEXADECIMAL_DATA: &[u8] = b">";
const END_OF_BASE_85_DATA: &[u8] = b"~>";

pub trait NumberedObjects {
    fn each_value(&self, number: u32, read: &mut dyn FnMut(&dyn Searchable, u64)) -> WereAllFound;

    fn each_count(&self, number: u32, take: &mut dyn FnMut(Option<u64>)) -> WereAllFound;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use]
pub enum WereAllFound {
    Yes,
    No,
}

impl WereAllFound {
    pub const fn unless(one_is_missing: bool) -> Self {
        if one_is_missing { Self::No } else { Self::Yes }
    }

    pub fn and(self, others: Self) -> Self {
        Self::unless(self == Self::No || others == Self::No)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamRead {
    pub dictionary: StreamDictionary,
    pub start: u64,
    pub length: u64,
    pub ends_where: EndsWhere,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EndsWhere {
    ItsLengthSays,
    NoLengthReachesPastItsEnd,
    AShorterLengthSays,
    ItsEndIsFound,
    MoreDataMayFollow,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WhatFollows {
    AStreamReadByEachClaimant(Vec<StreamRead>),
    NoStream,
    Unsettled,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObjectRead {
    pub follows: WhatFollows,
    pub end: u64,
}

pub struct Neighbours<'r> {
    pub next_object: u64,
    pub numbered: &'r dyn NumberedObjects,
}

#[derive(Debug, Clone, Copy)]
struct Nearest {
    from: u64,
    at: Option<u64>,
}

#[derive(Debug, Default)]
struct NearestKeyword(Option<Nearest>);

impl NearestKeyword {
    fn of<T: Searchable + ?Sized>(&mut self, keyword: &[u8], text: &T, from: u64) -> Option<u64> {
        if let Some(nearest) = self.0
            && nearest.from <= from
            && nearest.at.is_none_or(|at| from <= at)
        {
            return nearest.at;
        }
        let at = text.find(keyword, from, text.length());
        self.0 = Some(Nearest { from, at });
        at
    }
}

#[derive(Debug)]
pub struct ObjectReader {
    lzw_streams: LzwStreams,
    crypt_filters_told: Option<Rc<CryptFiltersOfTheFormat>>,
    one_is_left_encoded: bool,
    end_of_a_stream: NearestKeyword,
    end_of_an_object: NearestKeyword,
}

impl ObjectReader {
    pub fn of(lzw_streams: LzwStreams) -> Self {
        Self {
            lzw_streams,
            crypt_filters_told: None,
            one_is_left_encoded: false,
            end_of_a_stream: NearestKeyword::default(),
            end_of_an_object: NearestKeyword::default(),
        }
    }

    pub fn telling_crypt_filters(self, listed: Rc<CryptFiltersOfTheFormat>) -> Self {
        Self {
            crypt_filters_told: Some(listed),
            ..self
        }
    }

    pub const fn left_an_lzw_stream_encoded(&self) -> bool {
        self.one_is_left_encoded
    }

    fn leave_lzw_encoded_in(&mut self, dictionaries: &mut [StreamDictionary]) {
        let filters = dictionaries
            .iter_mut()
            .flat_map(|dictionary| &mut dictionary.filters);
        for read in filters.filter(|read| read.filter == Filter::Lzw) {
            read.filter = Filter::LzwLeftEncoded;
            read.prediction = None;
            self.one_is_left_encoded = true;
        }
    }

    pub fn read<T: Searchable + ?Sized>(
        &mut self,
        text: &T,
        start: u64,
        neighbours: &Neighbours<'_>,
    ) -> ObjectRead {
        text.count_an_object_read();
        let mut lexer = Lexer::within(text, start, text.length());
        let follows = self
            .what_follows(text, &mut lexer, neighbours)
            .unwrap_or(WhatFollows::Unsettled);
        let end = match &follows {
            WhatFollows::AStreamReadByEachClaimant(readings) => readings
                .iter()
                .map(|read| read.start.saturating_add(read.length))
                .max()
                .unwrap_or_else(|| lexer.at()),
            WhatFollows::Unsettled => text.length(),
            WhatFollows::NoStream => lexer.at(),
        };
        ObjectRead { follows, end }
    }

    fn what_follows<T: Searchable + ?Sized>(
        &mut self,
        text: &T,
        lexer: &mut Lexer<'_, T>,
        neighbours: &Neighbours<'_>,
    ) -> Result<WhatFollows, EndsInsideAToken> {
        match lexer.next()? {
            Some(Token::DictionaryOpen) => {}
            Some(Token::ArrayOpen) => {
                return skip_to_the_close(lexer).map(|()| WhatFollows::NoStream);
            }
            _ => return Ok(WhatFollows::NoStream),
        }
        let names = if self.crypt_filters_told.is_some() {
            NamesOfCryptFilters::Told
        } else {
            NamesOfCryptFilters::PassedOver
        };
        let entries = entries_after_the_opening(lexer, names)?;
        lexer.skip_white_space_and_comments();
        if !lexer.takes(STREAM) {
            return Ok(WhatFollows::NoStream);
        }
        let starts = StartsOfTheData::after_the_keyword(lexer);
        Ok(WhatFollows::AStreamReadByEachClaimant(
            self.read_by_each_claimant(text, &starts, &entries, neighbours),
        ))
    }

    fn read_by_each_claimant<T: Searchable + ?Sized>(
        &mut self,
        text: &T,
        starts: &StartsOfTheData,
        entries: &Entries,
        neighbours: &Neighbours<'_>,
    ) -> Vec<StreamRead> {
        let mut dictionaries =
            entries.read_by_each_claimant(neighbours.numbered, self.crypt_filters_told.as_deref());
        if self.lzw_streams == LzwStreams::LeftEncoded {
            self.leave_lzw_encoded_in(&mut dictionaries);
        }
        let lengths = entries.lengths(neighbours.numbered);
        let mut every_reading_is_told_apart = lengths.are_all_told_apart;
        let stated: Vec<Bounds> = starts
            .each()
            .flat_map(|start| stated_bounds(text, start, starts, &lengths))
            .collect();
        every_reading_is_told_apart &= !stated.is_empty() || lengths.are_all_found;
        let read_to_the_end_found_from: Vec<u64> = starts
            .each()
            .filter(|start| {
                !starts.is_only_one() || !stated.iter().any(|bounds| bounds.start == *start)
            })
            .collect();
        let mut readings = Vec::new();
        for dictionary in &dictionaries {
            let mut every_bounds = stated.clone();
            for start in &read_to_the_end_found_from {
                self.found_bounds(
                    text,
                    *start,
                    dictionary,
                    &lengths,
                    neighbours.next_object,
                    &mut every_bounds,
                );
            }
            for bounds in &every_bounds {
                let read = StreamRead {
                    dictionary: dictionary.clone(),
                    start: bounds.start,
                    length: bounds.length,
                    ends_where: bounds.ends_where,
                };
                every_reading_is_told_apart &= told_apart(&mut readings, read).is_ok();
            }
        }
        if !every_reading_is_told_apart {
            for read in &mut readings {
                read.dictionary.unsettled.get_or_insert(Unsettled::Damaged);
            }
        }
        readings
    }

    fn found_bounds<T: Searchable + ?Sized>(
        &mut self,
        text: &T,
        first_byte: u64,
        dictionary: &StreamDictionary,
        lengths: &Counts,
        next_object: u64,
        bounds: &mut Vec<Bounds>,
    ) {
        let end_of_the_stream = self.end_of_a_stream.of(END_OF_A_STREAM, text, first_byte);
        let stream_ends = end_of_the_stream.unwrap_or_else(|| text.length());
        let object_ends = self
            .end_of_an_object
            .of(END_OF_AN_OBJECT, text, first_byte)
            .filter(|at| *at < stream_ends);
        let nearest = object_ends.unwrap_or(stream_ends);
        let found = Bounds {
            start: first_byte,
            length: without_its_line_end(text, first_byte, nearest),
            ends_where: if object_ends.is_some() && end_of_the_stream.is_some() {
                EndsWhere::MoreDataMayFollow
            } else {
                EndsWhere::ItsEndIsFound
            },
        };
        let end_of_the_data = match dictionary.filters.first().map(|first| first.filter) {
            Some(Filter::AsciiHex) => END_OF_HEXADECIMAL_DATA,
            Some(Filter::Ascii85) => END_OF_BASE_85_DATA,
            Some(_) => {
                bounds.push(found);
                return;
            }
            None => {
                let is_past_every_length = end_of_the_stream.is_some_and(|end| {
                    found.no_length_leads_past_it(text, end, lengths, next_object)
                });
                bounds.extend(
                    found.beside_each_shorter_length(is_past_every_length, &lengths.stated),
                );
                return;
            }
        };
        let found = match text.find(end_of_the_data, first_byte, next_object.max(nearest)) {
            Some(at) => {
                let after_its_mark = at.saturating_add(Searchable::length(end_of_the_data));
                let is_all_read = white_space_before_the_end_of_a_stream(
                    text,
                    first_byte,
                    after_a_keyword_cut_short_at(text, after_its_mark),
                );
                Bounds {
                    start: first_byte,
                    length: after_its_mark.saturating_sub(first_byte),
                    ends_where: if is_all_read.is_some() {
                        EndsWhere::ItsEndIsFound
                    } else {
                        EndsWhere::MoreDataMayFollow
                    },
                }
            }
            None => Bounds {
                ends_where: EndsWhere::MoreDataMayFollow,
                ..found
            },
        };
        bounds.push(found);
    }
}

struct StartsOfTheData {
    after_its_line: u64,
    where_other_blanks_lead: Vec<u64>,
}

impl StartsOfTheData {
    fn after_the_keyword<T: Searchable + ?Sized>(lexer: &mut Lexer<'_, T>) -> Self {
        let after_the_keyword = lexer.at();
        if passes_a_line_end(lexer) {
            return Self {
                after_its_line: lexer.at(),
                where_other_blanks_lead: Vec::new(),
            };
        }
        passes_each(b" \t", lexer);
        let after_its_line = if passes_a_line_end(lexer) {
            lexer.at()
        } else {
            after_the_keyword
        };
        lexer.go_back_to(after_the_keyword);
        passes_each(b" \t\x0b\x0c", lexer);
        passes_a_line_end(lexer);
        let after_every_blank = lexer.at();
        lexer.go_back_to(after_the_keyword);
        passes_each(b" ", lexer);
        let after_one_byte_more = if passes_a_line_end(lexer) {
            lexer.at()
        } else {
            lexer.at().saturating_add(1)
        };
        let mut where_other_blanks_lead = vec![after_every_blank, after_one_byte_more];
        where_other_blanks_lead.dedup();
        where_other_blanks_lead.retain(|start| *start != after_its_line);
        Self {
            after_its_line,
            where_other_blanks_lead,
        }
    }

    const fn is_only_one(&self) -> bool {
        self.where_other_blanks_lead.is_empty()
    }

    fn each(&self) -> impl Iterator<Item = u64> {
        std::iter::once(self.after_its_line).chain(self.where_other_blanks_lead.iter().copied())
    }
}

fn passes_each<T: Searchable + ?Sized>(blanks: &[u8], lexer: &mut Lexer<'_, T>) {
    while blanks.iter().any(|blank| lexer.taken(*blank)) {}
}

fn passes_a_line_end<T: Searchable + ?Sized>(lexer: &mut Lexer<'_, T>) -> bool {
    let is_returned = lexer.taken(b'\r');
    lexer.taken(b'\n') || is_returned
}

fn stated_bounds<T: Searchable + ?Sized>(
    text: &T,
    first_byte: u64,
    starts: &StartsOfTheData,
    lengths: &Counts,
) -> Vec<Bounds> {
    let after_white_space = after_the_white_space_at(text, first_byte);
    let after_one_byte = first_byte.saturating_add(1).min(after_white_space);
    let mut confirmed = Vec::new();
    let mut each_fits_from_the_first_byte = true;
    for length in &lengths.stated {
        let white_space_after = |start: u64| {
            let stated_end = start.saturating_add(*length);
            white_space_before_the_end_of_a_stream(text, start, stated_end)
        };
        let ends_from_the_first_byte = white_space_after(first_byte);
        each_fits_from_the_first_byte &= ends_from_the_first_byte.is_some();
        let mut fitting: Vec<u64> = ends_from_the_first_byte
            .map(|_| first_byte)
            .into_iter()
            .collect();
        if ends_from_the_first_byte.is_none_or(|white_space| white_space > LINE_END_BYTES) {
            for start in [after_one_byte, after_white_space] {
                if fitting.last().is_none_or(|last| *last < start)
                    && start > first_byte
                    && white_space_after(start).is_some()
                {
                    fitting.push(start);
                }
            }
        }
        confirmed.extend(fitting.into_iter().map(|start| Bounds {
            start,
            length: *length,
            ends_where: EndsWhere::ItsLengthSays,
        }));
    }
    let are_all_confirmed = lengths.are_all_found
        && lengths.each_is_a_count
        && starts.is_only_one()
        && each_fits_from_the_first_byte;
    if !are_all_confirmed {
        for bounds in &mut confirmed {
            bounds.ends_where = EndsWhere::ItsEndIsFound;
        }
    }
    confirmed
}

#[derive(Debug, Clone, Copy)]
struct Bounds {
    start: u64,
    length: u64,
    ends_where: EndsWhere,
}

impl Bounds {
    fn no_length_leads_past_it<T: Searchable + ?Sized>(
        &self,
        text: &T,
        end_of_the_stream: u64,
        lengths: &Counts,
        next_object: u64,
    ) -> bool {
        let after = end_of_the_stream.saturating_add(Searchable::length(END_OF_A_STREAM));
        let end_of_the_object = after_the_white_space_at(text, after);
        let after_the_object =
            end_of_the_object.saturating_add(Searchable::length(END_OF_AN_OBJECT));
        self.ends_where == EndsWhere::ItsEndIsFound
            && lengths.are_all_told_apart
            && lengths.are_all_found
            && lengths.each_is_a_count
            && (self.length == 0 || lengths.stated.iter().all(|stated| *stated <= self.length))
            && text
                .find(END_OF_AN_OBJECT, end_of_the_object, after_the_object)
                .is_some()
            && a_word_ends_at(text, after_the_object)
            && text
                .find(END_OF_A_STREAM, after_the_object, next_object)
                .is_none()
    }

    fn beside_each_shorter_length(
        self,
        is_past_every_length: bool,
        lengths: &[u64],
    ) -> impl Iterator<Item = Self> {
        let whole = Self {
            ends_where: if is_past_every_length {
                EndsWhere::NoLengthReachesPastItsEnd
            } else {
                self.ends_where
            },
            ..self
        };
        let shorter = lengths
            .iter()
            .filter(move |stated| (1..self.length).contains(*stated))
            .map(move |stated| Self {
                length: *stated,
                ends_where: EndsWhere::AShorterLengthSays,
                ..self
            });
        std::iter::once(whole).chain(shorter)
    }
}

pub fn after_the_white_space_at<T: Searchable + ?Sized>(text: &T, start: u64) -> u64 {
    let mut at = start;
    while text.byte(at).is_some_and(is_structure_space) {
        at = at.saturating_add(1);
    }
    at
}

fn after_a_keyword_cut_short_at<T: Searchable + ?Sized>(text: &T, end: u64) -> u64 {
    let start = after_the_white_space_at(text, end);
    let mut at = start;
    let mut letters: usize = 0;
    for letter in END_OF_A_STREAM {
        if text.byte(at) != Some(*letter) {
            break;
        }
        at = at.saturating_add(1);
        letters = letters.saturating_add(1);
    }
    let is_cut_short =
        (FEWEST_LETTERS_OF_A_KEYWORD_CUT_SHORT..END_OF_A_STREAM.len()).contains(&letters);
    if is_cut_short && text.byte(at).is_some_and(is_structure_space) {
        at
    } else {
        end
    }
}

fn a_word_ends_at<T: Searchable + ?Sized>(text: &T, at: u64) -> bool {
    text.byte(at)
        .is_none_or(|next| is_structure_space(next) || is_delimiter(next))
}

fn white_space_before_the_end_of_a_stream<T: Searchable + ?Sized>(
    text: &T,
    start: u64,
    end: u64,
) -> Option<u64> {
    let at = after_the_white_space_at(text, end);
    let after = at.saturating_add(Searchable::length(END_OF_A_STREAM));
    text.find(END_OF_A_STREAM, at, after)?;
    let after_the_object = after.saturating_add(Searchable::length(END_OF_AN_OBJECT));
    let runs_into_the_end_of_its_object = || {
        text.find(END_OF_AN_OBJECT, after, after_the_object)
            .is_some()
            && a_word_ends_at(text, after_the_object)
            && [END_OF_A_STREAM, END_OF_AN_OBJECT]
                .into_iter()
                .all(|word| text.find(word, start, at).is_none())
    };
    (a_word_ends_at(text, after) || runs_into_the_end_of_its_object())
        .then(|| at.saturating_sub(end))
}

fn without_its_line_end<T: Searchable + ?Sized>(text: &T, start: u64, end: u64) -> u64 {
    let length = end.saturating_sub(start);
    let last = |back: u64| {
        (length >= back)
            .then(|| text.byte(end.saturating_sub(back)))
            .flatten()
    };
    let line_end = match (last(2), last(1)) {
        (Some(b'\r'), Some(b'\n')) => 2,
        (_, Some(b'\r' | b'\n')) => 1,
        _ => 0,
    };
    length.saturating_sub(line_end)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::arithmetic_side_effects)]

    use super::*;
    use crate::pdf::drawn_texts::{CountedBytes, drawing, drawn_runs, text_of};
    use crate::pdf::objects::Filter;
    use crate::pdf::syntax::rationed_text::{Ration, RationedText};

    struct NoOtherObjects;

    impl NumberedObjects for NoOtherObjects {
        fn each_value(&self, _: u32, _: &mut dyn FnMut(&dyn Searchable, u64)) -> WereAllFound {
            WereAllFound::Yes
        }

        fn each_count(&self, _: u32, _: &mut dyn FnMut(Option<u64>)) -> WereAllFound {
            WereAllFound::Yes
        }
    }

    fn read_with<T: Searchable + ?Sized>(
        reader: &mut ObjectReader,
        text: &T,
        start: u64,
        next_object: u64,
    ) -> Option<StreamRead> {
        let neighbours = Neighbours {
            next_object,
            numbered: &NoOtherObjects,
        };
        match reader.read(text, start, &neighbours).follows {
            WhatFollows::AStreamReadByEachClaimant(readings) => {
                let mut whole = readings
                    .into_iter()
                    .filter(|read| read.ends_where != EndsWhere::AShorterLengthSays);
                let read = whole.next();
                assert_eq!(whole.next(), None);
                read
            }
            WhatFollows::NoStream | WhatFollows::Unsettled => None,
        }
    }

    fn data_of(text: &[u8]) -> Option<&[u8]> {
        let read = read_with(
            &mut ObjectReader::of(LzwStreams::Decoded),
            text,
            0,
            text.length(),
        )?;
        let start = usize::try_from(read.start).unwrap();
        text.get(start..start + usize::try_from(read.length).unwrap())
    }

    #[test]
    fn the_data_is_what_lies_between_the_keywords_the_format_defines() {
        for (text, data) in [
            (
                &b"<</Length 4>>stream\r\ndata\r\nendstream"[..],
                Some(&b"data"[..]),
            ),
            (
                b"<</Length 4>> % stream\nstream\ndataendstream",
                Some(b"data"),
            ),
            (b"<</Length 4>>stream  \ndata \n\n endstream", Some(b"data")),
            (b"<</Length 4>>stream\rdata\rendstream", Some(b"data")),
            (b"<</Length 5>>stream\n\ndata\nendstream", Some(b"\ndata")),
            (
                b"<</Length 12>>stream\nd endstreamxendstream",
                Some(b"d endstreamx"),
            ),
            (b"<</Length 9>>stream\ndata\nendstream", Some(b"data")),
            (b"<<>>stream\ndata\r\nendstream", Some(b"data")),
            (b"<<>>stream\ndata\nendobj 7 0 obj endstream", Some(b"data")),
            (b"<<>>stream\ndata", Some(b"data")),
            (
                b"<</D(>>stream\nendstream)/Length 4>>stream\ndata\nendstream",
                Some(b"data"),
            ),
            (
                b"<</D<3e3e>/Length 4>>stream\ndata\nendstream",
                Some(b"data"),
            ),
            (
                b"<</D(a \\) endobj)/Length 4>>stream\ndata\nendstream",
                Some(b"data"),
            ),
            (
                b"<</Lengthy 1/D 9/Length 4>>stream\ndata\nendstream",
                Some(b"data"),
            ),
            (b"<</D(stream)>>endobj", None),
            (b"(stream\nendstream)", None),
            (b"<</D(>>stream\nendstream", None),
        ] {
            assert_eq!(data_of(text), data, "{}", String::from_utf8_lossy(text));
        }
    }

    #[test]
    fn a_keyword_cut_short_behind_the_mark_of_the_data_leaves_its_end_certain() {
        for (behind_the_mark, is_certain) in [
            ("\r\nendstr\r\n", true),
            (" end ", true),
            ("endstrea\n", true),
            ("\nen\n", false),
            ("\nendstr", false),
            ("\nendstr endstr\n", false),
            ("\nstream\n", false),
            ("\nendstr 41\n", false),
        ] {
            let text = format!(
                "<</Filter/ASCIIHexDecode/Length 0>>stream\n4142>{behind_the_mark}endstream\nendobj"
            );
            let neighbours = Neighbours {
                next_object: text.as_bytes().length(),
                numbered: &NoOtherObjects,
            };
            let read = ObjectReader::of(LzwStreams::Decoded).read(text.as_bytes(), 0, &neighbours);
            let WhatFollows::AStreamReadByEachClaimant(streams) = read.follows else {
                panic!("{text}");
            };
            assert_eq!(
                streams
                    .iter()
                    .any(|read| read.length == 5 && read.ends_where == EndsWhere::ItsEndIsFound),
                is_certain,
                "{text}"
            );
        }
    }

    #[test]
    fn data_is_read_from_every_place_it_may_start() {
        for (text, readings, its_length_fits_from_the_first_byte) in [
            (
                &b"<</Length 4>>stream\r\n\ndata\nendstream"[..],
                &[&b"data"[..], b"\ndata", b"\ndat"][..],
                false,
            ),
            (
                b"<</Length 4>>stream\n\r\ndata\nendstream",
                &[b"data", b"\r\ndata", b"\r\nda"],
                false,
            ),
            (
                b"<</Length 4>>stream\n\n\ndata   \nendstream",
                &[b"data", b"\n\ndata   ", b"\n\nda"],
                false,
            ),
            (
                b"<</Length 4>>stream\t\ndata\nendstream",
                &[b"data", b"\ndata", b"\ndat"],
                false,
            ),
            (
                b"<</Length 5>>stream\r\n\ndata \r\nendstream",
                &[b"\ndata", b"data "],
                true,
            ),
            (
                b"<</Length 4>>stream\tdata\nendstream",
                &[b"data", b"\tdata", b"\tdat"],
                false,
            ),
            (
                b"<</Length 4>>stream\t\t\ndata\nendstream",
                &[b"data", b"\t\ndata", b"\t\nda"],
                false,
            ),
            (
                b"<</Length 4>>stream\x0b\ndata\nendstream",
                &[b"data", b"\x0b\ndata", b"\x0b\nda", b"\ndata", b"\ndat"],
                false,
            ),
            (
                b"<</Length 9>>stream  data\nendstream",
                &[b"  data", b"data", b"ata"],
                false,
            ),
            (
                b"<</Length 5>>stream\n\n\ndata\nendstream",
                &[b"\ndata", b"data\n", b"\n\ndata", b"\n\ndat"],
                false,
            ),
            (b"<</Length 4>>stream\ndata\nendstream", &[b"data"], true),
        ] {
            let neighbours = Neighbours {
                next_object: text.length(),
                numbered: &NoOtherObjects,
            };
            let read = ObjectReader::of(LzwStreams::Decoded).read(text, 0, &neighbours);
            let WhatFollows::AStreamReadByEachClaimant(streams) = read.follows else {
                panic!("{}", String::from_utf8_lossy(text));
            };
            let data: Vec<&[u8]> = streams
                .iter()
                .map(|read| {
                    let start = usize::try_from(read.start).unwrap();
                    &text[start..start + usize::try_from(read.length).unwrap()]
                })
                .collect();
            assert_eq!(data, readings, "{}", String::from_utf8_lossy(text));
            let is_settled = streams
                .iter()
                .all(|read| read.ends_where == EndsWhere::ItsLengthSays);
            assert_eq!(
                is_settled,
                its_length_fits_from_the_first_byte,
                "{}",
                String::from_utf8_lossy(text)
            );
        }
    }

    #[test]
    fn filters_are_the_ones_the_dictionary_itself_names() {
        for (text, filters) in [
            (
                &b"<</Params<</CheckSum<00ff>/Filter/LZW>>/Filter/FlateDecode>>stream\n"[..],
                &[Filter::Flate][..],
            ),
            (
                b"<</D(/Filter/LZW)/F#69lter[% ]\n/AHx/Fl]>>stream\n",
                &[Filter::AsciiHex, Filter::Flate],
            ),
            (b"<</Filter null>>stream\n", &[]),
        ] {
            let read = read_with(
                &mut ObjectReader::of(LzwStreams::Decoded),
                text,
                0,
                text.length(),
            );
            let named: Option<Vec<Filter>> = read.map(|read| {
                let named = read.dictionary.filters.iter().map(|read| read.filter);
                named.collect()
            });
            assert_eq!(
                named.as_deref(),
                Some(filters),
                "{}",
                String::from_utf8_lossy(text)
            );
        }
    }

    #[test]
    fn an_end_that_is_not_found_is_sought_once_for_all_streams() {
        let read_of = |streams: usize| {
            let text = b"<</Filter/AHx>>stream\n4 ".repeat(streams);
            let counted = CountedBytes::of(&text);
            let mut reader = ObjectReader::of(LzwStreams::Decoded);
            for start in (0..text.len()).step_by(text.len() / streams) {
                let start = u64::try_from(start).unwrap();
                let _ = read_with(&mut reader, &counted, start, start);
            }
            counted.read()
        };
        assert!(read_of(400) <= 3 * read_of(200));
    }

    #[test]
    fn no_text_is_read_out_of_proportion_to_its_ration_however_its_objects_overlap() {
        const MOST_READS_FOR_A_RATIONED_BYTE: u64 = 3;
        const TIMES_THE_TEXT_IS_RATIONED: u64 = 8;
        const READ_AHEAD_OF_AN_OBJECT: u64 = 2048;
        const PIECES: [&[u8]; 16] = [
            b"<<",
            b">>",
            b"(",
            b")",
            b"<",
            b"stream\n",
            b"endstream",
            b"endobj",
            b"/Length 999",
            b"/Filter[",
            b"6 0 R ",
            b" ",
            b"%",
            b"\n",
            b"x",
            b" 0 obj<</Length 4000>>stream\n",
        ];
        let mut drawn = drawing(29);
        for _ in 0..1_000 {
            let text = text_of(&drawn_runs(&PIECES, &mut drawn));
            let starts: Vec<u64> = (0..text.len().min(4000))
                .filter(|_| drawn(4) == 0)
                .map(|start| u64::try_from(start).unwrap())
                .collect();
            let length = text.as_slice().length();
            let counted = CountedBytes::of(&text);
            let ration = Ration::of(TIMES_THE_TEXT_IS_RATIONED * length);
            let rationed = RationedText::new(&counted, &ration);
            let mut reader = ObjectReader::of(LzwStreams::Decoded);
            for (position, start) in starts.iter().enumerate() {
                let next = starts.get(position + 1).copied().unwrap_or(length);
                let _ = read_with(&mut reader, &rationed, *start, next);
            }
            let objects = u64::try_from(starts.len()).unwrap();
            assert!(
                counted.read()
                    <= MOST_READS_FOR_A_RATIONED_BYTE * TIMES_THE_TEXT_IS_RATIONED * length
                        + READ_AHEAD_OF_AN_OBJECT * objects,
                "{} bytes read of {length} for {objects} objects",
                counted.read()
            );
        }
    }
}
