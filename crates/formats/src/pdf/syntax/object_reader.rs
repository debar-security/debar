use crate::pdf::objects::Filter;
use crate::pdf::searchable::Searchable;
use crate::pdf::syntax::lexer::{EndsInsideAToken, Lexer, Token};
use crate::pdf::syntax::stream_dictionary::{
    Claimants, StreamDictionary, StreamLength, after_its_opening, skip_to_the_close,
};
use crate::pdf::tokens::is_structure_space;

const STREAM: &[u8] = b"stream";
const END_OF_A_STREAM: &[u8] = b"endstream";
const END_OF_AN_OBJECT: &[u8] = b"endobj";
const LINE_END_BYTES: u64 = 2;
const WHITE_SPACE_BEFORE_AN_END: u64 = 32;

const TIMES_THE_TEXT_IS_READ_AGAIN_WHERE_OBJECTS_OVERLAP: u64 = 1;
const END_OF_HEXADECIMAL_DATA: &[u8] = b">";
const END_OF_BASE_85_DATA: &[u8] = b"~>";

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
    ItsEndIsFound,
    TheReadingWasCut,
    MoreDataMayFollow,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WhatFollows {
    Stream(StreamRead),
    NoStream,
    Unsettled,
    CutShort,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObjectRead {
    pub follows: WhatFollows,
    pub end: u64,
    pub names_an_attached_file: bool,
}

pub struct Neighbours<'r> {
    pub next_object: u64,
    pub objects_numbered: &'r dyn Fn(u32) -> Claimants,
    pub counts_held_by: &'r dyn Fn(u32) -> [Option<u64>; 3],
}

#[derive(Debug, Clone, Copy)]
struct NearestEnd {
    from: u64,
    at: Option<u64>,
}

#[derive(Debug, Default)]
pub struct ObjectReader {
    covered_to: u64,
    read_again: u64,
    nearest_end: Option<NearestEnd>,
}

#[derive(Debug, Clone, Copy)]
struct Reach {
    end: u64,
    is_the_end_of_the_text: bool,
}

impl ObjectReader {
    pub fn read<T: Searchable + ?Sized>(
        &mut self,
        text: &T,
        start: u64,
        neighbours: &Neighbours<'_>,
    ) -> ObjectRead {
        let reach = self.reach(text, start, neighbours.next_object);
        let mut lexer = Lexer::within(text, start, reach.end);
        let follows =
            Self::what_follows(&mut self.nearest_end, text, &mut lexer, reach, neighbours);
        let end = match &follows {
            WhatFollows::Stream(read) => read.start.saturating_add(read.length),
            WhatFollows::Unsettled | WhatFollows::CutShort => reach.end,
            WhatFollows::NoStream => lexer.at(),
        };
        self.read_again = self
            .read_again
            .saturating_add(end.min(self.covered_to).saturating_sub(start));
        self.covered_to = self.covered_to.max(end);
        ObjectRead {
            follows,
            end,
            names_an_attached_file: lexer.names_an_attached_file(),
        }
    }

    fn reach<T: Searchable + ?Sized>(&self, text: &T, start: u64, next_object: u64) -> Reach {
        let whole = text.length();
        if start >= self.covered_to {
            return Reach {
                end: whole,
                is_the_end_of_the_text: true,
            };
        }
        let left = whole
            .saturating_mul(TIMES_THE_TEXT_IS_READ_AGAIN_WHERE_OBJECTS_OVERLAP)
            .saturating_sub(self.read_again);
        let end = start.saturating_add(left).max(next_object).min(whole);
        Reach {
            end,
            is_the_end_of_the_text: end == whole,
        }
    }

    fn what_follows<T: Searchable + ?Sized>(
        nearest_end: &mut Option<NearestEnd>,
        text: &T,
        lexer: &mut Lexer<'_, T>,
        reach: Reach,
        neighbours: &Neighbours<'_>,
    ) -> WhatFollows {
        let cut = if reach.is_the_end_of_the_text {
            WhatFollows::Unsettled
        } else {
            WhatFollows::CutShort
        };
        match lexer.next() {
            Ok(Some(Token::DictionaryOpen)) => {}
            Ok(Some(Token::ArrayOpen)) => {
                return skip_to_the_close(lexer).map_or(cut, |()| WhatFollows::NoStream);
            }
            Err(EndsInsideAToken) => return cut,
            Ok(_) => return WhatFollows::NoStream,
        }
        let Ok(dictionary) = after_its_opening(lexer, neighbours.objects_numbered, text) else {
            return cut;
        };
        lexer.skip_white_space_and_comments();
        if !lexer.takes(STREAM) {
            return WhatFollows::NoStream;
        }
        let first_byte = after_the_line_of_the_keyword(lexer);
        let bounds = stream_bounds(
            nearest_end,
            text,
            first_byte,
            reach,
            &dictionary,
            neighbours,
        );
        WhatFollows::Stream(StreamRead {
            dictionary,
            start: bounds.start,
            length: bounds.length,
            ends_where: bounds.ends_where,
        })
    }
}

fn stream_bounds<T: Searchable + ?Sized>(
    nearest_end: &mut Option<NearestEnd>,
    text: &T,
    first_byte: u64,
    reach: Reach,
    dictionary: &StreamDictionary,
    neighbours: &Neighbours<'_>,
) -> Bounds {
    let mut lengths = match dictionary.length {
        StreamLength::Given(length) => [Some(length), None, None],
        StreamLength::GivenBy(id) => (neighbours.counts_held_by)(id),
        StreamLength::NotGiven => [None; 3],
    };
    let [first, second, third] = &mut lengths;
    if second == first {
        *second = None;
    }
    if third == first || third == second {
        *third = None;
    }
    let after_a_second_line_end =
        (text.byte(first_byte) == Some(b'\n')).then(|| first_byte.saturating_add(1));
    let mut cut = false;
    let mut after_more_white_space = None;
    for start in [Some(first_byte), after_a_second_line_end]
        .into_iter()
        .flatten()
    {
        for length in lengths.into_iter().flatten() {
            let stated_end = start.saturating_add(length);
            let Some(white_space) = white_space_before_the_end_of_a_stream(text, stated_end) else {
                continue;
            };
            if stated_end > reach.end {
                cut = true;
                continue;
            }
            let stated = Bounds {
                start,
                length,
                ends_where: EndsWhere::ItsLengthSays,
            };
            if white_space <= LINE_END_BYTES {
                return stated;
            }
            after_more_white_space.get_or_insert(stated);
        }
    }
    if let Some(stated) = after_more_white_space {
        return stated;
    }
    let mut found = found_bounds(nearest_end, text, first_byte, reach, dictionary, neighbours);
    let stated_within_a_line_end = lengths.into_iter().flatten().find(|stated| {
        dictionary.filters.is_empty()
            && (1..=LINE_END_BYTES).contains(&found.length.saturating_sub(*stated))
    });
    if let Some(stated) = stated_within_a_line_end {
        found.length = stated;
    }
    if cut {
        found.ends_where = EndsWhere::TheReadingWasCut;
    }
    found
}

fn found_bounds<T: Searchable + ?Sized>(
    nearest_end: &mut Option<NearestEnd>,
    text: &T,
    first_byte: u64,
    reach: Reach,
    dictionary: &StreamDictionary,
    neighbours: &Neighbours<'_>,
) -> Bounds {
    let end_of_the_stream = nearest_end_of_a_stream(nearest_end, text, first_byte);
    let stream_ends = end_of_the_stream.unwrap_or(reach.end).min(reach.end);
    let object_ends = text.find(END_OF_AN_OBJECT, first_byte, stream_ends);
    let nearest = object_ends.unwrap_or(stream_ends);
    let ends_where = if end_of_the_stream.is_some_and(|at| at > reach.end) && object_ends.is_none()
    {
        EndsWhere::TheReadingWasCut
    } else if object_ends.is_some() && end_of_the_stream.is_some() {
        EndsWhere::MoreDataMayFollow
    } else {
        EndsWhere::ItsEndIsFound
    };
    let found = Bounds {
        start: first_byte,
        length: without_its_line_end(text, first_byte, nearest),
        ends_where,
    };
    let end_of_the_data = match dictionary.filters.first().map(|first| first.filter) {
        Some(Filter::AsciiHex) => END_OF_HEXADECIMAL_DATA,
        Some(Filter::Ascii85) => END_OF_BASE_85_DATA,
        _ => return found,
    };
    let data_may_reach = neighbours.next_object.max(nearest).min(reach.end);
    match text.find(end_of_the_data, first_byte, data_may_reach) {
        Some(at) => Bounds {
            start: first_byte,
            length: at
                .saturating_add(Searchable::length(end_of_the_data))
                .saturating_sub(first_byte),
            ends_where: EndsWhere::ItsEndIsFound,
        },
        None => Bounds {
            ends_where: EndsWhere::MoreDataMayFollow,
            ..found
        },
    }
}

fn nearest_end_of_a_stream<T: Searchable + ?Sized>(
    held: &mut Option<NearestEnd>,
    text: &T,
    from: u64,
) -> Option<u64> {
    if let Some(nearest) = held
        && nearest.from <= from
        && nearest.at.is_none_or(|at| from <= at)
    {
        return nearest.at;
    }
    let at = text.find(END_OF_A_STREAM, from, text.length());
    *held = Some(NearestEnd { from, at });
    at
}

#[derive(Debug, Clone, Copy)]
struct Bounds {
    start: u64,
    length: u64,
    ends_where: EndsWhere,
}

fn after_the_line_of_the_keyword<T: Searchable + ?Sized>(lexer: &mut Lexer<'_, T>) -> u64 {
    let after_the_keyword = lexer.at();
    while lexer.taken(b' ') || lexer.taken(b'\t') {}
    let line_ends = lexer.taken(b'\r');
    if lexer.taken(b'\n') || line_ends {
        lexer.at()
    } else {
        after_the_keyword
    }
}

fn white_space_before_the_end_of_a_stream<T: Searchable + ?Sized>(
    text: &T,
    end: u64,
) -> Option<u64> {
    let white_space = (0..=WHITE_SPACE_BEFORE_AN_END).find(|bytes| {
        !text
            .byte(end.saturating_add(*bytes))
            .is_some_and(is_structure_space)
    })?;
    let at = end.saturating_add(white_space);
    let after = at.saturating_add(Searchable::length(END_OF_A_STREAM));
    text.find(END_OF_A_STREAM, at, after).map(|_| white_space)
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

    fn read_with<T: Searchable + ?Sized>(
        reader: &mut ObjectReader,
        text: &T,
        start: u64,
        next_object: u64,
    ) -> WhatFollows {
        reader
            .read(
                text,
                start,
                &Neighbours {
                    next_object,
                    objects_numbered: &|_| Claimants::none(),
                    counts_held_by: &|_| [None; 3],
                },
            )
            .follows
    }

    fn data_of(text: &[u8]) -> Option<&[u8]> {
        match read_with(&mut ObjectReader::default(), text, 0, text.length()) {
            WhatFollows::Stream(read) => {
                let start = usize::try_from(read.start).unwrap();
                text.get(start..start + usize::try_from(read.length).unwrap())
            }
            WhatFollows::NoStream | WhatFollows::Unsettled | WhatFollows::CutShort => None,
        }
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
            (
                b"<</Length 4>>stream \t\ndata \n\n endstream",
                Some(b"data"),
            ),
            (b"<</Length 4>>stream\rdata\rendstream", Some(b"data")),
            (b"<</Length 4>>stream\r\n\ndata\nendstream", Some(b"data")),
            (b"<</Length 5>>stream\n\ndata\nendstream", Some(b"\ndata")),
            (
                b"<</Length 5>>stream\r\n\ndata \r\nendstream",
                Some(b"data "),
            ),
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
            let follows = read_with(&mut ObjectReader::default(), text, 0, text.length());
            let named: Option<Vec<Filter>> = match follows {
                WhatFollows::Stream(read) => {
                    let named = read.dictionary.filters.iter().map(|read| read.filter);
                    Some(named.collect())
                }
                WhatFollows::NoStream | WhatFollows::Unsettled | WhatFollows::CutShort => None,
            };
            assert_eq!(
                named.as_deref(),
                Some(filters),
                "{}",
                String::from_utf8_lossy(text)
            );
        }
    }

    #[test]
    fn no_text_is_read_out_of_proportion_to_its_length_however_its_objects_overlap() {
        const MOST_READS_OF_A_BYTE: u64 = 12;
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
        for _ in 0..5_000 {
            let text = text_of(&drawn_runs(&PIECES, &mut drawn));
            let starts: Vec<u64> = (0..text.len().min(4000))
                .filter(|_| drawn(4) == 0)
                .map(|start| u64::try_from(start).unwrap())
                .collect();
            let counted = CountedBytes::of(&text);
            let mut reader = ObjectReader::default();
            let mut data_read = 0u64;
            for (position, start) in starts.iter().enumerate() {
                let next = starts.get(position + 1).copied().unwrap_or(u64::MAX);
                if let WhatFollows::Stream(read) = read_with(&mut reader, &counted, *start, next) {
                    data_read += read.length;
                }
            }
            let length = text.as_slice().length();
            let objects = u64::try_from(starts.len()).unwrap();
            assert!(
                data_read <= 3 * length,
                "{data_read} bytes of data in {length}"
            );
            assert!(
                counted.read() <= MOST_READS_OF_A_BYTE * length + READ_AHEAD_OF_AN_OBJECT * objects,
                "{} bytes read of {length} for {objects} objects",
                counted.read()
            );
        }
    }
}
