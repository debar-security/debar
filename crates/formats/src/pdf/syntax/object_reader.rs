use crate::pdf::searchable::Searchable;
use crate::pdf::syntax::lexer::{EndsInsideAToken, Lexer, NamesSeen, Token};
use crate::pdf::syntax::stream_dictionary::{
    StreamDictionary, StreamLength, after_its_opening, references_from,
};
use crate::pdf::tokens::is_structure_space;

const STREAM: &[u8] = b"stream";
const END_OF_A_STREAM: &[u8] = b"endstream";
const END_OF_AN_OBJECT: &[u8] = b"endobj";
const LINE_END_BYTES: u64 = 2;
const WHITE_SPACE_BEFORE_AN_END: u64 = 32;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamRead {
    pub dictionary: StreamDictionary,
    pub start: u64,
    pub length: u64,
    pub ends_inside_another_object: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WhatFollows {
    Stream(StreamRead),
    NoStream,
    Unsettled,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObjectRead {
    pub follows: WhatFollows,
    pub names: NamesSeen,
    pub end: u64,
}

pub struct Neighbours<'r> {
    pub next_object: u64,
    pub object_at: &'r dyn Fn(u32) -> Option<u64>,
    pub counts_held_by: &'r dyn Fn(u32) -> [Option<u64>; 2],
}

#[derive(Debug, Clone, Copy)]
struct NearestEnd {
    from: u64,
    at: Option<u64>,
}

#[derive(Debug, Default)]
pub struct ObjectReader {
    covered_to: u64,
    nearest_end: Option<NearestEnd>,
}

impl ObjectReader {
    pub fn read<T: Searchable + ?Sized>(
        &mut self,
        text: &T,
        start: u64,
        neighbours: &Neighbours<'_>,
    ) -> ObjectRead {
        let lies_in_another = start < self.covered_to;
        let end = if lies_in_another {
            neighbours.next_object.min(text.length())
        } else {
            text.length()
        };
        let mut lexer = Lexer::within(text, start, end);
        let first = lexer.next();
        self.covered_to = self.covered_to.max(lexer.at());
        if first != Ok(Some(Token::DictionaryOpen)) {
            return ObjectRead {
                follows: WhatFollows::NoStream,
                names: lexer.names_seen(),
                end: lexer.at(),
            };
        }
        let dictionary = after_its_opening(&mut lexer, neighbours.object_at, &|_| {}, text);
        let (names, dictionary_end) = (lexer.names_seen(), lexer.at());
        let follows = match dictionary {
            Err(EndsInsideAToken) => {
                self.covered_to = self.covered_to.max(end);
                WhatFollows::Unsettled
            }
            Ok(dictionary) => self.after_a_dictionary(
                text,
                &mut lexer,
                dictionary,
                end,
                lies_in_another,
                neighbours,
            ),
        };
        ObjectRead {
            follows,
            names,
            end: dictionary_end,
        }
    }

    fn after_a_dictionary<T: Searchable + ?Sized>(
        &mut self,
        text: &T,
        lexer: &mut Lexer<'_, T>,
        dictionary: StreamDictionary,
        end: u64,
        lies_in_another: bool,
        neighbours: &Neighbours<'_>,
    ) -> WhatFollows {
        lexer.skip_white_space_and_comments();
        self.covered_to = self.covered_to.max(lexer.at());
        if !lexer.takes(STREAM) {
            return WhatFollows::NoStream;
        }
        let first_byte = after_the_line_of_the_keyword(lexer);
        let bounds = self.bounds(text, first_byte, end, &dictionary, neighbours);
        self.covered_to = self
            .covered_to
            .max(bounds.start.saturating_add(bounds.length));
        WhatFollows::Stream(StreamRead {
            dictionary,
            ends_inside_another_object: lies_in_another && bounds.runs_past_the_end,
            start: bounds.start,
            length: bounds.length,
        })
    }

    fn bounds<T: Searchable + ?Sized>(
        &mut self,
        text: &T,
        first_byte: u64,
        end: u64,
        dictionary: &StreamDictionary,
        neighbours: &Neighbours<'_>,
    ) -> Bounds {
        let lengths = match dictionary.length {
            StreamLength::Given(length) => [Some(length), None],
            StreamLength::GivenBy(id) => (neighbours.counts_held_by)(id),
            StreamLength::NotGiven => [None, None],
        };
        let after_a_second_line_end =
            (text.byte(first_byte) == Some(b'\n')).then(|| first_byte.saturating_add(1));
        let mut runs_past_the_end = false;
        let starts = [Some(first_byte), after_a_second_line_end];
        for white_space in [LINE_END_BYTES, WHITE_SPACE_BEFORE_AN_END] {
            for start in starts.into_iter().flatten() {
                for length in lengths.into_iter().flatten() {
                    let stated_end = start.saturating_add(length);
                    if !is_followed_by_the_end_of_a_stream(text, stated_end, white_space) {
                        continue;
                    }
                    if stated_end <= end {
                        return Bounds {
                            start,
                            length,
                            runs_past_the_end: false,
                        };
                    }
                    runs_past_the_end = true;
                }
            }
        }
        let found_end = self
            .nearest_end_of_a_stream(text, first_byte)
            .unwrap_or_else(|| text.length())
            .min(end);
        let before_an_object_ends = text
            .find(END_OF_AN_OBJECT, first_byte, found_end)
            .unwrap_or(found_end);
        Bounds {
            start: first_byte,
            length: without_its_line_end(text, first_byte, before_an_object_ends),
            runs_past_the_end,
        }
    }

    fn nearest_end_of_a_stream<T: Searchable + ?Sized>(
        &mut self,
        text: &T,
        from: u64,
    ) -> Option<u64> {
        if let Some(nearest) = self.nearest_end
            && nearest.from <= from
            && nearest.at.is_none_or(|at| from <= at)
        {
            return nearest.at;
        }
        let at = text.find(END_OF_A_STREAM, from, text.length());
        self.nearest_end = Some(NearestEnd { from, at });
        at
    }
}

pub fn read_member<T: Searchable + ?Sized>(
    text: &T,
    start: u64,
    end: u64,
    page_content: &dyn Fn(u32),
) -> NamesSeen {
    let mut lexer = Lexer::within(text, start, end);
    if lexer.next() == Ok(Some(Token::DictionaryOpen)) {
        let _ends_inside_a_token =
            after_its_opening(&mut lexer, &|_| None, page_content, text).is_err();
    } else {
        while let Ok(Some(_)) = lexer.next() {}
    }
    lexer.names_seen()
}

pub fn references_of_an_array<T: Searchable + ?Sized>(
    text: &T,
    start: u64,
    end: u64,
    each: &dyn Fn(u32),
) {
    let mut lexer = Lexer::within(text, start, end);
    let _ends_inside_a_token = references_from(&mut lexer, each).is_err();
}

struct Bounds {
    start: u64,
    length: u64,
    runs_past_the_end: bool,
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

fn is_followed_by_the_end_of_a_stream<T: Searchable + ?Sized>(
    text: &T,
    end: u64,
    white_space: u64,
) -> bool {
    let keyword = (end..=end.saturating_add(white_space))
        .find(|at| !text.byte(*at).is_some_and(is_structure_space));
    keyword.is_some_and(|at| {
        let after = at.saturating_add(Searchable::length(END_OF_A_STREAM));
        text.find(END_OF_A_STREAM, at, after).is_some()
    })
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
        let read = reader.read(
            text,
            start,
            &Neighbours {
                next_object,
                object_at: &|_| None,
                counts_held_by: &|_| [None, None],
            },
        );
        read.follows
    }

    fn data_of(text: &[u8]) -> Option<&[u8]> {
        match read_with(&mut ObjectReader::default(), text, 0, text.length()) {
            WhatFollows::Stream(read) => {
                let start = usize::try_from(read.start).unwrap();
                text.get(start..start + usize::try_from(read.length).unwrap())
            }
            WhatFollows::NoStream | WhatFollows::Unsettled => None,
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
                WhatFollows::NoStream | WhatFollows::Unsettled => None,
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
                data_read <= 2 * length,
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
