use crate::charged_list::ChargedList;
use crate::held_bytes::BoundedMemory;
use crate::pdf::objects::object_id;
use crate::pdf::searchable::Searchable;
use crate::pdf::syntax::lexer::{EndsInsideAToken, Lexer, Token};
use crate::pdf::syntax::stream_dictionary::skip_to_the_close;
use crate::pdf::tokens::is_digit;

const BEFORE_THE_X_OF_STARTXREF: &[u8] = b"start";
const AFTER_THE_X_OF_STARTXREF: &[u8] = b"ref";
const BYTES_SOUGHT_FOR_THE_START_FIRST: u64 = 2048;
const WIDEST_FIELD: u64 = 8;
const FREE: u64 = 0;
const IN_THE_DOCUMENT: u64 = 1;

const ELSEWHERE: u64 = u64::MAX;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Place {
    InTheDocument { start: u64 },
    Elsewhere,
}

struct Entry {
    id: u32,
    start: u64,
}

pub struct CrossReferences {
    header: u64,
    entries: ChargedList<Entry>,
    left_to_read_for_heads: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NoRoomForTheEntries;

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Trailer {
    previous: Option<u64>,
    stream_beside: Option<u64>,
    widths: Vec<u64>,
    sections: Vec<u64>,
    size: Option<u64>,
}

pub enum TableAt {
    Table(Trailer),
    Stream {
        object_starts: u64,
        trailer: Trailer,
    },
    NoTable,
}

impl Trailer {
    pub fn tables_before(&self) -> impl Iterator<Item = u64> {
        [self.stream_beside, self.previous].into_iter().flatten()
    }
}

impl CrossReferences {
    pub fn of<T: Searchable + ?Sized>(text: &T, header: u64, memory: &BoundedMemory) -> Self {
        Self {
            header,
            entries: ChargedList::within(memory),
            left_to_read_for_heads: text.length(),
        }
    }

    pub fn put_the_latest_first(&mut self) {
        self.entries.sort_by_key(|entry| entry.id);
    }

    pub fn place_of(&self, id: u32) -> Option<Place> {
        let entries = self.entries.as_slice();
        let latest = entries.get(entries.partition_point(|entry| entry.id < id))?;
        (latest.id == id).then_some(match latest.start {
            ELSEWHERE => Place::Elsewhere,
            start => Place::InTheDocument { start },
        })
    }

    pub fn starts(&self) -> impl Iterator<Item = (u32, u64)> {
        let mut last = None;
        self.entries.as_slice().iter().filter_map(move |entry| {
            let is_the_latest = last.replace(entry.id) != Some(entry.id);
            (is_the_latest && entry.start != ELSEWHERE).then_some((entry.id, entry.start))
        })
    }

    pub fn table_at<T: Searchable + ?Sized>(
        &mut self,
        text: &T,
        at: u64,
    ) -> Result<TableAt, NoRoomForTheEntries> {
        if at >= text.length() {
            return Ok(TableAt::NoTable);
        }
        let mut lexer = Lexer::within(text, at, text.length());
        match lexer.next() {
            Ok(Some(Token::Keyword(word))) if word.is(b"xref") => {
                self.sections_of_a_table(text, &mut lexer)
            }
            Ok(Some(Token::Count(_))) => Ok(self.start_of_an_object(text, at, None).map_or(
                TableAt::NoTable,
                |object_starts| {
                    let mut lexer = Lexer::within(text, object_starts, text.length());
                    let trailer = trailer_dictionary(&mut lexer).unwrap_or_default();
                    TableAt::Stream {
                        object_starts,
                        trailer,
                    }
                },
            )),
            _ => Ok(TableAt::NoTable),
        }
    }

    fn sections_of_a_table<T: Searchable + ?Sized>(
        &mut self,
        text: &T,
        lexer: &mut Lexer<'_, T>,
    ) -> Result<TableAt, NoRoomForTheEntries> {
        loop {
            let first = match lexer.next() {
                Ok(Some(Token::Count(first))) => first,
                Ok(Some(Token::Keyword(word))) if word.is(b"trailer") => {
                    return Ok(trailer_dictionary(lexer).map_or(TableAt::NoTable, TableAt::Table));
                }
                _ => return Ok(TableAt::NoTable),
            };
            let Ok(Some(Token::Count(count))) = lexer.next() else {
                return Ok(TableAt::NoTable);
            };
            for number in (first..).take(usize::try_from(count).unwrap_or(usize::MAX)) {
                let (Ok(Some(Token::Count(offset))), Ok(Some(Token::Count(generation)))) =
                    (lexer.next(), lexer.next())
                else {
                    return Ok(TableAt::NoTable);
                };
                let in_use = match lexer.next() {
                    Ok(Some(Token::Keyword(word))) if word.is(b"n") => true,
                    Ok(Some(Token::Keyword(word))) if word.is(b"f") => false,
                    _ => return Ok(TableAt::NoTable),
                };
                let kind = if in_use { IN_THE_DOCUMENT } else { FREE };
                self.entry(text, (number, generation), (kind, offset))?;
            }
        }
    }

    pub fn entries_of_a_stream<T: Searchable + ?Sized, D: Searchable + ?Sized>(
        &mut self,
        text: &T,
        trailer: &Trailer,
        data: &D,
    ) -> Result<(), NoRoomForTheEntries> {
        let [kind_width, second_width, third_width] = trailer.widths.as_slice() else {
            return Ok(());
        };
        if trailer.widths.iter().all(|width| *width == 0) {
            return Ok(());
        }
        let every_object = [0, trailer.size.unwrap_or(0)];
        let sections = if trailer.sections.is_empty() {
            every_object.as_slice()
        } else {
            trailer.sections.as_slice()
        };
        let mut fields = Fields { data, at: 0 };
        for [first, count] in sections.as_chunks::<2>().0 {
            for number in (*first..).take(usize::try_from(*count).unwrap_or(usize::MAX)) {
                let (Some(kind), Some(second), Some(third)) = (
                    fields.next(*kind_width, IN_THE_DOCUMENT),
                    fields.next(*second_width, 0),
                    fields.next(*third_width, 0),
                ) else {
                    return Ok(());
                };
                let generation = if kind == IN_THE_DOCUMENT { third } else { 0 };
                self.entry(text, (number, generation), (kind, second))?;
            }
        }
        Ok(())
    }

    fn start_of_an_object<T: Searchable + ?Sized>(
        &mut self,
        text: &T,
        head_at: u64,
        wanted: Option<u64>,
    ) -> Option<u64> {
        let end = head_at.saturating_add(self.left_to_read_for_heads);
        let mut lexer = Lexer::within(text, head_at, end.min(text.length()));
        let start = head_of_an_object(&mut lexer, text, wanted);
        let read = lexer.at().saturating_sub(head_at);
        self.left_to_read_for_heads = self.left_to_read_for_heads.saturating_sub(read);
        start
    }

    fn entry<T: Searchable + ?Sized>(
        &mut self,
        text: &T,
        (number, generation): (u64, u64),
        (kind, offset): (u64, u64),
    ) -> Result<(), NoRoomForTheEntries> {
        let id = object_id(number, generation);
        let start = if kind == IN_THE_DOCUMENT {
            let from_the_file_s_start = offset.checked_sub(self.header);
            let start = self
                .start_of_an_object(text, offset, Some(number))
                .or_else(|| self.start_of_an_object(text, from_the_file_s_start?, Some(number)));
            let Some(start) = start else {
                return Ok(());
            };
            start
        } else {
            ELSEWHERE
        };
        if self.entries.pushed(Entry { id, start }) {
            Ok(())
        } else {
            Err(NoRoomForTheEntries)
        }
    }
}

struct Fields<'d, D: Searchable + ?Sized> {
    data: &'d D,
    at: u64,
}

impl<D: Searchable + ?Sized> Fields<'_, D> {
    fn next(&mut self, width: u64, when_it_has_no_width: u64) -> Option<u64> {
        if width == 0 {
            return Some(when_it_has_no_width);
        }
        if width > WIDEST_FIELD {
            return None;
        }
        let end = self.at.checked_add(width)?;
        let mut value = 0u64;
        for at in self.at..end {
            value = value
                .wrapping_shl(u8::BITS)
                .wrapping_add(u64::from(self.data.byte(at)?));
        }
        self.at = end;
        Some(value)
    }
}

pub fn last_table<T: Searchable + ?Sized>(text: &T) -> Option<u64> {
    let mut end = text.length();
    let mut sought = BYTES_SOUGHT_FOR_THE_START_FIRST;
    let after_the_keyword = loop {
        let from = text.length().saturating_sub(sought);
        if let Some(last) = last_startxref(text, from, end) {
            break last;
        }
        if from == 0 {
            return None;
        }
        end = from;
        sought = sought.saturating_mul(2);
    };
    match Lexer::within(text, after_the_keyword, text.length()).next() {
        Ok(Some(Token::Count(offset))) => Some(offset),
        _ => None,
    }
}

fn last_startxref<T: Searchable + ?Sized>(text: &T, mut from: u64, end: u64) -> Option<u64> {
    let mut last = None;
    while let Some(x) = text.find_byte(b'x', from, end) {
        from = x.saturating_add(1);
        let keyword = x.checked_sub(Searchable::length(BEFORE_THE_X_OF_STARTXREF));
        if keyword.is_some_and(|at| holds_at(text, at, BEFORE_THE_X_OF_STARTXREF))
            && holds_at(text, from, AFTER_THE_X_OF_STARTXREF)
        {
            last = Some(from.saturating_add(Searchable::length(AFTER_THE_X_OF_STARTXREF)));
        }
    }
    last
}

fn holds_at<T: Searchable + ?Sized>(text: &T, at: u64, wanted: &[u8]) -> bool {
    (at..)
        .zip(wanted)
        .all(|(at, byte)| text.byte(at) == Some(*byte))
}

fn head_of_an_object<T: Searchable + ?Sized>(
    lexer: &mut Lexer<'_, T>,
    text: &T,
    wanted: Option<u64>,
) -> Option<u64> {
    let number = whole_number(lexer, text)?;
    whole_number(lexer, text)?;
    lexer.skip_white_space_and_comments();
    (lexer.takes(b"obj") && wanted.is_none_or(|wanted| wanted == number)).then(|| lexer.at())
}

fn whole_number<T: Searchable + ?Sized>(lexer: &mut Lexer<'_, T>, text: &T) -> Option<u64> {
    lexer.skip_white_space_and_comments();
    if !text.byte(lexer.at()).is_some_and(is_digit) {
        return None;
    }
    match lexer.next() {
        Ok(Some(Token::Count(number))) => Some(number),
        _ => None,
    }
}

fn trailer_dictionary<T: Searchable + ?Sized>(
    lexer: &mut Lexer<'_, T>,
) -> Result<Trailer, EndsInsideAToken> {
    let mut trailer = Trailer::default();
    if lexer.next()? != Some(Token::DictionaryOpen) {
        return Err(EndsInsideAToken);
    }
    loop {
        let key = match lexer.next()?.ok_or(EndsInsideAToken)? {
            Token::DictionaryClose => return Ok(trailer),
            Token::DictionaryOpen | Token::ArrayOpen => {
                skip_to_the_close(lexer)?;
                continue;
            }
            Token::Name(key) => key,
            Token::ArrayClose | Token::Count(_) | Token::Keyword(_) | Token::Text => continue,
        };
        let before = lexer.at();
        match lexer.next()? {
            Some(Token::Count(count)) if key.is(b"Prev") => trailer.previous = Some(count),
            Some(Token::Count(count)) if key.is(b"XRefStm") => {
                trailer.stream_beside = Some(count);
            }
            Some(Token::Count(count)) if key.is(b"Size") => trailer.size = Some(count),
            Some(Token::ArrayOpen) if key.is(b"W") => trailer.widths = counts_of_an_array(lexer)?,
            Some(Token::ArrayOpen) if key.is(b"Index") => {
                trailer.sections = counts_of_an_array(lexer)?;
            }
            _ => lexer.go_back_to(before),
        }
    }
}

fn counts_of_an_array<T: Searchable + ?Sized>(
    lexer: &mut Lexer<'_, T>,
) -> Result<Vec<u64>, EndsInsideAToken> {
    let mut counts = Vec::new();
    while let Token::Count(count) = lexer.next()?.ok_or(EndsInsideAToken)? {
        counts.push(count);
    }
    Ok(counts)
}
