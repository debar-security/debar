use crate::pdf::searchable::Searchable;
use crate::pdf::syntax::lexer::{EndsInsideAToken, Lexer, Token};
use crate::pdf::syntax::stream_dictionary::{skip_a_value, skip_to_the_close};

const KEYWORD_OF_A_TABLE: &[u8] = b"xref";
const IN_USE: u8 = b'n';
const FREE: &[u8] = b"f";
const ROW_OF_AN_OBJECT_IN_USE: u64 = 1;
const FIELDS_OF_A_ROW: usize = 3;
const BYTES_OF_A_NUMBER: u64 = 8;
const FIRST_ROW_IS_FREE_WITH: u64 = 65_535;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ListedAt {
    pub number: u64,
    pub offset: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RowsOfAStream {
    widths: [u64; FIELDS_OF_A_ROW],
    sections_at: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ObjectName {
    pub number: u64,
    pub generation: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Row {
    At { offset: u64, generation: u64 },
    NoPlace,
    NotListed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlaceOfARow {
    At(u64),
    Unsettled,
    NotListed,
}

pub(super) struct RowOfATable {
    number: u64,
    offset: u64,
    generation: u64,
    is_in_use: bool,
}

pub fn row_of_a_table<T: Searchable + ?Sized>(text: &T, at: u64, number: u64) -> Row {
    let mut row = Row::NotListed;
    let passed = passed_a_table(&mut Lexer::within(text, at, text.length()), &mut |listed| {
        if listed.number == number {
            row = if listed.is_in_use && row == Row::NotListed {
                Row::At {
                    offset: listed.offset,
                    generation: listed.generation,
                }
            } else {
                Row::NoPlace
            };
        }
        true
    });
    if passed.is_some() { row } else { Row::NoPlace }
}

pub(super) fn passed_a_table<T: Searchable + ?Sized>(
    lexer: &mut Lexer<'_, T>,
    take: &mut dyn FnMut(RowOfATable) -> bool,
) -> Option<()> {
    lexer.skip_white_space_and_comments();
    let is_passed = lexer.takes(KEYWORD_OF_A_TABLE) && rows_of_a_table(lexer, take) == Ok(true);
    is_passed.then_some(())
}

pub fn each_row_of_a_table<T: Searchable + ?Sized>(
    text: &T,
    take: &mut dyn FnMut(ListedAt) -> bool,
) -> bool {
    let mut from = 0;
    while let Some(at) = text.find(KEYWORD_OF_A_TABLE, from, text.length()) {
        from = at.saturating_add(Searchable::length(KEYWORD_OF_A_TABLE));
        let mut lexer = Lexer::within(text, from, text.length());
        let had_room = rows_of_a_table(&mut lexer, &mut |row| {
            !row.is_in_use
                || take(ListedAt {
                    number: row.number,
                    offset: row.offset,
                })
        });
        if had_room == Ok(false) {
            return false;
        }
    }
    true
}

fn rows_of_a_table<T: Searchable + ?Sized>(
    lexer: &mut Lexer<'_, T>,
    take: &mut dyn FnMut(RowOfATable) -> bool,
) -> Result<bool, EndsInsideAToken> {
    loop {
        let before = lexer.at();
        let (Some(Token::Count(first)), Some(Token::Count(_))) = (lexer.next()?, lexer.next()?)
        else {
            lexer.go_back_to(before);
            return Ok(true);
        };
        let mut number = first;
        loop {
            let before = lexer.at();
            let (Some(Token::Count(offset)), Some(Token::Count(generation)), Some(state)) =
                (lexer.next()?, lexer.next()?, lexer.next()?)
            else {
                lexer.go_back_to(before);
                break;
            };
            let is_in_use = match state {
                Token::Keyword(word) if word.is(FREE) => {
                    if number == 1 && generation == FIRST_ROW_IS_FREE_WITH {
                        number = 0;
                    }
                    false
                }
                Token::Keyword(word) if word.starts_with(IN_USE) => true,
                _ => {
                    lexer.go_back_to(before);
                    break;
                }
            };
            if !take(RowOfATable {
                number,
                offset,
                generation,
                is_in_use,
            }) {
                return Ok(false);
            }
            number = number.saturating_add(1);
        }
    }
}

pub fn rows_laid_out_by<T: Searchable + ?Sized>(text: &T, start: u64) -> Option<RowsOfAStream> {
    layout_of(&mut Lexer::within(text, start, text.length())).ok()?
}

fn layout_of<T: Searchable + ?Sized>(
    lexer: &mut Lexer<'_, T>,
) -> Result<Option<RowsOfAStream>, EndsInsideAToken> {
    let mut widths: Option<[u64; FIELDS_OF_A_ROW]> = None;
    let mut sections_at = None;
    if lexer.next()? != Some(Token::DictionaryOpen) {
        return Ok(None);
    }
    loop {
        match lexer.next()?.ok_or(EndsInsideAToken)? {
            Token::DictionaryClose => break,
            Token::Name(key) if key.is(b"W") => {
                let before = lexer.at();
                widths = widths_of_the_fields(lexer)?;
                lexer.go_back_to(before);
                skip_a_value(lexer)?;
            }
            Token::Name(key) if key.is(b"Index") => {
                sections_at = Some(lexer.at());
                skip_a_value(lexer)?;
            }
            Token::Name(_) => skip_a_value(lexer)?,
            Token::DictionaryOpen | Token::ArrayOpen => skip_to_the_close(lexer)?,
            Token::ArrayClose | Token::Count(_) | Token::Keyword(_) | Token::Text => {}
        }
    }
    Ok(widths
        .filter(|widths| widths.iter().any(|width| *width > 0))
        .map(|widths| RowsOfAStream {
            widths,
            sections_at,
        }))
}

fn widths_of_the_fields<T: Searchable + ?Sized>(
    lexer: &mut Lexer<'_, T>,
) -> Result<Option<[u64; FIELDS_OF_A_ROW]>, EndsInsideAToken> {
    if lexer.next()? != Some(Token::ArrayOpen) {
        return Ok(None);
    }
    let mut widths = [0; FIELDS_OF_A_ROW];
    for width in &mut widths {
        let Some(Token::Count(count)) = lexer.next()? else {
            return Ok(None);
        };
        *width = count;
    }
    Ok(Some(widths))
}

fn next_section<T: Searchable + ?Sized>(lexer: &mut Lexer<'_, T>) -> Option<(u64, u64)> {
    let Ok(Some(Token::Count(first))) = lexer.next() else {
        return None;
    };
    let Ok(Some(Token::Count(count))) = lexer.next() else {
        return None;
    };
    Some((first, count))
}

struct Rows<'r, T: Searchable + ?Sized> {
    text: &'r T,
    widths: [u64; FIELDS_OF_A_ROW],
    at: u64,
}

impl<T: Searchable + ?Sized> Rows<'_, T> {
    fn of_a_section(
        &mut self,
        (first, count): (u64, u64),
        take: &mut dyn FnMut(ListedAt) -> bool,
    ) -> bool {
        for listed in 0..count {
            if self.at >= self.text.length() {
                return true;
            }
            let [kind, offset, _] = self.widths.map(|width| {
                let field = field_at(self.text, self.at, width);
                self.at = self.at.saturating_add(width);
                field
            });
            let [width_of_the_kind, ..] = self.widths;
            let is_in_use = width_of_the_kind == 0 || kind == ROW_OF_AN_OBJECT_IN_USE;
            let number = first.saturating_add(listed);
            if is_in_use && !take(ListedAt { number, offset }) {
                return false;
            }
        }
        true
    }
}

impl RowsOfAStream {
    fn row_bytes(&self) -> Option<u64> {
        let are_all_read_whole = self.widths.iter().all(|width| *width <= BYTES_OF_A_NUMBER);
        are_all_read_whole.then(|| self.widths.iter().sum())
    }

    pub fn length_of_a_row(&self) -> usize {
        self.row_bytes()
            .and_then(|bytes| usize::try_from(bytes).ok())
            .unwrap_or(0)
    }

    pub fn place_of<D: Searchable + ?Sized>(&self, document: &D, number: u64) -> PlaceOfARow {
        let Some(row_bytes) = self.row_bytes() else {
            return PlaceOfARow::Unsettled;
        };
        let place_after = |rows: u64| {
            rows.checked_mul(row_bytes)
                .map_or(PlaceOfARow::Unsettled, PlaceOfARow::At)
        };
        let Some(sections_at) = self.sections_at else {
            return place_after(number);
        };
        let mut sections = Lexer::within(document, sections_at, document.length());
        if sections.next() != Ok(Some(Token::ArrayOpen)) {
            return PlaceOfARow::Unsettled;
        }
        let mut place = PlaceOfARow::NotListed;
        let mut rows_before = 0u64;
        while let Some((first, count)) = next_section(&mut sections) {
            if let Some(within) = number.checked_sub(first).filter(|within| *within < count) {
                if place != PlaceOfARow::NotListed {
                    return PlaceOfARow::Unsettled;
                }
                place = place_after(rows_before.saturating_add(within));
            }
            rows_before = rows_before.saturating_add(count);
        }
        if document.refused() {
            return PlaceOfARow::Unsettled;
        }
        place
    }

    pub fn row_held_in(&self, row: &[u8]) -> Row {
        let mut at = 0u64;
        let [kind, offset, generation] = self.widths.map(|width| {
            let field = field_at(row, at, width);
            at = at.saturating_add(width);
            field
        });
        let [width_of_the_kind, ..] = self.widths;
        if width_of_the_kind == 0 || kind == ROW_OF_AN_OBJECT_IN_USE {
            Row::At { offset, generation }
        } else {
            Row::NoPlace
        }
    }

    pub fn each<D: Searchable + ?Sized, T: Searchable + ?Sized>(
        &self,
        document: &D,
        text: &T,
        take: &mut dyn FnMut(ListedAt) -> bool,
    ) -> bool {
        let mut rows = Rows {
            text,
            widths: self.widths,
            at: 0,
        };
        let mut sections = self
            .sections_at
            .map(|at| Lexer::within(document, at, document.length()));
        let first_section = sections.as_mut().and_then(|sections| {
            (sections.next() == Ok(Some(Token::ArrayOpen)))
                .then(|| next_section(sections))
                .flatten()
        });
        let (Some(mut sections), Some(mut section)) = (sections, first_section) else {
            return rows.of_a_section((0, u64::MAX), take);
        };
        loop {
            if !rows.of_a_section(section, take) {
                return false;
            }
            let Some(next) = next_section(&mut sections) else {
                return !document.refused();
            };
            section = next;
        }
    }
}

fn field_at<T: Searchable + ?Sized>(text: &T, at: u64, width: u64) -> u64 {
    let end = at.saturating_add(width);
    let from = end.saturating_sub(BYTES_OF_A_NUMBER).max(at);
    (from..end).fold(0u64, |field, at| {
        field
            .wrapping_shl(8)
            .saturating_add(u64::from(text.byte_or_nul(at)))
    })
}

pub fn value_of_the_object_at<T: Searchable + ?Sized>(text: &T, offset: u64) -> Option<u64> {
    object_beginning_at(text, offset).map(|(_, value)| value)
}

pub fn object_beginning_at<T: Searchable + ?Sized>(
    text: &T,
    offset: u64,
) -> Option<(ObjectName, u64)> {
    let mut lexer = Lexer::within(text, offset, text.length());
    let Ok(Some(Token::Count(number))) = lexer.next() else {
        return None;
    };
    let Ok(Some(Token::Count(generation))) = lexer.next() else {
        return None;
    };
    let Ok(Some(Token::Keyword(_))) = lexer.next() else {
        return None;
    };
    Some((ObjectName { number, generation }, lexer.at()))
}

#[cfg(test)]
mod tests {
    use super::{
        ListedAt, PlaceOfARow, Row, each_row_of_a_table, row_of_a_table, rows_laid_out_by,
    };
    use crate::pdf::searchable::Searchable;

    const fn listed(number: u64, offset: u64) -> ListedAt {
        ListedAt { number, offset }
    }

    #[test]
    fn every_table_of_a_text_gives_its_rows() {
        let text: &[u8] = b"xref\n0 2\n0000000000 65535 f \n0000000009 00000 n \n7 1\n0000000030 00000 n \ntrailer\n\
            <<>> startxref 3 xref 1 2 0000000000 65535 f 0000000050 00000 n 5 0 obj";
        let mut rows = Vec::new();
        assert!(each_row_of_a_table(text, &mut |row| {
            rows.push(row);
            true
        }));
        assert_eq!(rows, [listed(1, 9), listed(7, 30), listed(1, 50)]);
    }

    #[test]
    fn the_rows_of_a_stream_are_the_ones_its_dictionary_lays_out() {
        let dictionary: &[u8] = b"<</Type/XRef/D(/W)/W[1 2 0]/Index[4 2 9 1]>>stream";
        let data: &[u8] = &[1, 1, 0, 2, 0, 9, 1, 0, 7, 1, 0, 8];
        let layout = rows_laid_out_by(dictionary, 0);
        let mut rows = Vec::new();
        let all_taken = layout.map(|layout| {
            layout.each(dictionary, data, &mut |row| {
                rows.push(row);
                true
            })
        });
        assert_eq!(all_taken, Some(true));
        assert_eq!(rows, [listed(4, 256), listed(9, 7)]);
        assert_eq!(rows_laid_out_by(b"<</W[0 0 0]>>".as_slice(), 0), None);
        assert_eq!(data.length(), 12);
    }

    #[test]
    fn a_table_places_an_object_only_where_one_row_does() {
        let table: &[u8] = b" xref\n0 3\n0000000000 65535 f \n0000000009 00000 n \n\
            0000000030 00002 n \n2 1\n0000000050 00000 n \n7 1\n0000000000 00001 f \ntrailer";
        let rows = [0, 1, 2, 3, 7].map(|number| row_of_a_table(table, 0, number));
        let placed = Row::At {
            offset: 9,
            generation: 0,
        };
        assert_eq!(
            rows,
            [
                Row::NoPlace,
                placed,
                Row::NoPlace,
                Row::NotListed,
                Row::NoPlace
            ]
        );
        assert_eq!(row_of_a_table(b"trailer".as_slice(), 0, 1), Row::NoPlace);
    }

    #[test]
    fn a_stream_places_an_object_in_one_row_of_its_sections() {
        let place = |dictionary: &str, number| {
            rows_laid_out_by(dictionary.as_bytes(), 0)
                .map(|layout| layout.place_of(dictionary.as_bytes(), number))
        };
        for (dictionary, number, expected) in [
            ("<</W[1 2 1]>>", 5, PlaceOfARow::At(20)),
            ("<</W[1 2 1]/Index[4 2 9 1]>>", 5, PlaceOfARow::At(4)),
            ("<</W[1 2 1]/Index[4 2 9 1]>>", 9, PlaceOfARow::At(8)),
            ("<</W[1 2 1]/Index[4 2 9 1]>>", 6, PlaceOfARow::NotListed),
            ("<</W[1 2 1]/Index[4 2 5 1]>>", 5, PlaceOfARow::Unsettled),
            ("<</W[1 2 1]/Index 3 0 R>>", 5, PlaceOfARow::Unsettled),
            ("<</W[1 9 1]>>", 5, PlaceOfARow::Unsettled),
        ] {
            assert_eq!(place(dictionary, number), Some(expected), "{dictionary}");
        }
    }

    #[test]
    fn a_row_of_a_stream_places_an_object_only_in_use() {
        let layout = rows_laid_out_by(b"<</W[1 2 1]>>".as_slice(), 0);
        let row = |bytes: &[u8]| layout.map(|layout| layout.row_held_in(bytes));
        let at_256 = Row::At {
            offset: 256,
            generation: 3,
        };
        assert_eq!(row(&[1, 1, 0, 3]), Some(at_256));
        assert_eq!(row(&[0, 1, 0, 3]), Some(Row::NoPlace));
        assert_eq!(row(&[2, 1, 0, 3]), Some(Row::NoPlace));
    }
}
