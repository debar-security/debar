use crate::pdf::searchable::Searchable;
use crate::pdf::syntax::lexer::{EndsInsideAToken, Lexer, Token};
use crate::pdf::syntax::stream_dictionary::{attached_files, skip_a_value, skip_to_the_close};

const KEYWORD_OF_A_TABLE: &[u8] = b"xref";
const IN_USE: u8 = b'n';
const FREE: &[u8] = b"f";
const ROW_OF_AN_OBJECT_IN_USE: u64 = 1;
const FIELDS_OF_A_ROW: usize = 3;
const BYTES_OF_A_NUMBER: u64 = 8;
const FIRST_ROW_IS_FREE_WITH: u64 = 65_535;
const KEYWORD_OF_A_TRAILER: &[u8] = b"trailer";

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

pub fn each_row_of_a_table<T: Searchable + ?Sized>(
    text: &T,
    take: &mut dyn FnMut(ListedAt) -> bool,
) -> bool {
    let mut from = 0;
    while let Some(at) = text.find(KEYWORD_OF_A_TABLE, from, text.length()) {
        from = at.saturating_add(Searchable::length(KEYWORD_OF_A_TABLE));
        let mut lexer = Lexer::within(text, from, text.length());
        if rows_of_a_table(&mut lexer, take) == Ok(false) {
            return false;
        }
    }
    true
}

pub fn files_attached_in_the_trailers<T: Searchable + ?Sized>(text: &T, each: &mut dyn FnMut(u32)) {
    let mut from = 0;
    while let Some(at) = text.find(KEYWORD_OF_A_TRAILER, from, text.length()) {
        from = at.saturating_add(Searchable::length(KEYWORD_OF_A_TRAILER));
        attached_files(text, from, each);
    }
}

fn rows_of_a_table<T: Searchable + ?Sized>(
    lexer: &mut Lexer<'_, T>,
    take: &mut dyn FnMut(ListedAt) -> bool,
) -> Result<bool, EndsInsideAToken> {
    while let Some(Token::Count(first)) = lexer.next()?
        && let Some(Token::Count(_)) = lexer.next()?
    {
        let mut number = first;
        loop {
            let before = lexer.at();
            let (Some(Token::Count(offset)), Some(Token::Count(generation)), Some(state)) =
                (lexer.next()?, lexer.next()?, lexer.next()?)
            else {
                lexer.go_back_to(before);
                break;
            };
            match state {
                Token::Keyword(word) if word.is(FREE) => {
                    if number == 1 && generation == FIRST_ROW_IS_FREE_WITH {
                        number = 0;
                    }
                }
                Token::Keyword(word) if word.starts_with(IN_USE) => {
                    if !take(ListedAt { number, offset }) {
                        return Ok(false);
                    }
                }
                _ => {
                    lexer.go_back_to(before);
                    break;
                }
            }
            number = number.saturating_add(1);
        }
    }
    Ok(true)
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
    let mut lexer = Lexer::within(text, offset, text.length());
    let is_a_head = matches!(lexer.next(), Ok(Some(Token::Count(_))))
        && matches!(lexer.next(), Ok(Some(Token::Count(_))))
        && matches!(lexer.next(), Ok(Some(Token::Keyword(_))));
    is_a_head.then(|| lexer.at())
}

#[cfg(test)]
mod tests {
    use super::{ListedAt, each_row_of_a_table, rows_laid_out_by};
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
}
