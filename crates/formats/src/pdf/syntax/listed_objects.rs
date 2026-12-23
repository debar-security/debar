use crate::pdf::searchable::Searchable;
use crate::pdf::syntax::lexer::{EndsInsideAToken, Lexer, Token};
use crate::pdf::syntax::stream_dictionary::{skip_a_value, skip_to_the_close};

const KEYWORD_OF_A_TABLE: &[u8] = b"xref";
const IN_USE: &[u8] = b"n";
const FREE: &[u8] = b"f";
const ROW_OF_AN_OBJECT_IN_USE: u64 = 1;
const FIELDS_OF_A_ROW: usize = 3;
const LONGEST_FIELD_READ: u64 = 8;
const FIRST_ROW_IS_FREE_WITH: u64 = 65_535;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ListedAt {
    pub number: u64,
    pub offset: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RowsOfAStream {
    widths: [u64; FIELDS_OF_A_ROW],
    sections: Vec<(u64, u64)>,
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
                Token::Keyword(word) if word.is(IN_USE) => {
                    if !take(ListedAt { number, offset }) {
                        return Ok(false);
                    }
                }
                Token::Keyword(word) if word.is(FREE) => {
                    if number == 1 && generation == FIRST_ROW_IS_FREE_WITH {
                        number = 0;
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
    let mut widths = None;
    let mut sections = Vec::new();
    if lexer.next()? != Some(Token::DictionaryOpen) {
        return Ok(None);
    }
    loop {
        match lexer.next()?.ok_or(EndsInsideAToken)? {
            Token::DictionaryClose => break,
            Token::Name(key) if key.is(b"W") => {
                let counts = counts_of_an_array(lexer)?;
                widths = counts
                    .get(..FIELDS_OF_A_ROW)
                    .and_then(|widths| widths.try_into().ok());
            }
            Token::Name(key) if key.is(b"Index") => {
                sections = counts_of_an_array(lexer)?
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(|[first, count]| (*first, *count))
                    .collect();
            }
            Token::Name(_) => skip_a_value(lexer)?,
            Token::DictionaryOpen | Token::ArrayOpen => skip_to_the_close(lexer)?,
            Token::ArrayClose | Token::Count(_) | Token::Keyword(_) | Token::Text => {}
        }
    }
    if sections.is_empty() {
        sections.push((0, u64::MAX));
    }
    let readable = |widths: &[u64; FIELDS_OF_A_ROW]| {
        widths.iter().all(|width| *width <= LONGEST_FIELD_READ)
            && widths.iter().any(|width| *width > 0)
    };
    Ok(widths
        .filter(readable)
        .map(|widths| RowsOfAStream { widths, sections }))
}

fn counts_of_an_array<T: Searchable + ?Sized>(
    lexer: &mut Lexer<'_, T>,
) -> Result<Vec<u64>, EndsInsideAToken> {
    let mut counts = Vec::new();
    if lexer.next()? == Some(Token::ArrayOpen) {
        while let Token::Count(count) = lexer.next()?.ok_or(EndsInsideAToken)? {
            counts.push(count);
        }
    }
    Ok(counts)
}

impl RowsOfAStream {
    pub fn each<T: Searchable + ?Sized>(
        &self,
        text: &T,
        take: &mut dyn FnMut(ListedAt) -> bool,
    ) -> bool {
        let mut at = 0;
        for (first, count) in &self.sections {
            for listed in 0..*count {
                if at >= text.length() {
                    return true;
                }
                let [kind, offset, _] = self.widths.map(|width| {
                    let field = field_at(text, at, width);
                    at = at.saturating_add(width);
                    field
                });
                let [width_of_the_kind, ..] = self.widths;
                let is_in_use = width_of_the_kind == 0 || kind == ROW_OF_AN_OBJECT_IN_USE;
                let number = first.saturating_add(listed);
                if is_in_use && !take(ListedAt { number, offset }) {
                    return false;
                }
            }
        }
        true
    }
}

fn field_at<T: Searchable + ?Sized>(text: &T, at: u64, width: u64) -> u64 {
    (at..at.saturating_add(width)).fold(0u64, |field, at| {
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
            layout.each(data, &mut |row| {
                rows.push(row);
                true
            })
        });
        assert_eq!(all_taken, Some(true));
        assert_eq!(rows, [listed(4, 256), listed(9, 7)]);
        assert_eq!(rows_laid_out_by(b"<</W[1 9 0]>>".as_slice(), 0), None);
        assert_eq!(data.length(), 12);
    }
}
