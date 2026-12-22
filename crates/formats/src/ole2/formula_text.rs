use std::io::Write as _;

use crate::little_endian::Fields;
use crate::ole2::biff_names::{
    EXTENDED_FUNCTION_NAMES, EXTENDED_FUNCTION_TABLE_ENTRIES, FUNCTION_NAMES,
    FUNCTION_TABLE_ENTRIES, TOKEN_NAMES, TOKEN_TABLE_ENTRIES,
};
use crate::ole2::utf16_text::utf16_text;

const ABSENT_NAME: &str = "(null)";
const UNKNOWN_FUNCTION: &str = "<unknown function>";
const EXTENDED_FUNCTION_FROM: u16 = 0x8000;
const LONG_VARIABLE_FUNCTION: u16 = 0x806d;
const CHOOSE_FLAG: u8 = 0x40;
const ROW_NUMBER_BITS: u16 = 0x3fff;
const RELATIVE_ROW: u16 = 0x4000;
const RELATIVE_COLUMN: u16 = 0x8000;

pub fn formula_text(expression: &[u8], size: usize, line: &mut Vec<u8>) {
    let mut at = 0usize;
    while at < size {
        match token(expression, size, at, line) {
            Some(next) => at = next,
            None => return,
        }
    }
}

struct Token<'e> {
    expression: &'e [u8],
    size: usize,
    at: usize,
}

impl Token<'_> {
    fn byte(&self, offset: usize) -> u8 {
        self.expression
            .get(self.at.saturating_add(offset))
            .copied()
            .unwrap_or(0)
    }

    fn u16_at(&self, offset: usize) -> u16 {
        Fields::of(self.expression).u16_at(self.at.saturating_add(offset))
    }

    fn u32_at(&self, offset: usize) -> u32 {
        Fields::of(self.expression).u32_at(self.at.saturating_add(offset))
    }

    fn holds(&self, offset: usize) -> bool {
        self.at.saturating_add(offset) < self.size
    }

    fn after(&self, length: usize) -> usize {
        self.at.saturating_add(length)
    }
}

fn token(expression: &[u8], size: usize, at: usize, line: &mut Vec<u8>) -> Option<usize> {
    let token = Token {
        expression,
        size,
        at,
    };
    let byte = token.byte(0);
    if u16::from(byte) < TOKEN_TABLE_ENTRIES {
        line.push(b' ');
        line.extend_from_slice(named(&TOKEN_NAMES, u16::from(byte)).as_bytes());
    }
    match byte & 0x7f {
        0x03..=0x06 | 0x08..=0x0e | 0x11 | 0x16 => Some(token.after(1)),
        0x17 => string_token(&token, line),
        0x19 => attribute(&token, line),
        0x1d => token.holds(1).then(|| {
            line.extend_from_slice(if token.byte(1) == 0 {
                b" FALSE"
            } else {
                b" TRUE"
            });
            token.after(2)
        }),
        0x1e => token.holds(2).then(|| {
            let _ = write!(line, " {}", token.u16_at(1));
            token.after(3)
        }),
        0x1f => token.holds(8).then(|| {
            let bits = u64::from(token.u32_at(1)) | (u64::from(token.u32_at(5)) << 32);
            line.push(b' ');
            fixed_point(f64::from_bits(bits), line);
            token.after(9)
        }),
        0x21 | 0x41 | 0x61 => token.holds(2).then(|| {
            let id = token.u16_at(1);
            let _ = write!(line, " {} (0x{id:04x})", function_name(id));
            token.after(3)
        }),
        0x22 | 0x42 | 0x62 => token.holds(3).then(|| {
            let id = token.u16_at(2);
            let _ = write!(
                line,
                " args {} func {} (0x{id:04x})",
                token.byte(1),
                function_name(id)
            );
            token.after(if id == LONG_VARIABLE_FUNCTION { 13 } else { 4 })
        }),
        0x23 => token.holds(4).then(|| {
            let _ = write!(line, " 0x{:08x}", token.u32_at(1));
            token.after(5)
        }),
        0x26 => token.holds(6).then(|| {
            line.extend_from_slice(b" REFERENCE-EXPRESSION");
            token.after(7)
        }),
        0x01 => token.holds(4).then(|| {
            let row = u32::from(token.u16_at(1)).saturating_add(1);
            let column = u32::from(token.u16_at(3)).saturating_add(1);
            let _ = write!(line, " R{row}C{column}");
            token.after(5)
        }),
        0x24 | 0x44 => token.holds(4).then(|| {
            line.push(b' ');
            cell(token.u16_at(1), token.u16_at(3), line);
            token.after(5)
        }),
        0x25 => token.holds(8).then(|| {
            line.push(b' ');
            cell(token.u16_at(1), token.u16_at(3), line);
            line.push(b':');
            cell(token.u16_at(5), token.u16_at(7), line);
            token.after(9)
        }),
        0x3a | 0x5a => token.holds(6).then(|| {
            line.push(b' ');
            cell(token.u16_at(3), token.u16_at(5), line);
            token.after(7)
        }),
        0x39 => token.holds(6).then(|| {
            let _ = write!(line, " NAMEIDX {}", token.u16_at(3));
            token.after(7)
        }),
        _ => None,
    }
}

fn attribute(token: &Token<'_>, line: &mut Vec<u8>) -> Option<usize> {
    if !token.holds(1) {
        return None;
    }
    if token.byte(1) & CHOOSE_FLAG == 0 {
        return Some(token.after(4));
    }
    if !token.holds(3) {
        return None;
    }
    let choices = u32::from(token.u16_at(2)).saturating_add(1);
    let _ = write!(line, " CHOOSE ({choices})");
    let skipped = usize::try_from(choices.saturating_mul(2)).unwrap_or(usize::MAX);
    Some(token.after(4usize.saturating_add(skipped)))
}

fn string_token(token: &Token<'_>, line: &mut Vec<u8>) -> Option<usize> {
    if !token.holds(2) {
        return None;
    }
    let characters = usize::from(token.byte(1));
    let end_of_check = token.at.saturating_add(2);
    match token.byte(2) {
        1 => {
            let bytes = characters.saturating_mul(2);
            if end_of_check.saturating_add(bytes) > token.size {
                return None;
            }
            let from = token.after(3);
            let text = token
                .expression
                .get(from..from.saturating_add(bytes))
                .unwrap_or_default();
            utf16_text(text, line);
            Some(token.after(3usize.saturating_add(bytes)))
        }
        0 => {
            if end_of_check.saturating_add(characters) > token.size {
                return None;
            }
            let written = token
                .expression
                .get(token.at..token.at.saturating_add(characters))
                .unwrap_or_default();
            line.extend_from_slice(written);
            Some(token.after(3usize.saturating_add(characters)))
        }
        _ => None,
    }
}

fn cell(row: u16, column: u16, line: &mut Vec<u8>) {
    let row_number = u32::from(row & ROW_NUMBER_BITS);
    line.push(b'R');
    numbered(row_number, row & RELATIVE_ROW != 0, line);
    line.push(b'C');
    numbered(u32::from(column), row & RELATIVE_COLUMN != 0, line);
}

fn numbered(number: u32, relative: bool, line: &mut Vec<u8>) {
    if relative {
        let _ = write!(line, "~{number}");
    } else {
        let _ = write!(line, "{}", number.saturating_add(1));
    }
}

fn function_name(id: u16) -> &'static str {
    let found = if id < FUNCTION_TABLE_ENTRIES {
        name_in(&FUNCTION_NAMES, id)
    } else {
        id.checked_sub(EXTENDED_FUNCTION_FROM)
            .filter(|extended| *extended < EXTENDED_FUNCTION_TABLE_ENTRIES)
            .and_then(|extended| name_in(&EXTENDED_FUNCTION_NAMES, extended))
    };
    found.unwrap_or(UNKNOWN_FUNCTION)
}

fn named(table: &[(u16, &'static str)], index: u16) -> &'static str {
    name_in(table, index).unwrap_or(ABSENT_NAME)
}

pub fn name_in(table: &[(u16, &'static str)], index: u16) -> Option<&'static str> {
    table
        .binary_search_by_key(&index, |(at, _)| *at)
        .ok()
        .and_then(|found| table.get(found))
        .map(|(_, name)| *name)
}

fn fixed_point(value: f64, line: &mut Vec<u8>) {
    if value.is_nan() {
        line.extend_from_slice(if value.is_sign_negative() {
            b"-nan"
        } else {
            b"nan"
        });
    } else if value.is_infinite() {
        line.extend_from_slice(if value.is_sign_negative() {
            b"-inf"
        } else {
            b"inf"
        });
    } else {
        let _ = write!(line, "{value:.6}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixed(value: f64) -> String {
        let mut line = Vec::new();
        fixed_point(value, &mut line);
        String::from_utf8(line).unwrap_or_default()
    }

    #[test]
    fn a_number_is_written_to_six_places_rounding_a_tie_to_even() {
        assert_eq!(fixed(0.007_812_5), "0.007812");
        assert_eq!(fixed(0.023_437_5), "0.023438");
        assert_eq!(fixed(-0.0), "-0.000000");
        assert_eq!(fixed(1e20), "100000000000000000000.000000");
        assert_eq!(fixed(f64::INFINITY), "inf");
    }
}
