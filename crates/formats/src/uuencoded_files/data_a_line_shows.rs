use std::borrow::Cow;

use crate::encoded_lines::line_decoding::whole_length_of_a_uuencoded_line;
use crate::encoded_text::{CHECKSUM_AND_PADDING_CHARACTERS, characters_before_a_quoted_line};
use crate::text_search::contains;

const CHARACTERS_THAT_SHOW_DATA: usize = 16;
const FEWEST_CHARACTERS_OF_A_CUT_LINE: usize = 12;
const FEWEST_DIFFERENT_CHARACTERS: usize = 4;
const LETTERS_WRITTEN_AS_REFERENCES: [(&[u8], u8); 3] =
    [(b"&amp;", b'&'), (b"&lt;", b'<'), (b"&gt;", b'>')];

pub fn shows_encoded_data(line: &[u8]) -> bool {
    let line = with_its_references_read(line.trim_ascii_end());
    let quoted = characters_before_a_quoted_line(&line);
    let behind_its_quotes = line.get(quoted..).unwrap_or_default();
    let starts_blank = line.first().is_some_and(u8::is_ascii_whitespace);
    is_data(behind_its_quotes) || (!starts_blank && is_data(&line))
}

pub fn holds_references(line: &[u8]) -> bool {
    LETTERS_WRITTEN_AS_REFERENCES
        .iter()
        .any(|(written, _)| contains(line, written))
}

fn is_data(line: &[u8]) -> bool {
    differs_enough(line) && (is_uuencoded(line) || is_in_the_letters_of_base64(line))
}

fn differs_enough(line: &[u8]) -> bool {
    let mut met = Vec::with_capacity(FEWEST_DIFFERENT_CHARACTERS);
    for byte in line {
        if !met.contains(byte) {
            met.push(*byte);
        }
        if met.len() >= FEWEST_DIFFERENT_CHARACTERS {
            return true;
        }
    }
    false
}

fn is_uuencoded(line: &[u8]) -> bool {
    let letters = line
        .iter()
        .take_while(|byte| (b' '..=b'`').contains(byte))
        .count();
    let whole = whole_length_of_a_uuencoded_line(line);
    let behind = line.len().saturating_sub(letters.min(whole));
    let is_whole = letters >= whole && whole > 1 && are_few_enough_to_be_a_checksum(behind);
    let is_cut = letters == line.len() && letters >= FEWEST_CHARACTERS_OF_A_CUT_LINE;
    is_whole || is_cut || letters > CHARACTERS_THAT_SHOW_DATA
}

fn is_in_the_letters_of_base64(line: &[u8]) -> bool {
    let letters = line
        .iter()
        .take_while(|byte| byte.is_ascii_alphanumeric() || b"+/-=".contains(byte))
        .count();
    letters >= CHARACTERS_THAT_SHOW_DATA
        && are_few_enough_to_be_a_checksum(line.len().saturating_sub(letters))
}

fn are_few_enough_to_be_a_checksum(characters: usize) -> bool {
    u64::try_from(characters).is_ok_and(|characters| characters <= CHECKSUM_AND_PADDING_CHARACTERS)
}

fn with_its_references_read(line: &[u8]) -> Cow<'_, [u8]> {
    if !line.contains(&b'&') {
        return Cow::Borrowed(line);
    }
    let mut read = Vec::with_capacity(line.len());
    let mut rest = line;
    while let Some((&first, after)) = rest.split_first() {
        let reference = LETTERS_WRITTEN_AS_REFERENCES
            .iter()
            .find_map(|(written, letter)| Some((*letter, rest.strip_prefix(*written)?)));
        let (letter, behind) = reference.unwrap_or((first, after));
        read.push(letter);
        rest = behind;
    }
    Cow::Owned(read)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_line_of_encoded_data_shows_it_however_it_is_quoted_cut_or_written() {
        for line in [
            &b"M96YC;V1E9\"!W;W)D<RP@96YC;V1E9\"!W;W)D<RP@96YC;V1E9\"!W;W)D<RP@"[..],
            b"M96YC;V1E9\"!W",
            b"#0V%T",
            b"#0V%T##",
            b"> M96YC;V1E9\"!W;W)D<RP@",
            b"XM96YC;V1E9\"!W;W)D<RP@",
            b"    M96YC;V1E9\"!W;W)D<RP@",
            b"M96YC;V1E9\"!W;W)D<RP@ and words",
            b"&amp;4VEX:&gt;&lt;P",
            b"ZW5jb2RlZCB3b3JkcywgZW5jb2RlZCB3b3Jkcywg",
            b"> ZW5jb2RlZCB3b3JkcywgZW5jb2RlZCB3b3Jkcywg!",
            b"hMqtjPqtoMrBjPr7dPm+kNLBdR0+aOLNZPm+iML7bN0+VR",
        ] {
            assert!(shows_encoded_data(line), "{}", line.escape_ascii());
        }
    }

    #[test]
    fn a_line_of_words_numbers_or_rules_shows_no_data() {
        for line in [
            &b""[..],
            b"and other words",
            b"end",
            b"`",
            b"REGARDS, J",
            b"------------------------------",
            b"                return value",
            b"INSERT INTO a values (1);",
            b"12 345",
            b"internationally",
            b"-- ",
        ] {
            assert!(!shows_encoded_data(line), "{}", line.escape_ascii());
        }
    }
}
