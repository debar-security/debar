use debar_platform::input::{InputError, ObjectBytes as _};

use crate::encoded_lines::line_decoding::{is_exactly_one_uuencoded_line, uudecoded_line};
use crate::encoded_lines::lines::{LineReader, Reading, charge_work_on, without_line_ends};
use crate::encoded_text::FULL_LINE;
use crate::object::Object;

const ANNOUNCES_THE_BLOCK: &[u8] = b"begin ";
const DIGITS_OF_THE_MODE: usize = 3;
const ENDS_THE_BLOCK: &[u8] = b"end";
const LINE_ENDS: [&[u8]; 2] = [b"\r\n", b"\n"];
const WORD_OF_ANOTHER_BLOCK: &[u8] = b"begin";
const BEHIND_THE_WORD: &[u8] = b" \t-";

pub fn is_one_plain_uuencoded_block(file: &Object<'_>) -> Result<bool, InputError> {
    let mut lines = LineReader::new(file, 0, file.length(), Reading::Again);
    let Some(first) = lines.next_line_up_to_a_line_feed()? else {
        return Ok(false);
    };
    let Some((announced, line_end)) = LINE_ENDS
        .into_iter()
        .find_map(|end| Some((first.text.strip_suffix(end)?, end)))
    else {
        return Ok(false);
    };
    Ok(announces_a_plain_block(announced)
        && holds_whole_lines_of_data(file, &mut lines, line_end)?
        && ends_there(&mut lines, line_end)?)
}

fn announces_a_plain_block(line: &[u8]) -> bool {
    let Some((mode, name)) = line
        .strip_prefix(ANNOUNCES_THE_BLOCK)
        .and_then(|stated| stated.split_at_checked(DIGITS_OF_THE_MODE))
    else {
        return false;
    };
    let is_graphic = |byte: Option<&u8>| byte.is_some_and(|byte| !is_blank_or_control(*byte));
    mode.iter().all(|digit| (b'0'..=b'7').contains(digit))
        && name.strip_prefix(b" ").is_some_and(|name| {
            is_graphic(name.first())
                && is_graphic(name.last())
                && !name.iter().any(u8::is_ascii_control)
        })
}

const fn is_blank_or_control(byte: u8) -> bool {
    byte == b' ' || byte.is_ascii_control()
}

fn holds_whole_lines_of_data(
    file: &Object<'_>,
    lines: &mut LineReader<'_>,
    line_end: &[u8],
) -> Result<bool, InputError> {
    let mut content = Vec::new();
    let mut words = WordsOfAnotherBlock::default();
    while let Some(line) = lines.next_line_up_to_a_line_feed()? {
        let Some(data) = line.text.strip_suffix(line_end) else {
            return Ok(false);
        };
        if matches!(data, [b' ' | b'`']) {
            return Ok(true);
        }
        charge_work_on(file, data.len())?;
        content.clear();
        let is_plain = is_exactly_one_uuencoded_line(data)
            && uudecoded_line(data, &mut content)
            && content.as_slice().length() <= FULL_LINE;
        if !is_plain || words.are_met_in(&content) {
            return Ok(false);
        }
    }
    Ok(false)
}

fn ends_there(lines: &mut LineReader<'_>, line_end: &[u8]) -> Result<bool, InputError> {
    let ends_the_block = lines.next_line_up_to_a_line_feed()?.is_some_and(|line| {
        line.text.strip_suffix(line_end).unwrap_or(&line.text) == ENDS_THE_BLOCK
    });
    if !ends_the_block {
        return Ok(false);
    }
    while let Some(line) = lines.next_line_up_to_a_line_feed()? {
        if !without_line_ends(&line.text).is_empty() {
            return Ok(false);
        }
    }
    Ok(true)
}

#[derive(Default)]
struct WordsOfAnotherBlock {
    letters_met: usize,
}

impl WordsOfAnotherBlock {
    fn are_met_in(&mut self, content: &[u8]) -> bool {
        content.iter().any(|byte| self.end_with(*byte))
    }

    fn end_with(&mut self, byte: u8) -> bool {
        if byte == 0 {
            return false;
        }
        match WORD_OF_ANOTHER_BLOCK.get(self.letters_met) {
            None if BEHIND_THE_WORD.contains(&byte) => return true,
            Some(letter) if byte.eq_ignore_ascii_case(letter) => {
                self.letters_met = self.letters_met.saturating_add(1);
            }
            None | Some(_) => {
                let starts_the_word = WORD_OF_ANOTHER_BLOCK
                    .first()
                    .is_some_and(|letter| byte.eq_ignore_ascii_case(letter));
                self.letters_met = usize::from(starts_the_word);
            }
        }
        false
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use debar_matching::WorkMeter;

    use super::*;

    const FULL: &str = "M96YC;V1E9\"!W;W)D<RP@96YC;V1E9\"!W;W)D<RP@96YC;V1E9\"!W;W)D<RP@";

    fn is_plain(file: &str) -> bool {
        let file = Object::held(file.as_bytes().to_vec(), WorkMeter::unlimited());
        is_one_plain_uuencoded_block(&file).unwrap()
    }

    #[test]
    fn one_block_and_nothing_else_is_plain() {
        let plain = format!("begin 644 a.b\n{FULL}\n#0V%T\n`\nend\n");
        for file in [
            plain.clone(),
            plain.replace('`', " "),
            plain.replace('\n', "\r\n"),
            plain.replace("a.b", "a name\u{e9}"),
            plain.trim_end().to_owned(),
            format!("{plain}\n\n\r\n"),
            "begin 000 a\n`\nend\n".to_owned(),
        ] {
            assert!(is_plain(&file), "{file:?}");
        }
    }

    #[test]
    fn anything_beside_the_plain_form_is_not() {
        let plain = format!("begin 644 a.b\n{FULL}\n#0V%T\n`\nend\n");
        for (what, file) in [
            ("nothing", String::new()),
            ("a line ahead", format!("\n{plain}")),
            ("a second block", format!("{plain}{plain}")),
            ("words behind it", format!("{plain}\nwords")),
            ("a blank behind it", format!("{plain} ")),
            ("a mode in other digits", plain.replace("644", "648")),
            ("a mode of four digits", plain.replace("644", "0644")),
            ("no name", plain.replace(" a.b", "")),
            ("a blank name", plain.replace("a.b", " ")),
            ("a blank behind its name", plain.replace("a.b", "a.b ")),
            ("two spaces", plain.replace(" a.b", "  a.b")),
            ("a tab", plain.replace(" a.b", "\ta.b")),
            ("a tab in its name", plain.replace("a.b", "a\tb")),
            ("other letters", plain.replace("begin", "Begin")),
            ("no end", plain.replace("end\n", "")),
            ("an end in other letters", plain.replace("end", "END")),
            ("no line of length zero", plain.replace("`\n", "")),
            ("two of length zero", plain.replace("`\n", "`\n`\n")),
            ("a blank line", plain.replace("#0V%T\n", "#0V%T\n\n")),
            ("a longer line", plain.replace("#0V%T\n", "#0V%TA\n")),
            ("a shorter line", plain.replace("#0V%T\n", "#0V%\n")),
            ("another character", plain.replace("#0V%T\n", "#0V%t\n")),
            ("line ends of two kinds", plain.replace("T\n", "T\r\n")),
            ("bare returns", plain.replace('\n', "\r")),
            ("nothing behind the first line", "begin 644 a\n".to_owned()),
            (
                "a line of more than 45 bytes",
                format!("begin 644 a\nP{}\n`\nend\n", "0".repeat(64)),
            ),
        ] {
            assert!(!is_plain(&file), "{what}: {file:?}");
        }
    }

    #[test]
    fn content_that_speaks_of_another_block_is_told_across_pieces_and_widths() {
        let is_met = |pieces: &[&[u8]]| {
            let mut words = WordsOfAnotherBlock::default();
            pieces.iter().any(|piece| words.are_met_in(piece))
        };
        for pieces in [
            &[&b"words\nbegin 644 a"[..]][..],
            &[b"bbeg", b"in", b"\t"],
            &[b"BEGIN-base64"],
            &[b"b\0e\0g\0i\0n\0 \0"],
        ] {
            assert!(is_met(pieces), "{pieces:?}");
        }
        for pieces in [&[&b"beginning"[..], b" begin\nbegin."][..], &[b"be gin "]] {
            assert!(!is_met(pieces), "{pieces:?}");
        }
    }
}
