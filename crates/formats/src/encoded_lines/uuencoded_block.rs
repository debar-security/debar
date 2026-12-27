use debar_platform::input::InputError;

use crate::encoded_lines::line_decoding::{is_exactly_one_uuencoded_line, uudecoded_line};
use crate::encoded_lines::lines::{LineReader, up_to_the_first_nul, without_line_ends};
use crate::text_search::field;

const UUENCODE_END: &[u8] = b"end";

pub fn announces_a_uuencoded_block(line: &[u8]) -> bool {
    is_uuencode_begin(line) && field(line, 2, b" ").is_some()
}

pub fn is_uuencode_begin(line: &[u8]) -> bool {
    line.len() >= 10
        && line.first() == Some(&b'b')
        && line
            .get(..6)
            .is_some_and(|begin| begin.eq_ignore_ascii_case(b"begin "))
        && line
            .get(6..9)
            .is_some_and(|mode| mode.iter().all(u8::is_ascii_digit))
        && line.get(9) == Some(&b' ')
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UuencodedLine {
    Decoded { exactly: bool },
    EndsTheBlock(EndedBy),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EndedBy {
    TheEndLine,
    ALineOfNoData,
    ABlankLine,
    NoMoreLines,
    ALineThatDoesNotDecode,
}

pub fn next_uudecoded_line(
    reader: &mut LineReader<'_>,
    out: &mut Vec<u8>,
) -> Result<bool, InputError> {
    Ok(matches!(
        next_line_of_a_uuencoded_block(reader, out)?,
        UuencodedLine::Decoded { .. }
    ))
}

pub fn next_line_of_a_uuencoded_block(
    reader: &mut LineReader<'_>,
    out: &mut Vec<u8>,
) -> Result<UuencodedLine, InputError> {
    let Some(raw) = reader.next_line_up_to_a_line_feed()? else {
        return Ok(UuencodedLine::EndsTheBlock(EndedBy::NoMoreLines));
    };
    let line = without_line_ends(up_to_the_first_nul(&raw.text));
    let ended_by = if line.is_empty() {
        EndedBy::ABlankLine
    } else if line.eq_ignore_ascii_case(UUENCODE_END) {
        EndedBy::TheEndLine
    } else if matches!(line, [b' ' | b'`']) {
        EndedBy::ALineOfNoData
    } else if is_uuencode_begin(line) || !uudecoded_line(line, out) {
        EndedBy::ALineThatDoesNotDecode
    } else {
        return Ok(UuencodedLine::Decoded {
            exactly: is_exactly_one_uuencoded_line(line),
        });
    };
    Ok(UuencodedLine::EndsTheBlock(ended_by))
}

pub fn reached_the_end_line(
    reader: &mut LineReader<'_>,
    ended_by: EndedBy,
) -> Result<bool, InputError> {
    match ended_by {
        EndedBy::TheEndLine => Ok(true),
        EndedBy::ALineOfNoData | EndedBy::ABlankLine => {
            Ok(next_line_of_a_uuencoded_block(reader, &mut Vec::new())?
                == UuencodedLine::EndsTheBlock(EndedBy::TheEndLine))
        }
        EndedBy::NoMoreLines | EndedBy::ALineThatDoesNotDecode => Ok(false),
    }
}

pub fn skip_uuencoded_block(reader: &mut LineReader<'_>) -> Result<bool, InputError> {
    let mut every_line_is_uuencoded = true;
    let mut out = Vec::new();
    loop {
        match next_line_of_a_uuencoded_block(reader, &mut out)? {
            UuencodedLine::Decoded { exactly } => every_line_is_uuencoded &= exactly,
            UuencodedLine::EndsTheBlock(ended_by) => {
                return Ok(every_line_is_uuencoded && ended_by != EndedBy::ALineThatDoesNotDecode);
            }
        }
        out.clear();
    }
}
