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

enum UuencodedLine {
    Decoded { exactly: bool },
    EndsTheBlock { as_a_block_ends: bool },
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

fn next_line_of_a_uuencoded_block(
    reader: &mut LineReader<'_>,
    out: &mut Vec<u8>,
) -> Result<UuencodedLine, InputError> {
    let Some(raw) = reader.next_line_up_to_a_line_feed()? else {
        return Ok(UuencodedLine::EndsTheBlock {
            as_a_block_ends: true,
        });
    };
    let line = without_line_ends(up_to_the_first_nul(&raw.text));
    let as_a_block_ends =
        line.is_empty() || line.eq_ignore_ascii_case(UUENCODE_END) || matches!(line, [b' ' | b'`']);
    if as_a_block_ends || is_uuencode_begin(line) || !uudecoded_line(line, out) {
        return Ok(UuencodedLine::EndsTheBlock { as_a_block_ends });
    }
    Ok(UuencodedLine::Decoded {
        exactly: is_exactly_one_uuencoded_line(line),
    })
}

pub fn skip_uuencoded_block(reader: &mut LineReader<'_>) -> Result<bool, InputError> {
    let mut every_line_is_uuencoded = true;
    let mut out = Vec::new();
    loop {
        match next_line_of_a_uuencoded_block(reader, &mut out)? {
            UuencodedLine::Decoded { exactly } => every_line_is_uuencoded &= exactly,
            UuencodedLine::EndsTheBlock { as_a_block_ends } => {
                return Ok(every_line_is_uuencoded && as_a_block_ends);
            }
        }
        out.clear();
    }
}
