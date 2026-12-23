use debar_platform::input::{InputError, ObjectBytes};
use memchr::memmem;

use crate::object::Object;

const TEXT_SEARCHED: u64 = 16 * 1024;
const BINHEX_NOTICE: &[u8] = b"(This file must be converted with BinHex";
const BINHEX_ALPHABET: &[u8] = b"!\"#$%&'()*+,-012345689@ABCDEFGHIJKLMNPQRSTUVXYZ[`abcdefhijklmpqr";
const BINHEX_CHARACTERS_SHOWN: usize = 48;
const UUENCODED_LINE_START: &[u8] = b"begin";
const SCRIPT_START: &[u8] = b"#@~^";
const SCRIPT_LENGTH_CHARACTERS: usize = 6;
const FULL_LINE: usize = 45;
const CHECKSUM_AND_PADDING_CHARACTERS: usize = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EncodedText {
    BinHex,
    Uuencoded,
    Script,
}

pub fn encoded_part_of_a_text(object: &Object<'_>) -> Result<Option<EncodedText>, InputError> {
    let searched = object.length().min(TEXT_SEARCHED);
    let mut text = vec![0u8; usize::try_from(searched).unwrap_or(0)];
    object.read_at(0, &mut text)?;
    Ok(encoded_part_in(&text))
}

fn encoded_part_in(text: &[u8]) -> Option<EncodedText> {
    if holds(text, BINHEX_NOTICE, binhex_follows) {
        return Some(EncodedText::BinHex);
    }
    if holds(text, SCRIPT_START, encoded_script_follows) {
        return Some(EncodedText::Script);
    }
    holds_uuencoded_lines(text).then_some(EncodedText::Uuencoded)
}

fn holds(text: &[u8], mark: &[u8], shown_by: impl Fn(&[u8]) -> bool) -> bool {
    memmem::find_iter(text, mark).any(|at| {
        text.get(at.saturating_add(mark.len())..)
            .is_some_and(&shown_by)
    })
}

fn binhex_follows(rest: &[u8]) -> bool {
    let Some((_, after_the_notice)) = line_and_rest(rest) else {
        return false;
    };
    let blank = after_the_notice
        .iter()
        .take_while(|byte| byte.is_ascii_whitespace())
        .count();
    after_the_notice
        .get(blank..)
        .and_then(|data| data.strip_prefix(b":"))
        .and_then(|data| data.get(..BINHEX_CHARACTERS_SHOWN))
        .is_some_and(|data| data.iter().all(|byte| BINHEX_ALPHABET.contains(byte)))
}

fn encoded_script_follows(rest: &[u8]) -> bool {
    rest.split_at_checked(SCRIPT_LENGTH_CHARACTERS)
        .is_some_and(|(length, after)| {
            length.iter().all(|byte| is_base64(*byte)) && after.starts_with(b"==")
        })
}

fn holds_uuencoded_lines(text: &[u8]) -> bool {
    memmem::find_iter(text, UUENCODED_LINE_START).any(|at| {
        let starts_a_line = at
            .checked_sub(1)
            .and_then(|before| text.get(before))
            .is_none_or(|before| *before == b'\n');
        let shortest_first_line = if at == 0 { 1 } else { FULL_LINE };
        starts_a_line
            && text
                .get(at.saturating_add(UUENCODED_LINE_START.len())..)
                .is_some_and(|after| uuencoded_lines_follow(after, shortest_first_line))
    })
}

fn uuencoded_lines_follow(after_begin: &[u8], shortest_first_line: usize) -> bool {
    let Some((header, data)) = line_and_rest(after_begin) else {
        return false;
    };
    let Some((form, mode_and_name)) = split_at_a_space(header) else {
        return false;
    };
    let names_a_file = split_at_a_space(mode_and_name).is_some_and(|(mode, name)| {
        (3..=4).contains(&mode.len())
            && mode.iter().all(|digit| (b'0'..=b'7').contains(digit))
            && !name.is_empty()
    });
    let first_line = line_and_rest(data).map_or(data, |(line, _)| line);
    let encoded = match form {
        b"" | b"-encoded" => bytes_a_uuencoded_line_holds(first_line),
        b"-base64" | b"-base64-encoded" => bytes_a_base64_line_holds(first_line),
        _ => None,
    };
    names_a_file && encoded.is_some_and(|bytes| bytes >= shortest_first_line)
}

fn bytes_a_uuencoded_line_holds(line: &[u8]) -> Option<usize> {
    let (length, characters) = line.split_first()?;
    let encoded = usize::from(length.wrapping_sub(b' '));
    let needed = encoded.div_ceil(3).saturating_mul(4);
    let whole = (1..=FULL_LINE).contains(&encoded)
        && (needed..=needed.saturating_add(CHECKSUM_AND_PADDING_CHARACTERS))
            .contains(&characters.len())
        && characters
            .iter()
            .all(|character| (b' '..=b'`').contains(character));
    whole.then_some(encoded)
}

fn bytes_a_base64_line_holds(line: &[u8]) -> Option<usize> {
    let data = line.trim_ascii_end();
    let padding = data.iter().rev().take_while(|byte| **byte == b'=').count();
    let encoded = data
        .get(..data.len().saturating_sub(padding))
        .unwrap_or_default();
    let whole =
        padding <= 2 && data.len().is_multiple_of(4) && encoded.iter().all(|byte| is_base64(*byte));
    whole.then_some(encoded.len().saturating_mul(3) / 4)
}

const fn is_base64(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/')
}

fn line_and_rest(text: &[u8]) -> Option<(&[u8], &[u8])> {
    let end = memchr::memchr2(b'\n', b'\r', text)?;
    let (line, rest) = text.split_at_checked(end)?;
    let rest = rest
        .strip_prefix(b"\r\n")
        .or_else(|| rest.get(1..))
        .unwrap_or_default();
    Some((line, rest))
}

fn split_at_a_space(text: &[u8]) -> Option<(&[u8], &[u8])> {
    let space = memchr::memchr(b' ', text)?;
    let (before, from) = text.split_at_checked(space)?;
    Some((before, from.trim_ascii_start()))
}

#[cfg(test)]
mod tests {
    use super::*;

    const UUENCODED: &[u8] = b"begin 644 words.txt\nM96YC;V1E9\"!W;W)D<RP@96YC;V1E9\"!W;W)D<RP@96YC;V1E9\"!W;W)D<RP@\n`\nend\n";
    const BASE64: &[u8] = b"begin-base64 644 words.txt\nZW5jb2RlZCB3b3JkcywgZW5jb2RlZCB3b3JkcywgZW5jb2RlZCB3b3Jkcywg\n====\n";
    const NAMED_IN_BASE64: &[u8] = b"begin-encoded 644 YSBuYW1l\nM96YC;V1E9\"!W;W)D<RP@96YC;V1E9\"!W;W)D<RP@96YC;V1E9\"!W;W)D<RP@\n`\nend\n";
    const SHORT: &[u8] = b"begin 644 words.txt\n%=V]R9',`\n`\nend\n";
    const BINHEX: &[u8] = b"(This file must be converted with BinHex 4.0)\r\r:#de39dPNEf`ZFfPd!&0*9#&6593K!*!%#aJ!N!3jU90*9#%!!`!!#aKb6'&e!I)\r";
    const SCRIPT: &[u8] = b"'**Start Encode**#@~^DgAAAA==\\ko$K6,JCJPAAA==^#~@";

    fn after(lead: &[u8], part: &[u8]) -> Vec<u8> {
        [lead, part].concat()
    }

    #[test]
    fn an_encoded_part_is_found_at_the_start_of_a_text_and_after_other_lines() {
        for (part, encoded) in [
            (UUENCODED, EncodedText::Uuencoded),
            (BASE64, EncodedText::Uuencoded),
            (NAMED_IN_BASE64, EncodedText::Uuencoded),
            (BINHEX, EncodedText::BinHex),
            (SCRIPT, EncodedText::Script),
        ] {
            for lead in [&b""[..], b"Here is the file.\n\n", b"Line\r\n"] {
                assert_eq!(encoded_part_in(&after(lead, part)), Some(encoded));
            }
        }
        let windows = String::from_utf8_lossy(UUENCODED).replace('\n', "\r\n");
        assert_eq!(
            encoded_part_in(windows.as_bytes()),
            Some(EncodedText::Uuencoded)
        );
    }

    #[test]
    fn an_example_too_short_for_a_full_line_is_an_encoded_part_only_at_the_start() {
        assert_eq!(encoded_part_in(SHORT), Some(EncodedText::Uuencoded));
        assert_eq!(encoded_part_in(&after(b"For example:\n", SHORT)), None);
    }

    #[test]
    fn an_encoded_part_starts_a_line_of_its_own() {
        assert_eq!(encoded_part_in(&after(b"we ", UUENCODED)), None);
    }

    #[test]
    fn text_that_only_begins_like_an_encoded_part_holds_none() {
        for text in [
            &b"begin transaction;\ncreate table zones (id int);\n"[..],
            b"begin work; INSERT INTO zones VALUES (1);\n",
            b"begin 644 words.txt\nthis is not encoded\n",
            b"begin 644 words.txt\n`\nend\n",
            b"begin 999 words.txt\n%=V]R9',`\n",
            b"begin 644\n%=V]R9',`\n",
            b"they begin 644 words.txt\n%=V]R9',`\n",
            b"begin-base64 644 words.txt\nnot base64 text\n",
            b"(This file must be converted with BinHex 4.0) is the first line.\nThen data.\n",
            b"a script starts with #@~^ and its length\n",
            b"a script starts with #@~^ABCDEF without its padding\n",
            b"(This file must be converted with BinHex 4.0)\n\n: what follows here is prose and holds no data in BinHex\n",
            b"begin 644 words.txt\nM96YC;V1E9\"!W;W)D<RP@\n",
            b"",
        ] {
            assert_eq!(encoded_part_in(text), None, "{text:?}");
        }
    }
}
