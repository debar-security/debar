use std::borrow::Cow;

use debar_matching::ByteWork;
use debar_platform::input::{InputError, ObjectBytes};

use crate::object::Object;
use crate::utf_16::{NOT_ASCII, ascii_of};

const LINE_OF_A_BLOCK_WITHIN: usize = 384;
const REST_OF_THE_NOTICE_LINE_WITHIN: usize = 64;
const BLANK_LINES_AFTER_THE_NOTICE_WITHIN: usize = 64;
const LINE_PREFIX_WITHIN: usize = 16;
const UTF_8_MARK: &[u8] = b"\xef\xbb\xbf";
const READ_TOGETHER: u64 = 16 * 1024;
const BINHEX_NOTICE: &[u8] = b"(This file must be converted with BinHex";
const BINHEX_ALPHABET: &[u8] = b"!\"#$%&'()*+,-012345689@ABCDEFGHIJKLMNPQRSTUVXYZ[`abcdefhijklmpqr";
const BINHEX_CHARACTERS_SHOWN: usize = 48;
const UUENCODED_LINE_START: &[u8] = b"begin";
const SCRIPT_START: &[u8] = b"#@~^";
const SCRIPT_LENGTH_CHARACTERS: usize = 6;
const SCRIPT_LENGTH_ENDS: &[u8] = b"==";
const SCRIPT_SHOWN_WITHIN: usize =
    SCRIPT_START.len() + SCRIPT_LENGTH_CHARACTERS + SCRIPT_LENGTH_ENDS.len();
const BINHEX_SHOWN_WITHIN: usize = BINHEX_NOTICE.len()
    + REST_OF_THE_NOTICE_LINE_WITHIN
    + BLANK_LINES_AFTER_THE_NOTICE_WITHIN
    + 1
    + BINHEX_CHARACTERS_SHOWN;
const DIGITS_OF_A_FILE_MODE: std::ops::RangeInclusive<usize> = 3..=7;
const FULL_LINE: usize = 45;
const CHECKSUM_AND_PADDING_CHARACTERS: usize = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EncodedText {
    BinHex,
    Uuencoded,
    Script,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Characters {
    OneByte,
    Utf16LittleEndian,
    Utf16BigEndian,
}

const MOST_BYTES_OF_A_CHARACTER: usize = 2;

impl Characters {
    fn of_the_mark(mark: &[u8]) -> Self {
        match mark {
            [0, _, ..] => Self::Utf16BigEndian,
            [_, 0, ..] => Self::Utf16LittleEndian,
            _ => Self::OneByte,
        }
    }

    const fn bytes_each(self) -> usize {
        match self {
            Self::OneByte => 1,
            Self::Utf16LittleEndian | Self::Utf16BigEndian => 2,
        }
    }

    fn as_ascii(self, bytes: &[u8]) -> Cow<'_, [u8]> {
        match self {
            Self::OneByte => Cow::Borrowed(bytes),
            Self::Utf16LittleEndian => Cow::Owned(ascii_of(bytes, u16::from_le_bytes)),
            Self::Utf16BigEndian => Cow::Owned(ascii_of(bytes, u16::from_be_bytes)),
        }
    }
}

pub struct EncodedDataInAText<'o> {
    text: Object<'o>,
    held: Vec<u8>,
    held_from: u64,
}

impl<'o> EncodedDataInAText<'o> {
    #[must_use]
    pub const fn new(text: Object<'o>) -> Self {
        Self {
            text,
            held: Vec::new(),
            held_from: 0,
        }
    }

    pub fn starts_at(&mut self, encoded: EncodedText, mark_at: u64) -> Result<bool, InputError> {
        const MOST_BEFORE: usize = LINE_PREFIX_WITHIN * MOST_BYTES_OF_A_CHARACTER;
        let from = mark_at.saturating_sub(as_a_length(MOST_BEFORE));
        let before = usize::try_from(mark_at.saturating_sub(from)).unwrap_or(usize::MAX);
        let shown = encoded
            .shown_within()
            .saturating_mul(MOST_BYTES_OF_A_CHARACTER);
        self.hold(from, before.saturating_add(shown))?;
        let within = usize::try_from(from.saturating_sub(self.held_from)).unwrap_or(usize::MAX);
        let held = self.held.get(within..).unwrap_or_default();
        let Some((before, from_the_mark)) = held.split_at_checked(before) else {
            return Ok(false);
        };
        let characters = Characters::of_the_mark(from_the_mark);
        let each = characters.bytes_each();
        let shown = first_of(from_the_mark, encoded.shown_within().saturating_mul(each));
        let looked_at = before.len().saturating_add(shown.len());
        self.text
            .work()
            .charge_bytes_within_the_budget(ByteWork::Searched, as_a_length(looked_at))?;
        let line = line_before(characters, from, before);
        Ok(encoded.starts(&characters.as_ascii(shown), &line))
    }

    fn hold(&mut self, from: u64, looked_at: usize) -> Result<(), InputError> {
        let end = from
            .saturating_add(as_a_length(looked_at))
            .min(self.text.length());
        let held_to = self
            .held_from
            .saturating_add(ObjectBytes::length(self.held.as_slice()));
        if self.held_from <= from && end <= held_to {
            return Ok(());
        }
        let most = if from == 0 { end } else { READ_TOGETHER };
        let read = self.text.length().saturating_sub(from).min(most);
        self.held.clear();
        self.held.resize(usize::try_from(read).unwrap_or(0), 0);
        self.held_from = from;
        self.text.read_at(from, &mut self.held)
    }
}

fn line_before(characters: Characters, from: u64, before: &[u8]) -> LineBefore {
    let starts_the_text = from == 0;
    let before = before
        .strip_prefix(UTF_8_MARK)
        .filter(|_| starts_the_text)
        .unwrap_or(before);
    let text = characters.as_ascii(before);
    let line_ends = text
        .iter()
        .rposition(|character| matches!(character, b'\n' | b'\r'));
    let prefix = match line_ends {
        Some(at) => text.get(at.saturating_add(1)..).unwrap_or_default(),
        None if starts_the_text => text.strip_prefix(&[NOT_ASCII]).unwrap_or(&text),
        None => return LineBefore::Longer,
    };
    if line_ends.is_none() && prefix.is_empty() {
        LineBefore::StartOfTheText
    } else {
        LineBefore::Prefix(prefix.to_vec())
    }
}

fn as_a_length(bytes: usize) -> u64 {
    u64::try_from(bytes).unwrap_or(u64::MAX)
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum LineBefore {
    StartOfTheText,
    Prefix(Vec<u8>),
    Longer,
}

impl EncodedText {
    const fn shown_within(self) -> usize {
        match self {
            Self::BinHex => BINHEX_SHOWN_WITHIN,
            Self::Uuencoded => LINE_OF_A_BLOCK_WITHIN,
            Self::Script => SCRIPT_SHOWN_WITHIN,
        }
    }

    fn starts(self, from_the_mark: &[u8], line_before: &LineBefore) -> bool {
        let after = |mark: &[u8]| from_the_mark.get(mark.len()..).unwrap_or_default();
        match self {
            Self::BinHex => binhex_follows(after(BINHEX_NOTICE)),
            Self::Script => encoded_script_follows(after(SCRIPT_START)),
            Self::Uuencoded => {
                let (prefix, shortest_first_line): (&[u8], usize) = match line_before {
                    LineBefore::StartOfTheText => (b"", 1),
                    LineBefore::Prefix(prefix) if prefix.iter().all(|byte| quotes(*byte)) => {
                        (prefix, FULL_LINE)
                    }
                    LineBefore::Prefix(_) | LineBefore::Longer => return false,
                };
                uuencoded_lines_follow(after(UUENCODED_LINE_START), prefix, shortest_first_line)
            }
        }
    }
}

const fn quotes(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'>' | b'|')
}

fn binhex_follows(rest: &[u8]) -> bool {
    let notice_line = first_of(rest, REST_OF_THE_NOTICE_LINE_WITHIN);
    let Some(line_ends) = memchr::memchr2(b'\n', b'\r', notice_line) else {
        return false;
    };
    let after_the_notice = rest.get(line_ends..).unwrap_or_default();
    let blank = first_of(after_the_notice, BLANK_LINES_AFTER_THE_NOTICE_WITHIN)
        .iter()
        .take_while(|byte| byte.is_ascii_whitespace())
        .count();
    after_the_notice
        .get(blank..)
        .and_then(|data| data.strip_prefix(b":"))
        .and_then(|data| data.get(..BINHEX_CHARACTERS_SHOWN))
        .is_some_and(|data| data.iter().all(|byte| BINHEX_ALPHABET.contains(byte)))
}

fn first_of(text: &[u8], most: usize) -> &[u8] {
    text.get(..most).unwrap_or(text)
}

fn encoded_script_follows(rest: &[u8]) -> bool {
    rest.split_at_checked(SCRIPT_LENGTH_CHARACTERS)
        .is_some_and(|(length, after)| {
            length.iter().all(|byte| is_base64(*byte)) && after.starts_with(SCRIPT_LENGTH_ENDS)
        })
}

fn uuencoded_lines_follow(
    after_begin: &[u8],
    line_prefix: &[u8],
    shortest_first_line: usize,
) -> bool {
    let Some((header, data)) = line_and_rest(after_begin) else {
        return false;
    };
    let Some((form, mode_and_name)) = split_at_a_space(header) else {
        return false;
    };
    let names_a_file = split_at_a_space(mode_and_name).is_some_and(|(mode, name)| {
        DIGITS_OF_A_FILE_MODE.contains(&mode.len())
            && mode.iter().all(|digit| (b'0'..=b'7').contains(digit))
            && !name.is_empty()
    });
    let Some(data) = data.strip_prefix(line_prefix) else {
        return false;
    };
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
    #![allow(clippy::unwrap_used)]

    use debar_matching::WorkMeter;
    use memchr::memmem;

    use super::*;

    const UUENCODED: &[u8] = b"begin 644 words.txt\nM96YC;V1E9\"!W;W)D<RP@96YC;V1E9\"!W;W)D<RP@96YC;V1E9\"!W;W)D<RP@\n`\nend\n";
    const BASE64: &[u8] = b"begin-base64 644 words.txt\nZW5jb2RlZCB3b3JkcywgZW5jb2RlZCB3b3JkcywgZW5jb2RlZCB3b3Jkcywg\n====\n";
    const NAMED_IN_BASE64: &[u8] = b"begin-encoded 644 YSBuYW1l\nM96YC;V1E9\"!W;W)D<RP@96YC;V1E9\"!W;W)D<RP@96YC;V1E9\"!W;W)D<RP@\n`\nend\n";
    const SHORT: &[u8] = b"begin 644 words.txt\n%=V]R9',`\n`\nend\n";
    const BINHEX: &[u8] = b"(This file must be converted with BinHex 4.0)\r\r:#de39dPNEf`ZFfPd!&0*9#&6593K!*!%#aJ!N!3jU90*9#%!!`!!#aKb6'&e!I)\r";
    const SCRIPT: &[u8] = b"'**Start Encode**#@~^DgAAAA==\\ko$K6,JCJPAAA==^#~@";

    fn encoded_part_in(text: &[u8]) -> Option<EncodedText> {
        let object = Object::held(text.to_vec(), WorkMeter::unlimited());
        let mut data = EncodedDataInAText::new(object);
        [
            (EncodedText::BinHex, BINHEX_NOTICE),
            (EncodedText::Script, SCRIPT_START),
            (EncodedText::Uuencoded, UUENCODED_LINE_START),
        ]
        .into_iter()
        .find(|(encoded, mark)| {
            memmem::find_iter(text, mark).any(|at| {
                data.starts_at(*encoded, u64::try_from(at).unwrap())
                    .unwrap()
            })
        })
        .map(|(encoded, _)| encoded)
    }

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
            let long = b"a line of a long text\n".repeat(5_000);
            for lead in [&b""[..], b"Here is the file.\n\n", b"Line\r\n", &long] {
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
            b"begin 644 \n%=V]R9',`\n",
            b"begin 644 words.txt\n%=V]R\x01',`\n",
            b"begin-base64 644 words.txt\nZW5jb2RlZCB3b3Jkcywg===\n",
            b"begin-base64 644 words.txt\nZW5jb2RlZ\n",
            b"#@~^D!AAAA==\\ko$K6,JCJPAAA==^#~@",
            b"(This file must be converted with BinHex 4.0)\n\n:#de39 and then words that are longer than data is\n",
            b"",
        ] {
            assert_eq!(encoded_part_in(text), None, "{text:?}");
        }
    }

    #[test]
    fn lines_after_a_byte_order_mark_or_behind_a_quote_are_an_encoded_part() {
        let quoted = |quote: &str| {
            let lines = String::from_utf8_lossy(UUENCODED).replace('\n', &format!("\n{quote}"));
            format!("A letter:\n{quote}{lines}").into_bytes()
        };
        let six_digits = String::from_utf8_lossy(UUENCODED).replace("644", "100644");
        for text in [
            after(UTF_8_MARK, SHORT),
            quoted("> "),
            quoted("\t"),
            after(b"A letter:\r", UUENCODED),
            after(b"A letter:\n", six_digits.as_bytes()),
        ] {
            assert_eq!(encoded_part_in(&text), Some(EncodedText::Uuencoded));
        }
        let quoted_once = after(b"A letter:\n> ", UUENCODED);
        assert_eq!(encoded_part_in(&quoted_once), None);
    }

    #[test]
    fn an_encoded_part_is_shown_in_characters_of_two_bytes_too() {
        let both_orders: [fn(u16) -> [u8; 2]; 2] = [u16::to_le_bytes, u16::to_be_bytes];
        for unit in both_orders {
            for (encoded, part) in [
                (EncodedText::Uuencoded, SHORT),
                (EncodedText::Script, SCRIPT.get(17..).unwrap()),
                (EncodedText::BinHex, BINHEX),
            ] {
                let units = std::iter::once(0xfeff)
                    .chain(part.iter().copied().map(u16::from))
                    .flat_map(unit)
                    .collect();
                let object = Object::held(units, WorkMeter::unlimited());
                let mut data = EncodedDataInAText::new(object);
                assert!(data.starts_at(encoded, 2).unwrap(), "{encoded:?}");
            }
        }
    }

    #[test]
    fn what_shows_an_encoded_part_is_charged_at_every_mark() {
        let work = WorkMeter::unlimited();
        let text = after(BINHEX_NOTICE, &b" ".repeat(9000));
        let mut data = EncodedDataInAText::new(Object::held(text, work.clone()));
        assert!(!data.starts_at(EncodedText::BinHex, 0).unwrap());
        let first = work.spent();
        for _ in 0..1000 {
            assert!(!data.starts_at(EncodedText::BinHex, 0).unwrap());
        }
        assert!(work.spent() > first);
    }
}
