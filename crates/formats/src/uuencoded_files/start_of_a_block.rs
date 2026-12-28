use std::rc::Rc;

use debar_image::ObjectKind;
use debar_platform::input::{InputError, ObjectBytes as _};

use crate::encoded_lines::encoded_blocks::{
    BlockEnded, BlockSearch, starts_a_block, without_marks_of_a_quoted_line,
};
use crate::encoded_lines::lines::{LineReader, Reading, charge_work_on};
use crate::mail::is_a_binhex_notice;
use crate::object::Object;
use crate::uuencoded_files::data_a_line_shows::{holds_references, shows_encoded_data};
use crate::uuencoded_files::one_byte_a_character::OneByteACharacter;

const WORK_OF_LOOKING_AT_A_LINE_IN_BYTES: usize = 16;
const START_IN_ANY_LETTERS: &[u8] = b"begin";
const MARKS_AHEAD_OF_AN_ANNOUNCEMENT: &[u8] = b">|:+*!";
const LETTERS_OF_A_PROGRAM: &[u8] = b"{}$%\"\\;";
const MARK_OF_A_SHELL_ARCHIVE: u8 = b'X';

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinesReadBy {
    TheReaderOfUuencodedFiles,
    TheReaderOfMail,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct HeldByABlock {
    pub data_to_read_or_name: bool,
    pub encrypted_text: bool,
    pub binhex_file: bool,
}

const EVERYTHING: HeldByABlock = HeldByABlock {
    data_to_read_or_name: true,
    encrypted_text: true,
    binhex_file: true,
};

pub fn what_a_block_holds(
    text: &Object<'_>,
    typed: ObjectKind,
    read_by: LinesReadBy,
) -> Result<HeldByABlock, InputError> {
    let as_written = what_the_lines_hold(text, read_by)?;
    if as_written.data_to_read_or_name {
        return Ok(as_written);
    }
    let Some(narrow) = OneByteACharacter::of_a_text_typed(text, typed)? else {
        return Ok(as_written);
    };
    let narrow = Object::kept(Rc::new(narrow), text.work());
    Ok(HeldByABlock {
        data_to_read_or_name: what_the_lines_hold(&narrow, read_by)?.data_to_read_or_name,
        ..as_written
    })
}

fn what_the_lines_hold(
    text: &Object<'_>,
    read_by: LinesReadBy,
) -> Result<HeldByABlock, InputError> {
    let mut lines = LineReader::new(text, 0, text.length(), Reading::Again);
    let mut held = HeldByABlock::default();
    let mut search = BlockSearch::default();
    let mut announced = false;
    while let Some(line) = lines.next_line()? {
        charge_work_on(
            text,
            WORK_OF_LOOKING_AT_A_LINE_IN_BYTES.saturating_add(line.text.len()),
        )?;
        let unquoted = without_marks_of_a_quoted_line(&line.text);
        let is_a_binhex_notice = is_a_binhex_notice(text, unquoted)?;
        search.next(&line, line.after(), false, is_a_binhex_notice);
        for ended in search.take_ended() {
            held.encrypted_text |= matches!(ended, BlockEnded::EncryptedText);
            held.binhex_file |= matches!(ended, BlockEnded::BinhexFile { .. });
        }
        let is_read = match read_by {
            LinesReadBy::TheReaderOfUuencodedFiles => {
                held.data_to_read_or_name |= starts_a_block(&line.text);
                false
            }
            LinesReadBy::TheReaderOfMail => {
                let is_taken = search.a_block_took_the_line();
                held.data_to_read_or_name |= is_taken && holds_references(&line.text);
                is_taken
            }
        };
        held.data_to_read_or_name |= announced && !is_read && shows_encoded_data(&line.text);
        if held == EVERYTHING {
            break;
        }
        let is_blank = line.text.trim_ascii().is_empty();
        announced = may_announce_data(&line.text) || (announced && is_blank);
    }
    Ok(held)
}

fn may_announce_data(line: &[u8]) -> bool {
    let marks = line
        .iter()
        .take_while(|byte| {
            !byte.is_ascii_graphic() || MARKS_AHEAD_OF_AN_ANNOUNCEMENT.contains(byte)
        })
        .count();
    let start = line.get(marks..).unwrap_or_default();
    let unquoted = start
        .strip_prefix(&[MARK_OF_A_SHELL_ARCHIVE])
        .unwrap_or(start);
    let Some((word, behind)) = unquoted.split_at_checked(START_IN_ANY_LETTERS.len()) else {
        return false;
    };
    let mut stated = behind
        .split(|byte| b" \t".contains(byte))
        .skip(1)
        .filter(|word| !word.trim_ascii().is_empty())
        .peekable();
    word.eq_ignore_ascii_case(START_IN_ANY_LETTERS)
        && matches!(behind.first(), Some(b' ' | b'\t' | b'-'))
        && stated.peek().is_some()
        && !stated.any(|word| word.iter().any(|byte| LETTERS_OF_A_PROGRAM.contains(byte)))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use debar_matching::WorkMeter;

    use super::*;

    const DATA: &str = "M96YC;V1E9\"!W;W)D<RP@96YC;V1E9\"!W;W)D<RP@96YC;V1E9\"!W;W)D<RP@";

    fn held(bytes: Vec<u8>, typed: ObjectKind, read_by: LinesReadBy) -> HeldByABlock {
        let text = Object::held(bytes, WorkMeter::unlimited());
        what_a_block_holds(&text, typed, read_by).unwrap()
    }

    #[test]
    fn a_block_starts_with_its_line_in_characters_of_one_byte_or_two() {
        for (text, is_held) in [
            ("words\nBEGIN 644 a\n".to_owned(), true),
            ("words\nbegin\t644 a\n".to_owned(), true),
            ("words\n=ybegin line=128 size=1 name=a\n".to_owned(), true),
            (format!("words\nbegin a.exe\n{DATA}\n"), true),
            (format!("words\n+begin rw- a\n\n+{DATA}\n"), true),
            (format!("words\nbegin a.exe\nwords\n{DATA}\n"), false),
            ("words\nbegin with this\nand end\n".to_owned(), false),
            (format!("words\nBEGIN {{\n{DATA}\n"), false),
            (format!("-----BEGIN CERTIFICATE-----\n{DATA}\n"), false),
        ] {
            let wide = text.encode_utf16().flat_map(u16::to_le_bytes).collect();
            for (bytes, typed) in [
                (text.clone().into_bytes(), ObjectKind::Text),
                (wide, ObjectKind::TextUtf16LittleEndian),
            ] {
                let found = held(bytes, typed, LinesReadBy::TheReaderOfUuencodedFiles);
                assert_eq!(found.data_to_read_or_name, is_held, "{text}");
            }
        }
    }

    #[test]
    fn what_the_reader_of_mail_takes_is_not_left() {
        for (text, is_left) in [
            (format!("begin 644 a\n{DATA}\n`\nend\n"), false),
            (format!("> begin 644 a\n> {DATA}\n"), true),
            (format!("Xbegin 644 a\nX{DATA}\n"), true),
            (
                format!("begin 644 a\n{}\n", DATA.replace('<', "&lt;")),
                true,
            ),
        ] {
            let found = held(
                text.clone().into_bytes(),
                ObjectKind::Mail,
                LinesReadBy::TheReaderOfMail,
            );
            assert_eq!(found.data_to_read_or_name, is_left, "{text}");
        }
    }

    #[test]
    fn a_text_that_is_encrypted_or_holds_a_binhex_file_is_told() {
        let in_binhex = format!(
            "(This file must be converted with BinHex 4.0)\n\n:{}\n",
            "$f*TEQKPH#jdCA0d,R0TG!\"6594".repeat(3)
        );
        for (text, encrypted_text, binhex_file) in [
            ("words\n-----BEGIN PGP MESSAGE-----\n", true, false),
            (in_binhex.as_str(), false, true),
            ("words\n", false, false),
        ] {
            let found = held(
                text.into(),
                ObjectKind::Text,
                LinesReadBy::TheReaderOfUuencodedFiles,
            );
            let told = HeldByABlock {
                data_to_read_or_name: false,
                encrypted_text,
                binhex_file,
            };
            assert_eq!(found, told, "{text}");
        }
    }
}
