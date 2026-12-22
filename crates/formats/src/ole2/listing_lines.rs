use std::io::Write as _;

use crate::little_endian::Fields;
use crate::ole2::biff_names::{RECORD_NAMES, RECORD_TABLE_ENTRIES};
use crate::ole2::biff_records::RecordBuffer;
use crate::ole2::formula_text::{formula_text, name_in};
use crate::ole2::utf16_text::utf16_text;

pub const LISTING_HEADER: &[u8] = b"-- BIFF content extracted and disassembled from CL_TYPE_MSXL .xls file because a XLM macro was found in the document\n";

const FORMULA: u16 = 0x0006;
const NAME: u16 = 0x0018;
const BOUNDSHEET: u16 = 0x0085;
const STRING: u16 = 0x0207;

const FORMULA_LEAST_LENGTH: u16 = 21;
const FORMULA_EXPRESSION_LENGTH_AT: usize = 20;
const FORMULA_EXPRESSION_AT: usize = 22;
const NAME_LEAST_LENGTH: u16 = 16;
const NAME_BUILT_IN_FLAG: u8 = 0x20;
const NAME_LENGTH_AT: usize = 3;
const NAME_TEXT_AT: usize = 14;
const BOUNDSHEET_LEAST_LENGTH: u16 = 6;
const BOUNDSHEET_STATE_AT: usize = 4;
const BOUNDSHEET_TYPE_AT: usize = 5;
const STRING_LEAST_LENGTH: u16 = 4;
const STRING_FLAGS_AT: usize = 2;
const STRING_WIDE_FLAG: u8 = 0x01;
const STRING_WIDE_TEXT_AT: usize = 3;
const STRING_NARROW_TEXT_AT: usize = 6;
const STRING_HEADER_BYTES: u16 = 3;

const UNKNOWN_RECORD: &str = "<unknown>";

pub fn record_line(opcode: u16, record: &RecordBuffer, line: &mut Vec<u8>) {
    let data = record.data();
    let length = u16::try_from(data.len()).unwrap_or(u16::MAX);
    let fields = Fields::of(data);
    let byte = |at: usize| data.get(at).copied().unwrap_or(0);
    let _ = write!(line, "{opcode:04x} {length:6}   {}", record_name(opcode));
    match opcode {
        FORMULA if length >= FORMULA_LEAST_LENGTH => {
            let row = u32::from(fields.u16_at(0)).saturating_add(1);
            let column = u32::from(fields.u16_at(2)).saturating_add(1);
            let expression_length =
                Fields::of(record.reused()).u16_at(FORMULA_EXPRESSION_LENGTH_AT);
            let _ = write!(line, " - R{row}C{column} len={expression_length} ");
            let expression = record
                .reused()
                .get(FORMULA_EXPRESSION_AT..)
                .unwrap_or_default();
            let size = usize::from(length.saturating_sub(FORMULA_LEAST_LENGTH));
            formula_text(expression, size, line);
        }
        NAME if length >= NAME_LEAST_LENGTH => name_line(data, line),
        BOUNDSHEET if length >= BOUNDSHEET_LEAST_LENGTH => {
            let _ = write!(
                line,
                " - {}, {}",
                sheet_type(byte(BOUNDSHEET_TYPE_AT)),
                sheet_state(byte(BOUNDSHEET_STATE_AT))
            );
        }
        STRING if length >= STRING_LEAST_LENGTH => string_line(record, line),
        _ => {}
    }
    line.push(b'\n');
}

fn record_name(opcode: u16) -> &'static str {
    if opcode >= RECORD_TABLE_ENTRIES {
        return UNKNOWN_RECORD;
    }
    name_in(&RECORD_NAMES, opcode).unwrap_or(UNKNOWN_RECORD)
}

const fn sheet_type(code: u8) -> &'static str {
    match code {
        0 => "worksheet or dialog sheet",
        1 => "Excel 4.0 macro sheet",
        2 => "chart",
        6 => "Visual Basic module",
        _ => "unknown type",
    }
}

const fn sheet_state(code: u8) -> &'static str {
    match code {
        0 => "visible",
        1 => "hidden",
        2 => "very hidden",
        _ => "unknown visibility",
    }
}

fn name_line(data: &[u8], line: &mut Vec<u8>) {
    let byte = |at: usize| data.get(at).copied().unwrap_or(0);
    let text_at = if byte(NAME_TEXT_AT) == 0 {
        NAME_TEXT_AT.saturating_add(1)
    } else {
        NAME_TEXT_AT
    };
    if byte(0) & NAME_BUILT_IN_FLAG != 0 {
        let code = byte(text_at);
        let meaning = match code {
            1 => "auto_open",
            2 => "auto_close",
            _ => "?",
        };
        let _ = write!(line, " - built-in-name {code} {meaning}");
        return;
    }
    let declared = usize::from(Fields::of(data).u16_at(NAME_LENGTH_AT));
    let text = data.get(text_at..).unwrap_or_default();
    let text = text.get(..declared).unwrap_or(text);
    line.extend_from_slice(b" - ");
    line.extend_from_slice(up_to_a_nul(text));
}

fn string_line(record: &RecordBuffer, line: &mut Vec<u8>) {
    let data = record.data();
    let fields = Fields::of(data);
    let flags = data.get(STRING_FLAGS_AT).copied().unwrap_or(0);
    let length = u16::try_from(data.len()).unwrap_or(u16::MAX);
    let room = usize::from(length.saturating_sub(STRING_HEADER_BYTES));
    if flags & STRING_WIDE_FLAG == 0 {
        let text = record
            .reused()
            .get(STRING_NARROW_TEXT_AT..STRING_NARROW_TEXT_AT.saturating_add(room))
            .unwrap_or_default();
        line.extend_from_slice(b" - \"");
        line.extend_from_slice(up_to_a_nul(text));
        line.push(b'"');
        return;
    }
    let counted = usize::from(fields.u16_at(0)).min(room);
    let text = data
        .get(STRING_WIDE_TEXT_AT..STRING_WIDE_TEXT_AT.saturating_add(counted))
        .unwrap_or_default();
    line.extend_from_slice(b" - ");
    utf16_text(text, line);
}

fn up_to_a_nul(bytes: &[u8]) -> &[u8] {
    let end = bytes
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(bytes.len());
    bytes.get(..end).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::string_slice,
        clippy::arithmetic_side_effects,
        clippy::indexing_slicing
    )]

    use super::*;
    use crate::ole2::biff_records::{BiffRecords, NextRecord};

    fn record(opcode: u16, data: &[u8]) -> Vec<u8> {
        let mut record = opcode.to_le_bytes().to_vec();
        record.extend_from_slice(&u16::try_from(data.len()).unwrap().to_le_bytes());
        record.extend_from_slice(data);
        record
    }

    fn lines(workbook: &[u8]) -> Vec<Vec<u8>> {
        let mut records = BiffRecords::new(workbook);
        let mut lines = Vec::new();
        while let NextRecord::Record { opcode, .. } = records.next().unwrap() {
            let mut line = Vec::new();
            record_line(opcode, records.record(), &mut line);
            lines.push(line);
        }
        lines
    }

    fn formula(expression: &[u8]) -> Vec<u8> {
        let mut data = vec![0u8; 20];
        data.extend_from_slice(&u16::try_from(expression.len()).unwrap().to_le_bytes());
        data.extend_from_slice(expression);
        record(FORMULA, &data)
    }

    fn formula_line(expression: &[u8]) -> String {
        let line = lines(&formula(expression)).remove(0);
        let text = String::from_utf8(line).unwrap();
        let start = text.find("len=").unwrap();
        let after = text[start..].find(' ').unwrap();
        text[start + after + 1..].trim_end_matches('\n').to_owned()
    }

    #[test]
    fn a_record_with_no_name_is_unknown() {
        let workbook = [record(0x0000, &[0, 0]), record(0xffff, &[])].concat();

        assert_eq!(
            lines(&workbook),
            [
                b"0000      2   <unknown>\n".to_vec(),
                b"ffff      0   <unknown>\n".to_vec()
            ]
        );
    }

    #[test]
    fn cell_references_carry_their_relative_marks_in_the_row_word() {
        assert_eq!(
            formula_line(&[0x44, 0x05, 0x40, 0x03, 0x00]),
            " ptgRefV R~5C4 (null)"
        );
        assert_eq!(
            formula_line(&[0x25, 0x01, 0xc0, 0x02, 0x00, 0x03, 0x00, 0x04, 0x00]),
            " ptgArea R~1C~2:R4C5 (null)"
        );
        assert_eq!(
            formula_line(&[0x3a, 0x09, 0x00, 0x02, 0x40, 0x05, 0x00]),
            " ptgRef3d R~2C6 (null)"
        );
        assert_eq!(
            formula_line(&[0x01, 0xff, 0xff, 0x02, 0x00]),
            " ptgExp R65536C3 (null)"
        );
    }

    #[test]
    fn a_formula_decodes_the_byte_after_its_record_and_stops_at_a_token_it_cannot_read() {
        let expression = [b"\x17\x05\x00calc.".as_slice(), b"\x42\x01\x6e\x00\x1e"].concat();

        assert_eq!(
            formula_line(&expression),
            " ptgStr\x17\x05\x00ca ptgFuncVarV args 1 func EXEC (0x006e) ptgInt"
        );
        assert_eq!(formula_line(&[0x07, 0x03]), " ptgPower");
        assert_eq!(
            formula_line(&[0x21, 0x80, 0x00, 0x21, 0xca, 0x00]),
            " ptgFunc ISNUMBER (0x0080) ptgFunc <unknown function> (0x00ca) (null)"
        );
    }

    #[test]
    fn a_string_shows_the_bytes_after_its_record_left_by_a_longer_one() {
        let earlier = record(0x0099, b"0123456789XYZ");
        let narrow = record(STRING, b"\x03\x00\x00abcdefgh");
        let lines = lines(&[earlier, narrow].concat());

        assert_eq!(
            lines[1],
            b"0207     11   STRING : String Value of a Formula - \"defghYZ\"\n"
        );
    }

    #[test]
    fn a_built_in_name_gives_its_code_and_meaning() {
        let mut first = vec![0x20u8];
        first.resize(16, 0);
        first[15] = 1;
        let mut second = vec![0x20u8];
        second.resize(16, 0);
        second[14] = 0x90;
        let lines = lines(&[record(NAME, &first), record(NAME, &second)].concat());

        assert!(lines[0].ends_with(b" - built-in-name 1 auto_open\n"));
        assert!(lines[1].ends_with(b" - built-in-name 144 ?\n"));
    }
}
