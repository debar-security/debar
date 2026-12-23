use debar_platform::input::{InputError, ObjectBytes};
use memchr::memmem;

use crate::object::Object;

const START_READ: u64 = 16 * 1024;
const SPREADSHEET_NAMESPACE: &[u8] = b"urn:schemas-microsoft-com:office:spreadsheet";
const WORD_NAMESPACE: &[u8] = b"http://schemas.microsoft.com/office/word/2003/wordml";
const PACKAGE_NAMESPACE: &[u8] = b"http://schemas.microsoft.com/office/2006/xmlPackage";
const WORD_PROGRAM: &[u8] = b"Word.Document";
const NOT_ASCII: u8 = 0x7f;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XmlDocument {
    Word2003,
    Excel2003,
    Hangul,
}

pub fn office_document_in_xml(object: &Object<'_>) -> Result<Option<XmlDocument>, InputError> {
    let read = object.length().min(START_READ);
    let mut start = vec![0u8; usize::try_from(read).unwrap_or(0)];
    object.read_at(0, &mut start)?;
    Ok(document_starting(&start))
}

fn document_starting(start: &[u8]) -> Option<XmlDocument> {
    if let Some(utf_8) = start.strip_prefix(b"\xef\xbb\xbf") {
        return document_in(utf_8);
    }
    if let Some(units) = start.strip_prefix(b"\xff\xfe") {
        return document_in(&ascii_of(units, u16::from_le_bytes));
    }
    if let Some(units) = start.strip_prefix(b"\xfe\xff") {
        return document_in(&ascii_of(units, u16::from_be_bytes));
    }
    document_in(start)
}

fn ascii_of(units: &[u8], unit: fn([u8; 2]) -> u16) -> Vec<u8> {
    units
        .as_chunks::<2>()
        .0
        .iter()
        .map(|bytes| {
            u8::try_from(unit(*bytes))
                .ok()
                .filter(u8::is_ascii)
                .unwrap_or(NOT_ASCII)
        })
        .collect()
}

fn document_in(text: &[u8]) -> Option<XmlDocument> {
    let mut rest = text.trim_ascii_start();
    let mut made_by_word = false;
    loop {
        let markup = rest.strip_prefix(b"<")?;
        let (skipped, end): (&[u8], &[u8]) = if markup.starts_with(b"?") {
            (markup, b"?>")
        } else if markup.starts_with(b"!--") {
            (markup, b"-->")
        } else if markup.starts_with(b"!") {
            (markup, b">")
        } else {
            return document_of_the_root(markup, made_by_word);
        };
        let at = memmem::find(skipped, end)?;
        let (body, after) = skipped.split_at_checked(at)?;
        made_by_word |= body.starts_with(b"?mso-application") && holds(body, WORD_PROGRAM);
        rest = after.strip_prefix(end)?.trim_ascii_start();
    }
}

fn document_of_the_root(markup: &[u8], made_by_word: bool) -> Option<XmlDocument> {
    let tag = markup.split(|byte| *byte == b'>').next()?;
    let name = tag
        .split(|byte| byte.is_ascii_whitespace() || *byte == b'/')
        .next()?;
    let local = name.rsplit(|byte| *byte == b':').next()?;
    match local {
        b"Workbook" if holds(tag, SPREADSHEET_NAMESPACE) => Some(XmlDocument::Excel2003),
        b"wordDocument" if holds(tag, WORD_NAMESPACE) => Some(XmlDocument::Word2003),
        b"package" if made_by_word && holds(tag, PACKAGE_NAMESPACE) => Some(XmlDocument::Word2003),
        b"HWPML" => Some(XmlDocument::Hangul),
        _ => None,
    }
}

fn holds(text: &[u8], sought: &[u8]) -> bool {
    memmem::find(text, sought).is_some()
}

#[cfg(test)]
mod tests {
    use super::*;

    const WORKBOOK: &str = "<?xml version='1.0'?>\n<!-- made by a program -->\n<ss:Workbook xmlns:ss=\"urn:schemas-microsoft-com:office:spreadsheet\">";

    #[test]
    fn a_document_is_known_by_its_root_element_in_any_encoding_xml_allows() {
        let spread = |unit: fn(u16) -> [u8; 2], mark: &[u8]| {
            let units = WORKBOOK.encode_utf16().flat_map(unit);
            mark.iter().copied().chain(units).collect::<Vec<u8>>()
        };
        for start in [
            WORKBOOK.as_bytes().to_vec(),
            format!("\t\n{WORKBOOK}").into_bytes(),
            format!("\u{feff}{WORKBOOK}").into_bytes(),
            spread(u16::to_le_bytes, b"\xff\xfe"),
            spread(u16::to_be_bytes, b"\xfe\xff"),
        ] {
            assert_eq!(document_starting(&start), Some(XmlDocument::Excel2003));
        }
    }

    #[test]
    fn each_document_needs_its_own_root_element_and_namespace() {
        for (start, document) in [
            (
                "<w:wordDocument xmlns:w=\"http://schemas.microsoft.com/office/word/2003/wordml\">",
                Some(XmlDocument::Word2003),
            ),
            (
                "<?mso-application progid=\"Word.Document\"?><pkg:package xmlns:pkg=\"http://schemas.microsoft.com/office/2006/xmlPackage\">",
                Some(XmlDocument::Word2003),
            ),
            (
                "<pkg:package xmlns:pkg=\"http://schemas.microsoft.com/office/2006/xmlPackage\">",
                None,
            ),
            (
                "<!DOCTYPE HWPML><HWPML Version=\"2.91\">",
                Some(XmlDocument::Hangul),
            ),
            ("<Workbook><Sheet/></Workbook>", None),
            (
                "<workbook xmlns=\"urn:schemas-microsoft-com:office:spreadsheet\">",
                None,
            ),
            (
                "<note about=\"urn:schemas-microsoft-com:office:spreadsheet\"><Workbook>",
                None,
            ),
            ("<!-- <HWPML> -->", None),
            ("words <HWPML>", None),
            ("", None),
        ] {
            assert_eq!(document_starting(start.as_bytes()), document, "{start}");
        }
    }
}
