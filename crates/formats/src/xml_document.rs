use debar_platform::input::{InputError, ObjectBytes};
use memchr::memmem;

use crate::object::Object;
use crate::utf_16::ascii_of;

const READ_PAST_A_LONG_PROLOG: u64 = 16 * 1024;
const SPREADSHEET_NAMESPACE: &[u8] = b"urn:schemas-microsoft-com:office:spreadsheet";
const WORD_NAMESPACE: &[u8] = b"http://schemas.microsoft.com/office/word/2003/wordml";
const PACKAGE_NAMESPACE: &[u8] = b"http://schemas.microsoft.com/office/2006/xmlPackage";
const WORD_PROGRAM: &[u8] = b"Word.Document";

debar_image::listed_enum! {
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum XmlDocument {
        Word2003,
        Excel2003,
        Hangul,
    }
}

pub fn office_document_in_xml(
    first_bytes: &[u8],
    object: &Object<'_>,
) -> Result<Option<XmlDocument>, InputError> {
    match document_starting(first_bytes) {
        Ok(document) => return Ok(document),
        Err(CutShort) if ObjectBytes::length(first_bytes) >= object.length() => return Ok(None),
        Err(CutShort) => {}
    }
    let read = object.length().min(READ_PAST_A_LONG_PROLOG);
    let mut start = vec![0u8; usize::try_from(read).unwrap_or(0)];
    object.read_at(0, &mut start)?;
    Ok(document_starting(&start).unwrap_or(None))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct CutShort;

fn document_starting(start: &[u8]) -> Result<Option<XmlDocument>, CutShort> {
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

fn document_in(text: &[u8]) -> Result<Option<XmlDocument>, CutShort> {
    let mut rest = text.trim_ascii_start();
    let mut made_by_word = false;
    loop {
        let Some(markup) = rest.strip_prefix(b"<") else {
            return Ok(None);
        };
        let end: &[u8] = if markup.starts_with(b"?") {
            b"?>"
        } else if markup.starts_with(b"!--") {
            b"-->"
        } else if markup.starts_with(b"!") {
            b">"
        } else {
            return document_of_the_root(markup, made_by_word);
        };
        let at = memmem::find(markup, end).ok_or(CutShort)?;
        let (body, from_the_end) = markup.split_at_checked(at).ok_or(CutShort)?;
        made_by_word |= body.starts_with(b"?mso-application") && holds(body, WORD_PROGRAM);
        rest = from_the_end
            .strip_prefix(end)
            .unwrap_or_default()
            .trim_ascii_start();
    }
}

fn document_of_the_root(
    markup: &[u8],
    made_by_word: bool,
) -> Result<Option<XmlDocument>, CutShort> {
    let tag_ends = memchr::memchr(b'>', markup);
    let tag = markup
        .get(..tag_ends.unwrap_or(markup.len()))
        .unwrap_or_default();
    let name_ends = tag
        .iter()
        .position(|byte| byte.is_ascii_whitespace() || *byte == b'/')
        .or(tag_ends)
        .ok_or(CutShort)?;
    let name = tag.get(..name_ends).unwrap_or_default();
    let local = name.rsplit(|byte| *byte == b':').next().unwrap_or(name);
    let (document, namespace) = match local {
        b"Workbook" => (XmlDocument::Excel2003, SPREADSHEET_NAMESPACE),
        b"wordDocument" => (XmlDocument::Word2003, WORD_NAMESPACE),
        b"package" if made_by_word => (XmlDocument::Word2003, PACKAGE_NAMESPACE),
        b"HWPML" => return Ok(Some(XmlDocument::Hangul)),
        _ => return Ok(None),
    };
    match (holds(tag, namespace), tag_ends) {
        (true, _) => Ok(Some(document)),
        (false, Some(_)) => Ok(None),
        (false, None) => Err(CutShort),
    }
}

fn holds(text: &[u8], sought: &[u8]) -> bool {
    memmem::find(text, sought).is_some()
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]

    use debar_matching::WorkMeter;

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
            assert_eq!(document_starting(&start), Ok(Some(XmlDocument::Excel2003)));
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
            (
                "<!-- a > b --><HWPML Version=\"2.91\">",
                Some(XmlDocument::Hangul),
            ),
            ("words <HWPML>", None),
            ("", None),
        ] {
            assert_eq!(document_starting(start.as_bytes()), Ok(document), "{start}");
        }
    }

    #[test]
    fn a_prolog_longer_than_the_first_bytes_is_read_on() {
        let prolog = format!("<!--{}-->", " made by a program".repeat(200));
        let element = "<HWPML Version=\"2.91\">";
        for (text, first_bytes, document) in [
            (
                format!("{prolog}{element}"),
                1024,
                Some(XmlDocument::Hangul),
            ),
            (
                format!("{element}{prolog}"),
                1024,
                Some(XmlDocument::Hangul),
            ),
            (format!("<note>{prolog}"), 1024, None),
            (format!("words {prolog}"), 1024, None),
            ("<!-- cut".to_owned(), 8, None),
        ] {
            let work = WorkMeter::unlimited();
            let object = Object::held(text.clone().into_bytes(), work);
            assert_eq!(
                office_document_in_xml(&text.as_bytes()[..first_bytes], &object).unwrap(),
                document
            );
        }
    }
}
