#![forbid(unsafe_code)]
#![allow(clippy::too_many_lines)]

#[path = "modules/module_opened_alone.rs"]
#[allow(dead_code)]
mod module_opened_alone;
#[path = "../../../acceptance/src/xml_document.rs"]
#[allow(dead_code)]
mod xml_document;
#[path = "modules/xml_document_opened_alone.rs"]
#[allow(dead_code)]
mod xml_document_opened_alone;

use std::fmt::Write as _;

use debar_formats::{ModuleError, ModuleOutput, PartBytes, PartRole, Reached, Settlement};
use debar_image::FoundBy;
use module_opened_alone::{Meters, each_output_of};
use xml_document::{DECLARATION, Language, base64, base64_lines, stored_deflate};
use xml_document_opened_alone::module_of;

const FIRST: &[u8] = b"firstone";
const SECOND: &[u8] = b"second";
const PDF: &[u8] = b"%PDF-1";
const LONGEST_SHOWN: usize = 24;
const MARK_OF_A_PACKAGE: &str = "<xdp:xdp";

type Case = (&'static str, Language, Vec<u8>, &'static str);

fn read(language: Language, document: Vec<u8>) -> String {
    let (module, kind) = module_of(language);
    let mut found = String::new();
    let opened = each_output_of(
        module,
        kind,
        document,
        &Meters::allowing(None, None),
        &mut |output| {
            let (ModuleOutput::Part(part)
            | ModuleOutput::Settling {
                settlement: Settlement::Part(part),
                ..
            }) = output
            else {
                return Ok(());
            };
            let PartBytes::Decoded { kept, .. } = part.bytes else {
                return Ok(());
            };
            let mut bytes = vec![0; usize::try_from(kept.length()).unwrap_or(0)];
            kept.read_at(0, &mut bytes).map_err(ModuleError::from)?;
            let by = match part.role {
                PartRole::Child {
                    found_by: FoundBy::TheReference,
                    ..
                } => "",
                _ => "+",
            };
            let is_plain = bytes.len() <= LONGEST_SHOWN && bytes.iter().all(u8::is_ascii_graphic);
            let _ = if is_plain {
                write!(found, "{by}{} ", String::from_utf8_lossy(&bytes))
            } else {
                write!(found, "{by}{}-bytes ", bytes.len())
            };
            Ok(())
        },
    );
    match opened {
        Ok(opened) => {
            let mut named: Vec<String> = opened.refusals.into_iter().map(limit_of).collect();
            named.dedup();
            found.extend(named);
            found.trim_end().to_owned()
        }
        Err(error) => format!("{error:?}"),
    }
}

fn limit_of(reached: Reached) -> String {
    let (Reached::Alerting(limit)
    | Reached::DecliningTrust(limit)
    | Reached::CuttingShort(limit)
    | Reached::Silently(limit)
    | Reached::BeyondTheReference(limit)
    | Reached::InTheLinesAt { limit, .. }
    | Reached::ByTheReferenceAlone(limit)) = reached;
    format!("{limit:?} ")
}

fn check(cases: Vec<Case>) {
    let mut unlike = Vec::new();
    for (named, language, document, expected) in cases {
        let seen = read(language, document);
        if seen != expected {
            unlike.push(format!(
                "{named}\n     wanted {expected}\n       seen {seen}"
            ));
        }
    }
    assert!(unlike.is_empty(), "\n{}", unlike.join("\n"));
}

fn office(coded: &str) -> String {
    format!("<w:binData>{coded}</w:binData>")
}

fn holding(bytes: &[u8]) -> String {
    office(&base64_lines(bytes))
}

fn word(named: &'static str, body: &str, expected: &'static str) -> Case {
    (
        named,
        Language::Word,
        Language::Word.document(body),
        expected,
    )
}

fn hangul(named: &'static str, body: &str, expected: &'static str) -> Case {
    (
        named,
        Language::Hangul,
        Language::Hangul.document(body),
        expected,
    )
}

fn package(named: &'static str, body: &str, expected: &'static str) -> Case {
    (
        named,
        Language::Package,
        Language::Package.document(body),
        expected,
    )
}

fn binary(attributes: &str, bytes: &[u8]) -> String {
    format!("<BINDATA {attributes}>{}</BINDATA>", base64_lines(bytes))
}

fn chunk(bytes: &[u8]) -> String {
    format!("<chunk>{}</chunk>", base64_lines(bytes))
}

fn below(times: usize, inside: &str) -> String {
    format!("{}{inside}{}", "<p>".repeat(times), "</p>".repeat(times))
}

#[test]
fn a_document_type_is_read_as_the_reference_reads_it_and_never_hides_what_follows() {
    let subsets = [
        ("a document type", "<!DOCTYPE a>", "firstone"),
        (
            "a system identifier",
            "<!DOCTYPE a SYSTEM '<!--\">[>'>",
            "firstone DamagedStructure",
        ),
        ("an empty subset", "<!DOCTYPE a []>", "firstone"),
        ("spaces after the subset", "<!DOCTYPE a [ ] >", "firstone"),
        (
            "a comment that holds a quote",
            "<!DOCTYPE a [<!-- ' -->]>",
            "firstone",
        ),
        (
            "a comment that holds the end",
            "<!DOCTYPE a [<!-- ]> -->]>",
            "firstone",
        ),
        (
            "an instruction that holds a quote",
            "<!DOCTYPE a [<?b ' ?>]>",
            "+firstone",
        ),
        (
            "an instruction that holds two quotes",
            "<!DOCTYPE a [<?b '' ?>]>",
            "firstone",
        ),
        (
            "an instruction that opens a comment",
            "<!DOCTYPE a [<?b <!-- ?>]>",
            "+firstone",
        ),
        (
            "an entity that holds the end",
            "<!DOCTYPE a [<!ENTITY b ']>'>]>",
            "firstone",
        ),
        (
            "an entity that opens a comment",
            "<!DOCTYPE a [<!ENTITY b '<!--'>]>",
            "firstone DamagedStructure",
        ),
        (
            "an entity that holds an element",
            "<!DOCTYPE a [<!ENTITY b '<a>'>]>",
            "firstone DamagedStructure",
        ),
        (
            "an entity in the other quotes",
            "<!DOCTYPE a [<!ENTITY b \"'\">]>",
            "firstone",
        ),
        ("a parameter entity", "<!DOCTYPE a [%b;]>", "+firstone"),
        (
            "a parameter entity nothing ends",
            "<!DOCTYPE a [%b]>",
            "+firstone DamagedStructure",
        ),
        (
            "letters in the subset",
            "<!DOCTYPE a [ b ]>",
            "+firstone DamagedStructure",
        ),
        (
            "a quote in the subset",
            "<!DOCTYPE a [']>",
            "+firstone DamagedStructure",
        ),
        (
            "a quote in a declaration",
            "<!DOCTYPE a [<!ELEMENT b ' >]>",
            "+firstone DamagedStructure",
        ),
        (
            "an element in the subset",
            "<!DOCTYPE a [<b>]>",
            "+firstone DamagedStructure",
        ),
        (
            "an element in a declaration",
            "<!DOCTYPE a [<!ELEMENT b <b> >]>",
            "+firstone DamagedStructure",
        ),
        (
            "a comment outside the subset",
            "<!DOCTYPE a <!-- ' -->>",
            "+firstone DamagedStructure",
        ),
        (
            "letters after the subset",
            "<!DOCTYPE a [] b>",
            "+firstone DamagedStructure",
        ),
        ("no name", "<!DOCTYPE>", "+firstone DamagedStructure"),
        (
            "small letters",
            "<!doctype a>",
            "+firstone DamagedStructure",
        ),
        (
            "two document types",
            "<!DOCTYPE a><!DOCTYPE a>",
            "+firstone DamagedStructure",
        ),
        (
            "a comment nothing ends",
            "<!DOCTYPE a [<!-- ",
            "+firstone DamagedStructure",
        ),
        (
            "a literal nothing ends",
            "<!DOCTYPE a '>",
            "+firstone DamagedStructure",
        ),
    ];
    check(
        subsets
            .into_iter()
            .map(|(named, prolog, expected)| {
                (
                    named,
                    Language::Word,
                    Language::Word.document_after(prolog, &holding(FIRST)),
                    expected,
                )
            })
            .collect(),
    );
}

#[test]
fn a_document_is_read_in_the_encoding_it_declares_or_named() {
    let declared = |encoding: &str, body: &str| {
        String::from_utf8(Language::Word.document(body))
            .unwrap_or_default()
            .replacen("UTF-8", encoding, 1)
            .into_bytes()
    };
    let plain = |encoding: &str| declared(encoding, &holding(FIRST));
    let in_utf_7 = |body: &str| declared("UTF-7", body);
    let raw = |encoding: &str, script: &[u8]| {
        let document =
            String::from_utf8(Language::Hangul.document("<SCRIPTSOURCE>~</SCRIPTSOURCE>"))
                .unwrap_or_default()
                .replacen("UTF-8", encoding, 1);
        let (before, after) = document.split_once('~').unwrap_or_default();
        [before.as_bytes(), script, after.as_bytes()].concat()
    };
    let among = |encoding: &str, before: &[u8], after: &str| {
        let document =
            String::from_utf8(declared(encoding, &format!("~{}{after}", holding(FIRST))))
                .unwrap_or_default();
        let (opening, rest) = document.split_once('~').unwrap_or_default();
        [opening.as_bytes(), before, rest.as_bytes()].concat()
    };
    let past_ascii = |encoding: &str| {
        let document =
            String::from_utf8_lossy(&declared(encoding, &format!("<t>~</t>{}", holding(FIRST))))
                .into_owned();
        let (before, after) = document.split_once('~').unwrap_or_default();
        [before.as_bytes(), b"\xe9\xff", after.as_bytes()].concat()
    };
    let word = Language::Word;
    check(vec![
        ("UTF-8", word, plain("utf-8"), "firstone"),
        ("US-ASCII", word, plain("US-ASCII"), "firstone"),
        (
            "Shift JIS by its Windows name",
            word,
            plain("windows-31j"),
            "firstone",
        ),
        ("a Mac encoding", word, plain("macintosh"), "firstone"),
        (
            "Shift JIS by a name the reference does not know",
            word,
            plain("x-sjis"),
            "+firstone",
        ),
        (
            "an encoding nothing knows",
            word,
            plain("nothing-knows-it"),
            "+firstone DamagedStructure",
        ),
        (
            "ISO 8859-1 by its registered name",
            word,
            plain("ISO_8859-1:1987"),
            "+firstone",
        ),
        (
            "UTF-16 behind a declaration in ASCII",
            word,
            [
                plain("UTF-16BE").get(..60).unwrap_or_default(),
                b"\0<\0a\0>",
            ]
            .concat(),
            "DamagedStructure",
        ),
        (
            "an empty name",
            word,
            plain(""),
            "+firstone DamagedStructure",
        ),
        (
            "wide letters in windows-1252",
            word,
            past_ascii("windows-1252"),
            "firstone",
        ),
        (
            "bytes that are no UTF-8",
            word,
            past_ascii("UTF-8"),
            "+firstone DamagedStructure",
        ),
        (
            "bytes that are no ASCII",
            word,
            past_ascii("US-ASCII"),
            "+firstone DamagedStructure",
        ),
        (
            "UTF-7 without a shift",
            word,
            in_utf_7(&holding(FIRST)),
            "firstone",
        ),
        (
            "tags in UTF-7",
            word,
            in_utf_7(&holding(FIRST).replace('<', "+ADw-").replace('>', "+AD4-")),
            "firstone",
        ),
        (
            "tags in UTF-7 written as digits",
            word,
            in_utf_7(&holding(FIRST).replace("<w:", "+ADwAdwA6-")),
            "firstone",
        ),
        (
            "plus signs in UTF-7",
            word,
            in_utf_7(&office("Zmlyc3RvbmU+-\n")),
            "firstone>",
        ),
        (
            "two units in UTF-7",
            word,
            in_utf_7(&format!("<t>+2D3cAA-</t>{}", holding(FIRST))),
            "firstone",
        ),
        (
            "half of two units in UTF-7",
            word,
            in_utf_7(&format!("<t>+2D0-</t>{}", holding(FIRST))),
            "firstone DamagedStructure",
        ),
        (
            "a shift of nothing in UTF-7",
            word,
            in_utf_7(&format!("<t>+ </t>{}", holding(FIRST))),
            "firstone",
        ),
        (
            "bits left over in UTF-7",
            word,
            in_utf_7(&format!("<t>+ADz-</t>{}", holding(FIRST))),
            "+firstone DamagedStructure",
        ),
        (
            "opening marks among the Kanji of ISO-2022-JP",
            word,
            declared(
                "ISO-2022-JP",
                &format!("<t>\u{1b}$B<!0!\u{1b}(B</t>{}", holding(FIRST)),
            ),
            "firstone",
        ),
        (
            "opening marks in ISO-2022-KR",
            word,
            declared(
                "ISO-2022-KR",
                &format!("\u{1b}$)C<t>\u{e}<!0!\u{f}</t>{}", holding(FIRST)),
            ),
            "firstone",
        ),
        (
            "a bracket in a character of Shift JIS",
            word,
            among("Shift_JIS", b"<t><![CDATA[\x83]]><!--]]></t>", "<t>--></t>"),
            "firstone",
        ),
        (
            "an opening mark in a character of Johab",
            word,
            among("JOHAB", b"<t>\xd9<!--</t>", "<t>--></t>"),
            "firstone",
        ),
        (
            "a digit in a character of GB 18030",
            word,
            among(
                "GB18030",
                b"<\x81\x30\x81\x30>\x81\x5d]></\x81\x30\x81\x30>",
                "",
            ),
            "firstone",
        ),
        (
            "opening marks among the Katakana of ISO-2022-JP-3",
            word,
            among("ISO-2022-JP-3", b"<t>\x1b(I<!--\x1b(B</t>", "<t>--></t>"),
            "firstone",
        ),
        (
            "Katakana where ISO-2022-JP has none",
            word,
            among("ISO-2022-JP", b"<t>\x1b(I0</t>", ""),
            "+firstone DamagedStructure",
        ),
        (
            "a script in ISO-2022-KR",
            Language::Hangul,
            raw("ISO-2022-KR", b"\x1b$)C\x0eGQ\x0f"),
            "+3-bytes",
        ),
        (
            "a script in ISO-8859-1",
            Language::Hangul,
            raw("ISO-8859-1", b"caf\xe9"),
            "5-bytes",
        ),
        (
            "a script in EUC-KR",
            Language::Hangul,
            raw("EUC-KR", b"\xb0\xa1"),
            "+6-bytes",
        ),
        (
            "a script in UTF-8",
            Language::Hangul,
            raw("UTF-8", b"caf\xc3\xa9"),
            "5-bytes",
        ),
        (
            "a plain script in EUC-KR",
            Language::Hangul,
            raw("EUC-KR", b"plain"),
            "plain",
        ),
    ]);
}

const FARTHER_THAN_A_DECLARATION_IS_READ: usize = 9_000;

#[test]
fn a_declaration_is_understood_or_its_document_is_named() {
    let declared = |declaration: &str, body: &str| {
        String::from_utf8(Language::Word.document(body))
            .unwrap_or_default()
            .replacen(DECLARATION, declaration, 1)
            .into_bytes()
    };
    let hidden = holding(FIRST).replace('<', "+ADw-").replace('>', "+AD4-");
    let in_utf_7 = |declaration: &str| declared(declaration, &hidden);
    let spaced = |spaces: usize, encoding: &str| {
        format!(
            "<?xml version=\"1.0\"{}encoding=\"{encoding}\"?>",
            " ".repeat(spaces)
        )
    };
    let ended_after = |spaces: usize, encoding: &str| {
        format!(
            "<?xml version=\"1.0\" encoding=\"{encoding}\"{}?>",
            " ".repeat(spaces)
        )
    };
    let wide_after_the_name =
        |mark: &[u8], encoding: &str, after: &str, unit: fn(u16) -> [u8; 2]| {
            let name = format!("<?xml version=\"1.0\" encoding=\"{encoding}\"");
            let document = declared(&format!("{name}~?>"), &holding(FIRST));
            let document = String::from_utf8(document).unwrap_or_default();
            let (_, rest) = document.split_once('~').unwrap_or_default();
            let rest = format!("{after}{rest}");
            [
                mark,
                name.as_bytes(),
                &rest.encode_utf16().flat_map(unit).collect::<Vec<u8>>(),
            ]
            .concat()
        };
    let word = Language::Word;
    let far = FARTHER_THAN_A_DECLARATION_IS_READ;
    check(vec![
        (
            "a name after 500 spaces",
            word,
            in_utf_7(&spaced(500, "utf-7")),
            "firstone",
        ),
        (
            "a name after 2,000 spaces",
            word,
            in_utf_7(&spaced(2_000, "utf-7")),
            "firstone",
        ),
        (
            "a name after more than is read",
            word,
            in_utf_7(&spaced(far, "utf-7")),
            "DamagedStructure",
        ),
        (
            "UTF-8 named after more than is read",
            word,
            declared(&spaced(far, "utf-8"), &holding(FIRST)),
            "+firstone DamagedStructure",
        ),
        (
            "UTF-8 and an end after 2,000 spaces",
            word,
            declared(&ended_after(2_000, "utf-8"), &holding(FIRST)),
            "firstone",
        ),
        (
            "UTF-8 and an end after more than is read",
            word,
            declared(&ended_after(far, "utf-8"), &holding(FIRST)),
            "+firstone DamagedStructure",
        ),
        (
            "UTF-7 and an end after 2,000 spaces",
            word,
            in_utf_7(&ended_after(2_000, "utf-7")),
            "firstone",
        ),
        (
            "UTF-7 and an end after more than is read",
            word,
            in_utf_7(&ended_after(far, "utf-7")),
            "DamagedStructure",
        ),
        (
            "spaces before the equals sign",
            word,
            in_utf_7("<?xml version='1.0' encoding ='utf-7'?>"),
            "firstone",
        ),
        (
            "spaces after the equals sign",
            word,
            in_utf_7("<?xml version='1.0' encoding= 'utf-7'?>"),
            "firstone",
        ),
        (
            "the word before the name",
            word,
            in_utf_7("<?xml version='encoding' encoding='utf-7'?>"),
            "+firstone",
        ),
        (
            "a name without quotes",
            word,
            in_utf_7("<?xml version='1.0' encoding=utf-7?>"),
            "DamagedStructure",
        ),
        (
            "a name whose quote does not close",
            word,
            in_utf_7("<?xml version='1.0' encoding='utf-7?>"),
            "DamagedStructure",
        ),
        (
            "a name nothing knows",
            word,
            in_utf_7("<?xml version='1.0' encoding='nothing-knows-it'?>"),
            "DamagedStructure",
        ),
        (
            "a declaration that does not end",
            word,
            declared("<?xml version='1.0' >", &holding(FIRST)),
            "+firstone DamagedStructure",
        ),
        (
            "wide characters after the name",
            word,
            wide_after_the_name(b"", "utf-16le", "", u16::to_le_bytes),
            "firstone",
        ),
        (
            "wide characters after the name, behind a mark of UTF-8",
            word,
            wide_after_the_name(b"\xef\xbb\xbf", "utf-16le", "", u16::to_le_bytes),
            "firstone",
        ),
        (
            "a byte order mark after the name, least first",
            word,
            wide_after_the_name(b"", "utf-16le", "\u{feff}", u16::to_le_bytes),
            "firstone",
        ),
        (
            "a byte order mark after the name, most first",
            word,
            wide_after_the_name(b"", "utf-16be", "\u{feff}", u16::to_be_bytes),
            "firstone",
        ),
        (
            "two byte order marks after the name",
            word,
            wide_after_the_name(b"", "utf-16le", "\u{feff}\u{feff}", u16::to_le_bytes),
            "DamagedStructure",
        ),
        (
            "a byte order mark after a name that takes none",
            word,
            wide_after_the_name(b"", "ucs-2", "\u{feff}", u16::to_le_bytes),
            "DamagedStructure",
        ),
        (
            "an element before the declaration ends",
            word,
            wide_after_the_name(b"", "utf-16le", "<a>", u16::to_le_bytes),
            "DamagedStructure",
        ),
        (
            "half a wide character at the end",
            word,
            [
                wide_after_the_name(b"", "utf-16le", "", u16::to_le_bytes),
                b" ".to_vec(),
            ]
            .concat(),
            "firstone DamagedStructure",
        ),
        (
            "an element in UTF-7 before the declaration ends",
            word,
            declared(
                "<?xml version='1.0' encoding='utf-7' +ADw-a+AD4- ?>",
                &holding(FIRST),
            ),
            "+firstone DamagedStructure",
        ),
        (
            "wide characters named, and an element of ASCII before the declaration ends",
            word,
            declared(
                "<?xml version='1.0' encoding='utf-16le' <a>?>",
                &holding(FIRST),
            ),
            "+firstone DamagedStructure",
        ),
        (
            "wide characters named and not there",
            word,
            declared(&spaced(1, "utf-16le"), &holding(FIRST)),
            "+firstone",
        ),
    ]);
}

#[test]
fn a_document_wide_throughout_is_read_or_named() {
    let units = |text: &str, unit: fn(u32) -> [u8; 4]| -> Vec<u8> {
        text.chars()
            .flat_map(|character| unit(u32::from(character)))
            .collect()
    };
    let said_to_be = |encoding: &str| {
        String::from_utf8(Language::Word.document(&holding(FIRST)))
            .unwrap_or_default()
            .replacen("UTF-8", encoding, 1)
    };
    let wide = |text: &str, unit: fn(u16) -> [u8; 2]| -> Vec<u8> {
        text.encode_utf16().flat_map(unit).collect()
    };
    let word = Language::Word;
    let without_a_declaration = format!("<w:wordDocument>{}</w:wordDocument>", holding(FIRST));
    let least = u16::to_le_bytes;
    let most = u16::to_be_bytes;
    check(vec![
        (
            "UTF-16",
            word,
            wide(&said_to_be("UTF-16"), least),
            "firstone",
        ),
        (
            "UTF-16 as UCS-2, least first",
            word,
            wide(&said_to_be("ucs-2"), least),
            "firstone",
        ),
        (
            "UTF-16 as UCS-2 by its name, least first",
            word,
            wide(&said_to_be("unicode"), least),
            "firstone",
        ),
        (
            "UTF-16 as UCS-2, most first",
            word,
            wide(&said_to_be("ucs-2be"), most),
            "firstone",
        ),
        (
            "UTF-16 most first, said to be least first",
            word,
            wide(&said_to_be("ucs-2"), most),
            "+firstone DamagedStructure",
        ),
        (
            "UTF-16 said to be UCS-4",
            word,
            wide(&said_to_be("ucs-4le"), least),
            "+firstone DamagedStructure",
        ),
        (
            "UTF-16 declared after 1,000 spaces",
            word,
            wide(
                &said_to_be("UTF-16").replacen(
                    " encoding",
                    &format!("{} encoding", " ".repeat(1_000)),
                    1,
                ),
                least,
            ),
            "firstone",
        ),
        (
            "UTF-16 declared after more than is read",
            word,
            wide(
                &said_to_be("UTF-16").replacen(
                    " encoding",
                    &format!(
                        "{} encoding",
                        " ".repeat(FARTHER_THAN_A_DECLARATION_IS_READ)
                    ),
                    1,
                ),
                least,
            ),
            "DamagedStructure",
        ),
        (
            "UTF-16 without a mark or a declaration, least first",
            word,
            wide(&without_a_declaration, least),
            "+firstone DamagedStructure",
        ),
        (
            "UTF-16 without a mark or a declaration, most first",
            word,
            wide(&without_a_declaration, most),
            "+firstone DamagedStructure",
        ),
        (
            "UTF-32, most first",
            word,
            units(&said_to_be("ucs-4"), u32::to_be_bytes),
            "firstone",
        ),
        (
            "UTF-32, most first with a mark",
            word,
            units(
                &format!("\u{feff}{}", said_to_be("ucs-4")),
                u32::to_be_bytes,
            ),
            "+firstone DamagedStructure",
        ),
        (
            "UTF-32, least first",
            word,
            units(&said_to_be("ucs-4le"), u32::to_le_bytes),
            "+firstone DamagedStructure",
        ),
        (
            "UTF-32, least first with a mark",
            word,
            units(
                &format!("\u{feff}{}", said_to_be("ucs-4le")),
                u32::to_le_bytes,
            ),
            "+firstone DamagedStructure",
        ),
    ]);
}

#[test]
fn the_contents_of_office_documents_are_read_as_the_reference_reads_them() {
    let wide = |attributes: &str| format!("<v:shape {attributes}/>");
    let long = [b'x'; 96];
    check(vec![
        word("below 18 elements", &below(18, &holding(FIRST)), "firstone"),
        word(
            "below 19 elements",
            &below(19, &holding(FIRST)),
            "+firstone",
        ),
        word(
            "an element inside",
            &office(&format!(
                "{}<w:t/>{}",
                base64_lines(FIRST),
                base64_lines(SECOND)
            )),
            "firstone second DamagedStructure",
        ),
        word(
            "two drawings on one element",
            &wide(&format!(
                "o:gfxdata='{}' v:gfxdata='{}'",
                base64(FIRST),
                base64(SECOND)
            )),
            "+firstone +second",
        ),
        word(
            "a drawing that is no base64",
            &wide("o:gfxdata='*'"),
            "DamagedStructure",
        ),
        word(
            "a drawing that is a placeholder",
            &wide("o:gfxdata='${drawing}'"),
            "+5-bytes",
        ),
        word(
            "a drawing of references",
            &wide(&format!(
                "o:gfxdata='{}'",
                base64(FIRST).replace('m', "&#109;")
            )),
            "+firstone",
        ),
        word(
            "base64 in any long attribute",
            &wide(&format!("title='{}'", base64(&long))),
            "+96-bytes",
        ),
        word(
            "base64 in any short attribute",
            &wide(&format!("title='{}'", base64(FIRST))),
            "",
        ),
        word(
            "a digest in a long attribute",
            &wide(&format!("title='{}'", "0123456789abcdef".repeat(4))),
            "",
        ),
        word(
            "words in a long attribute",
            &wide(&format!("title='{}'", "words ".repeat(30))),
            "",
        ),
        word("a placeholder", &office("${image}\n"), "+3-bytes"),
        word(
            "a placeholder in double braces",
            &office("{{ image }}\n"),
            "+3-bytes",
        ),
        word(
            "odd characters",
            &office("*image*\n"),
            "+3-bytes DamagedStructure",
        ),
        word(
            "padding of two",
            &office("Zmlyc3RvbmUxMg==\n"),
            "firstone12",
        ),
        word(
            "padding of two for one",
            &office("Zmlyc3RvbmU=\n"),
            "firstone",
        ),
        word(
            "padding of three",
            &office("Zmlyc3RvZ===\n"),
            "+firsto DamagedStructure",
        ),
        word("padding alone", &office("====\n"), "DamagedStructure"),
        word(
            "padding in the middle",
            &office("Zg==\nZmlyc3Rv\n"),
            "+ffirsto DamagedStructure",
        ),
        word(
            "padding after a whole group",
            &office("Zmlyc3Rv=\n"),
            "+firsto DamagedStructure",
        ),
        word(
            "a line that starts with a dash",
            &office("-mlyc3Rv\nc2Vjb25k\n"),
            "second +11-bytes DamagedStructure",
        ),
        word(
            "a dash in a line",
            &office("Zmly-3Rvc2Vjb25k\n"),
            "fir +11-bytes DamagedStructure",
        ),
        word("no last line break", &office("Zmlyc3Rv\nbmU="), "firstone"),
        word("carriage returns", &office("Zmlyc3Rv\rbmU=\r"), "firstone"),
        word(
            "carriage returns and line feeds",
            &office("Zmlyc3Rv\r\nbmU=\r\n"),
            "firstone",
        ),
        word(
            "an unusual word in a CDATA section",
            &office("<![CDATA[Zmlyc3Rv]]>\n"),
            "+firsto",
        ),
        word(
            "content below fonts",
            &format!("<w:fonts>{}</w:fonts>{}", holding(FIRST), holding(SECOND)),
            "+firstone second",
        ),
        word(
            "the content of a template",
            &holding(FIRST).replace("Zm", "@@Zm"),
            "+firstone DamagedStructure",
        ),
    ]);
}

#[test]
fn a_fault_names_the_document_and_leaves_what_follows_to_debar() {
    let after = |fault: &str| format!("{fault}{}", holding(FIRST));
    let attributes = |prefix: &str, many: usize| {
        (0..many).fold(String::new(), |mut all, at| {
            let _ = write!(all, " {prefix}a{at}='u'");
            all
        })
    };
    let nested = |many: usize| {
        format!(
            "{}{}{}",
            "<a>".repeat(many),
            "</a>".repeat(many),
            holding(FIRST)
        )
    };
    check(vec![
        word("no fault", &after("<a/>"), "firstone"),
        word(
            "a tag nothing opened",
            &after("</a>"),
            "+firstone DamagedStructure",
        ),
        word(
            "an attribute twice",
            &after("<a b='' b=''/>"),
            "+firstone DamagedStructure",
        ),
        word(
            "an attribute twice with prefixes",
            &after("<a xmlns:c='u' b='' c:b=''/>"),
            "firstone",
        ),
        word(
            "an attribute without a value",
            &after("<a b/>"),
            "+firstone DamagedStructure",
        ),
        word(
            "an attribute without quotes",
            &after("<a b=c/>"),
            "+firstone DamagedStructure",
        ),
        word(
            "an opening mark in a value",
            &after("<a b='<'/>"),
            "+firstone DamagedStructure",
        ),
        word(
            "no space between attributes",
            &after("<a b=''c=''/>"),
            "+firstone DamagedStructure",
        ),
        word(
            "two dashes in a comment",
            &after("<!-- -- -->"),
            "+firstone DamagedStructure",
        ),
        word(
            "the end of character data in a text",
            &after("<t>]]></t>"),
            "+firstone DamagedStructure",
        ),
        word("brackets in a text", &after("<t>]] ></t>"), "firstone"),
        word(
            "no character",
            &after("<t>\u{fffe}</t>"),
            "+firstone DamagedStructure",
        ),
        word(
            "a control character",
            &after("<t>\u{1}</t>"),
            "+firstone DamagedStructure",
        ),
        word(
            "a reference to nothing",
            &after("<t>&nothing;</t>"),
            "+firstone DamagedStructure",
        ),
        word(
            "a lone ampersand",
            &after("<t>a & b</t>"),
            "+firstone DamagedStructure",
        ),
        word(
            "a number without its semicolon",
            &after("<t>&#65 </t>"),
            "firstone",
        ),
        word(
            "a reference to no character",
            &after("<t>&#0;</t>"),
            "+firstone DamagedStructure",
        ),
        word(
            "an instruction of the declaration",
            &after("<?xml version='1.0'?>"),
            "+firstone DamagedStructure",
        ),
        word(
            "an instruction without a name",
            &after("<? a?>"),
            "+firstone DamagedStructure",
        ),
        word("256 elements in each other", &nested(256), "firstone"),
        word(
            "257 elements in each other",
            &nested(257),
            "+firstone DamagedStructure",
        ),
        word(
            "4,096 attributes",
            &after(&format!("<a{}/>", attributes("", 4_096))),
            "firstone",
        ),
        word(
            "4,097 attributes",
            &after(&format!("<a{}/>", attributes("", 4_097))),
            "+firstone DamagedStructure",
        ),
        word(
            "1,000 prefixes",
            &after(&format!("<a{}/>", attributes("xmlns:", 1_000))),
            "firstone",
        ),
        word(
            "1,100 prefixes",
            &after(&format!("<a{}/>", attributes("xmlns:", 1_100))),
            "+firstone DamagedStructure",
        ),
        word(
            "a name of 50,000 letters",
            &after(&format!("<{}/>", "n".repeat(50_000))),
            "firstone",
        ),
        word(
            "a name of 50,001 letters",
            &after(&format!("<{}/>", "n".repeat(50_001))),
            "+firstone DamagedStructure",
        ),
        word(
            "a tag nothing closes",
            &after("<a b='"),
            "+firstone DamagedStructure",
        ),
        word(
            "two quotes nothing closes",
            &format!("<a b='>{0}<a b='>{0}", holding(FIRST)),
            "+firstone +firstone DamagedStructure",
        ),
        word(
            "a comment nothing closes",
            &after("<!--"),
            "+firstone DamagedStructure",
        ),
        word(
            "character data nothing closes",
            &after("<t><![CDATA["),
            "+firstone DamagedStructure",
        ),
        package(
            "a number without its semicolon in a package",
            &format!("<t>&#65 </t>{}", chunk(PDF)),
            "+%PDF-1 DamagedStructure",
        ),
        (
            "a second document",
            Language::Word,
            [
                Language::Word.document(&holding(FIRST)),
                Language::Word.document(&holding(SECOND)),
            ]
            .concat(),
            "+firstone +second DamagedStructure",
        ),
        (
            "words after the document",
            Language::Word,
            [
                Language::Word.document(&holding(FIRST)).as_slice(),
                b" words",
            ]
            .concat(),
            "+firstone DamagedStructure",
        ),
        (
            "a text of over ten million bytes",
            Language::Word,
            Language::Word.document(&format!(
                "<t>{}</t>{}",
                "a".repeat(10_000_001),
                holding(FIRST)
            )),
            "+firstone",
        ),
        (
            "a text of ten million bytes",
            Language::Word,
            Language::Word.document(&format!(
                "<t>{}</t>{}",
                "a".repeat(10_000_000),
                holding(FIRST)
            )),
            "firstone",
        ),
    ]);
}

#[test]
fn a_text_that_only_speaks_of_such_a_document_names_nothing() {
    let broken = "Zmlyc3Qx*\n";
    check(vec![
        (
            "words around a chunk",
            Language::Package,
            format!("An <xdp:xdp> holds a <chunk>of text</chunk> & more, a <chunk>{broken}</chunk> too.").into_bytes(),
            "+4-bytes +first1",
        ),
        (
            "a program that writes a chunk",
            Language::Package,
            format!("var a = '<xdp:xdp>'; b(\"<chunk>\" + c + \"</chunk>{}\");", chunk(PDF)).into_bytes(),
            "+2-bytes +%PDF-1",
        ),
        (
            "a style sheet that makes a document",
            Language::Word,
            format!(
                "{DECLARATION}<?mso-application progid=\"Word.Document\"?><xsl:stylesheet xmlns:xsl='u'>\
                 <w:wordDocument><w:binData><xsl:value-of select='.'/></w:binData>{}</w:wordDocument></xsl:stylesheet>",
                holding(FIRST)
            )
            .into_bytes(),
            "+firstone",
        ),
        (
            "a package without its declaration",
            Language::Package,
            format!("<xdp:xdp><chunk>{broken}</chunk></xdp:xdp>").into_bytes(),
            "+first1 DamagedStructure",
        ),
    ]);
}

#[test]
fn a_name_and_its_prefix_are_read_as_the_reference_reads_them() {
    const DECLARATIONS: &str = "http://www.w3.org/2000/xmlns/";
    const XML: &str = "http://www.w3.org/XML/1998/namespace";
    let coded = |prefix: &str, declares: &str| {
        let lines = base64_lines(FIRST);
        let picture = |name: &str| format!("<{name} Encoding='Base64'>\n{lines}</{name}>");
        hangul(
            "an element",
            &format!("<A {declares}>{}</A>", picture(&format!("{prefix}BINDATA"))),
            "",
        )
        .2
    };
    let said = |attributes: &str| hangul("", &binary(attributes, FIRST), "").2;
    let after = |markup: &str| {
        let far = "<A/>".repeat(300);
        hangul(
            "",
            &format!(
                "{}{far}{markup}{far}{}",
                binary("Encoding='Base64'", FIRST),
                binary("Encoding='Base64'", SECOND)
            ),
            "",
        )
        .2
    };
    let read_whole = "firstone second";
    let expected = |found: &str| found.to_owned();
    for (named, document, found) in [
        ("a declared prefix", coded("p:", "xmlns:p='u'"), "firstone"),
        (
            "a prefix past ASCII",
            coded("\u{4e00}:", "xmlns:\u{4e00}='u'"),
            "firstone",
        ),
        ("a prefix not declared", coded("p:", ""), "+firstone"),
        (
            "the prefix of declarations",
            coded("xmlns:", ""),
            "+firstone",
        ),
        ("the prefix of XML", coded("xml:", ""), "firstone"),
        (
            "a prefix given the address of declarations",
            coded("p:", &format!("xmlns:p='{DECLARATIONS}'")),
            "+firstone",
        ),
        (
            "a prefix given the address of XML by a reference",
            coded(
                "p:",
                &format!("xmlns:p='&#104;{}'", XML.trim_start_matches('h')),
            ),
            "+firstone",
        ),
        (
            "a prefix given an address that only starts so",
            coded("p:", &format!("xmlns:p='{XML}/'")),
            "firstone",
        ),
        (
            "a prefix given an address too long to compare",
            coded("p:", &format!("xmlns:p='{}'", "u".repeat(600))),
            "firstone DamagedStructure",
        ),
        ("a colon and no prefix", coded(":", "xmlns:='u'"), ""),
        (
            "an encoding under a dropped prefix",
            said(&format!("xmlns:p='{DECLARATIONS}' p:Encoding='Base64'")),
            "13-bytes +firstone DamagedStructure",
        ),
        (
            "an encoding under the prefix of declarations",
            said("xmlns:Encoding='Base64'"),
            "firstone",
        ),
        ("a name", after("<a\u{e9}/>"), read_whole),
        (
            "a name that goes on past ASCII",
            after("<a\u{b7}\u{301}/>"),
            read_whole,
        ),
    ] {
        assert_eq!(read(Language::Hangul, document), expected(found), "{named}");
    }
    for character in [
        '\u{d7}',
        '\u{f7}',
        '\u{37e}',
        '\u{2190}',
        '\u{3000}',
        '\u{e000}',
        '\u{fdd0}',
        '\u{f0000}',
    ] {
        for markup in [
            format!("<a{character}/>"),
            format!("<{character}/>"),
            format!("<a b{character}='1'/>"),
            format!("<?a{character} ?>"),
        ] {
            assert_eq!(
                read(Language::Hangul, after(&markup)),
                "firstone +second DamagedStructure",
                "{}",
                markup.escape_unicode()
            );
        }
    }
    for starts in ['\u{b7}', '\u{301}', '\u{203f}'] {
        assert_eq!(
            read(Language::Hangul, after(&format!("<{starts}a/>"))),
            "firstone +second DamagedStructure",
            "{}",
            starts.escape_unicode()
        );
    }
}

#[test]
fn the_contents_of_hangul_documents_are_read_as_the_reference_reads_them() {
    const BASE64: &str = "Encoding='Base64'";
    let packed = stored_deflate(SECOND);
    let with = |after: &[u8]| [packed.as_slice(), after].concat();
    let said = "Encoding='Base64' Compress='true'";
    let prefixed = |attributes: &str| binary(&format!("xmlns:x='u' {attributes}"), FIRST);
    let after_others = |many: usize| {
        let others = (0..many).fold(String::new(), |mut all, at| {
            let _ = write!(all, "a{at}='' ");
            all
        });
        binary(&format!("{others}{BASE64}"), FIRST)
    };
    let raw = |text: &str| format!("<BINDATA>{text}</BINDATA>");
    check(vec![
        hangul(
            "an encoding of references",
            &binary("Encoding='Base&#54;4'", FIRST),
            "firstone",
        ),
        hangul(
            "an encoding with a prefix",
            &prefixed("x:Encoding='Base64'"),
            "firstone",
        ),
        hangul(
            "an encoding with a prefix nothing declares",
            &binary("z:Encoding='Base64'", FIRST),
            "13-bytes +firstone DamagedStructure",
        ),
        hangul(
            "the last of two encodings",
            &prefixed("x:Encoding='z' Encoding='Base64'"),
            "firstone DamagedStructure",
        ),
        hangul(
            "the last of two encodings is another",
            &prefixed("Encoding='Base64' x:Encoding='z'"),
            "13-bytes +firstone DamagedStructure",
        ),
        hangul(
            "an encoding in small letters",
            &binary("Encoding='base64'", FIRST),
            "13-bytes +firstone DamagedStructure",
        ),
        hangul(
            "an encoding under another name",
            &binary("Coding='Base64'", FIRST),
            "13-bytes +firstone DamagedStructure",
        ),
        hangul(
            "compression said oddly",
            &binary("Encoding='Base64' Compress='yes'", FIRST),
            "+firstone DamagedStructure",
        ),
        hangul(
            "compression denied",
            &binary("Encoding='Base64' Compress='false'", FIRST),
            "firstone",
        ),
        hangul(
            "an encoding after 19 attributes",
            &after_others(19),
            "firstone",
        ),
        hangul(
            "an encoding after 20 attributes",
            &after_others(20),
            "13-bytes +firstone DamagedStructure",
        ),
        hangul("deflated and said to be", &binary(said, &packed), "second"),
        hangul(
            "deflated, said to be, and more",
            &binary(said, &with(b"0123456789")),
            "second",
        ),
        hangul(
            "deflated and cut short",
            &binary(said, packed.get(..8).unwrap_or_default()),
            "sec +sec DamagedStructure",
        ),
        hangul(
            "deflated and cut before its first byte",
            &format!(
                "{}{}",
                binary(said, packed.get(..3).unwrap_or_default()),
                binary(BASE64, FIRST)
            ),
            "+3-bytes firstone DamagedStructure",
        ),
        hangul(
            "said to be deflated and damaged",
            &format!("{}{}", binary(said, &[7; 9]), binary(BASE64, FIRST)),
            "+9-bytes +firstone DamagedStructure",
        ),
        hangul(
            "deflated and not said to be",
            &binary(BASE64, &packed),
            "11-bytes +second",
        ),
        hangul(
            "deflated, not said to be, and 5 bytes",
            &binary(BASE64, &with(b"01234")),
            "16-bytes +second",
        ),
        hangul(
            "deflated, not said to be, and 6 bytes",
            &binary(BASE64, &with(b"012345")),
            "17-bytes",
        ),
        hangul(
            "base64 nothing speaks of",
            &raw(&base64_lines(&[b'x'; 60])),
            "82-bytes +60-bytes",
        ),
        hangul(
            "a little base64 nothing speaks of",
            &raw(&base64_lines(FIRST)),
            "13-bytes",
        ),
        hangul(
            "base64 nothing speaks of with a stray character",
            &raw(&format!("*{}", base64_lines(&[b'x'; 60]))),
            "83-bytes +60-bytes",
        ),
        hangul(
            "words",
            &raw(
                "words, and more words; and so on for as long as it takes to be more than 64 letters of them",
            ),
            "91-bytes +51-bytes",
        ),
        hangul("an empty element", "<BINDATA Encoding='Base64'/>", ""),
    ]);
}

#[test]
fn the_contents_of_packages_are_read_as_the_reference_reads_them() {
    let small = b"%pdf-1".as_slice();
    let image = |attributes: &str, coded: &str| format!("<image {attributes}>{coded}</image>");
    check(vec![
        package("a chunk", &chunk(PDF), "%PDF-1"),
        package("a chunk in small letters", &chunk(small), "%pdf-1"),
        package(
            "a chunk named in capitals",
            &chunk(PDF).replace("chunk", "CHUNK"),
            "+%PDF-1",
        ),
        package(
            "one chunk in a document",
            &format!("<document>{}</document>", chunk(PDF)),
            "%PDF-1",
        ),
        package(
            "a chunk without a PDF before one",
            &format!("{}{}", chunk(FIRST), chunk(PDF)),
            "+firstone +%PDF-1",
        ),
        package(
            "a blank chunk before one",
            &format!("<chunk> \n</chunk>{}", chunk(PDF)),
            "+%PDF-1",
        ),
        package(
            "an element in a chunk",
            &format!("<chunk>{}<a/></chunk>{}", base64_lines(PDF), chunk(PDF)),
            "+%PDF-1 +%PDF-1 DamagedStructure",
        ),
        package(
            "a transfer encoding of references",
            "<a transferEncoding='base6&#52;'>Zmlyc3Rv</a>",
            "+firsto",
        ),
        package(
            "a transfer encoding in capitals",
            "<a transferEncoding='BASE64'>Zmlyc3Rv</a>",
            "+firsto",
        ),
        package(
            "a transfer encoding of none",
            "<image transferEncoding='none'>Zmlyc3Rv</image>",
            "",
        ),
        package(
            "a transfer encoding nothing knows",
            "<image transferEncoding='zip'>Zm*y</image>",
            "+fl DamagedStructure",
        ),
        package(
            "a picture",
            &image("contentType='image/png'", "Zmlyc3RvbmU="),
            "+firstone",
        ),
        package(
            "a picture with a stray character",
            &image("contentType='image/png'", "Zmly*c3RvbmU="),
            "+firstone DamagedStructure",
        ),
        package("a picture's name", &image("", "picture.png"), ""),
        package(
            "a picture that is a placeholder",
            &image("", "${picture}"),
            "",
        ),
        package(
            "a picture of no said type",
            &image("", "Zmlyc3RvbmU="),
            "+firstone",
        ),
        package(
            "a long picture of no said type with a stray character",
            &image("", &format!("*{}", base64_lines(&[b'x'; 60]))),
            "+60-bytes DamagedStructure",
        ),
        package(
            "words about a picture",
            &image("", &"photo of the house ".repeat(9)),
            "",
        ),
        package("words in another element", "<a>Zmlyc3RvbmU=</a>", ""),
    ]);
}

fn changes(language: Language, document: impl Fn(usize) -> Vec<u8>) -> Vec<(usize, String)> {
    let mut changes: Vec<(usize, String)> = Vec::new();
    for padding in 0..1_100 {
        let seen = read(language, document(padding));
        if changes.last().is_none_or(|(_, before)| *before != seen) {
            changes.push((padding, seen));
        }
    }
    changes
}

fn cut_after(language: Language, body: &str) -> Vec<u8> {
    let mut document =
        String::from_utf8(language.document(&format!("{body}~"))).unwrap_or_default();
    document.truncate(document.find('~').unwrap_or(0));
    document.into_bytes()
}

#[test]
fn a_fault_hides_from_the_reference_what_it_was_given_together_with_the_fault() {
    let words = |padding: usize| "a".repeat(padding);
    let whole = Language::Word;
    for (named, seen, expected) in [
        (
            "a damaged tag",
            changes(whole, |padding| {
                whole.document(&format!("{}<t>{}</t><a b>", holding(FIRST), words(padding)))
            }),
            vec![
                (0, "+firstone DamagedStructure"),
                (291, "firstone DamagedStructure"),
            ],
        ),
        (
            "a text cut short",
            changes(whole, |padding| {
                cut_after(whole, &format!("{}<t>{}", holding(FIRST), words(padding)))
            }),
            vec![(0, "firstone DamagedStructure")],
        ),
        (
            "character data cut short",
            changes(whole, |padding| {
                cut_after(
                    whole,
                    &format!("{}<t><![CDATA[{}", holding(FIRST), words(padding)),
                )
            }),
            vec![(0, "firstone DamagedStructure")],
        ),
        (
            "a content of two texts, the second damaged",
            changes(whole, |padding| {
                whole.document(&office(&format!(
                    "{}<!--{}-->{}<a b>",
                    base64_lines(FIRST),
                    words(padding),
                    base64_lines(FIRST)
                )))
            }),
            vec![
                (0, "+firstonefirstone DamagedStructure"),
                (290, "firstone +firstone +firstonefirstone DamagedStructure"),
                (308, "+firstonefirstone DamagedStructure"),
                (802, "firstone +firstone +firstonefirstone DamagedStructure"),
                (820, "+firstonefirstone DamagedStructure"),
            ],
        ),
        (
            "an empty element after a content",
            changes(whole, |padding| {
                whole.document(&format!(
                    "<t>{}</t>{}<a/><a b>",
                    words(padding),
                    holding(FIRST)
                ))
            }),
            vec![
                (0, "+firstone DamagedStructure"),
                (287, "firstone DamagedStructure"),
                (292, "+firstone DamagedStructure"),
                (799, "firstone DamagedStructure"),
                (804, "+firstone DamagedStructure"),
            ],
        ),
        (
            "a damaged reference in a text",
            changes(whole, |padding| {
                whole.document(&format!(
                    "{}<t>{}&nothing;</t>",
                    holding(FIRST),
                    words(padding)
                ))
            }),
            vec![
                (0, "+firstone DamagedStructure"),
                (290, "firstone DamagedStructure"),
            ],
        ),
        (
            "a control character in character data",
            changes(whole, |padding| {
                whole.document(&format!(
                    "{}<t><![CDATA[{}\u{1}]]></t>",
                    holding(FIRST),
                    words(padding)
                ))
            }),
            vec![
                (0, "+firstone DamagedStructure"),
                (290, "firstone DamagedStructure"),
            ],
        ),
        (
            "text right after a content",
            changes(whole, |padding| {
                whole.document(&format!("{}{}<a b>", holding(FIRST), words(padding)))
            }),
            vec![
                (0, "+firstone DamagedStructure"),
                (298, "firstone DamagedStructure"),
            ],
        ),
        (
            "a control character in a text right after a content",
            changes(whole, |padding| {
                whole.document(&format!("{}{}\u{1}", holding(FIRST), words(padding)))
            }),
            vec![
                (0, "+firstone DamagedStructure"),
                (302, "firstone DamagedStructure"),
            ],
        ),
        (
            "a comment that holds two dashes",
            changes(whole, |padding| {
                whole.document(&format!("{}<!--{} -- -->", holding(FIRST), words(padding)))
            }),
            vec![(0, "+firstone DamagedStructure")],
        ),
        (
            "a damaged instruction",
            changes(whole, |padding| {
                whole.document(&format!("{}<?a {}\u{1}?>", holding(FIRST), words(padding)))
            }),
            vec![(0, "+firstone DamagedStructure")],
        ),
        (
            "a package cut short",
            changes(Language::Package, |padding| {
                cut_after(
                    Language::Package,
                    &format!("{}<t>{}", chunk(PDF), words(padding)),
                )
            }),
            vec![(0, "%PDF-1 DamagedStructure")],
        ),
        (
            "a damaged package",
            changes(Language::Package, |padding| {
                Language::Package.document(&format!("{}<t>{}</t><a b>", chunk(PDF), words(padding)))
            }),
            vec![
                (0, "+%PDF-1 DamagedStructure"),
                (379, "%PDF-1 DamagedStructure"),
            ],
        ),
    ] {
        let expected: Vec<(usize, String)> = expected
            .into_iter()
            .map(|(padding, seen): (usize, &str)| (padding, seen.to_owned()))
            .collect();
        assert_eq!(seen, expected, "{named}");
    }
}

#[test]
fn a_reference_is_read_alike_wherever_it_lies() {
    const HELD_AT_ONCE: usize = 16 * 1024;
    let cases = (0..180)
        .step_by(3)
        .flat_map(|short_of_the_edge| {
            let blank = "\n".repeat(HELD_AT_ONCE.saturating_sub(short_of_the_edge));
            ["", ";"].map(|end| {
                word(
                    "a long number near the edge of what is held",
                    &office(&format!("{blank}Zml&#{}121{end}c3RvbmU=", "0".repeat(140))),
                    "firstone",
                )
            })
        })
        .collect();
    check(cases);
}

#[test]
fn what_only_looks_like_content_or_damage_is_told_apart() {
    let digits = |many: usize| "QUJD".repeat(many.div_euclid(4));
    let titled = |many: usize| format!("<v:shape title='{}'/>", digits(many));
    let of_another = |root: &str, body: &str| {
        (
            Language::Package,
            format!("{DECLARATION}<{root}><!--{MARK_OF_A_PACKAGE}-->{body}").into_bytes(),
        )
    };
    let far_into_the_tag = |attributes: &str| {
        binary(
            &format!("a='{}' {attributes}", "a".repeat(16 * 1024 - 60)),
            FIRST,
        )
    };
    let mut cases = vec![
        word("60 digits in an attribute", &titled(60), ""),
        word("64 digits in an attribute", &titled(64), "+48-bytes"),
        hangul(
            "an encoding with the prefix of the language",
            &binary("xml:Encoding='Base64'", FIRST),
            "firstone",
        ),
        hangul(
            "an encoding with the prefix of declarations",
            &binary("xmlns:Encoding='Base64'", FIRST),
            "firstone",
        ),
        hangul(
            "an encoding past what is held at once",
            &far_into_the_tag("b='                    ' Encoding='Base64'"),
            "firstone",
        ),
        hangul(
            "an encoding named in another setting",
            &binary("Coding='base64'", FIRST),
            "13-bytes +firstone DamagedStructure",
        ),
    ];
    let coded = base64(&[b'x'; 96]);
    for (named, root, body, expected) in [
        (
            "a picture in a file of another kind",
            "a>",
            format!("<image contentType='image/png'>{coded}</image></a"),
            "+96-bytes",
        ),
        (
            "words said to be a picture in a file of another kind",
            "a>",
            "<image contentType='image/png'>words, of a page.</image></a".to_owned(),
            "",
        ),
        (
            "a page that is not well-formed",
            "html>",
            "<br><image contentType='image/png'>words, of a page.</image></html".to_owned(),
            "",
        ),
    ] {
        let (language, document) = of_another(root, &format!("{body}>"));
        cases.push((named, language, document, expected));
    }
    check(cases);
}

fn in_ebcdic(text: &str) -> Vec<u8> {
    text.bytes()
        .map(|byte| match byte {
            b'a'..=b'i' => byte.wrapping_add(0x20),
            b'j'..=b'r' => byte.wrapping_add(0x27),
            b's'..=b'z' => byte.wrapping_add(0x2f),
            b'A'..=b'I' => byte.wrapping_add(0x80),
            b'J'..=b'R' => byte.wrapping_add(0x87),
            b'S'..=b'Z' => byte.wrapping_add(0x8f),
            b'0'..=b'9' => byte.wrapping_add(0xc0),
            b'\n' => 0x25,
            b' ' => 0x40,
            b'.' => 0x4b,
            b'<' => 0x4c,
            b'+' => 0x4e,
            b'-' => 0x60,
            b'/' => 0x61,
            b'>' => 0x6e,
            b'?' => 0x6f,
            b':' => 0x7a,
            b'=' => 0x7e,
            b'"' => 0x7f,
            _ => 0,
        })
        .collect()
}

fn in_utf_16(text: &str) -> Vec<u8> {
    text.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

fn in_utf_16_most_first(text: &str) -> Vec<u8> {
    text.encode_utf16().flat_map(u16::to_be_bytes).collect()
}

fn in_utf_32(text: &str) -> Vec<u8> {
    text.chars()
        .flat_map(|character| u32::from(character).to_le_bytes())
        .collect()
}

fn in_utf_32_most_first(text: &str) -> Vec<u8> {
    text.chars()
        .flat_map(|character| u32::from(character).to_be_bytes())
        .collect()
}

fn in_ascii(text: &str) -> Vec<u8> {
    text.as_bytes().to_vec()
}

type Characters = fn(&str) -> Vec<u8>;

fn naming(encoding: &str) -> String {
    String::from_utf8_lossy(&Language::Word.document(&holding(FIRST)))
        .replacen("UTF-8", encoding, 1)
}

fn changed_after_the_name(encoding: &str, characters: Characters) -> Vec<u8> {
    let document = naming(encoding);
    let quoted = format!("{encoding}\"");
    let (before, after) = document.split_once(&quoted).unwrap_or_default();
    [before.as_bytes(), quoted.as_bytes(), &characters(after)].concat()
}

#[test]
fn a_document_changes_to_the_encoding_it_names_right_after_the_name() {
    let changing: [(&str, Characters); 7] = [
        ("cp037", in_ebcdic),
        ("IBM1047", in_ebcdic),
        ("ucs-2", in_utf_16),
        ("utf-16le", in_utf_16),
        ("UTF-16BE", in_utf_16_most_first),
        ("ucs-4le", in_utf_32),
        ("ISO-10646", in_utf_32_most_first),
    ];
    let mut cases = Vec::new();
    for (encoding, characters) in changing {
        cases.push((
            encoding,
            Language::Word,
            changed_after_the_name(encoding, characters),
            "firstone",
        ));
    }
    for encoding in ["utf-16", "utf-16le", "unicode", "ucs-4", "cp037"] {
        cases.push((
            encoding,
            Language::Word,
            changed_after_the_name(encoding, in_ascii),
            "+firstone",
        ));
    }
    cases.push((
        "a declaration in UTF-16 with a letter where it ends",
        Language::Word,
        [
            naming("utf-16le")
                .split("\" standalone")
                .next()
                .unwrap_or_default()
                .as_bytes(),
            b"\"",
            &in_utf_16("\u{e9}?><w:t/>"),
        ]
        .concat(),
        "DamagedStructure",
    ));
    cases.push((
        "a declaration in UTF-7 that holds a bracket",
        Language::Word,
        changed_after_the_name("utf-7", |text| [b"<", text.as_bytes()].concat()),
        "+firstone DamagedStructure",
    ));
    cases.push((
        "a declaration that ends past what is read",
        Language::Word,
        changed_after_the_name("latin1", |text| {
            [
                " ".repeat(FARTHER_THAN_A_DECLARATION_IS_READ).as_bytes(),
                text.as_bytes(),
            ]
            .concat()
        }),
        "+firstone DamagedStructure",
    ));
    check(cases);
}

#[test]
fn a_whole_document_in_wide_characters_or_in_ebcdic_is_read() {
    let marked = |mark: &[u8], document: Vec<u8>| [mark, &document].concat();
    let undeclared = |text: &str| text.split_once("?>").unwrap_or_default().1.to_owned();
    let cases = [
        (
            "UTF-16 with its mark",
            marked(b"\xff\xfe", in_utf_16(&naming("UTF-16"))),
            "firstone",
        ),
        (
            "UTF-16 with its mark that names nothing",
            marked(b"\xfe\xff", in_utf_16_most_first(&undeclared(&naming("")))),
            "firstone",
        ),
        ("UTF-16", in_utf_16(&naming("utf-16le")), "firstone"),
        (
            "UTF-16 said to be UTF-8",
            in_utf_16_most_first(&naming("UTF-8")),
            "firstone",
        ),
        (
            "UTF-16 said to be Latin",
            in_utf_16(&naming("latin1")),
            "+firstone DamagedStructure",
        ),
        (
            "UTF-16 said to be in the other order",
            in_utf_16(&naming("utf-16be")),
            "+firstone DamagedStructure",
        ),
        ("UCS-4", in_utf_32_most_first(&naming("UCS-4")), "firstone"),
        (
            "UCS-4 said to be UTF-16",
            in_utf_32_most_first(&naming("UTF-16")),
            "+firstone DamagedStructure",
        ),
        ("EBCDIC", in_ebcdic(&naming("cp037")), "firstone"),
        (
            "EBCDIC said to be UTF-8",
            in_ebcdic(&naming("UTF-8")),
            "firstone",
        ),
        (
            "EBCDIC said to be Latin",
            in_ebcdic(&naming("latin1")),
            "+firstone DamagedStructure",
        ),
        (
            "EBCDIC with a declaration that is not one",
            in_ebcdic(&naming("cp037").replacen("1.0", "<", 1)),
            "+firstone DamagedStructure",
        ),
        (
            "UTF-16 with a declaration that is not one",
            in_utf_16(&naming("UTF-16").replacen("1.0", "<", 1)),
            "+firstone DamagedStructure",
        ),
        (
            "a name longer than any encoding's",
            naming(&"w".repeat(65)).into_bytes(),
            "+firstone DamagedStructure",
        ),
        (
            "EBCDIC said to be UTF-16",
            in_ebcdic(&naming("UTF-16")),
            "+firstone DamagedStructure",
        ),
    ];
    check(
        cases
            .into_iter()
            .map(|(named, document, expected)| (named, Language::Word, document, expected))
            .collect(),
    );
}
