#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::path::Path;

use acceptance::xml_document::{
    LANGUAGES, Language, WORD_MARK, base64, base64_lines, file_types, stored_deflate,
};
use acceptance::{
    CompiledImage, ScratchDirectory, comparison_report_objects, compile, detections, lowercase_hex,
    native_scan, scratch_directory, write_file,
};
use serde_json::Value as Json;
use sha2::{Digest as _, Sha256};

const BODIES: &str = "Test.Member:0:0:4d454d424552424f4459\n";
const MEMBER: &str = "Test.Member.UNOFFICIAL";
const HOLDING: &[u8] = b"MEMBERBODY of an embedded file";
const FIRST: &[u8] = b"the first embedded file";
const SECOND: &[u8] = b"the second embedded file, a longer one";
const PDF: &[u8] = b"%PDF-1.4\nwhat stands for a PDF";
const UNPROVED: &str = "--unproved-extra-content";
const FILLING_BYTES: usize = 2_000;
const PROLOGUE_OF_AN_ACTIVE_MIME_FILE: &[u8] =
    b"ActiveMime\0\0\x01\xf0\x04\0\0\0\xff\xff\xff\xff\0\0\x07\xf0";

fn databases(test: &str, more: &[(&str, &str)]) -> (ScratchDirectory, CompiledImage) {
    let directory = scratch_directory(test).unwrap();
    let databases = directory.join("databases");
    std::fs::create_dir(&databases).unwrap();
    for (name, contents) in [("types.ftm", file_types().as_str()), ("local.ndb", BODIES)]
        .iter()
        .chain(more)
    {
        write_file(&databases.join(name), contents.as_bytes()).unwrap();
    }
    let compiled = compile(&databases, &directory, "loose").unwrap();
    (directory, compiled)
}

fn objects(directory: &Path, image: &Path, contents: &[u8], options: &[&str]) -> Vec<Json> {
    let input = directory.join("input");
    write_file(&input, contents).unwrap();
    let mut all = vec!["--every-match"];
    all.extend_from_slice(options);
    comparison_report_objects(image, &all, &input, directory).unwrap()
}

fn contents_reported(found: &[Json]) -> Vec<String> {
    found
        .iter()
        .filter(|object| object["parent"] == found[0]["id"])
        .map(|object| object["sha256"].as_str().unwrap().to_owned())
        .collect()
}

struct Scanned {
    verdict: String,
    detections: Vec<String>,
    limits_named: Vec<String>,
    left_out: Vec<String>,
}

fn scanned(directory: &Path, image: &Path, contents: &[u8]) -> Scanned {
    let input = directory.join("scanned");
    write_file(&input, contents).unwrap();
    let record = native_scan(image, &["--matching.every-match=true"], &input).unwrap();
    let texts = |field: &str, key: &str| -> Vec<String> {
        record[field]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|entry| entry[key].as_str().map(str::to_owned))
            .collect()
    };
    Scanned {
        verdict: record["verdict"].as_str().unwrap().to_owned(),
        detections: texts("detections", "name"),
        limits_named: texts("findings", "limit"),
        left_out: texts("findings", "what"),
    }
}

fn digests(contents: &[&[u8]]) -> Vec<String> {
    contents
        .iter()
        .map(|contents| lowercase_hex(&Sha256::digest(contents)))
        .collect()
}

struct Case {
    named: &'static str,
    language: Language,
    body: String,
    encoding: &'static str,
    prolog: &'static str,
    by_the_reference: Vec<Vec<u8>>,
    by_debar_alone: Vec<Vec<u8>>,
}

impl Case {
    fn declared_in(self, encoding: &'static str) -> Self {
        Self { encoding, ..self }
    }
    fn after(self, prolog: &'static str) -> Self {
        Self { prolog, ..self }
    }
    fn document(&self) -> Vec<u8> {
        String::from_utf8(self.language.document_after(self.prolog, &self.body))
            .unwrap()
            .replacen("UTF-8", self.encoding, 1)
            .into_bytes()
    }
}

fn case(
    named: &'static str,
    language: Language,
    body: String,
    by_the_reference: &[&[u8]],
    by_debar_alone: &[&[u8]],
) -> Case {
    let owned = |contents: &[&[u8]]| contents.iter().map(|bytes| bytes.to_vec()).collect();
    Case {
        named,
        language,
        body,
        encoding: "UTF-8",
        prolog: "",
        by_the_reference: owned(by_the_reference),
        by_debar_alone: owned(by_debar_alone),
    }
}

fn check(requirement: &str, directory: &Path, image: &Path, cases: &[Case]) {
    for case in cases {
        let document = case.document();
        let named = case.named;
        let borrowed =
            |contents: &[Vec<u8>]| digests(&contents.iter().map(Vec::as_slice).collect::<Vec<_>>());
        let proved = objects(directory, image, &document, &[]);
        assert_eq!(
            proved[0]["type"],
            case.language.type_name(),
            "{requirement}: {named}"
        );
        assert_eq!(
            contents_reported(&proved),
            borrowed(&case.by_the_reference),
            "{requirement}: {named}"
        );
        let mut every = contents_reported(&objects(directory, image, &document, &[UNPROVED]));
        let mut expected = borrowed(&case.by_the_reference);
        expected.extend(borrowed(&case.by_debar_alone));
        every.sort();
        expected.sort();
        assert_eq!(
            every, expected,
            "{requirement}: {named}, with extra content"
        );
    }
}

fn office(bytes: &[u8]) -> String {
    format!("<w:binData>{}</w:binData>", base64_lines(bytes))
}

fn hangul(attributes: &str, text: &str) -> String {
    format!("<BINDATA {attributes}>{text}</BINDATA>")
}

fn chunk(bytes: &[u8]) -> String {
    format!("<chunk>{}</chunk>", base64_lines(bytes))
}

fn filling() -> String {
    format!("<t>{}</t>", "filling ".repeat(FILLING_BYTES / 8))
}

#[test]
fn the_files_a_word_or_excel_2003_xml_document_holds_are_scanned_as_objects_of_their_own() {
    const REQUIREMENT: &str =
        "The Files A Word Or Excel 2003 XML Document Holds Are Scanned As Objects Of Their Own";
    let (directory, compiled) = databases("xml-office", &[]);
    for language in [Language::Word, Language::Excel] {
        let document = language.document_holding(&[FIRST, HOLDING, SECOND]);
        let found = objects(&directory, &compiled.image, &document, &[]);
        assert_eq!(
            contents_reported(&found),
            digests(&[FIRST, HOLDING, SECOND]),
            "{REQUIREMENT}"
        );
        for object in &found[1..] {
            assert_eq!(object["depth"], 1, "{REQUIREMENT}");
            assert_eq!(object["type"], "CL_TYPE_TEXT_ASCII", "{REQUIREMENT}");
        }
        assert_eq!(detections(&found[2]), [MEMBER], "{REQUIREMENT}");
        let seen = scanned(&directory, &compiled.image, &document);
        assert_eq!(seen.verdict, "detected", "{REQUIREMENT}");
        assert_eq!(seen.detections, [MEMBER], "{REQUIREMENT}");
    }
    check(
        REQUIREMENT,
        &directory,
        &compiled.image,
        &[
            case(
                "names in capitals and prefixes",
                Language::Word,
                format!(
                    "<w:BINDATA>{}</w:BINDATA><binData>{}</binData>",
                    base64_lines(FIRST),
                    base64_lines(SECOND)
                ),
                &[FIRST, SECOND],
                &[],
            ),
            case(
                "references",
                Language::Word,
                format!(
                    "<w:binData>{}</w:binData>",
                    base64_lines(FIRST)
                        .replace('\n', "&#13;\n")
                        .replace('d', "&#100;")
                ),
                &[FIRST],
                &[],
            ),
            case(
                "tags in UTF-7",
                Language::Word,
                "+ADw-w:binData+AD4-Zmlyc3Q3NA==\n+ADw-/w:binData+AD4-".to_owned(),
                &[b"first74"],
                &[],
            )
            .declared_in("UTF-7"),
            case(
                "a document in Shift JIS by its Windows name",
                Language::Word,
                office(FIRST),
                &[FIRST],
                &[],
            )
            .declared_in("windows-31j"),
            case(
                "a document type that holds quotes and the opening of a comment",
                Language::Word,
                office(FIRST),
                &[FIRST],
                &[],
            )
            .after("<!DOCTYPE a [<?b '' ?><!ENTITY c '<!--'>]>"),
            case(
                "blank text",
                Language::Word,
                format!("<w:binData> \n\t</w:binData>{}", office(FIRST)),
                &[FIRST],
                &[],
            ),
            case(
                "a comment in between",
                Language::Word,
                format!(
                    "<w:binData>{}<!-- and -->{}</w:binData>",
                    base64_lines(&FIRST[..21]),
                    base64_lines(SECOND)
                ),
                &[&FIRST[..21], SECOND],
                &[&[&FIRST[..21], SECOND].concat()],
            ),
        ],
    );
    let found = objects(&directory, &compiled.image, &in_wide_characters(), &[]);
    assert_eq!(
        contents_reported(&found),
        digests(&[FIRST]),
        "{REQUIREMENT}"
    );
}

fn in_wide_characters() -> Vec<u8> {
    let name = "UTF-16LE\"";
    let document = String::from_utf8(Language::Word.document(&office(FIRST))).unwrap();
    let (before, after) = document.split_once("UTF-8\"").unwrap();
    let (declaration, body) = after.split_once(WORD_MARK).unwrap();
    let wide = |text: &str| -> Vec<u8> { text.encode_utf16().flat_map(u16::to_le_bytes).collect() };
    [
        before.as_bytes(),
        name.as_bytes(),
        &wide(&format!("{declaration}<!--")),
        WORD_MARK.as_bytes(),
        &wide(&format!("-->{body}")),
    ]
    .concat()
}

#[test]
fn the_binary_data_and_scripts_of_an_hwpml_document_are_scanned_as_objects_of_their_own() {
    const REQUIREMENT: &str =
        "The Binary Data And Scripts Of An HWPML Document Are Scanned As Objects Of Their Own";
    let (directory, compiled) = databases("xml-hangul", &[]);
    let packed = base64_lines(&stored_deflate(SECOND));
    let script = "var first = 1; function second() { return first; }";
    check(
        REQUIREMENT,
        &directory,
        &compiled.image,
        &[
            case(
                "base64, inflated and as written",
                Language::Hangul,
                format!(
                    "{}{}<SCRIPTHEADER>{script}</SCRIPTHEADER><SCRIPTSOURCE>{script};\
                     </SCRIPTSOURCE>",
                    hangul("Encoding=\"Base64\"", &base64_lines(FIRST)),
                    hangul("Encoding=\"Base64\" Compress=\"true\"", &packed),
                ),
                &[
                    FIRST,
                    SECOND,
                    script.as_bytes(),
                    format!("{script};").as_bytes(),
                ],
                &[],
            ),
            case(
                "an encoding with a prefix, and the last of two",
                Language::Hangul,
                format!(
                    "{}{}",
                    hangul("xmlns:x=\"u\" x:Encoding=\"Base64\"", &base64_lines(FIRST)),
                    hangul(
                        "xmlns:x=\"u\" x:Encoding=\"none\" Encoding=\"Base64\"",
                        &base64_lines(SECOND)
                    ),
                ),
                &[FIRST, SECOND],
                &[],
            ),
            case(
                "nothing inflated",
                Language::Hangul,
                format!(
                    "{}{}{}",
                    hangul("Encoding=\"Base64\"", &base64_lines(FIRST)),
                    hangul(
                        "Encoding=\"Base64\" Compress=\"true\"",
                        &base64_lines(&[0x07; 20])
                    ),
                    hangul("Encoding=\"Base64\"", &base64_lines(SECOND)),
                ),
                &[FIRST],
                &[&[0x07; 20], SECOND],
            ),
        ],
    );
    for (encoding, handed_on, left_out) in [
        ("ISO-8859-1", "caf\u{e9} noir".as_bytes(), vec![]),
        ("windows-1251", "caf\u{439} noir".as_bytes(), vec![]),
        (
            "EUC-KR",
            "caf\u{fffd} noir".as_bytes(),
            vec!["content-found-and-not-handed-on"],
        ),
    ] {
        let document =
            String::from_utf8(Language::Hangul.document("<SCRIPTSOURCE>caf~ noir</SCRIPTSOURCE>"))
                .unwrap()
                .replacen("UTF-8", encoding, 1);
        let (before, after) = document.split_once('~').unwrap();
        let document = [before.as_bytes(), b"\xe9", after.as_bytes()].concat();
        let found = objects(&directory, &compiled.image, &document, &[UNPROVED]);
        assert_eq!(
            contents_reported(&found),
            digests(&[handed_on]),
            "{REQUIREMENT}: {encoding}"
        );
        let seen = scanned(&directory, &compiled.image, &document);
        assert_eq!(seen.left_out, left_out, "{REQUIREMENT}: {encoding}");
    }
    let document = Language::Hangul.document_holding(&[HOLDING]);
    let seen = scanned(&directory, &compiled.image, &document);
    assert_eq!(seen.detections, [MEMBER], "{REQUIREMENT}");
}

#[test]
fn the_pdfs_in_an_xdp_package_are_scanned_as_objects_of_their_own() {
    const REQUIREMENT: &str = "The PDFs In An XDP Package Are Scanned As Objects Of Their Own";
    let (directory, compiled) = databases("xml-package", &[]);
    let behind = |before: usize| [vec![b'x'; before].as_slice(), PDF].concat();
    let document = |bytes: &[u8]| format!("<document>{}</document>", chunk(bytes));
    check(
        REQUIREMENT,
        &directory,
        &compiled.image,
        &[
            case(
                "two PDFs",
                Language::Package,
                format!("{}{}", document(PDF), document(&behind(1_027))),
                &[PDF, &behind(1_027)],
                &[],
            ),
            case(
                "a chunk that holds no PDF",
                Language::Package,
                format!(
                    "{}{}{}",
                    document(PDF),
                    document(&behind(1_028)),
                    document(PDF)
                ),
                &[PDF],
                &[&behind(1_028), PDF],
            ),
            case(
                "an empty chunk",
                Language::Package,
                format!("{}<chunk/>{}", document(PDF), document(&behind(3))),
                &[PDF],
                &[&behind(3)],
            ),
            case(
                "a blank chunk",
                Language::Package,
                format!("<document><chunk> \n </chunk></document>{}", document(PDF)),
                &[],
                &[PDF],
            ),
        ],
    );
    let holding = [PDF, HOLDING].concat();
    let seen = scanned(
        &directory,
        &compiled.image,
        &Language::Package.document(&document(&holding)),
    );
    assert!(seen.detections.is_empty(), "{REQUIREMENT}");
}

#[test]
fn what_else_an_xml_document_holds_encoded_is_scanned_in_native_mode_as_extra_content() {
    const REQUIREMENT: &str =
        "What Else An XML Document Holds Encoded Is Scanned In Native Mode As Extra Content";
    let (directory, compiled) = databases("xml-extra", &[]);
    let below = |name: &str, times: usize, inside: &str| {
        format!(
            "{}{inside}{}",
            format!("<w:{name}>").repeat(times),
            format!("</w:{name}>").repeat(times)
        )
    };
    let active_mime = active_mime_file(SECOND);
    let of_word = |named, body: String| case(named, Language::Word, body, &[], &[FIRST]);
    check(
        REQUIREMENT,
        &directory,
        &compiled.image,
        &[
            of_word("below styles", below("styles", 1, &office(FIRST))),
            of_word("below fonts", below("fonts", 1, &office(FIRST))),
            of_word("below 20 elements", below("p", 19, &office(FIRST))),
            of_word(
                "in a CDATA section",
                format!("<w:binData><![CDATA[{}]]></w:binData>", base64_lines(FIRST)),
            ),
            of_word(
                "without a line break",
                format!("<w:binData>{}</w:binData>", base64(FIRST)),
            ),
            of_word(
                "with a prefix nothing declares",
                format!("<q:binData>{}</q:binData>", base64_lines(FIRST)),
            ),
            of_word(
                "in a part of a package",
                format!("<pkg:binaryData>{}</pkg:binaryData>", base64_lines(FIRST)),
            ),
            of_word(
                "in an attribute",
                format!("<v:shape o:gfxdata=\"{}\"/>", base64(FIRST)),
            ),
            case(
                "in two attributes of one element and in a long one",
                Language::Word,
                format!(
                    "<v:shape o:gfxdata=\"{}\" v:gfxdata=\"{}\" title=\"{}\"/>",
                    base64(FIRST),
                    base64(SECOND),
                    base64(&[b'x'; 96])
                ),
                &[],
                &[FIRST, SECOND, &[b'x'; 96]],
            ),
            case(
                "an ActiveMime file",
                Language::Word,
                office(&active_mime),
                &[&active_mime],
                &[SECOND],
            ),
        ],
    );
    check(
        REQUIREMENT,
        &directory,
        &compiled.image,
        &left_out_of_hangul_documents_and_packages(),
    );
    let hidden = Language::Word.document(&below("styles", 1, &office(HOLDING)));
    let seen = scanned(&directory, &compiled.image, &hidden);
    assert_eq!(seen.detections, [MEMBER], "{REQUIREMENT}");
}

fn left_out_of_hangul_documents_and_packages() -> Vec<Case> {
    let halves = PDF.split_at(18);
    vec![
        case(
            "below BODY",
            Language::Hangul,
            format!(
                "<BODY>{}</BODY>",
                hangul("Encoding=\"Base64\"", &base64_lines(FIRST))
            ),
            &[],
            &[FIRST],
        ),
        case(
            "deflated and not said to be",
            Language::Hangul,
            hangul(
                "Encoding=\"Base64\"",
                &base64_lines(&stored_deflate(SECOND)),
            ),
            &[&stored_deflate(SECOND)],
            &[SECOND],
        ),
        case(
            "a PDF in two chunks",
            Language::Package,
            format!(
                "<document>{}{}</document>",
                chunk(halves.0),
                chunk(halves.1)
            ),
            &[halves.0],
            &[halves.1, PDF],
        ),
        case(
            "a picture and a file said to be base64",
            Language::Package,
            format!(
                "<image contentType=\"image/png\">{}</image>\
                     <file transferEncoding=\"base64\">{}</file>",
                base64(SECOND),
                base64(FIRST)
            ),
            &[],
            &[SECOND, FIRST],
        ),
    ]
}

fn active_mime_file(unpacked: &[u8]) -> Vec<u8> {
    let zlib = [
        b"\x78\x01".as_slice(),
        &stored_deflate(unpacked),
        &adler32(unpacked).to_be_bytes(),
    ]
    .concat();
    [
        PROLOGUE_OF_AN_ACTIVE_MIME_FILE,
        &4u32.to_le_bytes(),
        &[0; 4],
        &4u32.to_le_bytes(),
        &[0; 4],
        &u32::try_from(unpacked.len()).unwrap().to_le_bytes(),
        &zlib,
    ]
    .concat()
}

fn adler32(bytes: &[u8]) -> u32 {
    let (low, high) = bytes.iter().fold((1u32, 0u32), |(low, high), byte| {
        let low = (low + u32::from(*byte)) % 65_521;
        (low, (high + low) % 65_521)
    });
    (high << 16) | low
}

#[test]
fn an_xml_document_that_is_cut_short_or_damaged_is_scanned_as_far_as_it_is_read_and_named() {
    const REQUIREMENT: &str =
        "An XML Document That Is Cut Short Or Damaged Is Scanned As Far As It Is Read, And Named";
    let (directory, compiled) = databases("xml-damaged", &[]);
    let content = |language: Language| match language {
        Language::Package => PDF,
        Language::Word | Language::Excel | Language::Hangul => FIRST,
    };
    for language in LANGUAGES {
        let bytes = content(language);
        let damaged = language.document(&format!(
            "{}{}<a></b>{}",
            language.holding(bytes),
            filling(),
            language.holding(HOLDING)
        ));
        let whole = language.document(&format!("{}{}", language.holding(bytes), filling()));
        let cut = whole[..whole.len() - 100].to_vec();
        for (named, document, detected) in [
            ("damaged", &damaged, vec![MEMBER.to_owned()]),
            ("cut short", &cut, Vec::new()),
        ] {
            let found = objects(&directory, &compiled.image, document, &[]);
            assert_eq!(
                contents_reported(&found),
                digests(&[bytes]),
                "{REQUIREMENT}: {language:?}, {named}"
            );
            let seen = scanned(&directory, &compiled.image, document);
            assert_eq!(
                seen.detections, detected,
                "{REQUIREMENT}: {language:?}, {named}"
            );
            assert!(
                seen.limits_named.contains(&"damaged-structure".to_owned()),
                "{REQUIREMENT}: {language:?}, {named}: {:?}",
                seen.limits_named
            );
        }
        let whole = scanned(&directory, &compiled.image, &whole);
        assert_eq!(whole.verdict, "clean", "{REQUIREMENT}: {language:?}");

        let without_content = language.document(&format!("{}<a></b>", filling()));
        let seen = scanned(&directory, &compiled.image, &without_content);
        assert_eq!(
            seen.limits_named,
            ["damaged-structure"],
            "{REQUIREMENT}: {language:?}"
        );
    }
    for (named, text) in [
        (
            "breaks off",
            base64(FIRST).chars().take(29).chain(['\n']).collect(),
        ),
        ("other characters", format!("*{}", base64_lines(FIRST))),
    ] {
        let document = Language::Word.document(&format!("<w:binData>{text}</w:binData>"));
        let seen = scanned(&directory, &compiled.image, &document);
        assert_eq!(seen.verdict, "incomplete", "{REQUIREMENT}: {named}");
        assert_eq!(
            seen.limits_named,
            ["damaged-structure"],
            "{REQUIREMENT}: {named}"
        );
    }
    names_what_it_may_have_misread_and_nothing_else(REQUIREMENT, &directory, &compiled.image);
}

fn names_what_it_may_have_misread_and_nothing_else(
    requirement: &str,
    directory: &Path,
    image: &Path,
) {
    let broken = "<w:binData>*Zmly*</w:binData>";
    let word = |prolog: &str, body: &str| Language::Word.document_after(prolog, body);
    let named: &[&str] = &["damaged-structure"];
    for (case, document, named) in [
        (
            "an encoding nothing knows",
            String::from_utf8(word("", &office(FIRST)))
                .unwrap()
                .replacen("UTF-8", "unknown", 1)
                .into_bytes(),
            named,
        ),
        (
            "an entity that holds an element",
            word("<!DOCTYPE a [<!ENTITY b '<w:binData/>'>]>", "&b;"),
            named,
        ),
        (
            "an element inside a file's base64",
            word("", &office(FIRST).replacen("dG", "dG<a/>", 1)),
            named,
        ),
        (
            "a placeholder",
            word("", "<w:binData>${image}</w:binData>"),
            &[],
        ),
        (
            "a style sheet",
            String::from_utf8(word("", broken))
                .unwrap()
                .replace("w:wordDocument", "xsl:stylesheet")
                .into_bytes(),
            &[],
        ),
        (
            "prose",
            b"An <xdp:xdp> holds <chunk>Zmly*</chunk> & more".to_vec(),
            &[],
        ),
    ] {
        let mut limits_named = scanned(directory, image, &document).limits_named;
        limits_named.dedup();
        assert_eq!(limits_named, named, "{requirement}: {case}");
    }
}

#[test]
fn an_xml_document_is_not_opened_where_the_signature_databases_switch_its_reading_off() {
    const REQUIREMENT: &str =
        "An XML Document Is Not Opened Where The Signature Databases Switch Its Reading Off";
    let (directory, compiled) = databases("xml-switched-off", &[("daily.cfg", "DOCUMENT:0x17B\n")]);
    for (language, what) in [
        (Language::Word, "word-2003-xml-document"),
        (Language::Excel, "excel-2003-xml-document"),
        (Language::Hangul, "hwp-xml-document"),
        (Language::Package, "xdp-package"),
    ] {
        let document = language.document_holding(&[HOLDING]);
        let found = objects(&directory, &compiled.image, &document, &[]);
        assert_eq!(found.len(), 1, "{REQUIREMENT}: {what}");
        let seen = scanned(&directory, &compiled.image, &document);
        assert_eq!(seen.verdict, "incomplete", "{REQUIREMENT}: {what}");
        assert_eq!(seen.left_out, [what], "{REQUIREMENT}: {what}");
    }
}
