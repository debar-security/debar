#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::fmt::Write as _;
use std::io::Write as _;
use std::path::Path;

use acceptance::{
    CompiledImage, comparison_report_objects, compile, detections, lowercase_hex, native_scan,
    native_verdict, scratch_directory, write_file,
};
use flate2::Compression;
use flate2::write::ZlibEncoder;
use serde_json::Value;
use sha2::{Digest as _, Sha256};

#[path = "builders/encrypted_pdf.rs"]
mod encrypted_pdf;

use encrypted_pdf::{
    Ending, Handler, HandlerWritten, LastTrailer, Part, Stored, enciphered_for_a_crypt_filter,
    encrypted_pdf, pdf_whose_security_handler_is_written, pdf_with_a_security_handler,
};

#[path = "builders/pdf_of_many_objects.rs"]
mod pdf_of_many_objects;

use pdf_of_many_objects::{
    Laid, OBJECTS_THE_REFERENCE_READS, ObjectStream, object_stream_ending_with,
};

const FILE_TYPES: &str = "0:0:255044462d:PDF document:CL_TYPE_ANY:CL_TYPE_PDF\n\
    0:20:255044462d:PDF document behind 20 bytes:CL_TYPE_ANY:CL_TYPE_PDF\n";
const STREAM_BODY: &[u8] = b"PDFSTREAMBODY";
const SCRIPT_BODY: &[u8] = b"PDFSCRIPTBODY";
const PAGE_TEXT: &[u8] = b"hello pdf page";
const NAMES_A_SCRIPT_AND_A_CONTENT: &[u8] = b"<< /Contents 99 0 R /JavaScript 5 0 R >>";
const CONTAINED_BODY: &[u8] = b"CONTAINEDBODY";
const CONTAINED_TEXT: &[u8] = b"contained text";
const OBFUSCATED_NAME: &str = "Heuristics.PDF.ObfuscatedNameObject";

fn databases(test: &str) -> (acceptance::ScratchDirectory, CompiledImage) {
    let directory = scratch_directory(test).unwrap();
    let databases = directory.join("databases");
    std::fs::create_dir(&databases).unwrap();
    let bodies = format!(
        "Test.Stream:0:*:{}\nTest.Script:0:*:{}\nTest.PageText:7:*:{}\nTest.NamingObject:0:1:{}\n",
        lowercase_hex(STREAM_BODY),
        lowercase_hex(SCRIPT_BODY),
        lowercase_hex(PAGE_TEXT),
        lowercase_hex(NAMES_A_SCRIPT_AND_A_CONTENT),
    );
    let contained = format!(
        "Test.InPdf;Engine:51-255,Container:CL_TYPE_PDF,Target:0;0;{}\n\
         Test.InPdfText;Engine:51-255,Container:CL_TYPE_PDF,Target:7;0;{}\n",
        lowercase_hex(CONTAINED_BODY),
        lowercase_hex(CONTAINED_TEXT),
    );
    for (name, contents) in [
        ("types.ftm", FILE_TYPES.to_owned()),
        ("local.ndb", bodies),
        ("local.ldb", contained),
    ] {
        write_file(&databases.join(name), contents.as_bytes()).unwrap();
    }
    let compiled = compile(&databases, &directory, "loose").unwrap();
    (directory, compiled)
}

fn objects(directory: &Path, image: &Path, contents: &[u8], options: &[&str]) -> Vec<Value> {
    let input = directory.join("input.pdf");
    write_file(&input, contents).unwrap();
    let mut all = vec!["--every-match"];
    all.extend_from_slice(options);
    comparison_report_objects(image, &all, &input, directory).unwrap()
}

fn pdf(objects: &[&[u8]]) -> Vec<u8> {
    let mut document = b"%PDF-1.4\n".to_vec();
    for (number, object) in (1..).zip(objects) {
        document.extend_from_slice(format!("{number} 0 obj\n").as_bytes());
        document.extend_from_slice(object);
        document.extend_from_slice(b"\nendobj\n");
    }
    document.extend_from_slice(b"trailer\n<< /Root 1 0 R >>\n%%EOF\n");
    document
}

fn stream(dictionary: &str, data: &[u8]) -> Vec<u8> {
    [
        format!("<< {dictionary} /Length {}>>\nstream\n", data.len()).as_bytes(),
        data,
        b"\nendstream",
    ]
    .concat()
}

fn zlib(contents: &[u8]) -> Vec<u8> {
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(contents).unwrap();
    encoder.finish().unwrap()
}

fn megabytes_inflating_to_nothing_then_a_line_of(second_line: &[u8]) -> Vec<u8> {
    const ZLIB_HEADER: &[u8] = &[0x78, 0x9c];
    const EMPTY_STORED_BLOCK: &[u8] = &[0x00, 0x00, 0x00, 0xff, 0xff];
    let mut data = ZLIB_HEADER.to_vec();
    while data.len() < 2 * 1024 * 1024 {
        data.extend_from_slice(EMPTY_STORED_BLOCK);
    }
    data.push(b'\r');
    data.extend_from_slice(second_line);
    data
}

fn inflating_to_nothing_then_a_line_of(second_line: &[u8]) -> Vec<u8> {
    [&[0x78, 0x9c, b'\r'], second_line].concat()
}

fn ascii85(contents: &[u8]) -> Vec<u8> {
    let mut coded = Vec::new();
    for group in contents.chunks(4) {
        let mut word = [0u8; 4];
        word[..group.len()].copy_from_slice(group);
        let mut value = u32::from_be_bytes(word);
        if value == 0 && group.len() == 4 {
            coded.push(b'z');
            continue;
        }
        let mut digits = [0u8; 5];
        for digit in digits.iter_mut().rev() {
            *digit = b'!' + u8::try_from(value % 85).unwrap();
            value /= 85;
        }
        coded.extend_from_slice(&digits[..=group.len()]);
    }
    coded.extend_from_slice(b"~>");
    coded
}

fn hex(contents: &[u8]) -> Vec<u8> {
    [lowercase_hex(contents).as_bytes(), b">"].concat()
}

fn run_length(contents: &[u8]) -> Vec<u8> {
    let mut coded = Vec::new();
    for run in contents.chunks(100) {
        coded.push(u8::try_from(run.len() - 1).unwrap());
        coded.extend_from_slice(run);
    }
    coded.push(128);
    coded
}

fn text_holding(body: &[u8], tag: &str) -> Vec<u8> {
    [
        format!("plain text of {tag} .... ").as_bytes(),
        body,
        b" ....\nmore plain text, line after line.\n",
    ]
    .concat()
}

fn sha256(bytes: &[u8]) -> String {
    lowercase_hex(&Sha256::digest(bytes))
}

fn children_of<'v>(found: &'v [Value], parent: &Value) -> Vec<&'v Value> {
    found
        .iter()
        .filter(|object| object["parent"] == *parent)
        .collect()
}

fn holding<'v>(found: &'v [Value], bytes: &[u8]) -> Option<&'v Value> {
    found
        .iter()
        .find(|object| object["sha256"] == sha256(bytes))
}

fn all_detections(found: &[Value]) -> Vec<String> {
    found.iter().flat_map(detections).collect()
}

#[test]
fn a_pdfs_streams_are_scanned_as_their_decoded_bytes() {
    const REQUIREMENT: &str = "A PDF's Streams Are Scanned As Their Decoded Bytes";
    let (directory, compiled) = databases("pdf-streams");
    let flated = text_holding(STREAM_BODY, "a flate stream");
    let chained = text_holding(STREAM_BODY, "a chain of filters");
    let run = text_holding(STREAM_BODY, "a run-length stream");
    let run_alone = text_holding(STREAM_BODY, "a stream only run-length coded");
    let plain = text_holding(STREAM_BODY, "a stream with no filter");
    let broken_hex: Vec<u8> = lowercase_hex(&text_holding(STREAM_BODY, "broken hex"))
        .as_bytes()
        .chunks(40)
        .collect::<Vec<_>>()
        .join(&b'\n');
    let image = text_holding(STREAM_BODY, "an image");
    let retried = text_holding(STREAM_BODY, "a second line inflated after a failed attempt");
    let retried_after_hex = text_holding(STREAM_BODY, "a retried flate stage after hex");
    let document = pdf(&[
        &stream("/Filter /FlateDecode", &zlib(&flated)),
        &stream(
            "/Filter [/ASCIIHexDecode /FlateDecode]",
            &hex(&zlib(&chained)),
        ),
        &stream(
            "/Filter [/FlateDecode /RunLengthDecode]",
            &zlib(&run_length(&run)),
        ),
        &stream("/Filter /RunLengthDecode", &run_length(&run_alone)),
        &stream("/Type /XObject", &plain),
        &stream("/Filter /ASCIIHexDecode", &broken_hex),
        &stream("/Subtype /Image /Filter /FlateDecode", &zlib(&image)),
        &stream(
            "/Filter /FlateDecode",
            &megabytes_inflating_to_nothing_then_a_line_of(&zlib(&retried)),
        ),
        &stream(
            "/Filter [/ASCIIHexDecode /FlateDecode]",
            &hex(&inflating_to_nothing_then_a_line_of(&zlib(
                &retried_after_hex,
            ))),
        ),
    ]);

    let found = objects(&directory, &compiled.image, &document, &[]);

    assert_eq!(found[0]["type"], "CL_TYPE_PDF", "{REQUIREMENT}");
    let children = children_of(&found, &found[0]["id"]);
    assert_eq!(found[0]["verdict"], "strong_indicator", "{REQUIREMENT}");
    for decoded in [
        &flated,
        &chained,
        &run,
        &plain,
        &retried,
        &retried_after_hex,
    ] {
        let object = holding(&found, decoded).expect(REQUIREMENT);
        assert_eq!(object["depth"], 1, "{REQUIREMENT}");
        assert_eq!(object["type"], "CL_TYPE_TEXT_ASCII", "{REQUIREMENT}");
        assert_eq!(
            detections(object),
            ["Test.Stream.UNOFFICIAL"],
            "{REQUIREMENT}"
        );
    }
    assert!(holding(&found, &broken_hex).is_some(), "{REQUIREMENT}");
    assert!(holding(&found, &image).is_none(), "{REQUIREMENT}");
    assert!(holding(&found, &run_alone).is_none(), "{REQUIREMENT}");
    assert_eq!(children.len(), 7, "{REQUIREMENT}");
}

#[test]
fn a_pdfs_scripts_are_scanned_as_objects_of_their_own() {
    const REQUIREMENT: &str = "A PDF's Scripts Are Scanned As Objects Of Their Own";
    let (directory, compiled) = databases("pdf-scripts");
    let document = pdf(&[
        b"<< /Type /Catalog >>",
        b"<< /S /JavaScript /JS <50444653435249505442> >>",
        b"<< /S /JavaScript /JS (app.alert\\(1\\); PDFSCRIPTBODY) >>",
    ]);

    let found = objects(&directory, &compiled.image, &document, &[]);

    let scripts: Vec<&Value> = children_of(&found, &found[0]["id"]);
    assert_eq!(scripts.len(), 2, "{REQUIREMENT}");
    let script = scripts
        .iter()
        .find(|object| detections(object) == ["Test.Script.UNOFFICIAL"])
        .expect(REQUIREMENT);
    assert_eq!(script["depth"], 1, "{REQUIREMENT}");
}

#[test]
fn objects_inside_a_pdf_object_stream_are_scanned_like_any_other_object() {
    const REQUIREMENT: &str =
        "Objects Inside A PDF Object Stream Are Scanned Like Any Other Object";
    let (directory, compiled) = databases("pdf-object-streams");
    let held = b"7 0 << /S /JavaScript /JS (var body = 'PDFSCRIPTBODY';) >>";
    let retried = b"8 0 << /S /JavaScript /JS (var retried = 'PDFSCRIPTBODY';) >>";
    let document = pdf(&[
        b"<< /Type /Catalog >>",
        &stream(
            "/Type/ObjStm /N 1 /First 4 /Filter /FlateDecode",
            &zlib(held),
        ),
        &stream(
            "/Type/ObjStm /N 1 /First 4 /Filter [/ASCIIHexDecode /FlateDecode]",
            &hex(&inflating_to_nothing_then_a_line_of(&zlib(retried))),
        ),
    ]);

    let found = objects(&directory, &compiled.image, &document, &[]);

    assert_eq!(found[0]["verdict"], "strong_indicator", "{REQUIREMENT}");
    let detected: Vec<&Value> = children_of(&found, &found[0]["id"])
        .into_iter()
        .filter(|object| detections(object) == ["Test.Script.UNOFFICIAL"])
        .collect();
    assert_eq!(detected.len(), 4, "{REQUIREMENT}");
    for stream_or_script in [
        held.as_slice(),
        retried.as_slice(),
        b"var body = 'PDFSCRIPTBODY';",
        b"var retried = 'PDFSCRIPTBODY';",
    ] {
        let object = holding(&found, stream_or_script).expect(REQUIREMENT);
        assert_eq!(
            detections(object),
            ["Test.Script.UNOFFICIAL"],
            "{REQUIREMENT}"
        );
    }
    for object in detected {
        assert_eq!(object["depth"], 1, "{REQUIREMENT}");
    }
    object_streams_under_a_lowered_scan_size(&directory, &compiled.image, held, REQUIREMENT);
}

fn object_streams_under_a_lowered_scan_size(
    directory: &Path,
    image: &Path,
    held: &[u8],
    requirement: &str,
) {
    const SCAN_SIZE: usize = 600 * 1024;
    let object_stream_of = |decoded_length: usize| {
        let mut decoded = held.to_vec();
        decoded.resize(decoded.len().next_multiple_of(4), b' ');
        decoded.resize(decoded_length, 0);
        stream(
            "/Type/ObjStm /N 1 /First 4 /Filter /ASCII85Decode",
            &ascii85(&decoded),
        )
    };
    let unscanned_note = [b"<< /Note (".as_slice(), &vec![b'x'; 400 * 1024], b") >>"].concat();
    let past_the_room_left = pdf(&[
        b"<< /Type /Catalog >>",
        &unscanned_note,
        &object_stream_of(300 * 1024),
    ]);
    let found = objects(
        directory,
        image,
        &past_the_room_left,
        &["--max-scan-size", &SCAN_SIZE.to_string()],
    );
    assert!(
        holding(&found, b"var body = 'PDFSCRIPTBODY';").is_some(),
        "{requirement}: the objects of a stream past the scan-size room left are found: {found:?}"
    );
    assert_eq!(found[0]["verdict"], "strong_indicator", "{requirement}");

    let flate_object_stream_of = |decoded_length: usize| {
        let mut decoded = held.to_vec();
        decoded.resize(decoded_length, b' ');
        stream(
            "/Type/ObjStm /N 1 /First 4 /Filter /FlateDecode",
            &zlib(&decoded),
        )
    };
    let flate_past_the_room_left = pdf(&[
        b"<< /Type /Catalog >>",
        &unscanned_note,
        &flate_object_stream_of(300 * 1024),
    ]);
    let found = objects(
        directory,
        image,
        &flate_past_the_room_left,
        &["--max-scan-size", &SCAN_SIZE.to_string()],
    );
    assert!(
        holding(&found, b"var body = 'PDFSCRIPTBODY';").is_none(),
        "{requirement}: a Flate object stream past 256 KiB and the room left is not decoded: {found:?}"
    );

    let mut never_scanned = b"9 0 << /Note (".to_vec();
    never_scanned.resize(570 * 1024, 0);
    let never_scanned_but_kept = stream(
        "/Type/ObjStm /N 1 /First 4 /Filter /ASCII85Decode",
        &ascii85(&never_scanned),
    );
    let past_the_room_kept_for_object_streams = pdf(&[
        b"<< /Type /Catalog >>",
        &never_scanned_but_kept,
        &flate_object_stream_of(100 * 1024),
    ]);
    let found = objects(
        directory,
        image,
        &past_the_room_kept_for_object_streams,
        &["--max-scan-size", &SCAN_SIZE.to_string()],
    );
    assert!(
        holding(&found, b"var body = 'PDFSCRIPTBODY';").is_some(),
        "{requirement}: an object stream past the room the scan keeps object streams in loses no object: {found:?}"
    );
    assert_eq!(found[0]["verdict"], "strong_indicator", "{requirement}");
}

#[test]
fn a_pdf_pages_text_is_scanned_as_an_object_of_its_own() {
    const REQUIREMENT: &str = "A PDF Page's Text Is Scanned As An Object Of Its Own";
    let (directory, compiled) = databases("pdf-page-text");
    let content = b"BT /F1 12 Tf 72 712 Td\n[(Hello) -250 ( PDF   Page)] TJ\nET\n";
    let document = pdf(&[
        b"<< /Type /Page /Contents 2 0 R >>",
        &stream("/Filter /FlateDecode", &zlib(content)),
    ]);

    let found = objects(&directory, &compiled.image, &document, &[]);

    let text = holding(&found, PAGE_TEXT).expect(REQUIREMENT);
    assert_eq!(text["depth"], 1, "{REQUIREMENT}");
    assert_eq!(
        detections(text),
        ["Test.PageText.UNOFFICIAL"],
        "{REQUIREMENT}"
    );
    assert!(holding(&found, content).is_some(), "{REQUIREMENT}");
}

#[test]
fn a_signature_naming_a_pdf_as_its_container_matches_what_is_extracted_from_it() {
    const REQUIREMENT: &str =
        "A Signature Naming A PDF As Its Container Matches What Is Extracted From It";
    let (directory, compiled) = databases("pdf-container");
    let raw = text_holding(CONTAINED_BODY, "a contained stream");
    let text = text_holding(b"Contained   Text", "contained words");
    let document = pdf(&[
        &stream("/Filter /FlateDecode", &zlib(&raw)),
        &stream("/Filter /FlateDecode", &zlib(&text)),
    ]);

    let found = objects(&directory, &compiled.image, &document, &[]);
    let alone = objects(&directory, &compiled.image, &raw, &[]);

    assert_eq!(
        detections(holding(&found, &raw).expect(REQUIREMENT)),
        ["Test.InPdf.UNOFFICIAL"],
        "{REQUIREMENT}"
    );
    assert_eq!(
        detections(holding(&found, &text).expect(REQUIREMENT)),
        ["Test.InPdfText.UNOFFICIAL"],
        "{REQUIREMENT}"
    );
    assert!(all_detections(&alone).is_empty(), "{REQUIREMENT}");
}

#[test]
fn a_pdf_name_written_with_escapes_is_reported_as_an_obfuscated_name() {
    const REQUIREMENT: &str = "A PDF Name Written With Escapes Is Reported As An Obfuscated Name";
    let (directory, compiled) = databases("pdf-escaped-names");
    let escaped = pdf(&[b"<< /S /J#61vaScript /JS (var x = 1;) >>"]);
    let plain = pdf(&[b"<< /S /JavaScript /JS (var x = 1;) >>"]);

    let found = objects(&directory, &compiled.image, &escaped, &[]);
    let found_plain = objects(&directory, &compiled.image, &plain, &[]);

    assert!(
        all_detections(&found)
            .iter()
            .any(|name| name.starts_with(OBFUSCATED_NAME)),
        "{REQUIREMENT}"
    );
    assert!(all_detections(&found_plain).is_empty(), "{REQUIREMENT}");
}

#[test]
fn an_object_refused_by_a_limit_ends_the_scan_of_a_pdfs_objects() {
    const REQUIREMENT: &str = "An Object Refused By A Limit Ends The Scan Of A PDF's Objects";
    let (directory, compiled) = databases("pdf-refused");
    let large: Vec<u8> = [
        b"<< /OpenAction [3 0 R] /Note (".as_slice(),
        &[b'x'; 3000],
        b") >>",
    ]
    .concat();
    let later = text_holding(STREAM_BODY, "a later stream");
    let refusing = pdf(&[&large, &stream("/Type /XObject", &later)]);
    let admitting = pdf(&[b"<< /Note (small) >>", &stream("/Type /XObject", &later)]);
    let limit = (refusing.len() + 1000).to_string();

    let refused = objects(
        &directory,
        &compiled.image,
        &refusing,
        &["--max-scan-size", &limit],
    );
    let admitted = objects(
        &directory,
        &compiled.image,
        &admitting,
        &["--max-scan-size", &limit],
    );

    assert!(holding(&refused, &later).is_none(), "{REQUIREMENT}");
    assert!(holding(&admitted, &later).is_some(), "{REQUIREMENT}");
}

const EVERY_HANDLER: [Handler; 5] = [
    Handler::Rc4OfRevision2,
    Handler::Rc4OfRevision3,
    Handler::AesOfRevision4,
    Handler::AesOfRevision5,
    Handler::AesOfRevision6,
];

#[test]
fn an_encrypted_pdf_that_opens_with_an_empty_password_is_scanned_decrypted() {
    const REQUIREMENT: &str =
        "An Encrypted PDF That Opens With An Empty Password Is Scanned Decrypted";
    let (directory, compiled) = databases("pdf-encrypted");
    let content = b"BT /F1 12 Tf (hello pdf page) Tj ET\n";
    let flated = text_holding(STREAM_BODY, "an encrypted flate stream");
    let unfiltered = text_holding(STREAM_BODY, "an encrypted stream with no filter");
    let parts = |content: &[u8], flated: &[u8], unfiltered: &[u8], script: &[u8]| {
        vec![
            (
                "<< /Type /Catalog /Pages 2 0 R >>".to_owned(),
                None,
                Vec::new(),
            ),
            (
                "<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_owned(),
                None,
                Vec::new(),
            ),
            (
                "<< /Type /Page /Parent 2 0 R /Contents 4 0 R >>".to_owned(),
                None,
                Vec::new(),
            ),
            (String::new(), Some("/Filter /FlateDecode"), zlib(content)),
            (String::new(), Some("/Filter /FlateDecode"), zlib(flated)),
            (String::new(), Some("/Type /XObject"), unfiltered.to_vec()),
            (String::new(), None, script.to_vec()),
        ]
    };
    let quiet = text_holding(b"nothing to find", "a quiet stream");
    let document = |handler: Handler, password: &[u8], literal: bool, probes: bool| {
        let built = if probes {
            parts(
                content,
                &flated,
                &unfiltered,
                b"var body = 'PDFSCRIPTBODY'; (x)",
            )
        } else {
            parts(
                b"BT (a quiet page) Tj ET\n",
                &quiet,
                &quiet,
                b"var quiet = 1;",
            )
        };
        let objects: Vec<Part<'_>> = built
            .iter()
            .map(|(plain, stream, data)| match stream {
                Some(dictionary) => Part::Stream { dictionary, data },
                None if plain.is_empty() && literal => Part::LiteralScript(data),
                None if plain.is_empty() => Part::Script(data),
                None => Part::Plain(plain.as_bytes()),
            })
            .collect();
        encrypted_pdf(handler, password, &objects)
    };

    for handler in EVERY_HANDLER {
        for literal in [false, true] {
            let pdf = document(handler, b"", literal, true);
            let found = objects(&directory, &compiled.image, &pdf, &[]);
            let case = format!("{REQUIREMENT}: {handler:?}, literal script {literal}");
            let decoded = holding(&found, &flated).expect(&case);
            assert_eq!(detections(decoded), ["Test.Stream.UNOFFICIAL"], "{case}");
            assert!(holding(&found, content).is_some(), "{case}");
            assert!(holding(&found, &unfiltered).is_none(), "{case}");
            let all = all_detections(&found);
            assert!(
                all.contains(&"Test.PageText.UNOFFICIAL".to_owned()),
                "{case}: {all:?}"
            );
            assert!(
                all.contains(&"Test.Script.UNOFFICIAL".to_owned()),
                "{case}: {all:?}"
            );
        }
        let clean = document(handler, b"", false, false);
        let input = directory.join("clean.pdf");
        write_file(&input, &clean).unwrap();
        let native = native_verdict(&compiled.image, &input).unwrap();
        assert_eq!(native.verdict, "clean", "{REQUIREMENT}: {handler:?}");
        assert!(native.not_scanned.is_empty(), "{REQUIREMENT}: {handler:?}");
    }

    let locked = document(Handler::AesOfRevision4, b"secret", false, true);
    let found = objects(&directory, &compiled.image, &locked, &[]);
    assert!(holding(&found, &flated).is_none(), "{REQUIREMENT}");
    let input = directory.join("locked.pdf");
    write_file(&input, &locked).unwrap();
    let native = native_verdict(&compiled.image, &input).unwrap();
    assert_eq!(native.verdict, "incomplete", "{REQUIREMENT}");
    assert_eq!(native.not_scanned, ["encrypted-document"], "{REQUIREMENT}");

    without_a_trailer_read_nothing_is_deciphered(REQUIREMENT, &directory, &compiled.image, &flated);
    saved_for_the_web_it_is_deciphered(REQUIREMENT, &directory, &compiled.image, &flated);
    an_encryption_programs_may_read_otherwise_is_told(REQUIREMENT, &directory, &compiled.image);
}

const CRYPT_FILTERS_OF_EACH_KIND: HandlerWritten<'_> = HandlerWritten::Changed(
    "/CF << ",
    "/CF << /Fast << /CFM /V2 /Length 16 >> /None << /CFM /None >> /Later << /CFM /AESV9 >> ",
);

fn with_crypt_filters_of_each_kind(stream: &[u8]) -> Vec<u8> {
    pdf_whose_security_handler_is_written(
        Handler::AesOfRevision4,
        CRYPT_FILTERS_OF_EACH_KIND,
        b"",
        &[
            Part::Plain(b"<< /Type /Catalog >>"),
            Part::Plain(stream),
            Part::Plain(b"<< /Name /Fast >>"),
        ],
        Stored::Enciphered,
        Ending::StartOfTheCrossReferenceAndEndOfFile,
    )
}

fn enciphered_by(method: Handler, plain: &[u8]) -> Vec<u8> {
    enciphered_for_a_crypt_filter(Handler::AesOfRevision4, method, 2, plain)
}

fn names_no_crypt_filter(keys: &str) -> bool {
    !keys.contains("DecodeParms") || keys.contains("/DecodeParms <</Name/Identity>>")
}

struct StreamsWithCryptFilters {
    as_the_reference_reads_them: Vec<(&'static str, Vec<u8>)>,
    as_the_format_defines_them: Vec<(&'static str, Vec<u8>)>,
}

fn streams_with_crypt_filters(file: &[u8]) -> StreamsWithCryptFilters {
    let aes = |plain: &[u8]| enciphered_by(Handler::AesOfRevision4, plain);
    let rc4 = |plain: &[u8]| enciphered_by(Handler::Rc4OfRevision3, plain);
    let flated = zlib(file);
    let as_the_reference_reads_them = vec![
        (
            "/Type /EmbeddedFile /Filter /Crypt /DecodeParms <</Name/StdCF>>",
            aes(file),
        ),
        (
            "/Type /EmbeddedFile /Filter /Crypt /DecodeParms <</Name/Fast>>",
            rc4(file),
        ),
        (
            "/DecodeParms [<</Name/Fast>>] /Type /EmbeddedFile /Filter [/Crypt]",
            rc4(file),
        ),
        (
            "/Filter [/FlateDecode /Crypt] /DecodeParms [null <</Name/Fast>>]",
            zlib(&rc4(file)),
        ),
        (
            "/Filter [/FlateDecode /Crypt] /DecodeParms <</Name/Identity>>",
            flated.clone(),
        ),
        ("/Filter [/FlateDecode /Crypt]", flated.clone()),
    ];
    let as_the_format_defines_them = vec![
        (
            "/Filter [/Crypt /FlateDecode] /DecodeParms <</Name/StdCF>>",
            aes(&flated),
        ),
        (
            "/Filter [/Crypt /FlateDecode] /DecodeParms <</Name/Fast>>",
            rc4(&flated),
        ),
        ("/Filter [/Crypt /FlateDecode]", flated.clone()),
        (
            "/Filter [/Crypt /FlateDecode] /DecodeParms [<< /N#61me /F#61st >> null]",
            rc4(&flated),
        ),
        (
            "/Filter [/Crypt /FlateDecode] /DecodeParms [3 0 R null]",
            rc4(&flated),
        ),
        (
            "/Filter [/FlateDecode /Crypt] /DecodeParms [null << /Name /Fast >>]",
            zlib(&rc4(file)),
        ),
        (
            "/Filter [/Crypt /Crypt /FlateDecode] /DecodeParms [<< /Name /StdCF >> << /Name /Fast >> null]",
            aes(&rc4(&flated)),
        ),
        (
            "/Filter [/Crypt /Crypt /FlateDecode] /DecodeParms [<< /Name /StdCF >> << /Name /StdCF >> null]",
            aes(&aes(&flated)),
        ),
        (
            "/Filter [/Crypt /Crypt /FlateDecode] /DecodeParms [<< /Name /Identity >> << /Name /StdCF >> null]",
            aes(&flated),
        ),
        (
            "/Filter [/FlateDecode /Crypt] /DecodeParms [null << /Name /Fast >>]",
            flated.clone(),
        ),
        (
            "/Filter [/FlateDecode /Crypt] /DecodeParms [null << /Name /StdCF >>]",
            zlib(&aes(file)),
        ),
        ("/Filter /Crypt /DecodeParms << /Name /Fast >>", rc4(file)),
    ];
    StreamsWithCryptFilters {
        as_the_reference_reads_them,
        as_the_format_defines_them,
    }
}

fn limits_named(image: &Path, input: &Path, document: &[u8]) -> Vec<Value> {
    write_file(input, document).unwrap();
    let scanned = native_scan(image, &[], input).unwrap();
    let findings = scanned["findings"].as_array().unwrap();
    findings
        .iter()
        .map(|finding| finding["limit"].clone())
        .collect()
}

#[test]
fn a_pdf_stream_is_also_deciphered_by_the_crypt_filters_it_names_after_all_else_is_scanned() {
    const REQUIREMENT: &str =
        "A PDF Stream Is Also Deciphered By The Crypt Filters It Names, After All Else Is Scanned";
    let (directory, compiled) = databases("pdf-crypt-filters");
    let image = compiled.image.as_path();
    a_crypt_filter_deciphers_its_own_streams(REQUIREMENT, &directory, image);
    the_objects_of_a_stream_with_a_crypt_filter_are_found(REQUIREMENT, &directory, image);
    what_a_crypt_filter_leaves_unread_is_told(REQUIREMENT, &directory, image);
    what_programs_hand_out_before_the_later_filters_is_scanned(REQUIREMENT, &directory, image);
    a_file_attached_behind_many_names_of_crypt_filters_is_scanned(REQUIREMENT, &directory, image);
    a_crypt_filter_in_no_encryption_changes_nothing(REQUIREMENT, &directory, image);
}

fn a_crypt_filter_in_no_encryption_changes_nothing(
    requirement: &str,
    directory: &Path,
    image: &Path,
) {
    let file = text_holding(STREAM_BODY, "a crypt filter named in no encryption");
    let named = attachment(
        "/Filter [/Crypt /FlateDecode] /DecodeParms [<< /Name /StdCF >> null]",
        "",
        ON_ITS_OWN_LINE,
        &zlib(&file),
    );
    let document = pdf(&[b"<< /Type /Catalog >>", &named]);
    assert_eq!(
        copies_reported(directory, image, &document, &[UNPROVED], &file),
        1,
        "{requirement}"
    );
}

fn a_crypt_filter_deciphers_its_own_streams(requirement: &str, directory: &Path, image: &Path) {
    let file = text_holding(STREAM_BODY, "a stream with a cipher of its own");
    let input = directory.join("crypt-filter.pdf");
    let written = |keys: &str, data: &[u8]| {
        with_crypt_filters_of_each_kind(&attachment(keys, "", ON_ITS_OWN_LINE, data))
    };
    let streams = streams_with_crypt_filters(&file);
    for (keys, data) in streams
        .as_the_reference_reads_them
        .iter()
        .chain(&streams.as_the_format_defines_them)
    {
        let copies = copies_reported(directory, image, &written(keys, data), &[UNPROVED], &file);
        assert!(
            matches!(copies, 1 | 2),
            "{requirement}: {keys}: {copies} copies"
        );
    }

    let quiet = streams_with_crypt_filters(&text_holding(b"nothing to find", "a quiet stream"));
    for (keys, data) in quiet
        .as_the_reference_reads_them
        .iter()
        .chain(&quiet.as_the_format_defines_them)
    {
        let told = limits_named(image, &input, &written(keys, data));
        assert_eq!(
            told.contains(&"not-built".into()),
            !names_no_crypt_filter(keys),
            "{requirement}: {keys}: {told:?}"
        );
    }
}

fn the_objects_of_a_stream_with_a_crypt_filter_are_found(
    requirement: &str,
    directory: &Path,
    image: &Path,
) {
    let launch = b"<< /S /JavaScript /JS (var body = 'PDFSCRIPTBODY';) >>";
    let members = [b"8 0 ".as_slice(), launch].concat();
    let keys =
        "/Type/ObjStm /N 1 /First 4 /Filter [/FlateDecode /Crypt] /DecodeParms <</Name/Fast>>";
    let data = zlib(&enciphered_by(Handler::Rc4OfRevision3, &members));
    let found = objects(
        directory,
        image,
        &with_crypt_filters_of_each_kind(&attachment(keys, "", ON_ITS_OWN_LINE, &data)),
        &[UNPROVED],
    );
    assert!(
        all_detections(&found).contains(&"Test.Script.UNOFFICIAL".to_owned()),
        "{requirement}: an object stream: {found:?}"
    );
}

fn what_a_crypt_filter_leaves_unread_is_told(requirement: &str, directory: &Path, image: &Path) {
    let input = directory.join("crypt-filter-unread.pdf");
    let quiet = zlib(&text_holding(b"nothing to find", "a quiet stream"));
    let told_for = |document: &[u8]| limits_named(image, &input, document);
    let written = |keys: &str, data: &[u8]| {
        with_crypt_filters_of_each_kind(&attachment(keys, "", ON_ITS_OWN_LINE, data))
    };
    let naming =
        |names: &str| format!("/Filter [/Crypt /FlateDecode] /DecodeParms [<< {names} >> null]");
    let enciphered_as_the_document_is = enciphered_by(Handler::AesOfRevision4, &quiet);
    for (names, data) in [
        ("/Name /Unlisted", quiet.as_slice()),
        ("/Name /None", &quiet),
        ("/Name /Later", &quiet),
        ("/Name /Fast", &enciphered_as_the_document_is),
        ("/Name /StdCF", &enciphered_as_the_document_is),
        ("/Name /StdCF /Name /Identity", &quiet),
        ("/Name /StdCF", b""),
    ] {
        let told = told_for(&written(&naming(names), data));
        assert!(
            told.contains(&"not-built".into()),
            "{requirement}: {names}: {told:?}"
        );
    }
    a_list_too_long_to_hold_is_told(requirement, directory, image);
}

fn what_programs_hand_out_before_the_later_filters_is_scanned(
    requirement: &str,
    directory: &Path,
    image: &Path,
) {
    let file = format!("{}>", lowercase_hex(b"text that is hexadecimal data too")).into_bytes();
    let document = with_crypt_filters_of_each_kind(&attachment(
        "/Type /EmbeddedFile /Filter [/Crypt /ASCIIHexDecode] /DecodeParms [<< /Name /StdCF >> null]",
        "",
        ON_ITS_OWN_LINE,
        &enciphered_by(Handler::AesOfRevision4, &file),
    ));
    assert_eq!(
        copies_reported(directory, image, &document, &[UNPROVED], &file),
        1,
        "{requirement}: deciphered and left encoded"
    );
}

fn a_list_too_long_to_hold_is_told(requirement: &str, directory: &Path, image: &Path) {
    let input = directory.join("long-list-of-crypt-filters.pdf");
    let file = text_holding(
        b"nothing to find",
        "a stream whose filter is in a long list",
    );
    let listing = |others: usize, keys: &str, data: &[u8]| {
        let others = (0..others).fold(String::new(), |listed, other| {
            listed + &format!("/Named{other} << /CFM /V2 >> ")
        });
        pdf_whose_security_handler_is_written(
            Handler::AesOfRevision4,
            HandlerWritten::Changed("/CF << ", &format!("/CF << {others}/Last << /CFM /V2 >> ")),
            b"",
            &[
                Part::Plain(b"<< /Type /Catalog >>"),
                Part::Plain(&attachment(keys, "", ON_ITS_OWN_LINE, data)),
            ],
            Stored::Enciphered,
            Ending::StartOfTheCrossReferenceAndEndOfFile,
        )
    };
    let as_the_format_defines_it =
        "/Filter [/Crypt /FlateDecode] /DecodeParms [<< /Name /La#73t >> null]";
    let as_the_reference_reads_it =
        "/Type /EmbeddedFile /Filter /Crypt /DecodeParms <</Name/Last>>";
    let flated = enciphered_by(Handler::Rc4OfRevision3, &zlib(&file));
    let alone = enciphered_by(Handler::Rc4OfRevision3, &file);
    for (others, keys, data, is_deciphered) in [
        (30, as_the_format_defines_it, &flated, true),
        (31, as_the_format_defines_it, &flated, false),
        (64, as_the_reference_reads_it, &alone, true),
        (256, as_the_reference_reads_it, &alone, false),
    ] {
        let document = listing(others, keys, data);
        assert_eq!(
            copies_reported(directory, image, &document, &[UNPROVED], &file),
            usize::from(is_deciphered),
            "{requirement}: behind {others} others: {keys}"
        );
        let told = limits_named(image, &input, &document);
        assert!(
            told.contains(&"not-built".into()),
            "{requirement}: behind {others} others: {keys}: {told:?}"
        );
    }
}

fn a_file_attached_behind_many_names_of_crypt_filters_is_scanned(
    requirement: &str,
    directory: &Path,
    image: &Path,
) {
    const TIMES: usize = 40_000;
    let input = directory.join("many-names-of-crypt-filters.pdf");
    let file = text_holding(STREAM_BODY, "a file attached behind many names");
    let listed = "/A<<>>".repeat(TIMES);
    let names = "/Name/StdCF ".repeat(TIMES);
    for handler in [Handler::AesOfRevision4, Handler::AesOfRevision6] {
        let document = pdf_whose_security_handler_is_written(
            handler,
            HandlerWritten::Changed("/CF << ", &format!("/CF << {listed}")),
            b"",
            &[
                Part::Plain(b"<< /Type /Catalog >>"),
                Part::Plain(&attachment(
                    &format!("/Type /EmbeddedFile /Filter /Crypt /DecodeParms <<{names}>>"),
                    "",
                    ON_ITS_OWN_LINE,
                    b"x",
                )),
                Part::Stream {
                    dictionary: &format!("/Type /EmbeddedFile {FLATE}"),
                    data: &zlib(&file),
                },
            ],
            Stored::Enciphered,
            Ending::StartOfTheCrossReferenceAndEndOfFile,
        );
        write_file(&input, &document).unwrap();
        let scanned = native_scan(image, &[], &input).unwrap();
        assert_eq!(scanned["verdict"], "detected", "{requirement}: {handler:?}");
    }
}

fn an_encryption_programs_may_read_otherwise_is_told(
    requirement: &str,
    directory: &Path,
    image: &Path,
) {
    an_encryption_the_cross_reference_does_not_lead_to_is_told(requirement, directory, image);
    an_encryption_other_programs_may_not_find_is_told(requirement, directory, image);
    settings_of_an_encryption_the_format_reads_otherwise_are_told(requirement, directory, image);
}

fn an_encryption_the_cross_reference_does_not_lead_to_is_told(
    requirement: &str,
    directory: &Path,
    image: &Path,
) {
    let whole = quiet_encrypted_pdf(Ending::StartOfTheCrossReferenceAndEndOfFile);
    let behind_other_bytes = [b"not of the document\n".as_slice(), &whole].concat();
    let far_from_the_end = [whole.as_slice(), &[b' '; 1024]].concat();
    let started_again = [whole.as_slice(), b"startxref\n0\n"].concat();
    let named_before_the_hint_table = quiet_encrypted_pdf(Ending::SavedForTheWeb(
        LastTrailer::ReadFirstWithoutAnEncryption,
    ));
    let by_a_stream = quiet_encrypted_pdf(Ending::CrossReferenceStream);
    let changed = |from: &str, to: &str| with_each_last(&whole, &[(from, to)]);
    let handler_at = first_position_of(&whole, "3 0 obj");
    let listed = format!("{handler_at:010} 00000 n");
    let at_the_catalogue = format!("{:010} 00000 n", first_position_of(&whole, "1 0 obj"));
    let as_free = format!("{handler_at:010} 00000 f");
    let under_another_generation = format!("{handler_at:010} 00001 n");
    let table_at = first_position_of(&whole, "xref\n1 3");
    let start = format!("startxref\n{table_at}\n");
    let previous_is_itself = format!("/Prev {table_at} /Encrypt");
    let in_sections_that_never_end = [
        ("xref\n1 3", "xref\n5 3"),
        ("/Encrypt", previous_is_itself.as_str()),
    ];
    let encryption = "/Encrypt 3 0 R";
    for (case, document, is_named) in [
        ("whole", whole.clone(), false),
        (
            "by a stream told of at the line end before it",
            with_each_last(
                &by_a_stream,
                &[("\n4 0 obj\n<< /Type /XRef", "\n\n4 0 obj\n<< /Type /XRef")],
            ),
            false,
        ),
        ("by a stream", by_a_stream, false),
        (
            "only before the hint table",
            named_before_the_hint_table,
            true,
        ),
        (
            "in a string, before another",
            changed(encryption, "/Info (/Encrypt 3 0 R) /Encr#79pt 1 0 R"),
            true,
        ),
        (
            "inside another value",
            changed(encryption, "/Info << /Encrypt 3 0 R >>"),
            true,
        ),
        (
            "beside another",
            changed(encryption, "/Encrypt 3 0 R /Encrypt 1 0 R"),
            true,
        ),
        ("no start", changed(&start, "startxref\n0\n"), true),
        ("started again", started_again, true),
        (
            "at the catalogue",
            changed(&listed, &at_the_catalogue),
            true,
        ),
        ("as free", changed(&listed, &as_free), true),
        (
            "under another generation",
            changed(&listed, &under_another_generation),
            true,
        ),
        ("not listed", changed("xref\n1 3", "xref\n5 3"), true),
        (
            "not listed in sections that never end",
            with_each_last(&whole, &in_sections_that_never_end),
            true,
        ),
        ("behind other bytes", behind_other_bytes, true),
        ("far from the end", far_from_the_end, true),
    ] {
        let input = directory.join("an-encryption-to-confirm.pdf");
        write_file(&input, &document).unwrap();
        let case = format!("{requirement}: named {case}");
        finds_and_names(image, &input, &[], is_named, &case);
    }
}

const CHANGES_AROUND_THE_ENCRYPTION: [(&str, &str, &str, bool); 17] = [
    ("without white space", "startxref\n", "startxref", true),
    (
        "in a table of fewer rows than stated",
        "xref\n1 3",
        "xref\n1 4",
        true,
    ),
    ("without a root", "/Root 1 0 R", "", true),
    ("beyond the size", "/Size 4", "/Size 3", true),
    (
        "before a section that is none",
        "/Encrypt",
        "/Prev 5 /Encrypt",
        true,
    ),
    (
        "beside a trailer that names none",
        "startxref",
        "trailer\n<< /Root 1 0 R >>\nstartxref",
        true,
    ),
    (
        "beside a trailer that names it too",
        "startxref",
        "trailer\n<< /Root 1 0 R /Encrypt 3 0 R >>\nstartxref",
        false,
    ),
    (
        "beside a cross-reference stream that names none",
        "startxref",
        "9 0 obj\n<< /Ro#6ft 1 0 R /Length 0 >>\nstream\n\nendstream\nendobj\nstartxref",
        true,
    ),
    (
        "beside another object of its number",
        "startxref",
        "3 0 obj\n<< >>\nendobj\nstartxref",
        true,
    ),
    (
        "one white space too early",
        "xref\n1 3",
        " xref\n1 3",
        false,
    ),
    (
        "beside a row that places nothing",
        "xref\n1 3",
        "xref\n0 1\n0000000000 00000 n \n1 3",
        false,
    ),
    (
        "beside a row that leads to another object",
        "xref\n1 3",
        "xref\n0 1\n0000000009 00000 n \n1 3",
        true,
    ),
    (
        "beside a row beyond the size",
        "trailer\n<<",
        "4 1\n0000000000 65535 f \ntrailer\n<<",
        true,
    ),
    (
        "beside a trailer that may name none",
        "startxref",
        "trailer\n<< /Title [ >> ] /Root 1 0 R >>\nstartxref",
        true,
    ),
    (
        "beside an object that may have its number",
        "startxref",
        "3 0 %\nobj\n<< >>\nendobj\nstartxref",
        true,
    ),
    (
        "beside an object of its number inside another",
        "startxref",
        "9 0 obj\n<< >> 3 0 obj\n<< >>\nendobj\nstartxref",
        true,
    ),
    (
        "beside an object of another number",
        "startxref",
        "9 0 obj\n<< >>\nendobj\nstartxref",
        false,
    ),
];

fn an_encryption_other_programs_may_not_find_is_told(
    requirement: &str,
    directory: &Path,
    image: &Path,
) {
    let whole = quiet_encrypted_pdf(Ending::StartOfTheCrossReferenceAndEndOfFile);
    for (case, from, to, is_named) in CHANGES_AROUND_THE_ENCRYPTION {
        let input = directory.join("an-encryption-others-may-not-find.pdf");
        write_file(&input, &with_each_last(&whole, &[(from, to)])).unwrap();
        let case = format!("{requirement}: named {case}");
        finds_and_names(image, &input, &[], is_named, &case);
    }
}

const SETTINGS_READ_ALIKE: [(&str, Handler, &str, &str); 8] = [
    (
        "beside others",
        Handler::AesOfRevision4,
        "/V 4",
        "/Contact (a \\(b\\)) /Kept [<< /Mine 5 0 R >> null -1.5] /V 4",
    ),
    (
        "behind a comment",
        Handler::AesOfRevision4,
        "/V 4",
        "%of the format\n/V 4",
    ),
    (
        "with the streams' filter for attached files",
        Handler::AesOfRevision4,
        "/V 4",
        "/V 4 /EFF /StdCF",
    ),
    (
        "with a second filter",
        Handler::AesOfRevision4,
        "/CF <<",
        "/CF << /Mine << /CFM /V2 >>",
    ),
    (
        "without a filter of strings",
        Handler::AesOfRevision4,
        "/StrF /StdCF",
        "",
    ),
    (
        "without white space",
        Handler::AesOfRevision4,
        "/StmF /StdCF /StrF",
        "/StmF/StdCF/StrF",
    ),
    (
        "with a number in other digits",
        Handler::Rc4OfRevision3,
        "/Length 128",
        "/Length 0128",
    ),
    (
        "with keys by reference that do not count",
        Handler::AesOfRevision6,
        "/Perms <",
        "/Mine 5 0 R /Perms <",
    ),
];

const SETTINGS_READ_OTHERWISE: [(&str, Handler, &str, &str); 27] = [
    (
        "a key with an escape",
        Handler::AesOfRevision4,
        "/StmF",
        "/Stm#46",
    ),
    (
        "a filter's name with an escape",
        Handler::AesOfRevision4,
        "/StmF /StdCF",
        "/StmF /St#64CF",
    ),
    (
        "a method with an escape",
        Handler::AesOfRevision4,
        "/AESV2",
        "/AES#562",
    ),
    (
        "a key in a comment",
        Handler::AesOfRevision4,
        "/CF",
        "%/StmF /Identity\n/CF",
    ),
    (
        "a key in a string",
        Handler::AesOfRevision4,
        "/CF",
        "/Contact (/StmF /Identity) /CF",
    ),
    (
        "a key in another dictionary",
        Handler::AesOfRevision4,
        "/CF",
        "/Kept << /StmF /Identity >> /CF",
    ),
    (
        "a key as a value",
        Handler::AesOfRevision4,
        "/CF",
        "/SubFilter /StmF /Mine /Name /CF",
    ),
    (
        "the start of a longer key",
        Handler::AesOfRevision4,
        "/CF",
        "/StmFs /Identity /CF",
    ),
    (
        "a key given twice",
        Handler::AesOfRevision4,
        "/StmF /StdCF",
        "/StmF /StdCF /StmF /Identity",
    ),
    (
        "a filter given twice",
        Handler::AesOfRevision4,
        "/CF <<",
        "/CF << /StdCF << /CFM /V2 >>",
    ),
    (
        "a method given twice",
        Handler::AesOfRevision4,
        "/CFM /AESV2",
        "/CFM /AESV2 /CFM /V2",
    ),
    (
        "a filter by reference",
        Handler::AesOfRevision4,
        "/StmF /StdCF",
        "/StmF 1 0 R",
    ),
    (
        "permissions by reference",
        Handler::Rc4OfRevision3,
        "/P -4",
        "/P -4 0 R",
    ),
    (
        "the filters by reference",
        Handler::AesOfRevision4,
        "/CF <<",
        "/CF 1 0 R /Kept <<",
    ),
    (
        "a line end of two bytes",
        Handler::AesOfRevision4,
        "/StmF /StdCF",
        "/StmF\r\n/StdCF",
    ),
    (
        "a byte only some programs take for white space",
        Handler::AesOfRevision4,
        "/StmF /StdCF",
        "/StmF\0/StdCF",
    ),
    (
        "another filter for attached files",
        Handler::AesOfRevision4,
        "/V 4",
        "/V 4 /EFF /Identity",
    ),
    (
        "a filter that is not there",
        Handler::AesOfRevision4,
        "/StmF /StdCF",
        "/StmF /Mine",
    ),
    (
        "the filter of no cipher given one",
        Handler::AesOfRevision4,
        ">> >> /StmF /StdCF",
        ">> /Identity << /CFM /AESV2 >> >> /StmF /Identity",
    ),
    (
        "no method",
        Handler::AesOfRevision4,
        "/CFM /AESV2",
        "/CFM /None",
    ),
    (
        "the method of another version",
        Handler::AesOfRevision6,
        "/CFM /AESV3",
        "/CFM /AESV2",
    ),
    (
        "a version without filters",
        Handler::AesOfRevision4,
        "/V 4",
        "/V 2",
    ),
    (
        "a version with filters",
        Handler::Rc4OfRevision3,
        "/V 2",
        "/V 4",
    ),
    (
        "another handler",
        Handler::Rc4OfRevision3,
        "/Filter /Standard",
        "/Filter /Mine /SubFilter /Standard",
    ),
    (
        "an array closed as a dictionary",
        Handler::AesOfRevision4,
        "/CF",
        "/Kept [ >> /CF",
    ),
    (
        "a dictionary closed as an array",
        Handler::AesOfRevision4,
        "/StmF /StdCF",
        "/Kept << ] /StmF /StdCF /Kept [ >>",
    ),
    (
        "a stray mark for a value",
        Handler::AesOfRevision4,
        "/CF",
        "/Kept ) /CF",
    ),
];

fn settings_of_an_encryption_the_format_reads_otherwise_are_told(
    requirement: &str,
    directory: &Path,
    image: &Path,
) {
    let read_alike = SETTINGS_READ_ALIKE.map(|case| (case, false));
    let read_otherwise = SETTINGS_READ_OTHERWISE.map(|case| (case, true));
    let written_in_their_own_way = read_alike.into_iter().chain(read_otherwise).map(
        |((case, handler, from, to), is_named)| {
            (case, handler, HandlerWritten::Changed(from, to), is_named)
        },
    );
    let opened_to_two_keys = [Handler::AesOfRevision5, Handler::AesOfRevision6].map(|handler| {
        let written = HandlerWritten::OpenedByAnEmptyOwnerPasswordToAnotherKey;
        ("two keys", handler, written, true)
    });
    let as_usual =
        EVERY_HANDLER.map(|handler| ("as usual", handler, HandlerWritten::AsUsual, false));
    for (case, handler, written, is_named) in written_in_their_own_way
        .chain(opened_to_two_keys)
        .chain(as_usual)
    {
        let input = directory.join("settings-of-an-encryption.pdf");
        write_file(&input, &pdf_holding_an_unfiltered_file(handler, written)).unwrap();
        let case = format!("{requirement}: {handler:?} with {case}");
        finds_and_names(image, &input, &[], is_named, &case);
        let verdict = native_verdict(image, &input).unwrap().verdict;
        let expected = if is_named { "incomplete" } else { "clean" };
        assert_eq!(verdict, expected, "{case}");
    }
}

fn pdf_holding_an_unfiltered_file(handler: Handler, written: HandlerWritten<'_>) -> Vec<u8> {
    let parts = [
        Part::Plain(b"<< /Type /Catalog >>".as_slice()),
        Part::Stream {
            dictionary: "/Type /EmbeddedFile",
            data: &text_holding(b"nothing to find", "a quiet file"),
        },
    ];
    pdf_whose_security_handler_is_written(
        handler,
        written,
        b"",
        &parts,
        Stored::Enciphered,
        Ending::StartOfTheCrossReferenceAndEndOfFile,
    )
}

fn quiet_encrypted_pdf(ending: Ending) -> Vec<u8> {
    let quiet = zlib(&text_holding(b"nothing to find", "a quiet stream"));
    let parts = [
        Part::Plain(b"<< /Type /Catalog >>".as_slice()),
        Part::Stream {
            dictionary: "/Filter /FlateDecode",
            data: &quiet,
        },
    ];
    pdf_with_a_security_handler(
        Handler::Rc4OfRevision3,
        b"",
        &parts,
        Stored::Enciphered,
        ending,
    )
}

fn first_position_of(document: &[u8], sought: &str) -> usize {
    document
        .windows(sought.len())
        .position(|bytes| bytes == sought.as_bytes())
        .unwrap()
}

fn with_each_last(document: &[u8], changes: &[(&str, &str)]) -> Vec<u8> {
    let mut document_so_far = document.to_vec();
    for (from, to) in changes {
        let at = document_so_far
            .windows(from.len())
            .rposition(|bytes| bytes == from.as_bytes())
            .unwrap();
        document_so_far.splice(at..at + from.len(), to.bytes());
    }
    document_so_far
}

fn saved_for_the_web_it_is_deciphered(
    requirement: &str,
    directory: &Path,
    image: &Path,
    flated: &[u8],
) {
    let quiet = text_holding(b"nothing to find", "a quiet stream");
    for handler in EVERY_HANDLER {
        for last_trailer in [
            LastTrailer::WithoutAnEncryption,
            LastTrailer::NamingTheEncryptionWithoutAnId,
        ] {
            let case = format!("{requirement}: {handler:?}, {last_trailer:?}");
            let document = |password: &[u8], content: &[u8]| {
                pdf_with_a_security_handler(
                    handler,
                    password,
                    &[
                        Part::Plain(b"<< /Type /Catalog >>"),
                        Part::Stream {
                            dictionary: "/Filter /FlateDecode",
                            data: &zlib(content),
                        },
                    ],
                    Stored::Enciphered,
                    Ending::SavedForTheWeb(last_trailer),
                )
            };
            let found = objects(directory, image, &document(b"", flated), &[]);
            assert_eq!(
                holding(&found, flated).map(detections),
                Some(vec!["Test.Stream.UNOFFICIAL".to_owned()]),
                "{case}"
            );
            for (password, verdict, not_scanned) in [
                (b"".as_slice(), "clean", [].as_slice()),
                (b"secret", "incomplete", ["encrypted-document"].as_slice()),
            ] {
                let input = directory.join("saved-for-the-web.pdf");
                write_file(&input, &document(password, &quiet)).unwrap();
                let native = native_verdict(image, &input).unwrap();
                assert_eq!(native.verdict, verdict, "{case}");
                assert_eq!(native.not_scanned, not_scanned, "{case}");
            }
        }
    }
}

fn without_a_trailer_read_nothing_is_deciphered(
    requirement: &str,
    directory: &Path,
    image: &Path,
    flated: &[u8],
) {
    let flated_stream = zlib(flated);
    let without_a_trailer_read = [
        Part::Plain(b"<< /Type /Catalog >>"),
        Part::Stream {
            dictionary: "/Filter /FlateDecode",
            data: &flated_stream,
        },
    ];
    for (stored, decoded_found) in [(Stored::Enciphered, false), (Stored::InTheClear, true)] {
        let pdf = pdf_with_a_security_handler(
            Handler::Rc4OfRevision2,
            b"",
            &without_a_trailer_read,
            stored,
            Ending::NoEndOfFileMark,
        );
        let found = objects(directory, image, &pdf, &[]);
        assert_eq!(
            holding(&found, flated).is_some(),
            decoded_found,
            "{requirement}: {stored:?} with no %%EOF"
        );
    }
}

#[test]
fn an_encrypted_pdfs_object_streams_read_again_give_the_same_plaintext_however_little_is_held() {
    const MEMBERS: usize = 12;
    const LINES_OF_A_MEMBER: usize = 10_000;
    let directory = scratch_directory("pdf-encrypted-read-again").unwrap();
    let databases = directory.join("databases");
    std::fs::create_dir(&databases).unwrap();
    let mut members = String::new();
    let mut offsets = String::new();
    let mut hashes = String::new();
    for member in 0..MEMBERS {
        let padding: String = (0..LINES_OF_A_MEMBER).fold(String::new(), |mut lines, line| {
            write!(lines, "{member} {line};").unwrap();
            lines
        });
        let body = format!("<</OpenAction [{} 0 R] /Note ({padding})>>\n", 500 + member);
        write!(offsets, "{} {} ", 1_000 + member, members.len()).unwrap();
        writeln!(
            hashes,
            "{}:{}:Test.Member{member:02}",
            sha256(body.as_bytes()),
            body.len()
        )
        .unwrap();
        members.push_str(&body);
    }
    write!(offsets, "{} {} ", 1_000 + MEMBERS, members.len()).unwrap();
    members.push_str("<</Type /Filler>>");
    write_file(&databases.join("types.ftm"), FILE_TYPES.as_bytes()).unwrap();
    write_file(&databases.join("members.hsb"), hashes.as_bytes()).unwrap();
    let image = compile(&databases, &directory, "loose").unwrap().image;
    let every_member: Vec<String> = (0..MEMBERS)
        .map(|member| format!("Test.Member{member:02}.UNOFFICIAL"))
        .collect();
    let plain = format!("{offsets}{members}").into_bytes();
    let unfiltered = format!("/Type/ObjStm /N {} /First {}", MEMBERS + 1, offsets.len());
    let partly_decoded = format!("{unfiltered} /Filter [/FlateDecode /JPXDecode]");
    let flated = zlib(&plain);
    let input = directory.join("input.pdf");

    for handler in [
        Handler::Rc4OfRevision3,
        Handler::AesOfRevision4,
        Handler::AesOfRevision6,
    ] {
        for (dictionary, data) in [(&unfiltered, &plain), (&partly_decoded, &flated)] {
            let pdf = encrypted_pdf(handler, b"", &[Part::Stream { dictionary, data }]);
            write_file(&input, &pdf).unwrap();
            for (produced, reading) in [("unbounded", "unbounded"), ("0B", "64KiB")] {
                let scanned = native_scan(
                    &image,
                    &[
                        "--matching.every-match=true",
                        &format!("--memory.produced-bytes={produced}"),
                        &format!("--memory.container-reading={reading}"),
                    ],
                    &input,
                )
                .unwrap();
                let mut found: Vec<String> = scanned["detections"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|detection| detection["name"].as_str().unwrap().to_owned())
                    .collect();
                found.sort();
                assert_eq!(
                    found, every_member,
                    "{handler:?}, {dictionary}, holding {produced} and {reading}: {scanned}"
                );
            }
        }
    }
}

const APPLICATION_TYPE: &str = "/Subtype /application#2Foctet-stream";
const FLATE: &str = "/Filter /FlateDecode";
const ON_ITS_OWN_LINE: &str = "\nstream\r\n";
const UNPROVED: &str = "--unproved-extra-content";
const EVERY_MATCH: &str = "--matching.every-match=true";

fn copies_reported(
    directory: &Path,
    image: &Path,
    document: &[u8],
    options: &[&str],
    file: &[u8],
) -> usize {
    objects(directory, image, document, options)
        .iter()
        .filter(|object| object["sha256"] == sha256(file))
        .count()
}

fn attachment(first_keys: &str, last_keys: &str, before_the_data: &str, data: &[u8]) -> Vec<u8> {
    let after_the_length = if last_keys.is_empty() { "" } else { " " };
    [
        format!(
            "<< {first_keys} /Length {}{after_the_length}{last_keys}>>{before_the_data}",
            data.len()
        )
        .as_bytes(),
        data,
        b"\r\nendstream",
    ]
    .concat()
}

fn attachments_the_reference_starts_reading_in_the_wrong_place(
    file: &[u8],
) -> Vec<(Vec<u8>, &'static str)> {
    const DESCRIBED: &str = "/Desc (a stream of bytes)";
    const ENDING_AT_ONCE: &str = "/Desc (a streamendstream)";
    let flated = zlib(file);
    let hexed = hex(&flated);
    vec![
        (
            attachment(
                &format!("{APPLICATION_TYPE} {FLATE}"),
                "",
                ON_ITS_OWN_LINE,
                &flated,
            ),
            "its type first",
        ),
        (
            attachment(FLATE, APPLICATION_TYPE, ON_ITS_OWN_LINE, &flated),
            "its type last",
        ),
        (
            attachment(
                &format!("{FLATE} /Length {}{APPLICATION_TYPE}", flated.len()),
                "",
                ON_ITS_OWN_LINE,
                &flated,
            ),
            "its length before its type",
        ),
        (
            attachment(
                &format!("{DESCRIBED} {FLATE}"),
                "",
                ON_ITS_OWN_LINE,
                &flated,
            ),
            "described",
        ),
        (
            attachment(
                &format!("{ENDING_AT_ONCE} {FLATE}"),
                "",
                ON_ITS_OWN_LINE,
                &flated,
            ),
            "read as empty",
        ),
        (
            attachment(
                &format!("{APPLICATION_TYPE} /Filter [/ASCIIHexDecode /FlateDecode]"),
                "",
                ON_ITS_OWN_LINE,
                &hexed,
            ),
            "decoded twice",
        ),
        (
            attachment(APPLICATION_TYPE, "", ON_ITS_OWN_LINE, file),
            "not compressed",
        ),
    ]
}

fn attachments_whose_syntax_the_reference_does_not_follow(
    file: &[u8],
) -> Vec<(Vec<u8>, &'static str)> {
    let flated = zlib(file);
    let hexed = hex(file);
    let hexed_in_lines: Vec<u8> = hexed
        .chunks(60)
        .flat_map(|line| line.iter().copied().chain(*b"\n"))
        .collect();
    let rows: Vec<u8> = file
        .chunks(8)
        .flat_map(|row| std::iter::once(0).chain(row.iter().copied()))
        .collect();
    let of_type = |keys: &str| format!("{APPLICATION_TYPE} {keys}");
    let written = |keys: &str, data: &[u8]| attachment(keys, "", ON_ITS_OWN_LINE, data);
    vec![
        (
            written(
                &format!("/Params << /CheckSum <00112233445566778899AABBCCDDEEFF> >> {FLATE}"),
                &flated,
            ),
            "a check sum before its filter, as qpdf writes it",
        ),
        (
            written(&format!("/Desc (a >> b) {FLATE}"), &flated),
            "a string that holds a dictionary's end",
        ),
        (
            written(&format!("/Desc (endobj) {FLATE}"), &flated),
            "a string that holds an object's end",
        ),
        (
            written(&of_type("/Filter 3 0 R"), &flated),
            "its filter in another object",
        ),
        (
            written(&of_type("/Filter [/Crypt /FlateDecode]"), &flated),
            "a cipher that changes nothing",
        ),
        (
            written(
                &format!("{FLATE} /DecodeParms << /Predictor 12 /Columns 8 >>"),
                &zlib(&rows),
            ),
            "rows predicted from one another",
        ),
        (
            written("/Filter /ASCIIHexDecode", &hexed_in_lines),
            "hexadecimal in lines",
        ),
        (
            attachment(
                &of_type("/Filter /ASCIIHexDecode"),
                "",
                " % a stream\nstream\n",
                &hexed,
            ),
            "a comment before the keyword",
        ),
        (
            attachment(&of_type(FLATE), "", "\nstream \t\n", &flated),
            "white space after the keyword",
        ),
        (
            attachment(&of_type(FLATE), "", "\nstream\r", &flated),
            "a lone carriage return after the keyword",
        ),
    ]
}

#[test]
fn a_pdf_stream_is_scanned_as_its_decoded_data_wherever_the_reference_starts_reading_it() {
    const REQUIREMENT: &str =
        "A PDF Stream Is Scanned As Its Decoded Data, Wherever The Reference Starts Reading It";
    let (directory, compiled) = databases("pdf-attachments");
    let file = text_holding(STREAM_BODY, &"a file attached to a document, ".repeat(9));
    let input = directory.join("attached.pdf");
    let native = |document: &[u8], settings: &[&str]| {
        write_file(&input, document).unwrap();
        native_scan(&compiled.image, settings, &input).unwrap()
    };
    let copies_in = |document: &[u8], options: &[&str]| {
        copies_reported(&directory, &compiled.image, document, options, &file)
    };
    for (attached, case) in attachments_the_reference_starts_reading_in_the_wrong_place(&file)
        .into_iter()
        .chain(attachments_whose_syntax_the_reference_does_not_follow(
            &file,
        ))
    {
        let document = pdf(&[b"<< /Type /Catalog >>", &attached, b"/FlateDecode"]);
        let scanned = native(&document, &[EVERY_MATCH]);
        assert!(
            scanned["detections"]
                .as_array()
                .unwrap()
                .iter()
                .any(|detection| detection["name"] == "Test.Stream.UNOFFICIAL"),
            "{REQUIREMENT}: {case}: {scanned}"
        );
        assert_eq!(
            scanned["findings"],
            serde_json::json!([]),
            "{REQUIREMENT}: {case}"
        );
        assert_eq!(copies_in(&document, &[]), 0, "{REQUIREMENT}: {case}");
        assert_eq!(
            copies_in(&document, &[UNPROVED]),
            1,
            "{REQUIREMENT}: {case}"
        );
        let left_out = native(
            &document,
            &[EVERY_MATCH, "--limits.extra-content-objects=0"],
        );
        assert!(
            left_out["findings"]
                .as_array()
                .unwrap()
                .iter()
                .any(|finding| finding["limit"] == "extra-content-objects"),
            "{REQUIREMENT}: {case}: {left_out}"
        );
    }

    an_attachment_read_from_the_right_place_is_scanned_once(REQUIREMENT);
    only_a_damaged_attachment_is_named(REQUIREMENT);
    what_a_stream_holds_beside_its_data_is_named(REQUIREMENT);
    a_stream_is_read_to_the_length_its_dictionary_gives(REQUIREMENT);
    an_attachment_in_an_encrypted_pdf_is_deciphered(REQUIREMENT);
    a_stream_of_an_unknown_length_leaves_out_the_line_end_that_closes_it(REQUIREMENT);
    a_misplaced_stream_leaves_the_files_the_reference_reaches_their_limit(REQUIREMENT);
    what_cannot_be_read_of_a_stream_is_named(REQUIREMENT);
    more_filters_than_are_kept_are_named(REQUIREMENT);
    a_limit_on_one_stream_leaves_the_document_scanned(REQUIREMENT);
    a_number_given_twice_is_read_as_each_object_that_has_it(REQUIREMENT);
    what_no_object_read_accounts_for_is_named(REQUIREMENT);
    a_dictionary_that_disagrees_with_itself_is_read_each_way(REQUIREMENT);
    what_the_reference_reads_as_damaged_is_named_where_nothing_else_is_read(REQUIREMENT);
    an_object_is_read_as_the_number_a_table_gives_it(REQUIREMENT);
    a_file_is_attached_however_it_is_referred_to(REQUIREMENT);
    an_attached_file_is_scanned_whatever_it_claims_to_be(REQUIREMENT);
    a_prediction_is_read_from_every_value_the_format_allows(REQUIREMENT);
    base_85_data_runs_to_its_own_end(REQUIREMENT);
}

#[test]
fn a_pdf_stream_is_read_by_every_length_parameter_and_member_it_may_mean() {
    const REQUIREMENT: &str =
        "A PDF Stream Is Scanned As Its Decoded Data, Wherever The Reference Starts Reading It";
    data_is_followed_to_the_end_its_length_states(REQUIREMENT);
    what_a_decoder_does_not_reach_is_read_or_named(REQUIREMENT);
    a_length_that_cannot_be_settled_is_read_or_named(REQUIREMENT);
    filters_that_may_be_none_are_read_or_named(REQUIREMENT);
    objects_only_a_table_or_a_member_gives_are_read(REQUIREMENT);
    members_the_document_may_mean_are_read_or_named(REQUIREMENT);
    many_objects_beside_an_image_are_read_within_little_memory(REQUIREMENT);
    an_end_no_length_reaches_past_is_certain(REQUIREMENT);
    shorter_data_of_a_stream_nothing_attaches_is_scanned(REQUIREMENT);
    an_end_a_length_may_reach_past_is_named(REQUIREMENT);
    a_compressed_stream_is_read_to_a_certain_end(REQUIREMENT);
    a_reading_that_is_not_certain_is_named(REQUIREMENT);
    white_space_and_a_keyword_cut_short_around_the_data_name_nothing(REQUIREMENT);
    data_holding_the_words_that_end_it_is_named(REQUIREMENT);
}

#[test]
fn a_pdf_stream_is_the_references_reading_only_where_its_bytes_are_the_same() {
    const REQUIREMENT: &str =
        "A PDF Stream Is Scanned As Its Decoded Data, Wherever The Reference Starts Reading It";
    an_attached_file_is_found_by_its_own_bytes_whatever_else_it_is(REQUIREMENT);
    data_is_read_from_every_place_it_may_start(REQUIREMENT);
    an_object_stream_is_read_only_with_its_doubts(REQUIREMENT);
    data_without_its_mark_or_past_it_is_named(REQUIREMENT);
    bytes_the_reference_gives_otherwise_are_read_again(REQUIREMENT);
    a_reading_refused_after_it_gave_bytes_is_named(REQUIREMENT);
}

fn more_filters_than_are_kept_are_named(requirement: &str) {
    const MORE_THAN_KEPT: usize = 65;
    let (directory, compiled) = databases("pdf-streams-of-many-filters");
    let input = directory.join("many-filters.pdf");
    let filters = "/AHx ".repeat(MORE_THAN_KEPT);
    let attached = attachment(
        &format!("{APPLICATION_TYPE} /Filter [{filters}]"),
        "",
        ON_ITS_OWN_LINE,
        b"41>",
    );
    write_file(&input, &pdf(&[b"<< /Type /Catalog >>", &attached])).unwrap();
    let scanned = native_scan(&compiled.image, &[], &input).unwrap();
    assert_eq!(
        scanned["findings"][0]["limit"], "not-built",
        "{requirement}: {scanned}"
    );
}

fn what_cannot_be_read_of_a_stream_is_named(requirement: &str) {
    let (directory, compiled) = databases("pdf-streams-not-read");
    let input = directory.join("not-read.pdf");
    let quiet = zlib(&text_holding(b"nothing", &"a quiet file, ".repeat(9)));
    let damaged = &quiet[..quiet.len() / 2];
    for (keys, last_keys, data, limit, case) in [
        (
            FLATE,
            "/Desc (a>>stream\nendstream)",
            damaged,
            "damaged-structure",
            "damage behind a string that holds a stream",
        ),
        (
            "/Filter /ASCIIHexDecode",
            APPLICATION_TYPE,
            b"41 42 not hexadecimal",
            "damaged-structure",
            "text no filter reads",
        ),
        (
            "/Filter /LZWDecode",
            "/Filter /FlateDecode",
            &quiet,
            "damaged-structure",
            "two filter keys that disagree",
        ),
        (
            "/Filter /BrotliDecode",
            "",
            &quiet,
            "not-built",
            "a filter Debar does not know",
        ),
        (
            "/Filter 9 0 R",
            "",
            &quiet,
            "not-built",
            "a filter in an object the document lacks",
        ),
        (
            FLATE,
            "/DecodeParms << /Predictor 2 /BitsPerComponent 4 >>",
            &quiet,
            "not-built",
            "a prediction Debar does not undo",
        ),
        (
            "/Filter /LZWDecode",
            "/DecodeParms << /EarlyChange 0 >>",
            &quiet,
            "not-built",
            "codes that lengthen late",
        ),
        (
            FLATE,
            "/Desc (never closed",
            &quiet,
            "damaged-structure",
            "a dictionary that never ends",
        ),
        (
            "/Filter [/Crypt /FlateDecode]",
            "/DecodeParms [<< /Name /Other >> null]",
            &quiet,
            "not-built",
            "a cipher of its own",
        ),
    ] {
        let attached = attachment(keys, last_keys, ON_ITS_OWN_LINE, data);
        write_file(&input, &pdf(&[b"<< /Type /Catalog >>", &attached])).unwrap();
        let scanned = native_scan(&compiled.image, &[], &input).unwrap();
        assert_eq!(
            scanned["findings"][0]["limit"], limit,
            "{requirement}: {case}: {scanned}"
        );
    }
}

const FILE_SPECIFICATION: &str = "<< /Type /Filespec /F (file) /EF << /F 5 0 R >> >>";
const BEFORE_THE_HEAD: &[u8] = b"@";

fn with_a_table(objects: &[(u32, &[u8])]) -> Vec<u8> {
    let mut document = b"%PDF-1.7\n".to_vec();
    let mut starts = std::collections::BTreeMap::new();
    for (number, object) in objects {
        let marked = object
            .windows(BEFORE_THE_HEAD.len())
            .position(|window| window == BEFORE_THE_HEAD);
        if let Some(at) = marked {
            starts.insert(*number, document.len() + at);
            document.extend_from_slice(&object[..at]);
            document.extend_from_slice(&object[at + BEFORE_THE_HEAD.len()..]);
        } else {
            document.extend_from_slice(object);
        }
    }
    let table = document.len();
    let size = starts.keys().max().unwrap() + 1;
    let mut written = format!("xref\n0 {size}\n0000000000 65535 f \n");
    for number in 1..size {
        match starts.get(&number) {
            Some(start) => writeln!(written, "{start:010} 00000 n ").unwrap(),
            None => writeln!(written, "0000000000 65535 f ").unwrap(),
        }
    }
    writeln!(
        written,
        "trailer\n<< /Size {size} /Root 1 0 R >>\nstartxref\n{table}\n%%EOF"
    )
    .unwrap();
    document.extend_from_slice(written.as_bytes());
    document
}

fn numbered(number: u32, object: &[u8]) -> Vec<u8> {
    [
        format!("@{number} 0 obj\n").as_bytes(),
        object,
        b"\nendobj\n",
    ]
    .concat()
}

fn attached_and_beside(attached: &[u8], beside: &[(u32, &[u8])]) -> Vec<u8> {
    let catalog = numbered(1, b"<< /Type /Catalog >>");
    let named = numbered(4, FILE_SPECIFICATION.as_bytes());
    let mut objects: Vec<(u32, &[u8])> = vec![(1, &catalog), (4, &named)];
    objects.extend_from_slice(beside);
    objects.push((5, attached));
    with_a_table(&objects)
}

fn attachments_of_which_any_object_may_be_meant(file: &[u8]) -> Vec<(Vec<u8>, &'static str)> {
    let flated = zlib(file);
    let typed = |keys: &str| {
        attachment(
            &format!("{APPLICATION_TYPE} {keys}"),
            "",
            ON_ITS_OWN_LINE,
            &flated,
        )
    };
    let whole = numbered(5, &typed(FLATE));
    let by_reference = numbered(5, &typed("/Filter 6 0 R"));
    let filter = numbered(6, b"/FlateDecode");
    let misleading = numbered(
        5,
        &typed(&format!("/Desc (endobj 7 0 obj >> stream ) {FLATE}")),
    );
    let head = |head: &str| [head.as_bytes(), &typed(FLATE), b"\nendobj\n"].concat();
    vec![
        (
            attached_and_beside(
                &by_reference,
                &[(6, &filter), (0, b"6 0 obj null endobj\n")],
            ),
            "a later object of the filter's number the table does not list",
        ),
        (
            attached_and_beside(
                &by_reference,
                &[
                    (6, &filter),
                    (0, b"8 0 obj (endobj 6 0 obj null endobj) endobj\n"),
                ],
            ),
            "an object of the filter's number in a string",
        ),
        (
            attached_and_beside(
                &by_reference,
                &[(6, &numbered(6, b"null")), (0, b"6 0 obj /FlateDecode endobj\n")],
            ),
            "a later object of the filter's number, where the table lists another",
        ),
        (
            attached_and_beside(
                &by_reference,
                &[
                    (6, &filter),
                    (0, b"16777222 0 obj /ASCIIHexDecode endobj\n"),
                ],
            ),
            "an object whose number ends in the bits of the filter's",
        ),
        (
            attached_and_beside(
                &by_reference,
                &[(0, b"8 0 obj << /Length 27 >> stream\n6 0 obj /FlateDecode endobj\nendstream endobj\n")],
            ),
            "an object in the data of another",
        ),
        (
            attached_and_beside(&whole, &[(0, b"99 0 obj\n")]),
            "an object before it that never ends",
        ),
        (
            attached_and_beside(&whole, &[(0, b"% 99 0 obj\n")]),
            "the head of an object in a comment before it",
        ),
        (
            attached_and_beside(&misleading, &[(0, b"99 0 obj\n(\nendobj\n")]),
            "a string before it that never closes",
        ),
        (
            attached_and_beside(&head("@5 %a\n0 obj "), &[]),
            "a comment in its head",
        ),
        (
            attached_and_beside(&head("@5\x0b0\x0bobj "), &[]),
            "vertical tabs in its head",
        ),
        (
            attached_and_beside(&head("@5 % 3 (\n0 % 9\nobj% <<\n"), &[]),
            "comments all through its head",
        ),
        (
            attached_and_beside(&head("endobj@5 0 obj"), &[]),
            "a keyword its head is glued to",
        ),
        (
            attached_and_beside(&head("@5\x000\x00obj "), &[]),
            "null bytes in its head",
        ),
        (
            pdf(&[b"<< /Type /Catalog >>", b"<< >> 8 0 obj (", &typed(FLATE)]),
            "no table, and an object before it that never ends",
        ),
    ]
}

fn attachments_of_a_cross_reference_stream(
    file: &[u8],
    key_of_the_widths: &str,
    head_of_the_filter: u32,
) -> Vec<u8> {
    let attached = attachment(
        &format!("{APPLICATION_TYPE} /Filter 6 0 R"),
        "",
        ON_ITS_OWN_LINE,
        &zlib(file),
    );
    let mut document = b"%PDF-1.7\n".to_vec();
    let mut rows = vec![0u8; 5];
    for (number, object) in (1..).zip([
        FILE_SPECIFICATION.as_bytes(),
        b"null",
        b"null",
        b"null",
        &attached,
        b"/FlateDecode",
    ]) {
        rows.push(1);
        rows.extend_from_slice(&u32::try_from(document.len()).unwrap().to_be_bytes());
        let head = if number == 6 {
            head_of_the_filter
        } else {
            number
        };
        document.extend_from_slice(format!("{head} 0 obj\n").as_bytes());
        document.extend_from_slice(object);
        document.extend_from_slice(b"\nendobj\n");
    }
    document.extend_from_slice(b"6 0 obj\n/ASCIIHexDecode\nendobj\n");
    let table = document.len();
    let predicted: Vec<u8> = std::iter::once(&[0u8; 5][..])
        .chain(rows.as_chunks::<5>().0.iter().map(<[u8; 5]>::as_slice))
        .collect::<Vec<_>>()
        .windows(2)
        .flat_map(|pair| {
            std::iter::once(2).chain(
                pair[1]
                    .iter()
                    .zip(pair[0])
                    .map(|(byte, above)| byte.wrapping_sub(*above))
                    .collect::<Vec<u8>>(),
            )
        })
        .collect();
    let entries = zlib(&predicted);
    document.extend_from_slice(
        format!(
            "7 0 obj\n<< /Type /XRef /Size 7 {key_of_the_widths} [1 4 0] /Root 1 0 R {FLATE} /DecodeParms << /Predictor 12 /Columns 5 >> /Length {} >>\nstream\n",
            entries.len()
        )
        .as_bytes(),
    );
    document.extend_from_slice(&entries);
    document
        .extend_from_slice(format!("\nendstream\nendobj\nstartxref\n{table}\n%%EOF\n").as_bytes());
    document
}

fn a_number_given_twice_is_read_as_each_object_that_has_it(requirement: &str) {
    let (directory, compiled) = databases("pdf-objects-listed");
    let input = directory.join("listed.pdf");
    let file = text_holding(STREAM_BODY, &"a file attached to a document, ".repeat(9));
    let mut documents = attachments_of_which_any_object_may_be_meant(&file);
    documents.push((
        attachments_of_a_cross_reference_stream(&file, "/W", 6),
        "a later object of the filter's number a cross-reference stream does not list",
    ));
    for (document, case) in documents {
        write_file(&input, &document).unwrap();
        let scanned = native_scan(&compiled.image, &[EVERY_MATCH], &input).unwrap();
        assert_eq!(
            scanned["detections"][0]["name"], "Test.Stream.UNOFFICIAL",
            "{requirement}: {case}: {scanned}"
        );
        assert_eq!(
            copies_reported(&directory, &compiled.image, &document, &[UNPROVED], &file),
            1,
            "{requirement}: {case}"
        );
    }
    more_objects_of_one_number_than_are_read_are_named(requirement, &input, &compiled);
    more_readings_of_several_references_than_are_scanned_are_named(requirement, &input, &compiled);
}

fn more_objects_of_one_number_than_are_read_are_named(
    requirement: &str,
    input: &Path,
    compiled: &CompiledImage,
) {
    const READ_BY_EACH: usize = 16;
    let quiet = zlib(&text_holding(b"nothing", &"a quiet file, ".repeat(9)));
    let attached = attachment(
        &format!("{APPLICATION_TYPE} {FLATE} /DecodeParms << /Columns 3 0 R >>"),
        "",
        ON_ITS_OWN_LINE,
        &quiet,
    );
    for (claimants, verdict) in [(READ_BY_EACH, "clean"), (READ_BY_EACH + 1, "incomplete")] {
        let mut document = pdf(&[b"<< /Type /Catalog >>", &attached]);
        for claimant in 0..claimants {
            write!(document, "3 0 obj\n{}\nendobj\n", 100 + claimant).unwrap();
        }
        write_file(input, &document).unwrap();
        let scanned = native_scan(&compiled.image, &[], input).unwrap();
        let limits: Vec<&Value> = scanned["findings"]
            .as_array()
            .unwrap()
            .iter()
            .map(|finding| &finding["limit"])
            .collect();
        assert_eq!(
            limits.contains(&&serde_json::json!("damaged-structure")),
            verdict == "incomplete",
            "{requirement}: {claimants} objects of one number: {scanned}"
        );
    }
}

fn more_readings_of_several_references_than_are_scanned_are_named(
    requirement: &str,
    input: &Path,
    compiled: &CompiledImage,
) {
    const DIVIDED_BY_EVERY_WIDTH_TRIED: usize = 5040;
    let quiet = zlib(&vec![b'q'; DIVIDED_BY_EVERY_WIDTH_TRIED]);
    let twice_ended = [&quiet[..], b"\nendstream"].concat();
    let attached = [
        format!(
            "<< {APPLICATION_TYPE} {FLATE} /DecodeParms << /Predictor 2 /Columns 3 0 R >> \
             /Length 4 0 R >>\nstream\n"
        )
        .as_bytes(),
        &twice_ended,
        b"\nendstream",
    ]
    .concat();
    for (widths, verdict) in [(8, "clean"), (9, "incomplete")] {
        let mut document = pdf(&[b"<< /Type /Catalog >>", &attached]);
        for width in 1..=widths {
            write!(document, "3 0 obj\n{width}\nendobj\n").unwrap();
        }
        for length in [quiet.len(), twice_ended.len()] {
            write!(document, "4 0 obj\n{length}\nendobj\n").unwrap();
        }
        write_file(input, &document).unwrap();
        let scanned = native_scan(&compiled.image, &[], input).unwrap();
        assert_eq!(
            scanned["verdict"], verdict,
            "{requirement}: {widths} widths of two lengths: {scanned}"
        );
    }
}

fn what_no_object_read_accounts_for_is_named(requirement: &str) {
    let (directory, compiled) = databases("pdf-streams-of-no-object");
    let input = directory.join("no-object.pdf");
    let quiet = zlib(&text_holding(b"nothing", &"a quiet file, ".repeat(9)));
    let attached = attachment(
        &format!("{APPLICATION_TYPE} {FLATE}"),
        "",
        ON_ITS_OWN_LINE,
        &quiet,
    );
    for (head, verdict, case) in [
        ("5 0 obj\n", "clean", "the head the format defines"),
        ("5 0 OBJ\n", "incomplete", "a keyword of another case"),
        ("5 0 ob\n", "incomplete", "a keyword cut short"),
        ("5 0 obj\nnull ", "incomplete", "another value before it"),
    ] {
        let mut document = pdf(&[b"<< /Type /Catalog >>"]);
        document.extend_from_slice(head.as_bytes());
        document.extend_from_slice(&attached);
        document.extend_from_slice(b"\nendobj\n");
        write_file(&input, &document).unwrap();
        let scanned = native_scan(&compiled.image, &[], &input).unwrap();
        assert_eq!(
            scanned["verdict"], verdict,
            "{requirement}: {case}: {scanned}"
        );
    }
}

fn a_dictionary_that_disagrees_with_itself_is_read_each_way(requirement: &str) {
    let (directory, compiled) = databases("pdf-streams-of-two-keys");
    let input = directory.join("two-keys.pdf");
    let file = text_holding(STREAM_BODY, &"a file attached to a document, ".repeat(9));
    let flated = zlib(&file);
    let hexed = hex(&file);
    let predicted = zlib(&[&[0u8][..], &file].concat());
    let row = file.len();
    let predictor = format!("<< /Predictor 12 /Columns {row} >>");
    for (keys, last_keys, data, case) in [
        (
            "/Filter null",
            String::from(FLATE),
            &flated,
            "a filter beside none",
        ),
        (
            FLATE,
            String::from("/Filter null"),
            &flated,
            "none beside a filter",
        ),
        (
            "/Filter /ASCIIHexDecode",
            String::from("/Filter /RunLengthDecode"),
            &hexed,
            "two filters",
        ),
        (
            "/Filter /RunLengthDecode",
            String::from("/Filter /ASCIIHexDecode"),
            &hexed,
            "two filters, the other way round",
        ),
        (
            FLATE,
            format!("/DecodeParms null /DP {predictor}"),
            &predicted,
            "parameters by the short key beside none",
        ),
        (
            "/Filter null",
            String::from("/F /FlateDecode"),
            &flated,
            "a filter by the short key beside none",
        ),
        (
            FLATE,
            format!("/DecodeParms {predictor} /DecodeParms null"),
            &predicted,
            "no parameters after some",
        ),
    ] {
        let attached = attachment(
            &format!("{APPLICATION_TYPE} {keys}"),
            &last_keys,
            ON_ITS_OWN_LINE,
            data,
        );
        let document = pdf(&[b"<< /Type /Catalog >>", &attached]);
        write_file(&input, &document).unwrap();
        let scanned = native_scan(&compiled.image, &[EVERY_MATCH], &input).unwrap();
        assert_eq!(
            scanned["detections"][0]["name"], "Test.Stream.UNOFFICIAL",
            "{requirement}: {case}: {scanned}"
        );
    }
    let quiet = zlib(&text_holding(b"nothing", &"a quiet file, ".repeat(9)));
    let attached = attachment(
        &format!("{APPLICATION_TYPE} {FLATE} /Length 3"),
        "",
        ON_ITS_OWN_LINE,
        &quiet,
    );
    write_file(&input, &pdf(&[b"<< /Type /Catalog >>", &attached])).unwrap();
    let scanned = native_scan(&compiled.image, &[], &input).unwrap();
    assert_eq!(
        scanned["findings"][0]["limit"], "damaged-structure",
        "{requirement}: two lengths that disagree: {scanned}"
    );
}

fn what_the_reference_reads_as_damaged_is_named_where_nothing_else_is_read(requirement: &str) {
    let (directory, compiled) = databases("pdf-streams-damaged-and-not-read-again");
    let input = directory.join("damaged.pdf");
    let mut damaged = zlib(&text_holding(b"nothing", &"a quiet file, ".repeat(9)));
    damaged.truncate(damaged.len() / 2);
    let attached = attachment(
        &format!("{APPLICATION_TYPE} {FLATE}"),
        "",
        ON_ITS_OWN_LINE,
        &damaged,
    );
    write_file(&input, &pdf(&[b"<< /Type /Catalog >>", &attached])).unwrap();
    for memory in ["1KiB", "2KiB", "4KiB", "64MiB"] {
        let given = format!("--memory.extra-content={memory}");
        let scanned = native_scan(&compiled.image, &[given.as_str()], &input).unwrap();
        let limits: Vec<&Value> = scanned["findings"]
            .as_array()
            .unwrap()
            .iter()
            .map(|finding| &finding["limit"])
            .collect();
        assert!(
            limits.contains(&&serde_json::json!("damaged-structure")),
            "{requirement}: damage at {memory}: {scanned}"
        );
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Expected {
    Found,
    Named,
    NotBuilt,
}

const COLUMN_BY_COLUMN: &str = "<< /Predictor 12 /Columns 1 >>";

fn predicted_column_by_column(contents: &[u8]) -> Vec<u8> {
    contents.iter().flat_map(|byte| [0, *byte]).collect()
}

fn nine_bit_codes(codes: impl IntoIterator<Item = u16>) -> Vec<u8> {
    let bits: Vec<u8> = codes
        .into_iter()
        .flat_map(|code| (0..9).rev().map(move |bit| u8::from(code >> bit & 1 == 1)))
        .collect();
    bits.chunks(8)
        .map(|byte| {
            byte.iter()
                .enumerate()
                .fold(0, |sum, (at, bit)| sum | bit << (7 - at))
        })
        .collect()
}

fn lzw(before: &[u16], contents: &[u8]) -> Vec<u8> {
    let literals = contents
        .chunks(200)
        .flat_map(|literals| std::iter::once(256).chain(literals.iter().copied().map(u16::from)));
    nine_bit_codes(before.iter().copied().chain(literals).chain([257]))
}

fn holding_the_end_of_a_stream() -> Vec<u8> {
    [
        &b"a first part\nendstream "[..],
        &text_holding(STREAM_BODY, &"and a second, ".repeat(9)),
    ]
    .concat()
}

fn each_is_as_expected(requirement: &str, documents: Vec<(Vec<u8>, Expected, &str)>) {
    let (directory, compiled) = databases("pdf-each-as-expected");
    let input = directory.join("expected.pdf");
    for (document, expected, case) in documents {
        write_file(&input, &document).unwrap();
        let scanned = native_scan(&compiled.image, &[EVERY_MATCH], &input).unwrap();
        if expected == Expected::Found {
            assert_eq!(
                scanned["detections"][0]["name"], "Test.Stream.UNOFFICIAL",
                "{requirement}: {case}: {scanned}"
            );
        } else {
            let limit = if expected == Expected::Named {
                "damaged-structure"
            } else {
                "not-built"
            };
            let findings = scanned["findings"].as_array().unwrap();
            assert!(
                findings.iter().any(|finding| finding["limit"] == limit),
                "{requirement}: {case}: {scanned}"
            );
        }
    }
}

fn data_is_followed_to_the_end_its_length_states(requirement: &str) {
    let coded = run_length(&holding_the_end_of_a_stream());
    let given = |length: &str, keyword: &str, after: &str| {
        [
            format!("@5 0 obj\n<< /Filter /RunLengthDecode /Length {length} >>{keyword}")
                .as_bytes(),
            &coded,
            after.as_bytes(),
            b"\nendobj\n",
        ]
        .concat()
    };
    let length = coded.len().to_string();
    let short = coded
        .windows(10)
        .position(|window| window == b"\nendstream")
        .unwrap()
        .to_string();
    let closed = "\nendstream";
    let as_a_real = format!("{length}.0");
    let far_from_it = format!("{}\nendstream", " ".repeat(500));
    let count = numbered(6, length.as_bytes());
    let further = numbered(6, b"7 0 R");
    let at_the_end = numbered(7, length.as_bytes());
    let short_and_long = [
        format!("6 0 obj\n{short}\nendobj\n").into_bytes(),
        numbered(6, length.as_bytes()),
    ]
    .concat();
    let counted: &[(u32, &[u8])] = &[(6, &count)];
    let document =
        |attached: Vec<u8>, beside: &[(u32, &[u8])]| attached_and_beside(&attached, beside);
    each_is_as_expected(
        requirement,
        vec![
            (
                document(given(&length, "stream\n", &far_from_it), &[]),
                Expected::Found,
                "much white space before the end",
            ),
            (
                document(given("6 0 R", "stream\t", closed), counted),
                Expected::Found,
                "a tab after the keyword",
            ),
            (
                document(given("6 0 R", "stream   ", closed), counted),
                Expected::Found,
                "several blanks after the keyword",
            ),
            (
                document(
                    given("6 0 R", "stream\n", closed),
                    &[(6, &further), (7, &at_the_end)],
                ),
                Expected::Named,
                "a length held by another object again",
            ),
            (
                document(given(&as_a_real, "stream\n", closed), &[]),
                Expected::Found,
                "a length written as a real number",
            ),
            (
                document(given("/None", "stream\n", closed), &[]),
                Expected::Named,
                "a length that is no count",
            ),
            (
                document(given("6 0 R", "stream\n", "\nXX"), &[(6, &short_and_long)]),
                Expected::Named,
                "a longer length no end of a stream follows",
            ),
        ],
    );
}

fn what_a_decoder_does_not_reach_is_read_or_named(requirement: &str) {
    let file = text_holding(STREAM_BODY, &"a file attached to a document, ".repeat(9));
    let attached =
        |keys: &str, data: &[u8]| numbered(5, &attachment(keys, "", ON_ITS_OWN_LINE, data));
    let alone = |keys: &str, data: &[u8]| attached_and_beside(&attached(keys, data), &[]);
    let flate_twice = zlib(&predicted_column_by_column(&zlib(
        &predicted_column_by_column(&file),
    )));
    let predicted = zlib(&predicted_column_by_column(&file));
    let mut unmarked = ascii85(&[b"xy", &file[..]].concat());
    unmarked.truncate(unmarked.len() - 2);
    let filter = numbered(6, b"/FlateDecode");
    each_is_as_expected(
        requirement,
        vec![
            (
                alone(
                    &format!("/Filter [/Fl /Fl] /DecodeParms {COLUMN_BY_COLUMN}"),
                    &flate_twice,
                ),
                Expected::Found,
                "one dictionary of parameters for two filters",
            ),
            (
                alone(
                    &format!("/Filter [null /Fl] /DecodeParms [null {COLUMN_BY_COLUMN}]"),
                    &predicted,
                ),
                Expected::Found,
                "no filter in the place of one",
            ),
            (
                alone(
                    "/Filter /Fl /DecodeParms << /Predictor 12 /Columns 1 /Predictor 1 >>",
                    &predicted,
                ),
                Expected::Named,
                "a parameter given twice",
            ),
            (
                attached_and_beside(&attached("/F 6 0 R", &zlib(&file)), &[(6, &filter)]),
                Expected::Found,
                "a filter named as a file, by reference",
            ),
            (
                alone("/Filter /LZW", &lzw(&[26], &file)),
                Expected::Found,
                "codes that start with a carriage return",
            ),
            (
                alone("/Filter /LZW", &lzw(&[256, 65, 256, 300], &file)),
                Expected::Named,
                "a code no table holds",
            ),
            (
                alone("/Filter /A85", &unmarked),
                Expected::Found,
                "a last group in base 85 without a mark",
            ),
            (
                alone(
                    "/Filter /RL",
                    &[&run_length(b"nothing"), &run_length(&file)[..]].concat(),
                ),
                Expected::Named,
                "runs after the mark of the end",
            ),
        ],
    );
}

fn runs_around_a_run_of(literal_starting_with_its_length: &[u8]) -> Vec<u8> {
    let length = usize::from(literal_starting_with_its_length[0]) + 2;
    assert_eq!(literal_starting_with_its_length.len(), length);
    let mut coded = run_length(b"a first part");
    coded.pop();
    coded.extend_from_slice(literal_starting_with_its_length);
    coded.extend_from_slice(&run_length(&text_holding(
        STREAM_BODY,
        &"and a second, ".repeat(9),
    )));
    coded
}

fn a_length_that_cannot_be_settled_is_read_or_named(requirement: &str) {
    let coded = runs_around_a_run_of(b"\nendstream r");
    let short = coded
        .windows(10)
        .position(|window| window == b"\nendstream")
        .unwrap()
        .to_string();
    let length = coded.len().to_string();
    let attached = |length: &str, data: &[u8]| {
        [
            format!("@5 0 obj\n<< /Filter /RunLengthDecode /Length {length} >>stream\n").as_bytes(),
            data,
            b"\nendstream\nendobj\n",
        ]
        .concat()
    };
    let by_reference = attached("6 0 R", &coded);
    let claimed_twice = |second: &str| {
        [
            format!("6 0 obj\n{short}\nendobj\n").into_bytes(),
            numbered(6, second.as_bytes()),
        ]
        .concat()
    };
    let beside_a_short_length = |second: &str| {
        let both = claimed_twice(second);
        attached_and_beside(&by_reference, &[(6, &both)])
    };
    let one_short = numbered(6, short.as_bytes());
    let interrupted = numbered(9, &object_stream("9", &format!("-1 0 6 0 {length} ")));
    let mut longer_word = coded.clone();
    let after_the_word = short.parse::<usize>().unwrap() + 10;
    longer_word[after_the_word] = b'X';
    each_is_as_expected(
        requirement,
        vec![
            (
                attached_and_beside(&by_reference, &[(6, &one_short), (9, &interrupted)]),
                Expected::Named,
                "a length beside a list of members that is interrupted",
            ),
            (
                beside_a_short_length(&"9".repeat(25)),
                Expected::Named,
                "a length too large to be read",
            ),
            (
                beside_a_short_length("3"),
                Expected::Named,
                "a shorter length no end of a stream follows",
            ),
            (
                beside_a_short_length("/None"),
                Expected::Named,
                "a length that is a name",
            ),
            (
                beside_a_short_length("-1"),
                Expected::Named,
                "a length below nothing",
            ),
            (
                attached_and_beside(
                    &attached("/None", &runs_around_a_run_of(b"\nendobj next")),
                    &[],
                ),
                Expected::Named,
                "the end of an object inside the data",
            ),
            (
                attached_and_beside(&attached(&short, &longer_word), &[]),
                Expected::Named,
                "a longer word after the length",
            ),
        ],
    );
}

const CLOSED: &str = "\nendstream\nendobj\n";

fn unfiltered(keys: &str, data: &[u8], after: &str) -> Vec<u8> {
    [
        format!("@5 0 obj\n<< {keys} >>stream\n").as_bytes(),
        data,
        after.as_bytes(),
    ]
    .concat()
}

fn attaching_nothing(document: &[u8]) -> Vec<u8> {
    let key = b"/EF";
    let at = document
        .windows(key.len())
        .position(|window| window == key)
        .unwrap();
    [&document[..at], b"/XX", &document[at + key.len()..]].concat()
}

fn finds_and_names(image: &Path, input: &Path, found: &[&str], is_named: bool, case: &str) {
    let scanned = native_scan(image, &[EVERY_MATCH], input).unwrap();
    let mut names: Vec<&str> = scanned["detections"]
        .as_array()
        .unwrap()
        .iter()
        .map(|detection| detection["name"].as_str().unwrap())
        .collect();
    names.sort_unstable();
    names.dedup();
    assert_eq!(names, found, "{case}: {scanned}");
    let findings = scanned["findings"].as_array().unwrap();
    let damaged = |finding: &Value| finding["limit"] == "damaged-structure";
    assert_eq!(findings.iter().any(damaged), is_named, "{case}: {scanned}");
}

fn databases_of_hashes(pieces: &[(&[u8], &str)]) -> (acceptance::ScratchDirectory, CompiledImage) {
    let directory = scratch_directory("pdf-ends-past-every-length").unwrap();
    let databases = directory.join("databases");
    std::fs::create_dir(&databases).unwrap();
    let mut hashes = String::new();
    for (piece, name) in pieces {
        writeln!(hashes, "{}:{}:{name}:73", sha256(piece), piece.len()).unwrap();
    }
    write_file(&databases.join("ends.hsb"), hashes.as_bytes()).unwrap();
    write_file(&databases.join("types.ftm"), FILE_TYPES.as_bytes()).unwrap();
    let compiled = compile(&databases, &directory, "loose").unwrap();
    (directory, compiled)
}

fn an_end_no_length_reaches_past_is_certain(requirement: &str) {
    let file = text_holding(b"nothing", &"a file attached to a document, ".repeat(9));
    let (directory, compiled) = databases_of_hashes(&[
        (&file, "Test.Whole"),
        (&file[..20], "Test.Piece"),
        (&file[..file.len() - 2], "Test.Cut"),
    ]);
    let input = directory.join("ends.pdf");
    let twenty = numbered(6, b"20");
    let zero = numbered(6, b"0");
    let nothing: &[(u32, &[u8])] = &[];
    let whole = &["Test.Whole.UNOFFICIAL"][..];
    let both = &["Test.Piece.UNOFFICIAL", "Test.Whole.UNOFFICIAL"][..];
    let cut = &["Test.Cut.UNOFFICIAL", "Test.Whole.UNOFFICIAL"][..];
    let two_bytes_short = (file.len() - 2).to_string();
    let last_bytes_cut = format!("/Length {two_bytes_short}");
    let held_cut = numbered(6, two_bytes_short.as_bytes());
    let the_right_length = format!("/Length {}", file.len());
    for (length, after, beside, found, is_named, case) in [
        ("/Length 0", CLOSED, nothing, whole, false, "no length"),
        ("", CLOSED, nothing, whole, false, "no length at all"),
        (
            "/Length 20",
            CLOSED,
            nothing,
            both,
            false,
            "a shorter length",
        ),
        (
            &last_bytes_cut,
            CLOSED,
            nothing,
            cut,
            false,
            "a length two bytes short",
        ),
        (
            "/Length 6 0 R",
            CLOSED,
            &[(6, &held_cut[..])],
            cut,
            false,
            "a length two bytes short by reference",
        ),
        (
            &the_right_length,
            "\nendstreamendobj\n",
            nothing,
            whole,
            false,
            "the two words that end it without a space",
        ),
        (
            "/Length 6 0 R",
            CLOSED,
            &[(6, &twenty[..])],
            both,
            false,
            "a shorter length by reference",
        ),
        (
            "/Length 6 0 R",
            CLOSED,
            &[(6, &zero[..])],
            whole,
            false,
            "no length by reference",
        ),
    ] {
        for kind in ["/Type /EmbeddedFile", ""] {
            let stream = unfiltered(&format!("{length} {kind}"), &file, after);
            write_file(&input, &attached_and_beside(&stream, beside)).unwrap();
            let case = format!("{requirement}: {case}: {kind}");
            finds_and_names(&compiled.image, &input, found, is_named, &case);
        }
    }
}

fn shorter_data_of_a_stream_nothing_attaches_is_scanned(requirement: &str) {
    let file = b"bytes of a stream, some".repeat(9);
    let (directory, compiled) = databases_of_hashes(&[
        (&file, "Test.Whole"),
        (&file[..20], "Test.Piece"),
        (&file[..206], "Test.Cut"),
    ]);
    let input = directory.join("ends.pdf");
    let piece = &["Test.Piece.UNOFFICIAL"][..];
    let cut = &["Test.Cut.UNOFFICIAL"][..];
    let cut_and_whole = &["Test.Cut.UNOFFICIAL", "Test.Whole.UNOFFICIAL"][..];
    let blanks = "      \nendstream\nendobj\n";
    let whole = &["Test.Whole.UNOFFICIAL"][..];
    for (keys, after, found) in [
        ("<< /Length 20 >>", CLOSED, piece),
        ("<< /Length 20 /Type /Other >>", CLOSED, piece),
        ("<< /Length 206 >>", CLOSED, cut),
        ("<< /Length 206 /Type /Other >>", CLOSED, cut),
        ("<< /Length 206>>", CLOSED, cut_and_whole),
        ("<< /Type /Other /Length 206>>", CLOSED, cut_and_whole),
        ("<< /Length 207 >>", blanks, whole),
        ("<< /Type /Other /Length 207 >>", blanks, whole),
    ] {
        let stream = [
            format!("@5 0 obj\n{keys}stream\n").as_bytes(),
            &file,
            after.as_bytes(),
        ]
        .concat();
        let document = attaching_nothing(&attached_and_beside(&stream, &[]));
        write_file(&input, &document).unwrap();
        let case = format!("{requirement}: {keys} {after:?}");
        finds_and_names(&compiled.image, &input, found, false, &case);
    }
}

fn an_attached_file_is_found_by_its_own_bytes_whatever_else_it_is(requirement: &str) {
    let file = text_holding(b"nothing", &"a file attached to a document, ".repeat(9));
    let (directory, compiled) = databases_of_hashes(&[(&file, "Test.Whole")]);
    let input = directory.join("ends.pdf");
    let length = format!("/Length {} ", file.len());
    let whole = &["Test.Whole.UNOFFICIAL"][..];
    let page = numbered(7, b"<< /Type /Page /Contents 5 0 R >>");
    let blanks_after = "      \nendstream\nendobj\n";
    for (keys, after, beside) in [
        ("/Type /Other", CLOSED, &[][..]),
        ("/Type /Metadata /Subtype /XML", CLOSED, &[]),
        ("/Subtype /Form", CLOSED, &[]),
        ("/Type /Other", blanks_after, &[]),
        ("/Type /EmbeddedFile", CLOSED, &[(7, &page[..])]),
        ("", CLOSED, &[(7, &page[..])]),
    ] {
        let stream = unfiltered(&format!("{keys} {length}"), &file, after);
        write_file(&input, &attached_and_beside(&stream, beside)).unwrap();
        let case = format!("{requirement}: {keys} {after:?} beside {}", beside.len());
        finds_and_names(&compiled.image, &input, whole, false, &case);
    }
    let after_blanks = [
        format!("@5 0 obj\n<< /Type /Other {length}>>stream  \n").as_bytes(),
        &file,
        b"endstream\nendobj\n",
    ]
    .concat();
    write_file(&input, &attached_and_beside(&after_blanks, &[])).unwrap();
    finds_and_names(&compiled.image, &input, whole, false, requirement);
}

fn data_is_read_from_every_place_it_may_start(requirement: &str) {
    let body = text_holding(
        STREAM_BODY,
        "a file whose first run is as long as a line end",
    );
    let in_pairs: Vec<u8> = body
        .chunks(2)
        .flat_map(|pair| run_length(pair)[..=pair.len()].to_vec())
        .chain([128])
        .collect();
    let after = |first: u8| {
        let literal = vec![b'-'; usize::from(first) + 1];
        [&[first][..], &literal, &in_pairs].concat()
    };
    let coded_as = |first: u16| lzw(&[first], &body);
    let stream = |filter: &str, keyword: &str, length: usize, data: &[u8]| {
        [
            format!("@5 0 obj\n<< /Filter {filter} /Length {length} >>{keyword}").as_bytes(),
            data,
            CLOSED.as_bytes(),
        ]
        .concat()
    };
    let mut documents = Vec::new();
    for first in [0, b'\t', b'\n', 12, b'\r'] {
        let data = after(first);
        for shorter in [0, 1] {
            let length = data.len() - shorter;
            let run = stream("/RunLengthDecode", "stream\n", length, &data);
            documents.push((attached_and_beside(&run, &[]), Expected::Found, "runs"));
        }
    }
    for first in *b"\n\r" {
        let data = coded_as(u16::from(first) * 2);
        assert_eq!(data[0], first);
        for shorter in [0, 1] {
            let coded = stream("/LZWDecode", "stream\n", data.len() - shorter, &data);
            documents.push((attached_and_beside(&coded, &[]), Expected::Found, "codes"));
        }
    }
    documents.push((
        enciphered_to_begin_with_white_space(&body),
        Expected::Found,
        "enciphered data that begins as white space does",
    ));
    for blanks in [&b"\t"[..], b" ", b"  \t", b"\x0b", b"\x0c\n", b"\x0b\t\r\n"] {
        for length in [
            LengthStated::OfTheData,
            LengthStated::OfItsBlanksToo,
            LengthStated::None,
        ] {
            documents.push((
                enciphered_after(blanks, length, &body),
                Expected::Found,
                "enciphered data after blanks that end no line",
            ));
            let coded = lzw(&[], &body);
            let stated = length.of(blanks, &coded);
            let keys = format!("@5 0 obj\n<< /Filter /LZWDecode{stated} >>stream");
            let stream = [keys.as_bytes(), blanks, &coded, CLOSED.as_bytes()].concat();
            documents.push((
                attached_and_beside(&stream, &[]),
                Expected::Found,
                "codes after blanks that end no line",
            ));
        }
    }
    for (filter, data) in [("/AHx", hex(&body)), ("/A85", ascii85(&body))] {
        let image = [
            format!("@5 0 obj\n<< /Subtype /Image /Filter {filter} >>stream").as_bytes(),
            &data,
            CLOSED.as_bytes(),
        ]
        .concat();
        documents.push((
            attached_and_beside(&image, &[]),
            Expected::Found,
            "text codes right after the keyword",
        ));
    }
    each_is_as_expected(requirement, documents);
    data_after_blanks_is_read_from_the_places_readers_start_at(requirement);
    each_end_two_lengths_state_is_read_to(requirement);
}

fn data_after_blanks_is_read_from_the_places_readers_start_at(requirement: &str) {
    let text = b"a file with no filter, which stands after blanks.".repeat(4);
    let after_the_blanks = &text[..];
    let past_one_byte = &text[1..];
    let from_the_second_blank = [&b"\t\n"[..], &text].concat();
    let from_the_last_blank = [&b" "[..], &text].concat();
    for (blanks, given) in [
        (&b"\t"[..], after_the_blanks),
        (b" \x0b", after_the_blanks),
        (b"\x0c\n", after_the_blanks),
        (b"  ", past_one_byte),
        (b"\t\t\n", &from_the_second_blank),
    ] {
        let (directory, compiled) = databases_of_hashes(&[(given, "Test.Whole")]);
        let input = directory.join("blanks.pdf");
        for length in [
            LengthStated::OfTheData,
            LengthStated::OfItsBlanksToo,
            LengthStated::None,
        ] {
            let stated = length.of(blanks, &text);
            let keys = format!("@5 0 obj\n<< /Desc (stream){stated} >>stream");
            let stream = [keys.as_bytes(), blanks, &text, CLOSED.as_bytes()].concat();
            write_file(&input, &attached_and_beside(&stream, &[])).unwrap();
            let scanned = native_scan(&compiled.image, &[EVERY_MATCH], &input).unwrap();
            assert_eq!(
                scanned["detections"][0]["name"], "Test.Whole.UNOFFICIAL",
                "{requirement}: {blanks:?} {stated}: {scanned}"
            );
        }
    }
    let (directory, compiled) = databases_of_hashes(&[(&from_the_last_blank, "Test.Whole")]);
    let input = directory.join("blanks.pdf");
    for (before_the_data, is_named) in [
        ("\n", false),
        ("\n ", true),
        ("\t\n", true),
        ("\t\n ", true),
    ] {
        let keys = format!(
            "@5 0 obj\n<< /Desc (stream) /Length {} >>stream",
            from_the_last_blank.len()
        );
        let stream = [
            keys.as_bytes(),
            before_the_data.as_bytes(),
            &from_the_last_blank,
            CLOSED.as_bytes(),
        ]
        .concat();
        write_file(&input, &attached_and_beside(&stream, &[])).unwrap();
        let found = &["Test.Whole.UNOFFICIAL"];
        finds_and_names(&compiled.image, &input, found, is_named, before_the_data);
    }
}

#[derive(Clone, Copy)]
enum LengthStated {
    OfTheData,
    OfItsBlanksToo,
    None,
}

impl LengthStated {
    fn of(self, blanks: &[u8], data: &[u8]) -> String {
        match self {
            Self::OfTheData => format!(" /Length {}", data.len()),
            Self::OfItsBlanksToo => format!(" /Length {}", blanks.len() + data.len()),
            Self::None => String::new(),
        }
    }
}

fn enciphered_after(blanks: &[u8], length: LengthStated, contents: &[u8]) -> Vec<u8> {
    let part = Part::Stream {
        dictionary: "/Type /EmbeddedFile",
        data: contents,
    };
    let catalog = Part::Plain(b"<< /Type /Catalog >>");
    let document = encrypted_pdf(Handler::Rc4OfRevision3, b"", &[catalog, part]);
    let as_written = format!(" /Length {} >>\nstream\n", contents.len());
    let at = document
        .windows(as_written.len())
        .position(|window| window == as_written.as_bytes())
        .unwrap();
    [
        &document[..at],
        format!("{} >>\nstream", length.of(blanks, contents)).as_bytes(),
        blanks,
        &document[at + as_written.len()..],
    ]
    .concat()
}

fn enciphered_to_begin_with_white_space(contents: &[u8]) -> Vec<u8> {
    let keyword = b">>\nstream\n";
    let hexed = hex(contents);
    (0..200)
        .find_map(|objects_before| {
            let mut parts = vec![Part::Plain(b"<< /Type /Catalog >>")];
            parts.extend((0..objects_before).map(|_| Part::Plain(b"null")));
            parts.push(Part::Stream {
                dictionary: "/Type /EmbeddedFile /Desc (a stream) /Filter /AHx",
                data: &hexed,
            });
            let mut document = encrypted_pdf(Handler::Rc4OfRevision3, b"", &parts);
            let start = document
                .windows(keyword.len())
                .position(|window| window == keyword)?
                + keyword.len();
            let digits = hexed.len().to_string();
            let length_at = start - keyword.len() - 1 - digits.len();
            let is_white_space = |byte: u8| matches!(byte, 0 | b'\t' | b'\n' | 12 | b'\r' | b' ');
            let last = document[start + hexed.len() - 1];
            (is_white_space(document[start]) && !is_white_space(last)).then(|| {
                let shorter = (hexed.len() - 1).to_string();
                document[length_at..length_at + digits.len()].copy_from_slice(shorter.as_bytes());
                document
            })
        })
        .unwrap()
}

fn an_object_stream_is_read_only_with_its_doubts(requirement: &str) {
    let file = text_holding(STREAM_BODY, &"a file attached to a document, ".repeat(9));
    let held = format!("4 0 {FILE_SPECIFICATION} ");
    let whole = run_length(held.as_bytes());
    let mut cut = whole.clone();
    cut.pop();
    cut.extend_from_slice(b"\x05ab");
    let holding = |coded: &[u8]| {
        let keys = "/Type /ObjStm /N 1 /First 4 /Filter /RunLengthDecode";
        numbered(9, &attachment(keys, "", ON_ITS_OWN_LINE, coded))
    };
    let image = |filter: &str, data: &[u8]| {
        let keys = format!("/Subtype /Image /Filter {filter}");
        numbered(5, &attachment(&keys, "", ON_ITS_OWN_LINE, data))
    };
    let catalog = numbered(1, b"<< /Type /Catalog >>");
    let mut documents = Vec::new();
    for (holder, expected) in [
        (holding(&whole), Expected::Found),
        (holding(&cut), Expected::Named),
    ] {
        for attached in [
            image("/FlateDecode", &zlib(&file)),
            image("/RunLengthDecode", &run_length(&file)),
        ] {
            let document = with_a_table(&[(1, &catalog), (5, &attached), (9, &holder)]);
            documents.push((document, expected, "a file an object stream attaches"));
        }
    }
    let after_a_blank_line = [
        b"@9 0 obj\n<< /Type /ObjStm /N 1 /First 4 /Filter /LZW /Length (x) >>stream\n\n",
        &lzw(&[], held.as_bytes())[..],
        CLOSED.as_bytes(),
    ]
    .concat();
    let attached = image("/RunLengthDecode", &run_length(&file));
    documents.push((
        with_a_table(&[(1, &catalog), (5, &attached), (9, &after_a_blank_line)]),
        Expected::Named,
        "an object stream whose codes start after a blank line",
    ));
    let specification = numbered(4, FILE_SPECIFICATION.as_bytes());
    let decoy = numbered(5, b"null");
    let rows_cut_short = numbered(
        9,
        &attachment(
            "/Type /XRef /W [1 2 1] /Index [5 1] /Filter /RunLengthDecode",
            "",
            ON_ITS_OWN_LINE,
            &[3, 1, 0, 200, 0, 5, 1],
        ),
    );
    documents.push((
        with_a_table(&[
            (1, &catalog),
            (4, &specification),
            (5, &decoy),
            (7, &image("/FlateDecode", &zlib(b"a picture"))),
            (9, &rows_cut_short),
        ]),
        Expected::Named,
        "rows that may place the file attached are cut short",
    ));
    each_is_as_expected(requirement, documents);
}

fn data_without_its_mark_or_past_it_is_named(requirement: &str) {
    let file = text_holding(STREAM_BODY, &"a file attached to a document, ".repeat(9));
    let hexed = hex(&file);
    let based = ascii85(&file);
    let based_and_deflated = ascii85(&zlib(&file));
    let coded = lzw(&[], &file);
    let ended = |data: &[u8], more: &[u8]| [data, more].concat();
    let without = |data: &[u8], mark: &[u8]| data.strip_suffix(mark).unwrap().to_vec();
    let (directory, compiled) = databases("pdf-data-and-its-mark");
    let input = directory.join("marked.pdf");
    for (filter, data, is_named) in [
        ("/AHx", hexed.clone(), false),
        ("/AHx", ended(&hexed, b" \r\n"), false),
        ("/AHx", ended(&hexed, b"\nmore"), true),
        ("/AHx", without(&hexed, b">"), true),
        ("/A85", based.clone(), false),
        ("/A85", ended(&based, b"\n\n"), false),
        ("/A85", ended(&based, b"more"), true),
        ("/A85", without(&based, b"~>"), true),
        ("/LZW", coded.clone(), false),
        ("/LZW", ended(&coded, b"\n"), false),
        ("/LZW", ended(&coded, b"more"), true),
        ("/Fl", ended(&zlib(&file), b"more"), false),
        ("[/A85 /Fl]", based_and_deflated.clone(), false),
        ("[/A85 /Fl]", without(&based_and_deflated, b"~>"), true),
        ("[/Fl /AHx]", zlib(&without(&hexed, b">")), true),
    ] {
        for reference in ["/Filter", "/Desc (stream) /Filter"] {
            let keys = format!("{reference} {filter}");
            let attached = numbered(5, &attachment(&keys, "", ON_ITS_OWN_LINE, &data));
            write_file(&input, &attached_and_beside(&attached, &[])).unwrap();
            let case = format!("{requirement}: {keys} {:?}", data.last());
            let found = &["Test.Stream.UNOFFICIAL"];
            finds_and_names(&compiled.image, &input, found, is_named, &case);
        }
    }
    let without_a_length = [
        &b"@5 0 obj\n<< /Filter /AHx >>stream\n"[..],
        &hexed,
        b"\nmore",
        CLOSED.as_bytes(),
    ]
    .concat();
    each_is_as_expected(
        requirement,
        vec![(
            attached_and_beside(&without_a_length, &[]),
            Expected::Named,
            "more after the mark of data no length ends",
        )],
    );
}

fn bytes_the_reference_gives_otherwise_are_read_again(requirement: &str) {
    let file = b"a file whose hexadecimal data ends in one digit alone".repeat(3);
    let file = [&file[..], b"\x50"].concat();
    let (directory, compiled) = databases_of_hashes(&[(&file, "Test.Whole")]);
    let input = directory.join("odd.pdf");
    let hexed = hex(&file);
    let one_digit_last = [&hexed[..hexed.len() - 2], b">"].concat();
    for data in [hexed, one_digit_last] {
        let attached = numbered(5, &attachment("/Filter /AHx", "", ON_ITS_OWN_LINE, &data));
        write_file(&input, &attached_and_beside(&attached, &[])).unwrap();
        let found = &["Test.Whole.UNOFFICIAL"];
        finds_and_names(&compiled.image, &input, found, false, requirement);
    }
    let escaped = [&b"\x1b"[..], &b"[1mbold text of a terminal".repeat(6)].concat();
    let even_bytes = b"bdfhjlnprtvxz BDFHJLNPRTVXZ".repeat(4);
    let whole_without_its_first_code = [&b"\x1a"[..], &even_bytes[..103], b"a\x02"].concat();
    for contents in [escaped, whole_without_its_first_code] {
        let data = lzw_of_literals_alone(&contents);
        assert_eq!(data[0], b'\r', "{requirement}");
        let (directory, compiled) = databases_of_hashes(&[(&contents, "Test.Whole")]);
        let input = directory.join("return.pdf");
        let attached = numbered(5, &attachment("/Filter /LZW", "", ON_ITS_OWN_LINE, &data));
        write_file(&input, &attached_and_beside(&attached, &[])).unwrap();
        let found = &["Test.Whole.UNOFFICIAL"];
        finds_and_names(&compiled.image, &input, found, false, requirement);
    }
}

fn each_end_two_lengths_state_is_read_to(requirement: &str) {
    let first_part = b"a first part";
    let its_run = &run_length(first_part)[..=first_part.len()];
    let data = [
        its_run,
        b"\nendstream x",
        &run_length(&b"and a second part".repeat(9)),
    ]
    .concat();
    let (directory, compiled) = databases_of_hashes(&[(first_part, "Test.First.Part")]);
    let input = directory.join("lengths.pdf");
    let short = its_run.len();
    let long = data.len();
    let written_short = numbered(6, short.to_string().as_bytes());
    let written_long = numbered(6, long.to_string().as_bytes());
    for (length, counts) in [
        (
            "/Length 6 0 R".to_owned(),
            [&written_short[1..], &written_long],
        ),
        (
            "/Length 6 0 R".to_owned(),
            [&written_long[1..], &written_short],
        ),
        (
            format!("/Desc (/Length {long}) /Length {short}"),
            [&[], &written_short],
        ),
    ] {
        let attached = [
            format!("@5 0 obj\n<< /Filter /RunLengthDecode {length} >>stream\n").as_bytes(),
            &data,
            CLOSED.as_bytes(),
        ]
        .concat();
        let document = attached_and_beside(&attached, &[(6, &counts.concat())]);
        write_file(&input, &document).unwrap();
        let scanned = native_scan(&compiled.image, &[EVERY_MATCH], &input).unwrap();
        assert_eq!(
            scanned["detections"][0]["name"], "Test.First.Part.UNOFFICIAL",
            "{requirement}: {length}: {scanned}"
        );
    }
}

fn lzw_of_literals_alone(contents: &[u8]) -> Vec<u8> {
    const END_OF_THE_DATA: u16 = 257;
    const BITS_OF_A_CODE: usize = 9;
    let bits: Vec<u8> = contents
        .iter()
        .map(|byte| u16::from(*byte))
        .chain([END_OF_THE_DATA])
        .flat_map(|code| {
            (0..BITS_OF_A_CODE)
                .rev()
                .map(move |bit| u8::from(code >> bit & 1 == 1))
        })
        .collect();
    bits.chunks(8)
        .map(|bits| {
            bits.iter()
                .enumerate()
                .fold(0, |byte, (at, bit)| byte | bit << (7 - at))
        })
        .collect()
}

fn a_reading_refused_after_it_gave_bytes_is_named(requirement: &str) {
    let mut stored = vec![0x78, 0x01, 0x01, 200, 0, 55, 255];
    stored.extend_from_slice(&[b'-'; 200]);
    let checked = zlib(&[b'-'; 200]);
    stored.extend_from_slice(&checked[checked.len() - 4..]);
    let read_by_either = [
        numbered(6, b"/FlateDecode"),
        numbered(6, b"/RunLengthDecode"),
    ]
    .concat();
    let attached = numbered(
        5,
        &attachment(
            "/Type /EmbeddedFile /Filter 6 0 R",
            "",
            ON_ITS_OWN_LINE,
            &stored,
        ),
    );
    each_is_as_expected(
        requirement,
        vec![(
            attached_and_beside(&attached, &[(6, &read_by_either)]),
            Expected::Named,
            "runs cut short beside data inflated whole",
        )],
    );
}

fn an_end_a_length_may_reach_past_is_named(requirement: &str) {
    let file = text_holding(b"nothing", &"a file attached to a document, ".repeat(9));
    let (directory, compiled) =
        databases_of_hashes(&[(&file, "Test.Whole"), (&file[..20], "Test.Piece")]);
    let input = directory.join("ends.pdf");
    let unreadable = numbered(6, b"/None");
    let far = numbered(6, b"9999");
    let nothing: &[(u32, &[u8])] = &[];
    let whole = &["Test.Whole.UNOFFICIAL"][..];
    let both = &["Test.Piece.UNOFFICIAL", "Test.Whole.UNOFFICIAL"][..];
    let past_another_end = format!("{CLOSED}more\nendstream\nendobj\n");
    for (length, after, beside, found, is_named, case) in [
        (
            "/Length 20 /Length 0",
            CLOSED,
            nothing,
            both,
            true,
            "two lengths that disagree",
        ),
        (
            "/Length 0",
            "\nendstreamendobjmore\nendobj\n",
            nothing,
            whole,
            true,
            "the end of the object runs into another word",
        ),
        (
            "/Length 6 0 R",
            CLOSED,
            &[(6, &unreadable[..])],
            whole,
            true,
            "a length that is a name",
        ),
        (
            "/Length 6 0 R",
            CLOSED,
            &[(6, &far[..])],
            whole,
            true,
            "a length past the end",
        ),
        (
            "/Length 6 0 R",
            CLOSED,
            nothing,
            whole,
            true,
            "a length no object holds",
        ),
        (
            "/Length 9999",
            CLOSED,
            nothing,
            whole,
            true,
            "a longer length",
        ),
        (
            "/Length 20",
            "\nendstream\nmore endobj\n",
            nothing,
            both,
            true,
            "no end of the object",
        ),
        (
            "/Length 20",
            "\nendstreams\nendobj\n",
            nothing,
            both,
            true,
            "a longer word",
        ),
        (
            "/Length 20",
            &past_another_end,
            nothing,
            both,
            true,
            "another end of a stream",
        ),
    ] {
        let document = attached_and_beside(&unfiltered(length, &file, after), beside);
        let case = format!("{requirement}: {case}");
        write_file(&input, &document).unwrap();
        finds_and_names(&compiled.image, &input, found, is_named, &case);
    }
}

fn a_compressed_stream_is_read_to_a_certain_end(requirement: &str) {
    let file = text_holding(STREAM_BODY, &"a file attached to a document, ".repeat(9));
    let flated = zlib(&file);
    let quiet = zlib(&text_holding(b"nothing", &"a quiet file, ".repeat(9)));
    let mut without_a_last_block = ZlibEncoder::new(Vec::new(), Compression::default());
    without_a_last_block
        .write_all(&text_holding(b"nothing", &"a quiet file, ".repeat(9)))
        .unwrap();
    without_a_last_block.flush().unwrap();
    let runs = run_length(&flated);
    let runs_without_a_mark = runs.strip_suffix(&[128]).unwrap_or(&runs);
    let keys_of_the_runs = format!("/Filter [/RL /Fl] /Length {}", runs_without_a_mark.len());
    let more_after_an_end = [&flated[..], b"\nendstream more \n", &quiet].concat();
    let length_of_all = format!("/Filter /Fl /Length {}", more_after_an_end.len());
    let filter = numbered(6, b"/FlateDecode");
    let closed = "\nendstream\nendobj\n";
    let short_parameters = "/DP << /Predictor 12 /Columns 1 >>";
    each_is_as_expected(
        requirement,
        vec![
            (
                attached_and_beside(
                    &unfiltered("/Filter /Fl", without_a_last_block.get_ref(), closed),
                    &[],
                ),
                Expected::Named,
                "blocks of which none is the last and no length",
            ),
            (
                attached_and_beside(&unfiltered(&length_of_all, &more_after_an_end, closed), &[]),
                Expected::Found,
                "a length past the mark at which the compressed data ends",
            ),
            (
                attached_and_beside(
                    &unfiltered(
                        &keys_of_the_runs,
                        runs_without_a_mark,
                        "\nendstreamendobj\n",
                    ),
                    &[],
                ),
                Expected::Found,
                "runs without a mark before the two words that end it without a space",
            ),
            (
                attached_and_beside(
                    &unfiltered(
                        &format!("/Filter 6 0 R {short_parameters}"),
                        &flated,
                        closed,
                    ),
                    &[(6, &filter)],
                ),
                Expected::Found,
                "a filter by reference beside parameters by the short key",
            ),
        ],
    );
}

fn a_reading_that_is_not_certain_is_named(requirement: &str) {
    let file = text_holding(STREAM_BODY, &"a file attached to a document, ".repeat(9));
    let flated = zlib(&file);
    let predicted = zlib(&predicted_column_by_column(&file));
    let hexed = hex(&predicted);
    let without_its_mark = hexed.strip_suffix(b">").unwrap_or(&hexed);
    let mut one_byte_after = run_length(&flated);
    one_byte_after.pop();
    one_byte_after.push(5);
    let attached =
        |keys: &str, data: &[u8]| numbered(5, &attachment(keys, "", ON_ITS_OWN_LINE, data));
    let nothing = numbered(6, b"null");
    let filter = attached("/Filter 6 0 R", &flated);
    let members = "7 0 8 21 6 30 (a \nendstream here) (another) /FlateDecode";
    let cut_at_a_word = [
        format!(
            "@9 0 obj\n<< /Type /ObjStm /N 3 /First 14 /Length {} >>stream\n{members}",
            members.len()
        )
        .as_bytes(),
        b"\nendstreamX\nendobj\n",
    ]
    .concat();
    let coded = zlib(members.as_bytes());
    let cut_short = numbered(
        9,
        &attachment(
            "/Type /ObjStm /N 3 /First 14 /Filter /FlateDecode",
            "",
            ON_ITS_OWN_LINE,
            &coded[..coded.len() / 2],
        ),
    );
    let without_a_length = [
        &b"@5 0 obj\n<< /Filter [/AHx /Fl] /DecodeParms [null << /Predictor 12 /Columns 1 >>] >>stream\n"[..],
        without_its_mark,
        b"\nendstream\nendobj\n",
    ]
    .concat();
    each_is_as_expected(
        requirement,
        vec![
            (
                attached_and_beside(&filter, &[(6, &nothing), (9, &cut_at_a_word)]),
                Expected::Named,
                "an unfiltered object stream whose end is not certain",
            ),
            (
                attached_and_beside(&filter, &[(6, &nothing), (9, &cut_short)]),
                Expected::Named,
                "an object stream cut short",
            ),
            (
                attached_and_beside(&without_a_length, &[]),
                Expected::Named,
                "hexadecimal data without its mark or a length",
            ),
            (
                attached_and_beside(&attached("/Filter [/RL /Fl]", &one_byte_after), &[]),
                Expected::Named,
                "a byte after the runs that starts another",
            ),
            (
                attached_and_beside(&attached("/F /Fl /Filter 6 0 R", &flated), &[(6, &nothing)]),
                Expected::Found,
                "a filter by the short key beside none by reference",
            ),
            (
                attached_and_beside(
                    &attached("/Filter /Fl /DP << /Predictor 12 /Columns 1 >>", &flated),
                    &[],
                ),
                Expected::Found,
                "parameters by the short key alone",
            ),
        ],
    );
}

fn white_space_and_a_keyword_cut_short_around_the_data_name_nothing(requirement: &str) {
    let (directory, compiled) = databases("pdf-streams-of-ordinary-ends");
    let input = directory.join("input.pdf");
    let font = b"01000402000101010F48696464656E486F727A4F4352>\r\nendstr\r\n";
    let page = b"\tq\r\n\t594 0 0 774 0 0 cm\r\n\t/Im1 Do\r\n\tQ";
    let mut cases = Vec::new();
    for length in 0..=font.len() {
        let stream = format!(
            "<< /Subtype /CIDFontType0C /Filter /ASCIIHexDecode /Length {length} >>stream\r\n"
        );
        cases.push((
            [stream.as_bytes(), font, b"endstream"].concat(),
            format!("a font whose data the word that ends it follows twice, the first cut short, of a length of {length}"),
        ));
    }
    let stream = format!("<< /Length {} >>\r\n\tstream\r\n", page.len());
    cases.push((
        [stream.as_bytes(), page, b"\r\n\tendstream"].concat(),
        String::from("a page whose lines all start with a tab"),
    ));
    cases.push((
        b"<</Length 1100\r/Type\r/Metadata\r/Subtype \r/XML>>\rstream\rendstream".to_vec(),
        String::from("metadata of a length beside no data, as software of a scanner writes it"),
    ));
    for (stream, case) in cases {
        write_file(&input, &pdf(&[b"<< /Type /Catalog >>", &stream])).unwrap();
        let scanned = native_scan(&compiled.image, &[], &input).unwrap();
        assert_eq!(
            scanned["verdict"], "clean",
            "{requirement}: {case}: {scanned}"
        );
    }
}

fn data_holding_the_words_that_end_it_is_named(requirement: &str) {
    let file = text_holding(STREAM_BODY, &"a file attached to a document, ".repeat(9));
    let starting_with_the_word = [b"endstream", &file[..]].concat();
    let holding_the_end_of_an_object = [&b"quiet endobj "[..], &file[..]].concat();
    let holding_an_end = [b"quiet\nendstream\n", &file[..]].concat();
    let length_of_both = format!("/Length {}", holding_an_end.len());
    let quiet = text_holding(b"nothing", &"a quiet file, ".repeat(9));
    let after_white_space = [b"  ", &quiet[..]].concat();
    let length_without_white_space = format!("/Length {}", quiet.len());
    each_is_as_expected(
        requirement,
        vec![
            (
                attached_and_beside(
                    &unfiltered(
                        "/Length 6",
                        &starting_with_the_word,
                        "\nendstream\nendobj\n",
                    ),
                    &[],
                ),
                Expected::Named,
                "data that starts with the word that ends it",
            ),
            (
                attached_and_beside(
                    &unfiltered(
                        "/Length 6",
                        &holding_the_end_of_an_object,
                        "\nendstream\nendobj\n",
                    ),
                    &[],
                ),
                Expected::Named,
                "data that holds the end of an object before its own end",
            ),
            (
                attached_and_beside(
                    &unfiltered(
                        &length_without_white_space,
                        &after_white_space,
                        "\nendstream\nendobj\n",
                    ),
                    &[],
                ),
                Expected::Named,
                "a length that fits only after white space is passed over",
            ),
            (
                attached_and_beside(
                    &unfiltered(&length_of_both, &holding_an_end, "\nendstreamendobj\n"),
                    &[],
                ),
                Expected::Named,
                "an earlier end before a length confirmed by two words without a space",
            ),
            (
                attached_and_beside(
                    &unfiltered(
                        "/Length 0",
                        b"",
                        "endstreamendobjects follow\nendstream\nendobj\n",
                    ),
                    &[],
                ),
                Expected::Named,
                "an end that is only the start of a longer word",
            ),
        ],
    );
}

fn filters_that_may_be_none_are_read_or_named(requirement: &str) {
    let file = text_holding(STREAM_BODY, &"a file attached to a document, ".repeat(9));
    let flated = zlib(&file);
    let predicted = zlib(&predicted_column_by_column(&file));
    let attached =
        |keys: &str, data: &[u8]| numbered(5, &attachment(keys, "", ON_ITS_OWN_LINE, data));
    let runs = run_length(&file);
    let mut followed_by_another_object =
        attached("/Type /EmbeddedFile /Filter /RL", &runs[..runs.len() - 1]);
    followed_by_another_object.truncate(followed_by_another_object.len() - b"\nendobj\n".len());
    followed_by_another_object.extend_from_slice(b"\n21 0 obj\n296\nendobj\n");
    let with_its_length_elsewhere = [
        &b"@5 0 obj\n<< /Type /EmbeddedFile /Filter /RL /Length 21 0 R >>stream\n"[..],
        &runs[..runs.len() - 1],
        format!("\nendstream\n21 0 obj\n{}\nendobj\n", runs.len() - 1).as_bytes(),
    ]
    .concat();
    let nothing = numbered(6, b"null");
    let list_of_one = numbered(6, b"[/Fl]");
    let parameters = numbered(7, COLUMN_BY_COLUMN.as_bytes());
    let listed_parameters = numbered(7, format!("[null {COLUMN_BY_COLUMN}]").as_bytes());
    each_is_as_expected(
        requirement,
        vec![
            (
                attached_and_beside(
                    &attached(
                        &format!("/Filter [6 0 R /Fl] /DecodeParms [null {COLUMN_BY_COLUMN}]"),
                        &predicted,
                    ),
                    &[(6, &nothing)],
                ),
                Expected::Found,
                "no filter in the place of one, by reference",
            ),
            (
                attached_and_beside(
                    &attached("/Filter /Fl /DecodeParms 7 0 R", &predicted),
                    &[(7, &listed_parameters)],
                ),
                Expected::NotBuilt,
                "a list of parameters by reference",
            ),
            (
                attached_and_beside(&followed_by_another_object, &[]),
                Expected::Found,
                "runs without a mark in an object that never ends",
            ),
            (
                attached_and_beside(&with_its_length_elsewhere, &[]),
                Expected::Found,
                "runs without a mark before a line end the reference decodes",
            ),
            (
                attached_and_beside(&attached("/F [null /Fl]", &flated), &[]),
                Expected::Found,
                "no filter before the filter a file key names",
            ),
            (
                attached_and_beside(
                    &attached("/Filter 6 0 R /DecodeParms 7 0 R", &flated),
                    &[(6, &list_of_one), (7, &parameters)],
                ),
                Expected::Found,
                "one dictionary of parameters for a list of one filter",
            ),
        ],
    );
}

fn objects_only_a_table_or_a_member_gives_are_read(requirement: &str) {
    let file = text_holding(STREAM_BODY, &"a file attached to a document, ".repeat(9));
    let catalog = numbered(1, b"<< /Type /Catalog >>");
    let image = numbered(
        5,
        &attachment(
            "/Subtype /Image /Filter [/AHx /Fl]",
            "",
            ON_ITS_OWN_LINE,
            &hex(&zlib(&file)),
        ),
    );
    let headed_otherwise = format!("@4 0 named {FILE_SPECIFICATION} endnamed\n").into_bytes();
    let behind_other_bytes =
        format!("@other\n14 0 obj\n{FILE_SPECIFICATION}\nendobj\n").into_bytes();
    let second_member = FILE_SPECIFICATION.len() + 1;
    let places = format!("4 0 8 {second_member} ");
    let holder = numbered(
        9,
        &attachment(
            &format!("/Type /ObjStm /N 2 /First {} {FLATE}", places.len()),
            "",
            ON_ITS_OWN_LINE,
            &zlib(format!("{places}{FILE_SPECIFICATION} null").as_bytes()),
        ),
    );
    let named_by_a_reference = numbered(4, b"<< /Type /Filespec /F (file) /EF 7 0 R >>");
    let names_of_files = b"7 0 8 15 << /F 5 0 R >> null";
    let holder_of_names = numbered(
        9,
        &attachment(
            &format!("/Type /ObjStm /N 2 /First 9 {FLATE}"),
            "",
            ON_ITS_OWN_LINE,
            &zlib(names_of_files),
        ),
    );
    let names_under_another_head = b"@7 0 named << /F 5 0 R >> endnamed\n";
    let by_reference = numbered(
        5,
        &attachment("/Filter 6 0 R", "", ON_ITS_OWN_LINE, &zlib(&file)),
    );
    let nothing = numbered(6, b"null");
    let without_a_first = numbered(9, &object_stream("-1", "6 0 8 13 /FlateDecode null "));
    each_is_as_expected(
        requirement,
        vec![
            (
                with_a_table(&[(1, &catalog), (4, &headed_otherwise), (5, &image)]),
                Expected::Found,
                "a file attached by an object a table alone gives",
            ),
            (
                with_a_table(&[(1, &catalog), (4, &behind_other_bytes), (5, &image)]),
                Expected::Found,
                "a row of a table that points before the head",
            ),
            (
                with_a_table(&[
                    (1, &catalog),
                    (4, &named_by_a_reference),
                    (5, &image),
                    (7, names_under_another_head),
                ]),
                Expected::Found,
                "the names of files a table alone gives",
            ),
            (
                with_a_table(&[
                    (1, &catalog),
                    (4, &named_by_a_reference),
                    (5, &image),
                    (9, &holder_of_names),
                ]),
                Expected::Found,
                "the names of files in an object stream",
            ),
            (
                with_a_table(&[(1, &catalog), (5, &image), (9, &holder)]),
                Expected::Found,
                "a file attached by a member of an object stream",
            ),
            (
                attached_and_beside(&by_reference, &[(6, &nothing), (9, &without_a_first)]),
                Expected::Named,
                "an object stream that does not say where its members start",
            ),
            (
                attachments_of_a_cross_reference_stream(&file, "/#57", 16),
                Expected::Found,
                "the widths of rows under an escaped key",
            ),
        ],
    );
}

fn object_stream(first: &str, members: &str) -> Vec<u8> {
    attachment(
        &format!("/Type /ObjStm /N 2 /First {first}"),
        "",
        ON_ITS_OWN_LINE,
        members.as_bytes(),
    )
}

fn members_the_document_may_mean_are_read_or_named(requirement: &str) {
    let file = text_holding(STREAM_BODY, &"a file attached to a document, ".repeat(9));
    let attached = numbered(
        5,
        &attachment("/Filter 6 0 R", "", ON_ITS_OWN_LINE, &zlib(&file)),
    );
    let image = numbered(
        5,
        &attachment(
            "/Subtype /Image /Filter [/AHx /Fl]",
            "",
            ON_ITS_OWN_LINE,
            &hex(&zlib(&file)),
        ),
    );
    let nothing = numbered(6, b"null");
    let decoy = numbered(8, b"999");
    let members = "6 0 /FlateDecode ";
    let of_the_first = numbered(9, &object_stream("4", "8 0 4 "));
    let by_reference = numbered(10, &object_stream("8 0 R", members));
    let interrupted = numbered(9, &object_stream("9", "-1 0 6 0 /FlateDecode "));
    let names_a_file = numbered(
        9,
        &object_stream("9", &format!("-1 0 4 0 {FILE_SPECIFICATION} ")),
    );
    let catalog = numbered(1, b"<< /Type /Catalog >>");
    let in_a_bracket = numbered(4, b"<< /Type /Filespec ] /EF << /F 5 0 R >> >>");
    let of_the_trailer = with_a_table(&[(1, &catalog), (5, &image)]);
    let trailer = b"trailer\n<<";
    let at = of_the_trailer
        .windows(trailer.len())
        .position(|window| window == trailer)
        .unwrap()
        + trailer.len();
    let of_the_trailer = [
        &of_the_trailer[..at],
        FILE_SPECIFICATION
            .replace("<< /Type", " /Named << /Type")
            .as_bytes(),
        &of_the_trailer[at..],
    ]
    .concat();
    each_is_as_expected(
        requirement,
        vec![
            (
                attached_and_beside(
                    &attached,
                    &[
                        (6, &nothing),
                        (8, &decoy),
                        (9, &of_the_first),
                        (10, &by_reference),
                    ],
                ),
                Expected::Named,
                "an object stream whose first member another one places",
            ),
            (
                attached_and_beside(&attached, &[(6, &nothing), (9, &interrupted)]),
                Expected::Named,
                "a list of members that is interrupted",
            ),
            (
                with_a_table(&[(1, &catalog), (5, &image), (9, &names_a_file)]),
                Expected::Found,
                "a file attached by a member after the interruption",
            ),
            (
                with_a_table(&[(1, &catalog), (4, &in_a_bracket), (5, &image)]),
                Expected::Found,
                "a bracket nothing opened before the file attached",
            ),
            (
                of_the_trailer,
                Expected::Found,
                "a file attached in the trailer",
            ),
        ],
    );
}

fn holder_of_nulls(number: u32, first_member: usize, bytes_of_a_member: usize) -> Vec<u8> {
    const MEMBERS: usize = 8_000;
    let places = (0..MEMBERS)
        .map(|member| format!("{} {} ", first_member + member, member * bytes_of_a_member))
        .collect::<Vec<_>>()
        .concat();
    let member = format!("{:bytes_of_a_member$}", "null");
    numbered(
        number,
        &attachment(
            &format!("/Type /ObjStm /N {MEMBERS} /First {} {FLATE}", places.len()),
            "",
            ON_ITS_OWN_LINE,
            &zlib(&[places, member.repeat(MEMBERS)].concat().into_bytes()),
        ),
    )
}

fn many_objects_beside_an_image_are_read_within_little_memory(requirement: &str) {
    let (directory, compiled) = databases("pdf-many-members");
    let input = directory.join("many.pdf");
    let image = numbered(
        5,
        &attachment("/Subtype /Image /Filter /AHx", "", ON_ITS_OWN_LINE, b"00>"),
    );
    let catalog = numbered(1, b"<< /Type /Catalog >>");
    let document = with_a_table(&[
        (1, &catalog),
        (5, &image),
        (9, &holder_of_nulls(9, 20, 5)),
        (10, &holder_of_nulls(10, 8_020, 30)),
    ]);
    write_file(&input, &document).unwrap();
    let scanned = native_scan(&compiled.image, &["--memory.extra-content=512KiB"], &input).unwrap();
    assert_eq!(scanned["verdict"], "clean", "{requirement}: {scanned}");
}

fn an_object_is_read_as_the_number_a_table_gives_it(requirement: &str) {
    let (directory, compiled) = databases("pdf-objects-numbered-by-a-table");
    let input = directory.join("numbered.pdf");
    let file = text_holding(STREAM_BODY, &"a file attached to a document, ".repeat(9));
    let attached = numbered(
        5,
        &attachment(
            &format!("{APPLICATION_TYPE} /Filter 6 0 R"),
            "",
            ON_ITS_OWN_LINE,
            &zlib(&file),
        ),
    );
    let catalog = numbered(1, b"<< /Type /Catalog >>");
    let decoy = b"6 0 obj null endobj\n";
    let by_a_table = with_a_table(&[
        (1, &catalog),
        (0, decoy),
        (6, b"@90 0 obj /FlateDecode endobj\n"),
        (5, &attached),
    ]);
    let mut by_a_stream = pdf(&[b"<< /Type /Catalog >>"]);
    by_a_stream.extend_from_slice(decoy);
    let filter_at = by_a_stream.len();
    by_a_stream.extend_from_slice(b"90 0 obj /FlateDecode endobj\n");
    by_a_stream.extend_from_slice(&attached[1..]);
    let row = [&[1][..], &u32::try_from(filter_at).unwrap().to_be_bytes()].concat();
    by_a_stream.extend_from_slice(b"91 0 obj\n");
    by_a_stream.extend_from_slice(&stream("/Type /XRef /W [1 4 0] /Index [6 1]", &row));
    by_a_stream.extend_from_slice(b"\nendobj\n");
    for (document, case) in [
        (by_a_table, "listed by a table"),
        (by_a_stream, "listed by a stream"),
    ] {
        write_file(&input, &document).unwrap();
        let scanned = native_scan(&compiled.image, &[EVERY_MATCH], &input).unwrap();
        assert_eq!(
            scanned["detections"][0]["name"], "Test.Stream.UNOFFICIAL",
            "{requirement}: {case}: {scanned}"
        );
    }
}

fn a_file_is_attached_however_it_is_referred_to(requirement: &str) {
    let (directory, compiled) = databases("pdf-attachments-by-reference");
    let input = directory.join("by-reference.pdf");
    let file = text_holding(STREAM_BODY, &"a file attached to a document, ".repeat(9));
    let attached = numbered(
        5,
        &stream(
            &format!("/Type /XObject /Subtype /Image {FLATE}"),
            &zlib(&file),
        ),
    );
    let in_an_object_stream = |held: &str| {
        numbered(
            8,
            &stream(
                &format!("/Type/ObjStm /N 1 /First 4 {FLATE}"),
                &zlib(format!("4 0 {held}").as_bytes()),
            ),
        )
    };
    let plain = |held: &str| numbered(4, held.as_bytes());
    let seven = |held: &str| numbered(7, held.as_bytes());
    for (named_by, beside, case) in [
        (
            in_an_object_stream("<< /Type /Filespec /EF << /F 5 0 R >> >>"),
            Vec::new(),
            "in an object stream",
        ),
        (
            in_an_object_stream("<< /Type /Filespec /E#46 7 0 R >>"),
            seven("<< /F 5 0 R >>"),
            "in an object stream, by one more reference",
        ),
        (
            plain("<< /Type /Filespec /EF 7 0 R >>"),
            seven("<< /F 5 0 R >>"),
            "by its files' reference",
        ),
        (
            plain("<< /Type /Filespec /EF << /F 7 0 R >> >>"),
            seven("5 0 R"),
            "by a reference to a reference",
        ),
        (
            plain("<< /Type /Filespec /EF << /F 5 3 R >> >>"),
            Vec::new(),
            "by another generation",
        ),
        (
            plain("<< /Type /Filespec /EF 7 0 R >>"),
            [seven("<< /F 5 0 R >>"), seven("null")].concat(),
            "by one of two objects of a number",
        ),
    ] {
        let catalog = numbered(1, b"<< /Type /Catalog >>");
        let document = with_a_table(&[(1, &catalog), (4, &named_by), (7, &beside), (5, &attached)]);
        write_file(&input, &document).unwrap();
        let scanned = native_scan(&compiled.image, &[EVERY_MATCH], &input).unwrap();
        assert_eq!(
            scanned["detections"][0]["name"], "Test.Stream.UNOFFICIAL",
            "{requirement}: {case}: {scanned}"
        );
    }
}

fn an_attached_file_is_scanned_whatever_it_claims_to_be(requirement: &str) {
    let (directory, compiled) = databases("pdf-attachments-that-claim");
    let input = directory.join("claiming.pdf");
    let file = text_holding(STREAM_BODY, &"a file attached to a document, ".repeat(9));
    let flated = zlib(&file);
    let hexed = hex(&flated);
    let kept_in_an_object_stream = {
        let held = format!("4 0 {FILE_SPECIFICATION}");
        stream(
            &format!("/Type/ObjStm /N 1 /First 4 {FLATE}"),
            &zlib(held.as_bytes()),
        )
    };
    let in_the_document = numbered(4, FILE_SPECIFICATION.as_bytes());
    let in_an_object_stream = numbered(8, &kept_in_an_object_stream);
    for claim in [
        "/Subtype /Image",
        "/Type /XObject /Subtype /Image /Width 1 /Height 1",
        "/Type /XRef",
        "/Type /Page",
    ] {
        for (keys, data) in [(FLATE, &flated), ("/Filter [/AHx /Fl]", &hexed)] {
            for named_by in [&in_the_document, &in_an_object_stream] {
                let attached = numbered(5, &stream(&format!("{claim} {keys}"), data));
                let catalog = numbered(1, b"<< /Type /Catalog >>");
                let document = with_a_table(&[(1, &catalog), (4, named_by), (5, &attached)]);
                write_file(&input, &document).unwrap();
                let scanned = native_scan(&compiled.image, &[EVERY_MATCH], &input).unwrap();
                assert_eq!(
                    scanned["detections"][0]["name"], "Test.Stream.UNOFFICIAL",
                    "{requirement}: {claim} {keys}: {scanned}"
                );
            }
        }
    }
    for (keys, how) in [("", "not filtered"), ("/Type /EmbeddedFile", "typed")] {
        let document = encrypted_pdf(
            Handler::AesOfRevision4,
            b"",
            &[
                Part::Plain(b"<< /Type /Filespec /EF << /F 2 0 R >> >>"),
                Part::Stream {
                    dictionary: keys,
                    data: &file,
                },
            ],
        );
        assert_eq!(
            copies_reported(&directory, &compiled.image, &document, &[UNPROVED], &file),
            1,
            "{requirement}: encrypted, {how}"
        );
    }
}

fn a_prediction_is_read_from_every_value_the_format_allows(requirement: &str) {
    const ROW: usize = 40;
    let (directory, compiled) = databases("pdf-predictions");
    let input = directory.join("predicted.pdf");
    let mut file = text_holding(STREAM_BODY, &"a file attached to a document, ".repeat(9));
    file.resize(file.len().next_multiple_of(ROW), b' ');
    let mut above = [0u8; ROW];
    let mut predicted = Vec::new();
    for row in file.as_chunks::<ROW>().0 {
        predicted.push(2);
        predicted.extend(
            row.iter()
                .zip(above)
                .map(|(byte, up)| byte.wrapping_sub(up)),
        );
        above = *row;
    }
    let read = |parameters: &str| {
        let attached = attachment(
            &format!("{APPLICATION_TYPE} {FLATE} {parameters}"),
            "",
            ON_ITS_OWN_LINE,
            &zlib(&predicted),
        );
        let document = pdf(&[
            b"40",
            &attached,
            b"<< /Predictor 12 /Columns 40 >>",
            b"(forty)",
        ]);
        write_file(&input, &document).unwrap();
        native_scan(&compiled.image, &[EVERY_MATCH], &input).unwrap()
    };
    for parameters in [
        "/DecodeParms << /Predictor 12 /Columns 1 0 R >>",
        "/DecodeParms << /Predictor 12.0 /Columns 40.0 >>",
        "/DecodeParms << /Predictor 12 /Columns 40 /Colors null >>",
        "/DecodeParms 3 0 R",
        "/DecodeParms << /Predictor 12 /Columns 40 >> /DP << >>",
        "/DP << /Predictor 12 /Columns 40 >>",
    ] {
        let scanned = read(parameters);
        assert_eq!(
            scanned["detections"][0]["name"], "Test.Stream.UNOFFICIAL",
            "{requirement}: {parameters}: {scanned}"
        );
    }
    for parameters in [
        "/DecodeParms << /Predictor 12 /Columns 4 0 R >>",
        "/DecodeParms << /Predictor 12 /Columns 40.5 >>",
        "/DecodeParms << /Predictor 12 /Columns 77 0 R >>",
        "/DecodeParms 77 0 R",
    ] {
        let scanned = read(parameters);
        assert_eq!(
            scanned["findings"][0]["limit"], "not-built",
            "{requirement}: {parameters}: {scanned}"
        );
    }
}

fn base_85_data_runs_to_its_own_end(requirement: &str) {
    let (directory, compiled) = databases("pdf-base-85-data");
    let input = directory.join("base-85.pdf");
    let words: [&[u8]; 2] = [b"endobj!!!!", b"endstream!"];
    for word in words {
        let data = [
            b"AAAAA\n",
            word,
            b"\n",
            ascii85(&text_holding(STREAM_BODY, "a file in base 85")).as_slice(),
            b"~>",
        ]
        .concat();
        for length in ["/Length 7", "", "/Length 99999", "/Length 7 /Length 9 0 R"] {
            let attached = [
                format!("<< {APPLICATION_TYPE} /Filter /ASCII85Decode {length} >>\nstream\n")
                    .as_bytes(),
                &data,
                b"\nendstream",
            ]
            .concat();
            write_file(&input, &pdf(&[b"<< /Type /Catalog >>", &attached])).unwrap();
            let scanned = native_scan(&compiled.image, &[EVERY_MATCH], &input).unwrap();
            assert_eq!(
                scanned["detections"][0]["name"], "Test.Stream.UNOFFICIAL",
                "{requirement}: {length}: {scanned}"
            );
        }
    }
}

fn a_limit_on_one_stream_leaves_the_document_scanned(requirement: &str) {
    let (directory, compiled) = databases("pdf-streams-over-a-limit");
    let input = directory.join("over-a-limit.pdf");
    let long = zlib(&text_holding(b"nothing", &"a long file, ".repeat(20_000)));
    let attached = attachment(
        &format!("{APPLICATION_TYPE} {FLATE}"),
        "",
        ON_ITS_OWN_LINE,
        &long,
    );
    let last = stream("", &text_holding(STREAM_BODY, "the last stream"));
    write_file(&input, &pdf(&[b"<< /Type /Catalog >>", &attached, &last])).unwrap();
    for (setting, limit) in [
        ("--memory.extra-content=16KiB", "extra-content"),
        ("--limits.file-size=64KiB", "file-size"),
    ] {
        let scanned = native_scan(&compiled.image, &[EVERY_MATCH, setting], &input).unwrap();
        assert_eq!(
            scanned["detections"][0]["name"], "Test.Stream.UNOFFICIAL",
            "{requirement}: {limit}: {scanned}"
        );
        assert_eq!(
            scanned["findings"][0]["limit"], limit,
            "{requirement}: {scanned}"
        );
    }
}

fn a_stream_of_an_unknown_length_leaves_out_the_line_end_that_closes_it(requirement: &str) {
    let (directory, compiled) = databases("pdf-streams-of-unknown-length");
    let file = text_holding(STREAM_BODY, &"a file attached to a document, ".repeat(9));
    let stated = format!("/Length {}", file.len());
    let attached = attachment(APPLICATION_TYPE, "", ON_ITS_OWN_LINE, &file);
    let attached = String::from_utf8(attached)
        .unwrap()
        .replace(&stated, "/Length 1");
    let document = pdf(&[b"<< /Type /Catalog >>", attached.as_bytes()]);
    assert_eq!(
        copies_reported(&directory, &compiled.image, &document, &[UNPROVED], &file),
        1,
        "{requirement}"
    );
}

fn a_misplaced_stream_leaves_the_files_the_reference_reaches_their_limit(requirement: &str) {
    let (directory, compiled) = databases("pdf-attachments-and-the-files-limit");
    let input = directory.join("attached.pdf");
    let quiet = zlib(&text_holding(b"nothing", &"a quiet file, ".repeat(9)));
    let last = stream("", b"the last object of the document");
    let fewest_files_scanning_all = |keys: &str| {
        let attached = attachment(keys, "", ON_ITS_OWN_LINE, &quiet);
        write_file(&input, &pdf(&[b"<< /Type /Catalog >>", &attached, &last])).unwrap();
        (1..10).find(|files| {
            let limit = format!("--limits.objects={files}");
            native_scan(&compiled.image, &[&limit], &input).unwrap()["verdict"] == "clean"
        })
    };
    let read_from_the_right_place = fewest_files_scanning_all(FLATE);
    assert!(read_from_the_right_place.is_some(), "{requirement}");
    assert_eq!(
        fewest_files_scanning_all(&format!("{APPLICATION_TYPE} {FLATE}")),
        read_from_the_right_place,
        "{requirement}"
    );
}

fn only_a_damaged_attachment_is_named(requirement: &str) {
    let (directory, compiled) = databases("pdf-attachments-damaged");
    let input = directory.join("attached.pdf");
    let quiet = zlib(&text_holding(b"nothing", &"a quiet file, ".repeat(9)));
    for (data, verdict) in [
        (&quiet[..], "clean"),
        (&quiet[..quiet.len() / 2], "incomplete"),
    ] {
        let attached = attachment(
            &format!("{APPLICATION_TYPE} {FLATE}"),
            "",
            ON_ITS_OWN_LINE,
            data,
        );
        write_file(&input, &pdf(&[b"<< /Type /Catalog >>", &attached])).unwrap();
        let scanned = native_scan(&compiled.image, &[], &input).unwrap();
        assert_eq!(scanned["verdict"], verdict, "{requirement}: {scanned}");
    }
}

fn an_attachment_in_an_encrypted_pdf_is_deciphered(requirement: &str) {
    let (directory, compiled) = databases("pdf-attachments-encrypted");
    let file = text_holding(STREAM_BODY, &"a file attached to a document, ".repeat(9));
    let flated = zlib(&file);
    let handler = Handler::AesOfRevision4;
    for dictionary in [
        format!("/Type /EmbeddedFile {APPLICATION_TYPE} {FLATE}"),
        format!("/Type /EmbeddedFile {APPLICATION_TYPE}"),
    ] {
        let data = if dictionary.contains(FLATE) {
            &flated
        } else {
            &file
        };
        let document = encrypted_pdf(
            handler,
            b"",
            &[
                Part::Plain(b"<< /Type /Catalog >>"),
                Part::Stream {
                    dictionary: &dictionary,
                    data,
                },
            ],
        );
        assert_eq!(
            copies_reported(&directory, &compiled.image, &document, &[UNPROVED], &file),
            1,
            "{requirement}: encrypted, {dictionary}"
        );
    }
    let left_as_it_is = attachment(
        "/Filter [/Crypt /FlateDecode]",
        "",
        ON_ITS_OWN_LINE,
        &flated,
    );
    let document = encrypted_pdf(
        handler,
        b"",
        &[
            Part::Plain(b"<< /Type /Catalog >>"),
            Part::Plain(&left_as_it_is),
        ],
    );
    assert_eq!(
        copies_reported(&directory, &compiled.image, &document, &[UNPROVED], &file),
        1,
        "{requirement}: a stream its own filter leaves as it is"
    );
}

fn an_attachment_read_from_the_right_place_is_scanned_once(requirement: &str) {
    let (directory, compiled) = databases("pdf-attachments-read-right");
    let file = text_holding(STREAM_BODY, &"a file attached to a document, ".repeat(9));
    let flated = zlib(&file);
    for (attached, case) in [
        (
            attachment(FLATE, "", ON_ITS_OWN_LINE, &flated),
            "nothing in the way",
        ),
        (
            attachment(
                &format!("{APPLICATION_TYPE} {FLATE}"),
                "",
                "stream\r\n",
                &flated,
            ),
            "its data on the next line",
        ),
    ] {
        let document = pdf(&[b"<< /Type /Catalog >>", &attached]);
        for options in [&[][..], &[UNPROVED]] {
            assert_eq!(
                copies_reported(&directory, &compiled.image, &document, options, &file),
                1,
                "{requirement}: {case}"
            );
        }
    }
    for (keys, last_keys, before_the_data) in [
        ("", "", ON_ITS_OWN_LINE),
        ("", "", "\nstream\r\n\n"),
        ("/Type /Metadata", " ", ON_ITS_OWN_LINE),
        ("/Filter /BrotliDecode", "", ON_ITS_OWN_LINE),
    ] {
        let up_to_the_length = [b"\n", &file[..file.len() - 1]].concat();
        let read_from_the_first_byte = before_the_data
            .ends_with("\n\n")
            .then(|| Value::from(sha256(&up_to_the_length)));
        let attached = attachment(keys, last_keys, before_the_data, &file);
        let document = pdf(&[b"<< /Type /Catalog >>", &attached]);
        let reported = |options: &[&str]| {
            objects(&directory, &compiled.image, &document, options)
                .iter()
                .map(|object| object["sha256"].clone())
                .collect::<Vec<Value>>()
        };
        let mut expected = reported(&[]);
        expected.extend(read_from_the_first_byte);
        assert_eq!(
            expected,
            reported(&[UNPROVED]),
            "{requirement}: {keys:?} {before_the_data:?}"
        );
    }
}

fn what_a_stream_holds_beside_its_data_is_named(requirement: &str) {
    let (directory, compiled) = databases("pdf-streams-holding-more");
    let input = directory.join("holding-more.pdf");
    let objects = zlib(b"5 0 << /Quiet true >>");
    let object_stream = attachment(
        &format!("{APPLICATION_TYPE} /Type/ObjStm /N 1 /First 4 {FLATE}"),
        "",
        ON_ITS_OWN_LINE,
        &objects,
    );
    write_file(&input, &pdf(&[b"<< /Type /Catalog >>", &object_stream])).unwrap();
    let scanned = native_scan(&compiled.image, &[], &input).unwrap();
    assert_eq!(scanned["verdict"], "incomplete", "{requirement}: {scanned}");
    assert_eq!(
        scanned["findings"][0]["limit"], "not-built",
        "{requirement}: {scanned}"
    );
}

fn a_stream_is_read_to_the_length_its_dictionary_gives(requirement: &str) {
    let (directory, compiled) = databases("pdf-streams-holding-an-end");
    let file = [
        pdf(&[&stream("", b"a document of its own")]),
        text_holding(STREAM_BODY, "what follows an end"),
    ]
    .concat();
    let mut stored = ZlibEncoder::new(Vec::new(), Compression::none());
    stored.write_all(&file).unwrap();
    let stored = stored.finish().unwrap();
    for (keys, last_keys, data) in [
        ("", "", &file),
        ("", " ", &file),
        (FLATE, "", &stored),
        ("/Lengthy 3 /Desc (/Length 3)", FLATE, &stored),
    ] {
        let attached = attachment(keys, last_keys, ON_ITS_OWN_LINE, data);
        let document = pdf(&[b"<< /Type /Catalog >>", &attached]);
        for (options, copies) in [(&[][..], 0), (&[UNPROVED], 1)] {
            assert_eq!(
                copies_reported(&directory, &compiled.image, &document, options, &file),
                copies,
                "{requirement}: {keys:?} {options:?}"
            );
        }
    }
}

const HEX_SCRIPT: &str = "<< /S /JavaScript /JS <504446534352495054424f4459> >>";
const SCRIPT_FOUND: &str = "Test.Script.UNOFFICIAL";
const NAMING_OBJECT_FOUND: &str = "Test.NamingObject";
const PAGE_TEXT_FOUND: &str = "Test.PageText.UNOFFICIAL";
const FAR: usize = OBJECTS_THE_REFERENCE_READS + 10;

fn laid(first: &[(u32, &[u8])], between: usize, last: &[(u32, &[u8])]) -> Vec<u8> {
    let owned = |objects: &[(u32, &[u8])]| {
        objects
            .iter()
            .map(|(number, object)| (*number, object.to_vec()))
            .collect()
    };
    Laid {
        first: owned(first),
        between,
        last: owned(last),
        trailer: "/Root 1 0 R",
    }
    .out()
}

fn flated(held: &ObjectStream) -> Vec<u8> {
    let ObjectStream {
        first,
        members,
        text,
    } = held;
    stream(
        &format!("/Type/ObjStm /N {members} /First {first} /Filter /FlateDecode"),
        &zlib(text),
    )
}

fn stored(held: &ObjectStream) -> Vec<u8> {
    let ObjectStream {
        first,
        members,
        text,
    } = held;
    stream(&format!("/Type/ObjStm /N {members} /First {first}"), text)
}

fn encrypted_with_a_script_behind(between: usize) -> Vec<u8> {
    encrypted_around(between, &[], &[Part::Script(SCRIPT_BODY)])
}

fn encrypted_around(between: usize, first: &[Part<'_>], last: &[Part<'_>]) -> Vec<u8> {
    let handler = Handler::AesOfRevision4;
    let of_the_handler_alone = encrypted_pdf(handler, b"", &[]);
    let of_the_handler_alone = String::from_utf8(of_the_handler_alone).unwrap();
    let dictionary = of_the_handler_alone
        .split_once("1 0 obj\n")
        .and_then(|(_, rest)| rest.split_once("\nendobj"))
        .unwrap()
        .0;
    let number_of_the_handler = first.len() + between + last.len() + 2;
    let catalogue_then_handler =
        format!("<< /Type /Catalog >>\nendobj\n{number_of_the_handler} 0 obj\n{dictionary}");
    let mut parts = vec![Part::Plain(catalogue_then_handler.as_bytes())];
    parts.extend(first.iter().copied());
    parts.extend((0..between).map(|_| Part::Plain(b"<< /Quiet 1 >>")));
    parts.extend(last.iter().copied());
    encrypted_pdf(handler, b"", &parts)
}

type DocumentBehind = Box<dyn Fn(usize) -> Vec<u8>>;

const CATALOGUE: (u32, &[u8]) = (1, b"<< /Type /Catalog >>");

type CaseBehind = (&'static str, &'static str, DocumentBehind);

fn scripts_behind_other_objects() -> Vec<CaseBehind> {
    vec![
        (
            "a script",
            SCRIPT_FOUND,
            Box::new(|between| laid(&[CATALOGUE], between, &[(5, HEX_SCRIPT.as_bytes())])),
        ),
        (
            "a script in an object stream",
            SCRIPT_FOUND,
            Box::new(|between| {
                let held = object_stream_ending_with(10, between, &[HEX_SCRIPT]);
                laid(&[CATALOGUE], 0, &[(5, &flated(&held))])
            }),
        ),
        (
            "a script in an object stream with no filter",
            SCRIPT_FOUND,
            Box::new(|between| {
                let held = object_stream_ending_with(10, between, &[HEX_SCRIPT]);
                laid(&[CATALOGUE], 0, &[(5, &stored(&held))])
            }),
        ),
        (
            "a script in the second object stream",
            SCRIPT_FOUND,
            Box::new(|between| {
                let quiet = object_stream_ending_with(10, between, &[]);
                let held = object_stream_ending_with(10 + between, 3, &[HEX_SCRIPT]);
                laid(
                    &[CATALOGUE],
                    0,
                    &[(5, &flated(&quiet)), (6, &flated(&held))],
                )
            }),
        ),
        (
            "a script in an object stream among other objects",
            SCRIPT_FOUND,
            Box::new(|between| {
                let held = object_stream_ending_with(10, 3, &[HEX_SCRIPT]);
                laid(&[CATALOGUE, (5, &flated(&held))], between, &[])
            }),
        ),
        (
            "a script in an encrypted document",
            SCRIPT_FOUND,
            Box::new(encrypted_with_a_script_behind),
        ),
    ]
}

fn objects_naming_one_across_other_objects() -> Vec<CaseBehind> {
    const CONTENT: &[u8] = b"BT /F1 12 Tf 72 712 Td\n[(Hello) -250 ( PDF   Page)] TJ\nET\n";
    const NAMES_THE_SCRIPT: &[u8] = b"<< /JavaScript 5 0 R >>";
    const NAMES_THE_CONTENT: &[u8] = b"<< /Type /Page /Contents 5 0 R >>";
    let content = || stream("/Filter /FlateDecode", &zlib(CONTENT));
    let script = || stream("/Filter /LZWDecode", &lzw(&[], SCRIPT_BODY));
    vec![
        (
            "a page and its content",
            PAGE_TEXT_FOUND,
            Box::new(move |between| {
                laid(
                    &[CATALOGUE],
                    between,
                    &[(4, NAMES_THE_CONTENT), (5, &content())],
                )
            }),
        ),
        (
            "the content of an earlier page",
            PAGE_TEXT_FOUND,
            Box::new(move |between| laid(&[(4, NAMES_THE_CONTENT)], between, &[(5, &content())])),
        ),
        (
            "the page of an earlier content",
            PAGE_TEXT_FOUND,
            Box::new(move |between| laid(&[(5, &content())], between, &[(4, NAMES_THE_CONTENT)])),
        ),
        (
            "the page of a later content in an object stream",
            PAGE_TEXT_FOUND,
            Box::new(move |between| {
                let page = std::str::from_utf8(NAMES_THE_CONTENT).unwrap();
                let held = object_stream_ending_with(10, 3, &[page]);
                laid(&[(4, &flated(&held)), (5, &content())], between, &[])
            }),
        ),
        (
            "the script an earlier object names",
            SCRIPT_FOUND,
            Box::new(move |between| laid(&[(4, NAMES_THE_SCRIPT)], between, &[(5, &script())])),
        ),
        (
            "the object that names a later script",
            NAMING_OBJECT_FOUND,
            Box::new(move |between| {
                laid(
                    &[(4, NAMES_A_SCRIPT_AND_A_CONTENT)],
                    between,
                    &[(5, &script())],
                )
            }),
        ),
        (
            "the later of two objects of the number of a script",
            SCRIPT_FOUND,
            Box::new(move |between| {
                laid(
                    &[(5, b"(quiet)"), (4, NAMES_THE_SCRIPT)],
                    between,
                    &[(5, &script())],
                )
            }),
        ),
        (
            "the object that names an earlier script",
            SCRIPT_FOUND,
            Box::new(move |between| laid(&[(5, &script())], between, &[(4, NAMES_THE_SCRIPT)])),
        ),
        (
            "an escaped name",
            OBFUSCATED_NAME,
            Box::new(|between| {
                laid(
                    &[CATALOGUE],
                    between,
                    &[(5, b"<< /S /J#61vaScript /JS (var x = 1;) >>")],
                )
            }),
        ),
    ]
}

#[test]
fn everything_in_a_pdf_is_read_however_many_objects_it_has() {
    const REQUIREMENT: &str = "Everything In A PDF Is Read, However Many Objects It Has";
    const NEAR: usize = 10;
    let (directory, compiled) = databases("pdf-many-objects");
    let compared = |contents: &[u8], options: &[&str]| {
        all_detections(&objects(&directory, &compiled.image, contents, options))
    };
    let holds = |found: &[String], sought: &str| found.iter().any(|name| name.starts_with(sought));

    for (case, sought, document) in scripts_behind_other_objects()
        .into_iter()
        .chain(objects_naming_one_across_other_objects())
    {
        for between in [NEAR, FAR] {
            let found = compared(&document(between), &["--unproved-extra-content"]);
            assert!(
                holds(&found, sought),
                "{REQUIREMENT}: {case} behind {between} objects: {found:?}"
            );
        }
        let as_the_reference_reads = compared(&document(FAR), &[]);
        assert!(
            !holds(&as_the_reference_reads, sought),
            "{REQUIREMENT}: {case} in a comparison report: {as_the_reference_reads:?}"
        );
    }

    what_does_not_fit_the_memory_for_reading_again_is_named(
        REQUIREMENT,
        &directory,
        &compiled.image,
    );
    the_first_object_past_the_count_is_read(REQUIREMENT, &directory, &compiled.image);
    what_is_handed_on_does_not_depend_on_where_the_count_falls(
        REQUIREMENT,
        &directory,
        &compiled.image,
    );
    a_quiet_pdf_is_clean_and_names_nothing(REQUIREMENT, &directory, &compiled.image);
    an_encryption_stated_past_the_count_is_named(REQUIREMENT, &directory, &compiled.image);
}

fn what_does_not_fit_the_memory_for_reading_again_is_named(
    requirement: &str,
    directory: &Path,
    image: &Path,
) {
    const NO_ROOM_FOR_THE_MARKS_HELD_BEFORE_THE_COUNT: &str = "--memory.container-reading=9088KiB";
    const ROOM_FOR_LITTLE_MORE_THAN_THE_COUNT: &str = "--memory.container-reading=12MiB";
    let document = laid(
        &[(1, b"<< /Type /Catalog >>")],
        FAR,
        &[(5, HEX_SCRIPT.as_bytes())],
    );
    for room in [
        NO_ROOM_FOR_THE_MARKS_HELD_BEFORE_THE_COUNT,
        ROOM_FOR_LITTLE_MORE_THAN_THE_COUNT,
    ] {
        let bounded =
            acceptance::native_scan::native_scan(directory, image, &document, &[room]).unwrap();
        assert_eq!(
            bounded.verdict, "incomplete",
            "{requirement}: {room}: {bounded:?}"
        );
        assert_eq!(
            bounded.named,
            ["container-reading"],
            "{requirement}: {room}"
        );
    }
    let given_room =
        acceptance::native_scan::native_scan(directory, image, &document, &[]).unwrap();
    assert_eq!(given_room.detections, [SCRIPT_FOUND], "{requirement}");
    assert!(given_room.named.is_empty(), "{requirement}: {given_room:?}");
}

fn the_first_object_past_the_count_is_read(requirement: &str, directory: &Path, image: &Path) {
    const LAST_BEFORE_THE_COUNT: usize = OBJECTS_THE_REFERENCE_READS;
    const FIRST_PAST_THE_COUNT: usize = OBJECTS_THE_REFERENCE_READS + 1;
    let in_the_document = |place: usize| laid(&[], place - 1, &[(5, HEX_SCRIPT.as_bytes())]);
    let in_an_object_stream = |place: usize| {
        let held = object_stream_ending_with(10, place - 2, &[HEX_SCRIPT]);
        laid(&[(5, &flated(&held))], 0, &[])
    };
    for place in [LAST_BEFORE_THE_COUNT, FIRST_PAST_THE_COUNT] {
        for (home, document) in [
            ("the document", in_the_document(place)),
            ("an object stream", in_an_object_stream(place)),
        ] {
            let case = format!("{requirement}: a script as object {place}, in {home}");
            let native =
                acceptance::native_scan::native_scan(directory, image, &document, &[]).unwrap();
            assert_eq!(native.detections, [SCRIPT_FOUND], "{case}");
            assert!(native.named.is_empty(), "{case}: {native:?}");
            let compared = all_detections(&objects(directory, image, &document, &[]));
            assert_eq!(
                compared.iter().any(|name| name == SCRIPT_FOUND),
                place == LAST_BEFORE_THE_COUNT,
                "{case}: {compared:?}"
            );
        }
    }
}

fn a_quiet_pdf_is_clean_and_names_nothing(requirement: &str, directory: &Path, image: &Path) {
    let content = stream("/Filter /FlateDecode", &zlib(b"BT (A quiet page) Tj ET"));
    let picture = stream(
        "/Type /XObject /Subtype /Image /Width 1 /Height 1 /Filter /DCTDecode",
        b"\xff\xd8\xff\xd9",
    );
    let unfiltered = stream("", b"BT (Another quiet page) Tj ET");
    let members = flated(&object_stream_ending_with(10, 3, &[]));
    let document = laid(
        &[(1, b"<< /Type /Catalog >>")],
        2 * FAR - 100,
        &[
            (4, b"<< /Type /Page /Contents 5 0 R >>"),
            (5, &content),
            (6, &picture),
            (7, &unfiltered),
            (8, &members),
        ],
    );
    let quiet = acceptance::native_scan::native_scan(directory, image, &document, &[]).unwrap();
    assert_eq!(quiet.verdict, "clean", "{requirement}: {quiet:?}");
    assert!(quiet.named.is_empty(), "{requirement}: {quiet:?}");
}

fn stream_whose_length_is_object(number: u32, dictionary: &str, data: &[u8]) -> Vec<u8> {
    let mut object = format!("<< {dictionary} /Length {number} 0 R >>\nstream\n").into_bytes();
    object.extend_from_slice(data);
    object.extend_from_slice(b"\nendstream");
    object
}

type DocumentAcross = Box<dyn Fn(usize) -> Vec<u8>>;

fn documents_whose_marks_cross_the_count() -> Vec<(&'static str, DocumentAcross)> {
    const NAMES_A_CONTENT_AND_A_SCRIPT: &[u8] =
        b"<< /Told (once) /Contents 999 0 R /JavaScript 5 0 R >>";
    let across_a_member = |member: &'static str| -> DocumentAcross {
        let held = flated(&object_stream_ending_with(20, 0, &[member]));
        Box::new(move |between| {
            laid(
                &[(4, NAMES_A_CONTENT_AND_A_SCRIPT), (6, &held)],
                between,
                &[(5, HEX_SCRIPT.as_bytes())],
            )
        })
    };
    let unfiltered = STREAM_BODY.len().to_string().into_bytes();
    vec![
        (
            "an object a member of an object stream names a script",
            across_a_member("<< /JavaScript 4 0 R >>"),
        ),
        (
            "an object a member of an object stream names an address",
            across_a_member("<< /URI 4 0 R >>"),
        ),
        (
            "an enciphered stream a later object names an address",
            Box::new(|between| {
                let enciphered = Part::Stream {
                    dictionary: "",
                    data: STREAM_BODY,
                };
                let names_it = Part::Plain(b"<< /URI 2 0 R >>");
                encrypted_around(between, &[enciphered], &[names_it])
            }),
        ),
        (
            "an unfiltered stream whose length and whose name as an address stand later",
            Box::new(move |between| {
                let measured = stream_whose_length_is_object(5, "", STREAM_BODY);
                laid(
                    &[(4, &measured)],
                    between,
                    &[(5, &unfiltered), (6, b"<< /URI 4 0 R >>")],
                )
            }),
        ),
        (
            "an unfiltered stream whose length stands nowhere and whose name as an address stands later",
            Box::new(|between| {
                let measured = stream_whose_length_is_object(999, "", STREAM_BODY);
                laid(&[(4, &measured)], between, &[(6, b"<< /URI 4 0 R >>")])
            }),
        ),
    ]
}

fn documents_whose_lengths_cross_the_count() -> Vec<(&'static str, DocumentAcross)> {
    let unfiltered = STREAM_BODY.len().to_string().into_bytes();
    let coded = zlib(STREAM_BODY);
    let coded_length = coded.len().to_string().into_bytes();
    let coded_twice = lowercase_hex(&coded) + ">";
    let coded_twice_length = coded_twice.len().to_string().into_bytes();
    let members = object_stream_ending_with(20, 2, &[HEX_SCRIPT]);
    let members_length = members.text.len().to_string().into_bytes();
    let layout = format!(
        "/Type/ObjStm /N {} /First {}",
        members.members, members.first
    );
    let length_in_a_member = object_stream_ending_with(5, 0, &[&STREAM_BODY.len().to_string()]);
    let holding_the_length = flated(&length_in_a_member);
    vec![
        (
            "an unfiltered stream whose length stands later",
            Box::new(move |between| {
                let measured = stream_whose_length_is_object(5, "", STREAM_BODY);
                laid(&[(4, &measured)], between, &[(5, &unfiltered)])
            }),
        ),
        (
            "an unfiltered stream whose length stands in an object stream before it",
            Box::new(move |between| {
                let measured = stream_whose_length_is_object(5, "", STREAM_BODY);
                laid(&[(6, &holding_the_length), (4, &measured)], between, &[])
            }),
        ),
        (
            "a Flate stream whose length stands later",
            Box::new(move |between| {
                let measured = stream_whose_length_is_object(5, "/Filter /FlateDecode", &coded);
                laid(&[(4, &measured)], between, &[(5, &coded_length)])
            }),
        ),
        (
            "a Flate stream in hexadecimal whose length stands later",
            Box::new(move |between| {
                let filters = "/Filter [/ASCIIHexDecode /FlateDecode]";
                let measured = stream_whose_length_is_object(5, filters, coded_twice.as_bytes());
                laid(&[(4, &measured)], between, &[(5, &coded_twice_length)])
            }),
        ),
        (
            "an object stream whose length stands later",
            Box::new(move |between| {
                let measured = stream_whose_length_is_object(5, &layout, &members.text);
                laid(&[(4, &measured)], between, &[(5, &members_length)])
            }),
        ),
    ]
}

fn what_is_handed_on_does_not_depend_on_where_the_count_falls(
    requirement: &str,
    directory: &Path,
    image: &Path,
) {
    const A_FEW: usize = 10;
    let handed_on = |contents: &[u8]| -> Vec<String> {
        objects(directory, image, contents, &["--unproved-extra-content"])
            .iter()
            .filter(|object| object["depth"] != 0)
            .map(|object| object["sha256"].as_str().unwrap().to_owned())
            .collect()
    };
    for (case, document) in documents_whose_marks_cross_the_count()
        .into_iter()
        .chain(documents_whose_lengths_cross_the_count())
    {
        let behind_few = handed_on(&document(A_FEW));
        let behind_many = handed_on(&document(FAR));
        assert!(!behind_few.is_empty(), "{requirement}: {case}");
        for object in &behind_few {
            assert!(
                behind_many.contains(object),
                "{requirement}: {case}: {behind_few:?} behind few objects, {behind_many:?} behind many"
            );
        }
        if case.contains("Flate") {
            assert_eq!(behind_many, behind_few, "{requirement}: {case}");
        }
    }
}

fn an_encryption_stated_past_the_count_is_named(requirement: &str, directory: &Path, image: &Path) {
    const PAST_THE_LAST_BYTES_SEARCHED_FOR_A_TRAILER: usize = 40_000;
    let filler = " ".repeat(PAST_THE_LAST_BYTES_SEARCHED_FOR_A_TRAILER);
    for between in [10, FAR + PAST_THE_LAST_BYTES_SEARCHED_FOR_A_TRAILER] {
        let enciphered = b"<< /S /JavaScript /JS <8f1c2a77e0> >>";
        let mut document = laid(&[CATALOGUE], between, &[(5, enciphered)]);
        document.extend_from_slice(b"trailer\n<< /Root 1 0 R /Encrypt 7 0 R >>\n%");
        document.extend_from_slice(filler.as_bytes());
        document.extend_from_slice(b"\nstartxref\n0\n%%EOF\n");
        let scanned =
            acceptance::native_scan::native_scan(directory, image, &document, &[]).unwrap();
        assert_eq!(scanned.verdict, "incomplete", "{requirement}: {scanned:?}");
        assert_eq!(
            scanned.named,
            ["encrypted-document"],
            "{requirement}: {between}"
        );
    }
}
