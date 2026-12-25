#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::io::Write as _;
use std::path::Path;

use acceptance::active_mime_file::{
    WHERE_EXCEL_STARTS_THE_DATA, WHERE_WORD_STARTS_THE_DATA, active_mime_file,
    active_mime_file_starting_its_data_at, header_saying_the_data_starts_at,
};
use acceptance::ole2_document::{Node, ole2_document};
use acceptance::vba_project::{Module, compressed, dir_stream, minimal_vba_project_stream};
use acceptance::xml_document::{Language, base64_lines, file_types};
use acceptance::zip_archive::{Member, zip_archive};
use acceptance::{
    CompiledImage, ScratchDirectory, comparison_report_objects, compile, detections, native_scan,
    scratch_directory, write_file,
};
use flate2::Compression;
use flate2::write::GzEncoder;
use serde_json::Value;

const FILE_TYPES: &str = "\
0:0:d0cf11e0a1b11ae1:OLE2:CL_TYPE_ANY:CL_TYPE_MSOLE2
0:0:504b0304:ZIP:CL_TYPE_ANY:CL_TYPE_ZIP
0:0:1f8b:GZip:CL_TYPE_ANY:CL_TYPE_GZ
0:0:4d494d452d56657273696f6e3a20:MIME:CL_TYPE_ANY:CL_TYPE_MAIL
";
const SIGNATURES: &str = "\
Test.Body:0:*:4d41524b2d424f4459
Test.OwnBytes:0:0:4163746976654d696d65
Test.Macro:0:*:48696464656e204d6163726f
";
const MARK: &[u8] = b"MARK-BODY";
const BODY: &[u8] = b"MARK-BODY and the words that follow it in what the file packs, and the words that follow it in what the file packs, and the words that follow it in what the file packs, and the words that follow it in what the file packs";
const FOUND: &str = "Test.Body.UNOFFICIAL";
const OWN_BYTES: &str = "Test.OwnBytes.UNOFFICIAL";
const MACRO: &str = "Test.Macro.UNOFFICIAL";
const UNRELATED: &[u8] = b"Test.Macro:0:*:48696464656e204d6163726f\n";
const DAMAGED: &str = "damaged-structure";
const UNPROVED: &str = "--unproved-extra-content";

struct Scanned {
    verdict: String,
    detections: Vec<String>,
    limits: Vec<String>,
}

fn databases(test: &str, signatures: &[u8]) -> (ScratchDirectory, CompiledImage) {
    let directory = scratch_directory(test).unwrap();
    let databases = directory.join("databases");
    std::fs::create_dir(&databases).unwrap();
    write_file(
        &databases.join("types.ftm"),
        &[FILE_TYPES.as_bytes(), file_types().as_bytes()].concat(),
    )
    .unwrap();
    write_file(&databases.join("local.ndb"), signatures).unwrap();
    let compiled = compile(&databases, &directory, "loose").unwrap();
    (directory, compiled)
}

fn scanned_with(directory: &Path, image: &Path, file: &[u8], settings: &[&str]) -> Scanned {
    let input = directory.join("scanned");
    write_file(&input, file).unwrap();
    let record = native_scan(image, settings, &input).unwrap();
    let texts = |field: &str, key: &str| -> Vec<String> {
        let mut texts: Vec<String> = record[field]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|entry| entry[key].as_str().map(str::to_owned))
            .collect();
        texts.sort();
        texts.dedup();
        texts
    };
    Scanned {
        verdict: record["verdict"].as_str().unwrap().to_owned(),
        detections: texts("detections", "name"),
        limits: texts("findings", "limit"),
    }
}

fn scanned(directory: &Path, image: &Path, file: &[u8]) -> Scanned {
    scanned_with(directory, image, file, &["--matching.every-match=true"])
}

fn page_archive_holding(file: &[u8]) -> Vec<u8> {
    format!(
        "MIME-Version: 1.0\r\nContent-Type: multipart/related; boundary=\"BB\"\r\n\r\n--BB\r\nContent-Location: file:///C:/a/a.htm\r\nContent-Type: text/html\r\n\r\n<html><body>a page</body></html>\r\n--BB\r\nContent-Location: file:///C:/a/editdata.mso\r\nContent-Transfer-Encoding: base64\r\nContent-Type: application/x-mso\r\n\r\n{}\r\n--BB--\r\n",
        base64_lines(file).replace('\n', "\r\n")
    )
    .into_bytes()
}

fn gzipped(bytes: &[u8]) -> Vec<u8> {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::best());
    encoder.write_all(bytes).unwrap();
    encoder.finish().unwrap()
}

fn document_with_a_macro() -> Vec<u8> {
    let source = b"Attribute VB_Name = \"Module1\"\r\nSub AutoOpen()\r\n MsgBox \"Hidden Macro\"\r\nEnd Sub\r\n";
    let module = Module {
        name: "Module1".to_owned(),
        source: source.to_vec(),
    };
    ole2_document(&[Node::storage(
        "Macros",
        vec![Node::storage(
            "VBA",
            vec![
                Node::stream("_VBA_PROJECT", &minimal_vba_project_stream()),
                Node::stream("dir", &compressed(&dir_stream("VBAProject", &[module]))),
                Node::stream("Module1", &compressed(source)),
            ],
        )],
    )])
}

fn objects(directory: &Path, image: &Path, file: &[u8], options: &[&str]) -> Vec<Value> {
    let input = directory.join("reported");
    write_file(&input, file).unwrap();
    let options = [&["--every-match"], options].concat();
    comparison_report_objects(image, &options, &input, directory).unwrap()
}

#[test]
fn what_an_active_mime_file_packs_is_scanned_in_native_mode_wherever_the_file_lies() {
    const REQUIREMENT: &str =
        "What An ActiveMime File Packs Is Scanned In Native Mode, Wherever The File Lies";
    let (directory, compiled) = databases("active-mime", SIGNATURES.as_bytes());
    let alone = active_mime_file(BODY).unwrap();
    let elsewhere = 0x5c3;
    let mut said_wrongly = active_mime_file_starting_its_data_at(elsewhere, BODY).unwrap();
    said_wrongly[0x1e] = 1;
    let decoy = [
        header_saying_the_data_starts_at(elsewhere, 0).unwrap(),
        active_mime_file(BODY).unwrap()[WHERE_WORD_STARTS_THE_DATA..].to_vec(),
    ]
    .concat();
    let mut decoyed = decoy;
    let harmless = active_mime_file(b"harmless words").unwrap();
    let harmless = &harmless[WHERE_WORD_STARTS_THE_DATA..];
    decoyed[WHERE_WORD_STARTS_THE_DATA..][..harmless.len()].copy_from_slice(harmless);

    for (case, file) in [
        ("alone", alone.clone()),
        ("a part of a page archive", page_archive_holding(&alone)),
        (
            "a member of an archive",
            zip_archive(&[Member::stored("a", &alone)]),
        ),
        (
            "inside a document that is XML",
            Language::Word.document_holding(&[&alone]),
        ),
        (
            "as Excel writes it",
            active_mime_file_starting_its_data_at(WHERE_EXCEL_STARTS_THE_DATA, BODY).unwrap(),
        ),
        (
            "started where only its header says",
            active_mime_file_starting_its_data_at(9_000, BODY).unwrap(),
        ),
        ("started elsewhere than its header says", said_wrongly),
        ("with other data where Word starts it", decoyed),
        (
            "packing a file that is packed itself",
            active_mime_file(&gzipped(BODY)).unwrap(),
        ),
        (
            "packing another ActiveMime file",
            active_mime_file(&alone).unwrap(),
        ),
        (
            "with a file behind its data",
            [active_mime_file(b"harmless words").unwrap(), gzipped(BODY)].concat(),
        ),
    ] {
        assert!(
            !file.windows(MARK.len()).any(|bytes| bytes == MARK),
            "{case}"
        );
        let seen = scanned(&directory, &compiled.image, &file);
        assert_eq!(seen.verdict, "detected", "{REQUIREMENT}: {case}");
        assert_eq!(seen.detections, [FOUND, OWN_BYTES], "{REQUIREMENT}: {case}");
        assert!(
            seen.limits.is_empty(),
            "{REQUIREMENT}: {case}: {:?}",
            seen.limits
        );
    }

    let of_macros = active_mime_file(&document_with_a_macro()).unwrap();
    for (case, file) in [
        ("macros", of_macros.clone()),
        ("macros of a page archive", page_archive_holding(&of_macros)),
    ] {
        let seen = scanned(&directory, &compiled.image, &file);
        assert_eq!(seen.detections, [MACRO, OWN_BYTES], "{REQUIREMENT}: {case}");
    }

    let reported = objects(&directory, &compiled.image, &alone, &[]);
    assert_eq!(reported.len(), 1, "{REQUIREMENT}: {reported:?}");
    let in_its_own_bytes = detections(&reported[0]);
    assert!(
        !in_its_own_bytes.is_empty() && in_its_own_bytes.iter().all(|name| name == OWN_BYTES),
        "{REQUIREMENT}: {in_its_own_bytes:?}"
    );
    let every = objects(&directory, &compiled.image, &alone, &[UNPROVED]);
    assert_eq!(every.len(), 2, "{REQUIREMENT}: {every:?}");
    assert_eq!(every[1]["parent"], every[0]["id"], "{REQUIREMENT}");
    assert_eq!(every[1]["size"], BODY.len(), "{REQUIREMENT}");

    let (directory, compiled) = databases("active-mime-limits", UNRELATED);
    let long = active_mime_file(&vec![b'a'; 20_000]).unwrap();
    assert_eq!(
        scanned(&directory, &compiled.image, &long).verdict,
        "clean",
        "{REQUIREMENT}"
    );
    for (setting, limit) in [
        ("--limits.file-size=10KiB", "file-size"),
        ("--limits.extra-content-objects=0", "extra-content-objects"),
        ("--memory.extra-content=10KiB", "extra-content"),
        ("--limits.depth=0", "depth"),
    ] {
        let seen = scanned_with(&directory, &compiled.image, &long, &[setting]);
        assert_eq!(seen.verdict, "incomplete", "{REQUIREMENT}: {setting}");
        assert_eq!(seen.limits, [limit], "{REQUIREMENT}: {setting}");
    }
}

#[test]
fn an_active_mime_file_that_is_damaged_or_packed_in_another_way_is_incomplete() {
    const REQUIREMENT: &str =
        "An ActiveMime File That Is Damaged Or Packed In Another Way Is Incomplete";
    let (directory, compiled) = databases("active-mime-damaged", UNRELATED);
    let words: Vec<u8> = (0..2_000u32)
        .flat_map(|number| format!("{} ", number.wrapping_mul(0x9e37_79b1)).into_bytes())
        .collect();
    let whole = active_mime_file(&words).unwrap();
    let mut damaged = whole.clone();
    let middle = whole.len() / 2;
    damaged[middle..middle + 40].fill(0xff);
    let header = header_saying_the_data_starts_at(WHERE_WORD_STARTS_THE_DATA, 0).unwrap();
    let page = page_archive_holding(&damaged);
    for (case, file) in [
        ("damaged", &damaged),
        ("damaged in a page archive", &page),
        ("cut short", &whole[..middle].to_vec()),
        ("cut before its data", &header),
        (
            "packed in another way",
            &[header.clone(), b"\x01\x02\x03\x04 other data".to_vec()].concat(),
        ),
    ] {
        let seen = scanned(&directory, &compiled.image, file);
        assert_eq!(seen.verdict, "incomplete", "{REQUIREMENT}: {case}");
        assert_eq!(seen.limits, [DAMAGED], "{REQUIREMENT}: {case}");
    }

    let text = "ActiveMime files hold what hC and x and hb pack, as a text may say. ".repeat(100);
    for (case, file) in [
        ("whole", whole),
        (
            "whole in a page archive",
            page_archive_holding(&header[..10]),
        ),
        ("a text", text.into_bytes()),
    ] {
        let seen = scanned(&directory, &compiled.image, &file);
        assert_eq!(
            (seen.verdict.as_str(), seen.limits),
            ("clean", Vec::new()),
            "{REQUIREMENT}: {case}"
        );
    }

    let (directory, compiled) = databases("active-mime-cut", SIGNATURES.as_bytes());
    let started = active_mime_file(&[BODY, &words].concat()).unwrap();
    let seen = scanned(
        &directory,
        &compiled.image,
        &started[..started.len() - 1_000],
    );
    assert_eq!(seen.detections, [FOUND, OWN_BYTES], "{REQUIREMENT}");
    assert_eq!(seen.limits, [DAMAGED], "{REQUIREMENT}");
}
