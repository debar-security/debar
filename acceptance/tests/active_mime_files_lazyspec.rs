#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::io::Write as _;
use std::path::Path;

use acceptance::active_mime_file::{
    MACROS, MACROS_OF_EXCEL, MACROS_OF_POWERPOINT, WHERE_EXCEL_STARTS_THE_DATA,
    WHERE_WORD_STARTS_THE_DATA, active_mime_file, active_mime_file_of,
    active_mime_file_starting_its_data_at, keys_and_commands, macros, record, zlib,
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
use flate2::write::{GzEncoder, ZlibEncoder};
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
const BYTES_BEFORE_STORED_DATA: usize = 7;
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

fn certificate() -> Vec<u8> {
    [0x30, 0x82].repeat(400)
}

fn signed(signature: &[u8]) -> Vec<u8> {
    let packed = macros(b"", signature, &zlib(BODY).unwrap()).unwrap();
    active_mime_file_of(&[packed, keys_and_commands().unwrap()]).unwrap()
}

fn of_a_kind_not_known(contents: &[u8]) -> Vec<u8> {
    record(0xf0ff, contents).unwrap()
}

fn covered_where_excel_starts_the_data() -> Vec<u8> {
    let starts_at = 0x100;
    let before = WHERE_EXCEL_STARTS_THE_DATA - starts_at - BYTES_BEFORE_STORED_DATA;
    let stored = [
        &vec![b'x'; before],
        zlib(BODY).unwrap().as_slice(),
        &[b'y'; 100],
    ]
    .concat();
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::none());
    encoder.write_all(&stored).unwrap();
    let signature = vec![0x30; starts_at - WHERE_WORD_STARTS_THE_DATA];
    let packed = macros(b"", &signature, &encoder.finish().unwrap()).unwrap();
    active_mime_file_of(&[packed]).unwrap()
}

fn files_packing_the_body() -> Vec<(&'static str, Vec<u8>)> {
    let alone = active_mime_file(BODY).unwrap();
    let data = zlib(BODY).unwrap();
    let harmless = zlib(b"harmless words").unwrap();
    let certificate = certificate();
    let harmless_macros = macros(b"", b"", &harmless).unwrap();
    vec![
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
        (
            "with other data where Word starts it",
            active_mime_file_of(&[macros(&harmless, b"", &data).unwrap()]).unwrap(),
        ),
        ("signed", signed(&certificate)),
        ("signed at length", signed(&certificate.repeat(7))),
        (
            "with what looks like packed data in its signature",
            signed(&[&certificate, b"\x78\x01".as_slice(), &certificate].concat()),
        ),
        (
            "with packed data in its signature",
            signed(&[&certificate, harmless.as_slice(), &certificate].concat()),
        ),
        (
            "packing it behind keys and commands and other macros",
            active_mime_file_of(&[
                keys_and_commands().unwrap(),
                harmless_macros.clone(),
                macros(b"", b"", &data).unwrap(),
            ])
            .unwrap(),
        ),
        (
            "in a record of a kind that is not known",
            active_mime_file_of(&[
                harmless_macros,
                of_a_kind_not_known(&[&[7; 9], data.as_slice()].concat()),
            ])
            .unwrap(),
        ),
        (
            "packing a file that is packed itself",
            active_mime_file(&gzipped(BODY)).unwrap(),
        ),
        (
            "packing another ActiveMime file",
            active_mime_file(&alone).unwrap(),
        ),
        (
            "with a file behind its keys and commands",
            [
                active_mime_file_of(&[keys_and_commands().unwrap()]).unwrap(),
                gzipped(BODY),
            ]
            .concat(),
        ),
        (
            "with a file behind white space and zero bytes",
            [
                active_mime_file(b"harmless words").unwrap(),
                b"\r\n \0\0\0".to_vec(),
                gzipped(BODY),
            ]
            .concat(),
        ),
        (
            "with a file behind its data",
            [active_mime_file(b"harmless words").unwrap(), gzipped(BODY)].concat(),
        ),
    ]
}

#[test]
fn what_an_active_mime_file_packs_is_scanned_in_native_mode_wherever_the_file_lies() {
    const REQUIREMENT: &str =
        "What An ActiveMime File Packs Is Scanned In Native Mode, Wherever The File Lies";
    let (directory, compiled) = databases("active-mime", SIGNATURES.as_bytes());
    let alone = active_mime_file(BODY).unwrap();
    for (case, file) in files_packing_the_body() {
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

    let mut elsewhere = active_mime_file_starting_its_data_at(0x5c3, BODY).unwrap();
    elsewhere[0x1e] = 1;
    let harmless = zlib(b"harmless words").unwrap();
    let mut signed_and_elsewhere = signed(&[certificate().repeat(7), harmless.clone()].concat());
    signed_and_elsewhere[0x1e] = 1;
    for (case, file, limits) in [
        ("elsewhere than its header says", elsewhere, &[DAMAGED][..]),
        (
            "behind a signature, elsewhere than its header says",
            signed_and_elsewhere,
            &[DAMAGED],
        ),
        (
            "in what the data where its header says holds, where Excel starts it",
            covered_where_excel_starts_the_data(),
            &[],
        ),
        (
            "both where its header says and where Word starts it",
            active_mime_file_of(&[macros(&zlib(BODY).unwrap(), b"", &harmless).unwrap()]).unwrap(),
            &[],
        ),
    ] {
        let seen = scanned(&directory, &compiled.image, &file);
        assert_eq!(seen.detections, [FOUND, OWN_BYTES], "{REQUIREMENT}: {case}");
        assert_eq!(seen.limits, limits, "{REQUIREMENT}: {case}");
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

    what_a_limit_leaves_out_is_named(REQUIREMENT);
}

fn what_a_limit_leaves_out_is_named(requirement: &str) {
    let (directory, compiled) = databases("active-mime-limits", UNRELATED);
    let long = active_mime_file(&vec![b'a'; 20_000]).unwrap();
    assert_eq!(
        scanned(&directory, &compiled.image, &long).verdict,
        "clean",
        "{requirement}"
    );
    for (setting, limit) in [
        ("--limits.file-size=10KiB", "file-size"),
        ("--limits.extra-content-objects=0", "extra-content-objects"),
        ("--memory.extra-content=10KiB", "extra-content"),
        ("--limits.depth=0", "depth"),
    ] {
        let seen = scanned_with(&directory, &compiled.image, &long, &[setting]);
        assert_eq!(seen.verdict, "incomplete", "{requirement}: {setting}");
        assert_eq!(seen.limits, [limit], "{requirement}: {setting}");
    }
}

fn damaged_files(words: &[u8]) -> Vec<(&'static str, Vec<u8>)> {
    let whole = active_mime_file(words).unwrap();
    let mut damaged = whole.clone();
    let middle = whole.len() / 2;
    damaged[middle..middle + 40].fill(0xff);
    let without_its_data = |contents: &[u8]| {
        active_mime_file_of(&[
            keys_and_commands().unwrap(),
            record(MACROS, contents).unwrap(),
        ])
        .unwrap()
    };
    let header = &whole[..WHERE_WORD_STARTS_THE_DATA];
    let data = zlib(words).unwrap();
    let harmless = zlib(b"harmless words").unwrap();
    let hidden = [&[0x30; 5_000], data.as_slice(), &[0; 8]].concat();
    let mut signed_wrongly = active_mime_file_of(&[macros(b"", &hidden, &data).unwrap()]).unwrap();
    signed_wrongly[0x26] ^= 1;
    let mut hidden_by_other_data =
        active_mime_file_of(&[
            macros(b"", &[harmless.as_slice(), &hidden].concat(), &data).unwrap()
        ])
        .unwrap();
    hidden_by_other_data[0x26] ^= 1;
    let mut keys_cut = active_mime_file_of(&[
        macros(b"", b"", &harmless).unwrap(),
        keys_and_commands().unwrap(),
    ])
    .unwrap();
    keys_cut.truncate(keys_cut.len() - 20);
    let excels = active_mime_file_of(&[record(MACROS_OF_EXCEL, &[7; 40]).unwrap()]).unwrap();
    let powerpoints =
        active_mime_file_of(&[record(MACROS_OF_POWERPOINT, &[7; 40]).unwrap()]).unwrap();
    vec![
        ("damaged", damaged.clone()),
        ("damaged in a page archive", page_archive_holding(&damaged)),
        ("cut short", whole[..middle].to_vec()),
        ("cut before its data", header.to_vec()),
        ("cut before its records", header[..11].to_vec()),
        ("cut behind its first record", header[..22].to_vec()),
        ("without its data", without_its_data(b"")),
        (
            "packed in another way",
            without_its_data(&[&header[0x1e..], b"\x01\x02\x03\x04 other data"].concat()),
        ),
        ("signed with another length", signed_wrongly),
        (
            "signed with another length and holding other data",
            hidden_by_other_data,
        ),
        ("holding no data in a record of Excel's macros", excels),
        (
            "holding no data in a record of PowerPoint's macros",
            powerpoints,
        ),
        ("cut in the keys behind its data", keys_cut),
        ("cut behind its data", whole[..whole.len() - 12].to_vec()),
        ("cut in its last record", whole[..whole.len() - 1].to_vec()),
    ]
}

fn what_unpacks_before_the_damage_is_scanned(requirement: &str, words: &[u8]) {
    let (directory, compiled) = databases("active-mime-cut", SIGNATURES.as_bytes());
    let mut packed = zlib(&[BODY, words].concat()).unwrap();
    let length = packed.len();
    packed[length - 1] ^= 1;
    let wrong_checksum = active_mime_file_of(&[macros(b"", b"", &packed).unwrap()]).unwrap();
    let cut = wrong_checksum[..wrong_checksum.len() - 1_000].to_vec();
    let with_another_mark = |file: &[u8]| {
        let mut file = file.to_vec();
        file[10] = 1;
        file
    };
    for (case, file) in [
        ("cut short", cut.clone()),
        (
            "cut short, another byte behind its mark",
            with_another_mark(&cut),
        ),
        (
            "with a wrong checksum, another byte behind its mark",
            with_another_mark(&wrong_checksum),
        ),
    ] {
        for (place, file) in [
            ("alone", file.clone()),
            ("in XML", Language::Word.document_holding(&[&file])),
        ] {
            let seen = scanned(&directory, &compiled.image, &file);
            assert_eq!(
                seen.detections,
                [FOUND, OWN_BYTES],
                "{requirement}: {case} {place}"
            );
            assert_eq!(seen.limits, [DAMAGED], "{requirement}: {case} {place}");
        }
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
    for (case, file) in damaged_files(&words) {
        let seen = scanned(&directory, &compiled.image, &file);
        assert_eq!(seen.verdict, "incomplete", "{REQUIREMENT}: {case}");
        assert_eq!(seen.limits, [DAMAGED], "{REQUIREMENT}: {case}");
    }

    let only_keys = active_mime_file_of(&[keys_and_commands().unwrap()]).unwrap();
    let looks_like_data =
        active_mime_file_of(&[record(0xf00d, b"\x78\x01\xff\xff").unwrap()]).unwrap();
    let looks_like_data_behind_zeros =
        active_mime_file_of(&[
            record(0xf00d, &[[0; 16].as_slice(), b"\x78\x01\xff\xff"].concat()).unwrap(),
        ])
        .unwrap();
    let text = "ActiveMime files hold what hC and x and hb pack, as a text may say. ".repeat(100);
    for (case, file) in [
        ("whole", whole.clone()),
        (
            "whole in a page archive",
            page_archive_holding(&whole[..10]),
        ),
        ("a text", text.into_bytes()),
        ("only keys and commands", only_keys.clone()),
        (
            "only keys and commands in a page archive",
            page_archive_holding(&only_keys),
        ),
        (
            "only keys and commands, a byte behind them",
            [&only_keys, b"\0".as_slice()].concat(),
        ),
        ("keys that look like packed data", looks_like_data),
        (
            "keys that look like packed data behind zero bytes",
            looks_like_data_behind_zeros,
        ),
        (
            "a record of a kind that is not known",
            active_mime_file_of(&[of_a_kind_not_known(&[7; 3_000])]).unwrap(),
        ),
        (
            "records of kinds that are not known beside its data",
            active_mime_file_of(&[
                of_a_kind_not_known(b"names"),
                macros(b"", b"", &zlib(b"harmless words").unwrap()).unwrap(),
                of_a_kind_not_known(b"more"),
            ])
            .unwrap(),
        ),
    ] {
        let seen = scanned(&directory, &compiled.image, &file);
        assert_eq!(
            (seen.verdict.as_str(), seen.limits),
            ("clean", Vec::new()),
            "{REQUIREMENT}: {case}"
        );
    }

    what_unpacks_before_the_damage_is_scanned(REQUIREMENT, &words);
}
