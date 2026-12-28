#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

mod default_password;

#[path = "builders/arj_archive.rs"]
#[allow(dead_code)]
mod arj_archive;

use std::io::Write as _;
use std::path::Path;
use std::process::Command;

use acceptance::cabinet::{Compression as CabinetCompression, File, Folder, cabinet};
use acceptance::excel_workbook::{
    BEGINNING_OF_FILE, BYTES_BEFORE_A_PNG_PICTURE, CONTINUED, DRAWING_GROUP, END_OF_FILE, SHEET,
    beginning_of_file, biff_record, office_art, picture_record, sheet, workbook_with_pictures,
};
use acceptance::ole2_document::{
    LARGE_SECTOR_BYTES, Layout, Node, directory_entry_offset, ole2_document,
    ole2_document_in_sectors_of, ole2_document_with_layout, sector_offset,
};
use acceptance::produced_bytes::{
    hands_matching_a_part_whole, pages_opened_from_the_spill, seen_by_signatures,
};
use acceptance::rtf_document::{package, package_declaring};
use acceptance::tar_archive::{Entry, tar_archive};
use acceptance::vba_project::{
    CacheNumbers, CacheOfModules, Module, NameInACodepage, RunOfReferences, US_ASCII, WINDOWS_1252,
    compressed, dir_stream, dir_stream_in_codepage, dir_stream_naming_a_module_in,
    dir_stream_naming_one_stream_at, dir_stream_naming_streams_at, dir_stream_naming_streams_in,
    minimal_vba_project_stream, vba_project_stream_caching,
};
use acceptance::word_6_document::{
    WordBasicMacro, WordVersion, macro_entry, macro_table, word_document_stream,
    word_document_with_macros, word_document_without_macros,
};
use acceptance::xml_document::base64_lines;
use acceptance::zip_archive::{Member, deflate, zip_archive};
use acceptance::{
    CompiledImage, comparison_report_objects, compile, detections, lowercase_hex, release_binaries,
    run, scratch_directory, write_file,
};
use flate2::write::ZlibEncoder;
use flate2::{Compression, GzBuilder};
use serde_json::Value;
use sha2::{Digest as _, Sha256};

const FILE_TYPES: &str = "0:0:d0cf11e0a1b11ae1:OLE2 container:CL_TYPE_ANY:CL_TYPE_MSOLE2\n";
const ARCHIVE_TYPE: &str = "0:0:504b0304:ZIP:CL_TYPE_ANY:CL_TYPE_ZIP\n";
const MEMBER_BODY: &[u8] = b"MEMBERBODY";
const INNER_BODY: &[u8] = b"INNERBODYTEXT";
const BODIES: &str = "\
Test.Member:0:*:4d454d424552424f4459
Test.Inner:0:*:494e4e4552424f445954455854
";
const MAX_RECURSION: &str = "Heuristics.Limits.Exceeded.MaxRecursion";
const DIRECTORY_START_FIELD: usize = 116;
const DIRECTORY_NAME_LENGTH_FIELD: usize = 64;
const DIRECTORY_TYPE_FIELD: usize = 66;
const DIRECTORY_RIGHT_FIELD: usize = 72;
const DIRECTORY_CHILD_FIELD: usize = 76;
const DIRECTORY_SIZE_FIELD: usize = 120;
const SECTOR_SHIFT_FIELD: usize = 0x1e;
const FIRST_FAT_SECTOR_OFFSET: usize = 512;
const FIRST_FLAG_BYTE: usize = 3;

fn databases(test: &str) -> (acceptance::ScratchDirectory, CompiledImage) {
    databases_with(test, &[])
}

fn databases_with(
    test: &str,
    more: &[(&str, &str)],
) -> (acceptance::ScratchDirectory, CompiledImage) {
    let directory = scratch_directory(test).unwrap();
    let databases = directory.join("databases");
    std::fs::create_dir(&databases).unwrap();
    let mut files = vec![("types.ftm", FILE_TYPES), ("local.ndb", BODIES)];
    files.extend_from_slice(more);
    for (name, contents) in files {
        write_file(&databases.join(name), contents.as_bytes()).unwrap();
    }
    let compiled = compile(&databases, &directory, "loose").unwrap();
    (directory, compiled)
}

fn text_holding(body: &[u8], tag: &str, length: usize) -> Vec<u8> {
    let mut text = [
        format!("plain text of {tag} .... ").as_bytes(),
        body,
        b" ....\n".as_slice(),
    ]
    .concat();
    let mut filler = b"more plain text, line after line.\n".iter().cycle();
    while text.len() < length {
        text.push(*filler.next().unwrap());
    }
    text
}

fn objects(directory: &Path, image: &Path, contents: &[u8], options: &[&str]) -> Vec<Value> {
    let input = directory.join("input");
    write_file(&input, contents).unwrap();
    let mut all = vec!["--every-match"];
    all.extend_from_slice(options);
    comparison_report_objects(image, &all, &input, directory).unwrap()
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

fn sorted_hashes(objects: &[&Value]) -> Vec<String> {
    let mut hashes: Vec<String> = objects
        .iter()
        .map(|object| object["sha256"].as_str().unwrap().to_owned())
        .collect();
    hashes.sort();
    hashes
}

fn sorted(hashes: &[&[u8]]) -> Vec<String> {
    let mut sorted: Vec<String> = hashes.iter().map(|bytes| sha256(bytes)).collect();
    sorted.sort();
    sorted
}

fn zlib(contents: &[u8]) -> Vec<u8> {
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(contents).unwrap();
    encoder.finish().unwrap()
}

fn entry_field(document: &[u8], layout: Layout, index: usize, field: usize) -> u32 {
    let at = directory_entry_offset(layout, index) + field;
    u32::from_le_bytes(document[at..at + 4].try_into().unwrap())
}

fn set_entry_field(document: &mut [u8], layout: Layout, index: usize, field: usize, value: u32) {
    let at = directory_entry_offset(layout, index) + field;
    document[at..at + 4].copy_from_slice(&value.to_le_bytes());
}

fn set_fat_entry(document: &mut [u8], sector: u32, next: u32) {
    let at = FIRST_FAT_SECTOR_OFFSET + usize::try_from(sector).unwrap() * 4;
    document[at..at + 4].copy_from_slice(&next.to_le_bytes());
}

#[test]
fn an_ole2_documents_streams_are_scanned_as_objects_of_their_own() {
    const REQUIREMENT: &str = "An OLE2 Document's Streams Are Scanned As Objects Of Their Own";
    let (directory, compiled) = databases("ole2-streams");
    let small = text_holding(MEMBER_BODY, "a mini stream", 100);
    let large = text_holding(b"nothing", "a large stream", 5000);
    let deep = text_holding(b"nothing", "a stream in a storage", 200);
    let innermost = text_holding(INNER_BODY, "a stream of a stream", 300);
    let nested = ole2_document(&[Node::stream("Innermost", &innermost)]);
    let tiny = b"tiny!".to_vec();
    let document = ole2_document(&[
        Node::stream("Small", &small),
        Node::stream("Large", &large),
        Node::storage("Inner", vec![Node::stream("Deep", &deep)]),
        Node::stream("Nested", &nested),
        Node::stream("Tiny", &tiny),
    ]);

    let found = objects(&directory, &compiled.image, &document, &[]);

    assert_eq!(found[0]["type"], "CL_TYPE_MSOLE2", "{REQUIREMENT}");
    let streams = children_of(&found, &found[0]["id"]);
    assert_eq!(
        sorted_hashes(&streams),
        sorted(&[&small, &large, &deep, &nested]),
        "{REQUIREMENT}"
    );
    for stream in &streams {
        assert_eq!(stream["depth"], 1, "{REQUIREMENT}");
    }
    let small_object = streams
        .iter()
        .find(|object| object["sha256"] == sha256(&small))
        .unwrap();
    assert_eq!(small_object["type"], "CL_TYPE_TEXT_ASCII", "{REQUIREMENT}");
    assert_eq!(
        detections(small_object),
        ["Test.Member.UNOFFICIAL"],
        "{REQUIREMENT}"
    );
    let nested_object = streams
        .iter()
        .find(|object| object["sha256"] == sha256(&nested))
        .unwrap();
    assert_eq!(nested_object["type"], "CL_TYPE_MSOLE2", "{REQUIREMENT}");
    let deeper = children_of(&found, &nested_object["id"]);
    assert_eq!(
        sorted_hashes(&deeper),
        sorted(&[&innermost]),
        "{REQUIREMENT}"
    );
    assert_eq!(deeper[0]["depth"], 2, "{REQUIREMENT}");
    assert_eq!(
        detections(deeper[0]),
        ["Test.Inner.UNOFFICIAL"],
        "{REQUIREMENT}"
    );
}

#[test]
fn a_compressed_ole2_stream_is_scanned_as_its_inflated_bytes() {
    const REQUIREMENT: &str = "A Compressed OLE2 Stream Is Scanned As Its Inflated Bytes";
    let (directory, compiled) = databases("ole2-compressed");
    let inflated = text_holding(MEMBER_BODY, "a compressed stream", 3000);
    let compressed = [&3000u32.to_le_bytes()[..], &zlib(&inflated)].concat();
    let broken = [&[0u8, 0, 0, 0, 0x78, 0x9c][..], b"not deflate data at all"].concat();
    let plain = text_holding(b"nothing", "a plain stream", 120);
    let document = ole2_document(&[
        Node::stream("Compressed", &compressed),
        Node::stream("Broken", &broken),
        Node::stream("Plain", &plain),
    ]);

    let found = objects(&directory, &compiled.image, &document, &[]);

    let streams = children_of(&found, &found[0]["id"]);
    assert_eq!(
        sorted_hashes(&streams),
        sorted(&[&inflated, &plain]),
        "{REQUIREMENT}"
    );
    let inflated_object = streams
        .iter()
        .find(|object| object["sha256"] == sha256(&inflated))
        .unwrap();
    assert_eq!(
        detections(inflated_object),
        ["Test.Member.UNOFFICIAL"],
        "{REQUIREMENT}"
    );
}

#[test]
fn a_word_powerpoint_or_macro_document_scans_a_stream_once_more_for_each_storage_holding_it() {
    const REQUIREMENT: &str =
        "A Word, PowerPoint Or Macro Document Scans A Stream Once More For Each Storage Holding It";
    let (directory, compiled) = databases("ole2-folders");
    let word = text_holding(b"nothing", "a word document stream", 150);
    let first = text_holding(b"nothing", "one storage deep", 160);
    let second = text_holding(MEMBER_BODY, "two storages deep", 170);
    let storages = Node::storage(
        "Macros",
        vec![
            Node::stream("First", &first),
            Node::storage("VBA", vec![Node::stream("Second", &second)]),
        ],
    );

    for (word_stream, expected) in [
        (Some("WordDocument"), vec![1, 2, 3]),
        (Some("PowerPoint Document"), vec![1, 2, 3]),
        (Some("WordDocumentX"), vec![1, 1, 1]),
        (None, vec![0, 1, 1]),
    ] {
        let mut nodes = Vec::new();
        if let Some(name) = word_stream {
            nodes.push(Node::stream(name, &word));
        }
        nodes.push(storages.clone());
        let found = objects(&directory, &compiled.image, &ole2_document(&nodes), &[]);
        let streams = children_of(&found, &found[0]["id"]);
        let counts: Vec<usize> = [&word, &first, &second]
            .iter()
            .map(|bytes| {
                streams
                    .iter()
                    .filter(|object| object["sha256"] == sha256(bytes))
                    .count()
            })
            .collect();
        assert_eq!(counts, expected, "{REQUIREMENT}: {word_stream:?}");
        for stream in &streams {
            assert_eq!(stream["depth"], 1, "{REQUIREMENT}");
        }
    }
}

#[test]
fn a_loop_in_an_ole2_directory_ends_the_walk() {
    const REQUIREMENT: &str = "A Loop In An OLE2 Directory Ends The Walk";
    let (directory, compiled) = databases("ole2-loop");
    let bodies: Vec<Vec<u8>> = ["A", "B", "C", "D"]
        .iter()
        .map(|name| text_holding(b"nothing", &format!("stream {name}"), 110))
        .collect();
    let nodes: Vec<Node> = ["A", "B", "C", "D"]
        .iter()
        .zip(&bodies)
        .map(|(name, body)| Node::stream(name, body))
        .collect();
    let (mut document, layout) = ole2_document_with_layout(&nodes);
    set_entry_field(&mut document, layout, 2, DIRECTORY_RIGHT_FIELD, 1);

    let found = objects(&directory, &compiled.image, &document, &[]);

    let streams = children_of(&found, &found[0]["id"]);
    assert_eq!(
        sorted_hashes(&streams),
        sorted(&[&bodies[0], &bodies[1]]),
        "{REQUIREMENT}"
    );
}

#[test]
fn a_damaged_ole2_stream_yields_the_bytes_its_chain_still_holds() {
    const REQUIREMENT: &str = "A Damaged OLE2 Stream Yields The Bytes Its Chain Still Holds";
    let (directory, compiled) = databases("ole2-damaged");
    let large = text_holding(b"nothing", "a looping stream", 5000);
    let (mut looping, layout) = ole2_document_with_layout(&[Node::stream("Large", &large)]);
    let start = entry_field(&looping, layout, 1, DIRECTORY_START_FIELD);
    set_fat_entry(&mut looping, start + 1, start);

    let found = objects(&directory, &compiled.image, &looping, &[]);

    let streams = children_of(&found, &found[0]["id"]);
    assert_eq!(
        sorted_hashes(&streams),
        sorted(&[&large[..1024]]),
        "{REQUIREMENT}: a loop in the chain"
    );

    let cut = text_holding(b"nothing", "a stream cut short", 4500);
    let (whole, layout) = ole2_document_with_layout(&[Node::stream("Cut", &cut)]);
    let start = entry_field(&whole, layout, 1, DIRECTORY_START_FIELD);
    let kept = 4396;
    let truncated = whole[..sector_offset(start) + kept].to_vec();
    let mut expected = cut[..kept].to_vec();
    expected.resize(cut.len(), 0);

    let found = objects(&directory, &compiled.image, &truncated, &[]);

    let streams = children_of(&found, &found[0]["id"]);
    assert_eq!(
        sorted_hashes(&streams),
        sorted(&[&expected]),
        "{REQUIREMENT}: a last sector cut short"
    );
}

#[test]
fn ole2_storages_nested_beyond_the_recursion_limit_end_the_walk() {
    const REQUIREMENT: &str = "OLE2 Storages Nested Beyond The Recursion Limit End The Walk";
    let (directory, compiled) = databases("ole2-deep");
    let levels: Vec<Vec<u8>> = (1..=8)
        .map(|level| text_holding(b"nothing", &format!("storage level {level}"), 120))
        .collect();
    let mut nested = Node::storage("S8", vec![Node::stream("L8", &levels[7])]);
    for level in (1..8).rev() {
        nested = Node::storage(
            &format!("S{level}"),
            vec![
                Node::stream(&format!("L{level}"), &levels[level - 1]),
                nested,
            ],
        );
    }
    let top = text_holding(b"nothing", "the first top-level stream", 130);
    let last = text_holding(b"nothing", "the last top-level stream", 140);
    let document = ole2_document(&[
        Node::stream("Top", &top),
        nested,
        Node::stream("Last", &last),
    ]);

    let found = objects(
        &directory,
        &compiled.image,
        &document,
        &["--max-recursion", "5", "--alert-exceeds-max"],
    );

    let streams = children_of(&found, &found[0]["id"]);
    assert_eq!(
        sorted_hashes(&streams),
        sorted(&[&top, &levels[0], &levels[1], &levels[2], &levels[3]]),
        "{REQUIREMENT}"
    );
    assert!(
        found
            .iter()
            .any(|object| detections(object).iter().any(|name| name == MAX_RECURSION)),
        "{REQUIREMENT}"
    );
}

#[test]
fn an_ole2_document_with_an_invalid_header_is_matched_on_its_own_bytes_only() {
    const REQUIREMENT: &str =
        "An OLE2 Document With An Invalid Header Is Matched On Its Own Bytes Only";
    let (directory, compiled) = databases("ole2-invalid-header");
    let body = text_holding(MEMBER_BODY, "a stream of a broken document", 150);
    let valid = ole2_document(&[Node::stream("Body", &body)]);
    for (field, value) in [
        (SECTOR_SHIFT_FIELD, 5u8),
        (SECTOR_SHIFT_FIELD, 29),
        (0x20, 0),
        (0x20, 10),
    ] {
        let mut broken = valid.clone();
        broken[field] = value;

        let found = objects(&directory, &compiled.image, &broken, &[]);

        assert_eq!(found.len(), 1, "{REQUIREMENT}: byte {field:#x} = {value}");
        assert_eq!(found[0]["type"], "CL_TYPE_MSOLE2", "{REQUIREMENT}");
        assert_eq!(
            detections(&found[0]),
            ["Test.Member.UNOFFICIAL"],
            "{REQUIREMENT}"
        );
    }
}

const MODULE_SOURCE: &[u8] =
    b"Attribute VB_Name = \"Module1\"\r\nSub AutoOpen()\r\n    MsgBox  \"Hello World\"\r\nEnd Sub\r\n";
const PROJECT_TEXT: &[u8] = b"REM VBA project extracted from Microsoft Office document\n\n\
REM PROJECTSYSKIND: Windows 32 bit\n\
REM PROJECTLCID: 0x00000409\n\
REM PROJECTLCIDINVOKE: 0x00000409\n\
REM PROJECTCODEPAGE: 0x04e4\n\
REM PROJECTNAME: VBAProject\n\
REM PROJECTDOCSTRING: \n\
REM PROJECTDOCSTRINGUNICODE: \n\
REM PROJECTHELPFILEPATH: \n\
REM PROJECTHELPFILEPATH2: \n\
REM PROJECTHELPCONTEXT: 0x0000\n\
REM PROJECTLIBFLAGS: 0x0000\n\
REM PROJECTVERSION: 1545223467.18\n\
REM PROJECTMODULES: 1\n\
REM PROJECTCOOKIE: 0xffff\n\
\n\nREM MODULENAME: Module1\
\nREM MODULENAMEUNICODE: Module1\
\nREM MODULESTREAMNAME: Module1\
\nREM MODULESTREAMNAMEUNICODE: Module1\
\nREM MODULEDOCSTRING: \
\nREM MODULEDOCSTRINGUNICODE: \
\nREM MODULEOFFSET: 0x00000000\
\nREM MODULEHELPCONTEXT: 0x00000000\
\nREM MODULECOOKIE: 0xffff\
\nREM MODULETYPE: Procedural\
\nREM ##################################################\n\
attribute vb_name = \"Module1\"\r\nsub autoopen()\r\n msgbox \"Hello World\"\r\nend sub\r\n";

fn md5_line(bytes: &[u8], name: &str) -> String {
    use md5::{Digest as _, Md5};
    format!(
        "{}:{}:{name}\n",
        lowercase_hex(&Md5::digest(bytes)),
        bytes.len()
    )
}

fn project_storage(source: &[u8]) -> Node {
    let module = Module {
        name: "Module1".to_owned(),
        source: source.to_vec(),
    };
    Node::storage(
        "VBA",
        vec![
            Node::stream("_VBA_PROJECT", &minimal_vba_project_stream()),
            Node::stream("dir", &compressed(&dir_stream("VBAProject", &[module]))),
            Node::stream("Module1", &compressed(source)),
        ],
    )
}

#[test]
fn an_ole2_documents_vba_project_is_matched_as_its_project_text() {
    const REQUIREMENT: &str = "An OLE2 Document's VBA Project Is Matched As Its Project Text";
    let hashes = md5_line(PROJECT_TEXT, "Test.ProjectText");
    let patterns = "Test.Normalised:0:*:6d7367626f78202248656c6c6f20576f726c6422\n";
    let (directory, compiled) = databases_with(
        "ole2-vba",
        &[("local.hdb", hashes.as_str()), ("text.ndb", patterns)],
    );
    let document = ole2_document(&[project_storage(MODULE_SOURCE)]);

    let found = objects(&directory, &compiled.image, &document, &[]);

    let names = detections(&found[0]);
    let count = |wanted: &str| names.iter().filter(|name| name.as_str() == wanted).count();
    assert_eq!(
        count("Test.ProjectText.UNOFFICIAL"),
        2,
        "{REQUIREMENT}: {names:?}"
    );
    assert_eq!(
        count("Test.Normalised.UNOFFICIAL"),
        2,
        "{REQUIREMENT}: {names:?}"
    );
    let streams = children_of(&found, &found[0]["id"]);
    assert!(
        streams
            .iter()
            .all(|object| object["sha256"] != sha256(PROJECT_TEXT)),
        "{REQUIREMENT}"
    );
    assert_eq!(streams.len(), 6, "{REQUIREMENT}");
}

#[test]
fn a_condition_on_what_holds_a_match_finds_the_ole2_document_around_its_macro_text() {
    const REQUIREMENT: &str =
        "A Condition On What Holds A Match Finds The OLE2 Document Around Its Macro Text";
    const CONDITIONS: [(&str, &str); 5] = [
        ("HeldByTheDocument", "Container:CL_TYPE_MSOLE2"),
        ("HeldByNothing", "Container:CL_TYPE_ANY"),
        ("HeldByAZip", "Container:CL_TYPE_ZIP"),
        (
            "HeldByADocumentInAZip",
            "Intermediates:CL_TYPE_ZIP>CL_TYPE_MSOLE2",
        ),
        ("HeldByAZipAlone", "Intermediates:CL_TYPE_ZIP"),
    ];
    let (workbook, _) = workbook_and_listing(&macro_sheet_records(&[b"XLMSTRINGMARK\0".to_vec()]));
    let project_text = b"msgbox \"Hello World\"".as_slice();
    for (directory, document, text) in [
        (
            "ole2-vba-conditions",
            ole2_document(&[project_storage(MODULE_SOURCE)]),
            project_text,
        ),
        (
            "ole2-xlm-conditions",
            ole2_document(&[Node::stream("Workbook", &workbook)]),
            LISTING_HEADER,
        ),
    ] {
        let signatures = CONDITIONS
            .map(|(name, condition)| {
                format!(
                    "Test.{name};Engine:81-255,{condition},Target:0;0;{}\n",
                    lowercase_hex(text)
                )
            })
            .concat();
        let (directory, compiled) = databases_with(
            directory,
            &[
                ("zip.ftm", "0:0:504b0304:ZIP:CL_TYPE_ANY:CL_TYPE_ZIP\n"),
                ("conditions.ldb", signatures.as_str()),
            ],
        );
        let in_a_zip = zip_of_one_member(&document);
        for (file, expected) in [
            (document, &["Test.HeldByTheDocument.UNOFFICIAL"][..]),
            (
                in_a_zip,
                &[
                    "Test.HeldByADocumentInAZip.UNOFFICIAL",
                    "Test.HeldByTheDocument.UNOFFICIAL",
                ],
            ),
        ] {
            let found = objects(&directory, &compiled.image, &file, &[]);
            let matched = run(Command::new(&release_binaries().unwrap().debar)
                .arg("matched-content")
                .arg("--image")
                .arg(&compiled.image)
                .arg(directory.join("input")))
            .unwrap();
            let reported_on: std::collections::BTreeSet<String> = std::str::from_utf8(&matched)
                .unwrap()
                .lines()
                .map(|line| serde_json::from_str::<Value>(line).unwrap())
                .filter(|line| line["sight"] == "alert")
                .map(|line| line["within"].to_string())
                .collect();
            assert_eq!(
                reported_on,
                ["\"Ole2\"".to_owned()].into(),
                "{REQUIREMENT}: detections are reported on the document"
            );
            let mut names: Vec<String> = found.iter().flat_map(detections).collect();
            names.sort();
            names.dedup();
            assert_eq!(names, expected, "{REQUIREMENT}");
        }
    }
}

const MAX_FILE_SIZE: &str = "Heuristics.Limits.Exceeded.MaxFileSize";
const MAX_SCAN_SIZE: &str = "Heuristics.Limits.Exceeded.MaxScanSize";
const EXPANDING_SPACES: usize = 8 << 20;
const WINDOW: usize = 4096;
const HELLO: &str = "Test.Hello.UNOFFICIAL";
const GOODBYE: &str = "Test.Goodbye.UNOFFICIAL";
const UNDECODABLE: &str = "Test.Undecodable.UNOFFICIAL";
const MODULE_PATTERNS: &str = "\
Test.Hello:0:*:6d7367626f78202248656c6c6f20576f726c6422
Test.Goodbye:0:*:6d7367626f7820224730306462796522
Test.Undecodable:0:*:3c4572726f72206465636f64696e67206d6f64756c6520646174613e
";

fn source_of_spaces_decompressing_to_megabytes() -> Vec<u8> {
    let mut source = b"Sub AutoOpen()\r\n    MsgBox  \"Hello World\"\r\n\r\n".to_vec();
    source.extend(std::iter::repeat_n(b' ', EXPANDING_SPACES));
    source.extend_from_slice(b"\r\nEnd Sub\r\n");
    source
}

fn project_naming_one_module_stream(source: &[u8], records: usize) -> Vec<u8> {
    project_in_codepage(WINDOWS_1252, source, records)
}

fn project_in_codepage(codepage: u16, source: &[u8], records: usize) -> Vec<u8> {
    let module = Module {
        name: "Module1".to_owned(),
        source: Vec::new(),
    };
    let modules = vec![module; records];
    ole2_document(&[Node::storage(
        "VBA",
        vec![
            Node::stream("_VBA_PROJECT", &minimal_vba_project_stream()),
            Node::stream(
                "dir",
                &compressed(&dir_stream_in_codepage("VBAProject", codepage, &modules)),
            ),
            Node::stream("Module1", &compressed(source)),
        ],
    )])
}

fn padded_to_a_window(text: &[u8], filler: &[u8]) -> Vec<u8> {
    let mut window = text.to_vec();
    window.extend(filler.iter().cycle().take(WINDOW - text.len()));
    window
}

fn source_of_three_windows(filler: &[u8]) -> Vec<u8> {
    [
        padded_to_a_window(b"Sub AutoOpen()\r\n    MsgBox \"Hello World\"\r\n", filler),
        padded_to_a_window(b"\r\n    MsgBox \"G00dbye\"\r\n", filler),
        padded_to_a_window(b"\r\n", filler),
    ]
    .concat()
}

fn matched_by_module_patterns(test: &str) -> impl Fn(&[u8], &[&str]) -> Vec<String> {
    let (directory, compiled) = databases_with(test, &[("module.ndb", MODULE_PATTERNS)]);
    move |document: &[u8], options: &[&str]| {
        let found = objects(&directory, &compiled.image, document, options);
        let mut names = detections(&found[0]);
        names.sort();
        names.dedup();
        names
    }
}

const GIBIBYTE_OF_WINDOWS: usize = 1 << 18;
const LENGTH_BIT_THRESHOLDS: [usize; 8] = [16, 32, 64, 128, 256, 512, 1024, 2048];

enum Item {
    Literal(u8),
    CopyOfThePrevious(usize),
    CopyFromBack { length: usize, distance: usize },
    NextWindow,
}

fn longest_copy_at(in_window: usize) -> usize {
    let length_bits = 12
        - LENGTH_BIT_THRESHOLDS
            .iter()
            .filter(|threshold| in_window > **threshold)
            .count();
    (1 << length_bits) + 2
}

fn window_items(text: &[u8], into: &mut Vec<Item>) {
    let mut in_window = 0;
    for byte in text.iter().chain(b" ") {
        into.push(Item::Literal(*byte));
        in_window += 1;
    }
    while in_window < WINDOW {
        let left = WINDOW - in_window;
        if left < 3 {
            into.push(Item::Literal(b' '));
            in_window += 1;
        } else {
            let length = left.min(longest_copy_at(in_window));
            into.push(Item::CopyOfThePrevious(length));
            in_window += length;
        }
    }
}

fn packed(items: &[Item]) -> Vec<u8> {
    let mut stream = vec![0x01, 0x00, 0x00];
    let mut produced = 0usize;
    let mut items = items.iter().peekable();
    while items.peek().is_some() {
        let flag_at = stream.len();
        stream.push(0);
        for bit in 0..8 {
            let Some(item) = items.next() else {
                break;
            };
            match item {
                Item::Literal(byte) => {
                    stream.push(*byte);
                    produced += 1;
                }
                Item::CopyOfThePrevious(length) => {
                    stream[flag_at] |= 1 << bit;
                    stream.extend_from_slice(&u16::try_from(length - 3).unwrap().to_le_bytes());
                    produced += length;
                }
                Item::CopyFromBack { length, distance } => {
                    stream[flag_at] |= 1 << bit;
                    let length_bits = longest_copy_at(produced % WINDOW).ilog2();
                    let token = ((distance - 1) << length_bits) | (length - 3);
                    stream.extend_from_slice(&u16::try_from(token).unwrap().to_le_bytes());
                    produced += length;
                }
                Item::NextWindow => {
                    stream.extend_from_slice(&[0, 0]);
                    break;
                }
            }
        }
    }
    stream
}

fn stream_of_windows_and_a_tail(windows: usize) -> Vec<u8> {
    let mut items = Vec::new();
    window_items(
        b"Sub AutoOpen()\r\n    MsgBox \"Hello World\"\r\n",
        &mut items,
    );
    for _ in 1..windows {
        items.push(Item::NextWindow);
        window_items(b"", &mut items);
    }
    items.push(Item::NextWindow);
    items.push(Item::Literal(b'\n'));
    packed(&items)
}

fn project_of_stream(codepage: u16, stream: &[u8]) -> Vec<u8> {
    let module = Module {
        name: "Module1".to_owned(),
        source: Vec::new(),
    };
    ole2_document(&[Node::storage(
        "VBA",
        vec![
            Node::stream("_VBA_PROJECT", &minimal_vba_project_stream()),
            Node::stream(
                "dir",
                &compressed(&dir_stream_in_codepage("VBAProject", codepage, &[module])),
            ),
            Node::stream("Module1", stream),
        ],
    )])
}

#[test]
fn a_vba_project_is_matched_whatever_its_module_sources_decompress_to_within_the_module_size_limit()
{
    const REQUIREMENT: &str = "A VBA Project Is Matched Whatever Its Module Sources Decompress To Within The Module Size Limit";
    let matched = matched_by_module_patterns("ole2-vba-within-module-size");
    let spaces = source_of_spaces_decompressing_to_megabytes();
    let once = project_naming_one_module_stream(&spaces, 1);
    assert!(
        once.len() < EXPANDING_SPACES / 100,
        "{REQUIREMENT}: a tiny stream that decompresses to megabytes"
    );
    for limit in ["--max-file-size", "--max-scan-size"] {
        assert_eq!(
            matched(&once, &[limit, "4194304", "--alert-exceeds-max"]),
            [HELLO],
            "{REQUIREMENT}: a source decompressing past {limit} whose text fits it"
        );
    }
    assert_eq!(
        matched(
            &project_naming_one_module_stream(&spaces, 64),
            &["--alert-exceeds-max"]
        ),
        [HELLO],
        "{REQUIREMENT}: 64 records naming one stream, decompressing to 512 MiB in all"
    );

    let within_a_gibibyte = project_of_stream(
        US_ASCII,
        &stream_of_windows_and_a_tail(GIBIBYTE_OF_WINDOWS - 1),
    );
    assert_eq!(
        matched(&within_a_gibibyte, &[]),
        [HELLO],
        "{REQUIREMENT}: a source decompressing to one window and one byte under 1 GiB"
    );
    let past_a_gibibyte =
        project_of_stream(US_ASCII, &stream_of_windows_and_a_tail(GIBIBYTE_OF_WINDOWS));
    assert_eq!(
        matched(&past_a_gibibyte, &[]),
        Vec::<String>::new(),
        "{REQUIREMENT}: a source decompressing to one byte past 1 GiB"
    );
    assert_eq!(
        matched(&past_a_gibibyte, &["--max-vba-module-size", "0"]),
        [HELLO],
        "{REQUIREMENT}: the same source with no module size limit"
    );

    let cycling = project_of_stream(
        US_ASCII,
        &written_after_cycling(
            4,
            b"Sub AutoOpen()\r\n    MsgBox \"Hello World\"\r\nEnd Sub\r\n",
        ),
    );
    assert_eq!(
        matched(&cycling, &["--max-vba-module-size", "8192"]),
        [HELLO],
        "{REQUIREMENT}: a stream decompressed through 20 KiB of positions into 52 bytes, under a limit of 8 KiB"
    );

    let mut long_text = b"Sub AutoOpen()\r\n    MsgBox \"Hello World\"\r\n".to_vec();
    long_text.extend(std::iter::repeat_n(b'x', 64 * 1024));
    let long = project_naming_one_module_stream(&long_text, 1);
    assert_eq!(
        matched(&long, &["--max-file-size", "32768", "--alert-exceeds-max"]),
        [MAX_FILE_SIZE],
        "{REQUIREMENT}: a text past the file-size limit"
    );
    assert_eq!(
        matched(&long, &["--max-scan-size", "32768", "--alert-exceeds-max"]),
        [MAX_SCAN_SIZE],
        "{REQUIREMENT}: a text past what remains of the scan-size limit"
    );
}

#[test]
fn a_vba_module_stream_decompressing_past_the_module_size_limit_gives_no_source() {
    const REQUIREMENT: &str =
        "A VBA Module Stream Decompressing Past The Module Size Limit Gives No Source";
    let matched = matched_by_module_patterns("ole2-vba-past-module-size");
    let on_a_window = source_of_three_windows(b"Dim a\r\n");
    let mut off_a_window = source_of_three_windows(b"ab");
    off_a_window.extend(std::iter::repeat_n(b' ', 100));
    let one_byte_more = (3 * WINDOW + 101).to_string();
    let decompressed_off_a_window = (3 * WINDOW + 100).to_string();
    let one_byte_less = (3 * WINDOW + 99).to_string();
    let one_window_and_one = (WINDOW + 1).to_string();

    assert_eq!(
        matched(&project_in_codepage(WINDOWS_1252, &off_a_window, 1), &[]),
        [GOODBYE, HELLO],
        "{REQUIREMENT}: within the default limit"
    );
    let off = project_in_codepage(US_ASCII, &off_a_window, 1);
    assert_eq!(
        matched(&off, &["--max-vba-module-size", &one_byte_more]),
        [GOODBYE, HELLO],
        "{REQUIREMENT}: a US-ASCII source whose conversion fits the limit"
    );
    assert_eq!(
        matched(&off, &["--max-vba-module-size", &decompressed_off_a_window]),
        [UNDECODABLE],
        "{REQUIREMENT}: a US-ASCII source exactly at the limit, whose conversion needs one byte more"
    );
    assert_eq!(
        matched(&off, &["--max-vba-module-size", &one_byte_less]),
        Vec::<String>::new(),
        "{REQUIREMENT}: a source one byte past the limit, not ending on a window"
    );

    let on = project_in_codepage(WINDOWS_1252, &on_a_window, 1);
    assert_eq!(
        matched(&on, &[]),
        [GOODBYE, HELLO],
        "{REQUIREMENT}: a source ending on a window, within the default limit"
    );
    assert_eq!(
        matched(
            &project_in_codepage(US_ASCII, &on_a_window, 1),
            &["--max-vba-module-size", &one_window_and_one]
        ),
        [HELLO],
        "{REQUIREMENT}: a US-ASCII source ending on a window keeps the windows within the limit"
    );
    assert_eq!(
        matched(&on, &["--max-vba-module-size", &one_window_and_one]),
        [UNDECODABLE],
        "{REQUIREMENT}: a Windows-1252 window whose conversion needs twice its size plus one"
    );

    let (directory, compiled) = databases_with(
        "ole2-vba-module-size-limit",
        &[("module.ndb", MODULE_PATTERNS)],
    );
    let limits_reached = |document: &[u8], options: &[&str]| {
        let found = objects(&directory, &compiled.image, document, options);
        (found[0]["limits"].clone(), detections(&found[0]))
    };
    let named = serde_json::json!(["vba-module-size"]);
    for (cut, document, limit, what) in [
        (true, &off, &one_byte_less, "no source"),
        (
            true,
            &off,
            &decompressed_off_a_window,
            "the undecodable line",
        ),
        (
            true,
            &project_in_codepage(US_ASCII, &on_a_window, 1),
            &one_window_and_one,
            "the windows within the limit",
        ),
        (false, &off, &one_byte_more, "the whole source"),
    ] {
        for alerts in [&[][..], &["--alert-exceeds-max"][..]] {
            let mut options = vec!["--max-vba-module-size", limit.as_str()];
            options.extend_from_slice(alerts);
            let (limits, detected) = limits_reached(document, &options);
            let expected = if cut {
                named.clone()
            } else {
                serde_json::json!([])
            };
            assert_eq!(
                limits, expected,
                "{REQUIREMENT}: a module cut to {what} under {options:?} is named among the limits reached"
            );
            assert!(
                detected
                    .iter()
                    .all(|name| !name.starts_with("Heuristics.Limits")),
                "{REQUIREMENT}: a module cut to {what} alerts nothing: {detected:?}"
            );
        }
    }
}

fn written_after_cycling(windows: usize, written: &[u8]) -> Vec<u8> {
    let mut items: Vec<Item> = (0..windows)
        .map(|_| Item::CopyOfThePrevious(WINDOW))
        .collect();
    items.push(Item::CopyOfThePrevious(WINDOW - 3));
    items.extend(written[..3].iter().map(|byte| Item::Literal(*byte)));
    items.push(Item::CopyFromBack {
        length: 3,
        distance: 3,
    });
    items.extend(written[3..].iter().map(|byte| Item::Literal(*byte)));
    packed(&items)
}

const MAX_SCAN_TIME: &str = "Heuristics.Limits.Exceeded.MaxScanTime";
const COPY_GROUP_BYTES: usize = 17;
const COPY_GROUPS: usize = 32_768;
const OFFSETS_NAMED: usize = 24;

fn stream_named_at_many_offsets() -> Vec<u8> {
    let module_stream = packed(
        &(0..COPY_GROUPS * 8)
            .map(|_| Item::CopyOfThePrevious(WINDOW))
            .collect::<Vec<_>>(),
    );
    let offsets: Vec<u32> = (0..OFFSETS_NAMED)
        .map(|index| u32::try_from(index * COPY_GROUP_BYTES).unwrap())
        .collect();
    ole2_document(&[Node::storage(
        "VBA",
        vec![
            Node::stream("_VBA_PROJECT", &minimal_vba_project_stream()),
            Node::stream(
                "dir",
                &compressed(&dir_stream_naming_one_stream_at("Module1", &offsets)),
            ),
            Node::stream("Module1", &module_stream),
        ],
    )])
}

const RECORD_OF_THE_SECOND_MODULES_NAME: &[u8] = b"\x19\0\x07\0\0\0Module2";
const RECORD_OF_THE_FIRST_MODULES_NAME: &[u8] = b"\x19\0\x07\0\0\0Module1";
const RECORD_OF_TWO_MODULES: &[u8] = b"\x0f\0\x02\0\0\0\x02\0";
const TERMINATOR_RECORD: &[u8] = b"\x10\0\0\0\0\0";

fn project_of_two_modules(directory: &[u8], streams: Vec<Node>) -> Vec<u8> {
    let mut children = vec![
        Node::stream("_VBA_PROJECT", &minimal_vba_project_stream()),
        Node::stream("dir", &compressed(directory)),
    ];
    children.extend(streams);
    ole2_document(&[Node::storage("VBA", children)])
}

const HARMLESS_SOURCE: &[u8] = b"Sub Other()\r\nEnd Sub\r\n";

struct NotWhole {
    case: &'static str,
    document: Vec<u8>,
    holds_the_first_module: bool,
}

fn not_whole(case: &'static str, document: Vec<u8>) -> NotWhole {
    NotWhole {
        case,
        document,
        holds_the_first_module: true,
    }
}

fn place_of(record: &[u8], directory: &[u8]) -> usize {
    directory
        .windows(record.len())
        .position(|window| window == record)
        .unwrap()
}

fn ended_before(record: &[u8], directory: &[u8]) -> Vec<u8> {
    [&directory[..place_of(record, directory)], TERMINATOR_RECORD].concat()
}

fn declaring_one_module(directory: &[u8]) -> Vec<u8> {
    let mut lowered = directory.to_vec();
    let count = place_of(RECORD_OF_TWO_MODULES, directory) + RECORD_OF_TWO_MODULES.len() - 2;
    lowered[count] = 1;
    lowered
}

fn projects_whose_directory_loses_a_module(first_source: &[u8]) -> [NotWhole; 6] {
    let whole = dir_stream_naming_streams_at(&[("Module1", 0), ("Module2", 0)]);
    let mut second_unrecognised = whole.clone();
    second_unrecognised[place_of(RECORD_OF_THE_SECOND_MODULES_NAME, &whole)] = 0x18;
    let with = |directory: &[u8]| {
        project_of_two_modules(
            directory,
            vec![
                Node::stream("Module1", &compressed(first_source)),
                Node::stream("Module2", &compressed(HARMLESS_SOURCE)),
            ],
        )
    };
    [
        not_whole(
            "a module record of another kind",
            with(&second_unrecognised),
        ),
        not_whole(
            "a list of modules that ends early",
            with(&ended_before(RECORD_OF_THE_SECOND_MODULES_NAME, &whole)),
        ),
        not_whole(
            "a module record of another kind in a project declaring one module fewer",
            with(&declaring_one_module(&second_unrecognised)),
        ),
        not_whole(
            "a module after the list's end in a project declaring one module fewer",
            with(&declaring_one_module(
                &[
                    &ended_before(RECORD_OF_THE_SECOND_MODULES_NAME, &whole)[..],
                    &whole[place_of(RECORD_OF_THE_SECOND_MODULES_NAME, &whole)..],
                ]
                .concat(),
            )),
        ),
        not_whole(
            "a list of modules with no end",
            with(&whole[..whole.len() - TERMINATOR_RECORD.len()]),
        ),
        NotWhole {
            holds_the_first_module: false,
            ..not_whole(
                "a list of modules that ends before the first",
                with(&ended_before(RECORD_OF_THE_FIRST_MODULES_NAME, &whole)),
            )
        },
    ]
}

fn projects_whose_second_source_is_not_read(first_source: &[u8]) -> [NotWhole; 9] {
    let mut not_decompressing = packed(
        &(0..8)
            .map(|_| Item::CopyOfThePrevious(3))
            .collect::<Vec<_>>(),
    );
    not_decompressing.push(0x01);
    let copying_from_before_its_beginning = packed(&[
        Item::Literal(b'a'),
        Item::CopyFromBack {
            length: 3,
            distance: 9,
        },
    ]);
    let with = |second_offset: u32, second_streams: &[&[u8]]| {
        let mut streams = vec![Node::stream("Module1", &compressed(first_source))];
        streams.extend(
            second_streams
                .iter()
                .map(|stream| Node::stream("Module2", stream)),
        );
        project_of_two_modules(
            &dir_stream_naming_streams_at(&[("Module1", 0), ("Module2", second_offset)]),
            streams,
        )
    };
    let harmless = compressed(HARMLESS_SOURCE);
    let its_end = u32::try_from(harmless.len()).unwrap();
    [
        not_whole("a source at its stream's end", with(its_end, &[&harmless])),
        not_whole(
            "a source one byte before its stream's end",
            with(its_end - 1, &[&harmless]),
        ),
        not_whole(
            "a source three bytes before its stream's end",
            with(its_end - 3, &[&harmless]),
        ),
        not_whole("a stream of one byte", with(0, &[&harmless[..1]])),
        not_whole(
            "a source cut short between two tokens",
            with(0, &[&harmless[..harmless.len() - 4]]),
        ),
        not_whole("a source past its stream's end", with(9_999, &[&harmless])),
        not_whole(
            "a source copying from before its beginning",
            with(0, &[&copying_from_before_its_beginning]),
        ),
        not_whole(
            "a stream that does not decompress before one that does",
            with(0, &[&not_decompressing, &harmless]),
        ),
        not_whole(
            "a stream that does not decompress after one that does",
            with(0, &[&harmless, &not_decompressing]),
        ),
    ]
}

#[test]
fn a_vba_project_that_is_not_read_whole_names_what_is_missing() {
    const REQUIREMENT: &str = "A VBA Project That Is Not Read Whole Names What Is Missing";
    let (directory, compiled) =
        databases_with("ole2-vba-not-whole", &[("module.ndb", MODULE_PATTERNS)]);
    let verdict_and_limits = |document: &[u8]| {
        let input = directory.join("project");
        write_file(&input, document).unwrap();
        let record = native_scan(&compiled.image, &input, &[]);
        let mut limits: Vec<String> = limits_named(&record["findings"])
            .into_iter()
            .map(str::to_owned)
            .collect();
        limits.dedup();
        (record["verdict"].as_str().unwrap().to_owned(), limits)
    };
    let detected_in_a_report =
        |document: &[u8]| detections(&objects(&directory, &compiled.image, document, &[])[0]);
    let not_whole = |first_source: &[u8]| {
        projects_whose_directory_loses_a_module(first_source)
            .into_iter()
            .chain(projects_whose_second_source_is_not_read(first_source))
    };

    let whole = project_of_two_modules(
        &dir_stream_naming_streams_at(&[("Module1", 0), ("Module2", 0)]),
        vec![
            Node::stream("Module1", &compressed(HARMLESS_SOURCE)),
            Node::stream("Module2", &compressed(HARMLESS_SOURCE)),
        ],
    );
    assert_eq!(
        verdict_and_limits(&whole),
        ("clean".to_owned(), Vec::new()),
        "{REQUIREMENT}: a whole project"
    );
    let padded = project_of_two_modules(
        &[
            dir_stream_naming_streams_at(&[("Module1", 0), ("Module2", 0)]),
            vec![0; 4],
        ]
        .concat(),
        vec![
            Node::stream("Module1", &compressed(HARMLESS_SOURCE)),
            Node::stream("Module2", &compressed(HARMLESS_SOURCE)),
        ],
    );
    assert_eq!(
        verdict_and_limits(&padded),
        ("clean".to_owned(), Vec::new()),
        "{REQUIREMENT}: a whole project with padding after its closing record"
    );
    for NotWhole { case, document, .. } in not_whole(HARMLESS_SOURCE) {
        assert_eq!(
            verdict_and_limits(&document),
            (
                "incomplete".to_owned(),
                vec!["damaged-structure".to_owned()]
            ),
            "{REQUIREMENT}: {case}"
        );
        assert!(
            detected_in_a_report(&document).is_empty(),
            "{REQUIREMENT}: {case} in a comparison report"
        );
    }
    for project in not_whole(HELLO_SOURCE) {
        assert_eq!(
            detected_in_a_report(&project.document).contains(&HELLO.to_owned()),
            project.holds_the_first_module,
            "{REQUIREMENT}: the first module's source beside {}",
            project.case
        );
    }
}

const EBCDIC: u16 = 37;
const WINDOWS_CONVERTED: usize = 2_048;
const MODULES_OF_ONE_STREAM: usize = 1_000;

fn a_stream_of_windows_named_at(codepage: u16, windows: usize, modules: usize) -> Vec<u8> {
    let mut items = Vec::new();
    for window in 0..windows {
        if window > 0 {
            items.push(Item::NextWindow);
        }
        letters_window(&mut items);
    }
    items.push(Item::NextWindow);
    items.push(Item::Literal(b'\n'));
    let stream = packed(&items);
    let bytes_of_a_window = (stream.len() - 5) / windows;
    let named: Vec<(&str, u32)> = (0..modules)
        .map(|module| {
            (
                "Module1",
                u32::try_from(module * bytes_of_a_window).unwrap(),
            )
        })
        .collect();
    project_of_two_modules(
        &dir_stream_naming_streams_in(codepage, &named),
        vec![Node::stream("Module1", &stream)],
    )
}

fn looking_for_a_source_is_charged_for_each_place_it_is_looked_for(
    requirement: &str,
    image: &Path,
) {
    const MODULES: u32 = 100;
    const UNITS_FOR_A_PLACE: u64 = 270;
    let directory = scratch_directory("ole2-vba-places-charged").unwrap();
    let source = compressed(HARMLESS_SOURCE);
    let units_with_sources_at = |place: &dyn Fn(u32) -> u32| {
        let named: Vec<(&str, u32)> = (0..MODULES)
            .map(|module| ("Module1", 10_000 + place(module)))
            .collect();
        let input = directory.join("project");
        write_file(
            &input,
            &project_of_two_modules(
                &dir_stream_naming_streams_at(&named),
                vec![Node::stream("Module1", &source)],
            ),
        )
        .unwrap();
        work_units_to_scan(image, &input)
    };
    let one_place = units_with_sources_at(&|_| 0);
    let a_place_each = units_with_sources_at(&|module| module);
    let least = u64::from(MODULES - 1) * UNITS_FOR_A_PLACE;
    assert!(
        a_place_each >= one_place + least,
        "{requirement}: {MODULES} modules whose sources lie at {MODULES} places take {a_place_each} units, at one place {one_place}, and {least} are due for the places"
    );
}

fn writing_a_source_out_is_charged_for_converting_and_for_normalising_it(
    requirement: &str,
    names_found: impl Fn(&[u8], &[&str]) -> Vec<String>,
) {
    for (codepage, milliseconds, what) in [
        (
            US_ASCII,
            "240",
            "normalised, after a conversion that costs little",
        ),
        (
            EBCDIC,
            "2400",
            "converted once to check it and once to write it",
        ),
    ] {
        let found = names_found(
            &a_stream_of_windows_named_at(codepage, WINDOWS_CONVERTED, 1),
            &[
                "--max-scan-time",
                milliseconds,
                "--max-file-size",
                "1048576",
                "--alert-exceeds-max",
            ],
        );
        assert_eq!(
            found,
            [MAX_SCAN_TIME],
            "{requirement}: {WINDOWS_CONVERTED} windows {what} pass the scan work limit before the file size limit refuses their text"
        );
    }
}

#[test]
fn decompressing_a_vba_project_counts_against_the_scan_work_limit() {
    const REQUIREMENT: &str = "Decompressing A VBA Project Counts Against The Scan Work Limit";
    let (directory, compiled) =
        databases_with("ole2-vba-scan-time", &[("module.ndb", MODULE_PATTERNS)]);
    let matched = |document: &[u8], options: &[&str]| {
        let found = objects(&directory, &compiled.image, document, options);
        let mut names = detections(&found[0]);
        names.sort();
        names.dedup();
        names
    };
    let many_offsets = stream_named_at_many_offsets();
    assert!(
        many_offsets.len() < 1 << 20,
        "{REQUIREMENT}: a stream of {} bytes",
        many_offsets.len()
    );

    assert_eq!(
        matched(
            &many_offsets,
            &["--max-scan-time", "1000", "--alert-exceeds-max"]
        ),
        [MAX_SCAN_TIME],
        "{REQUIREMENT}: one stream named at {OFFSETS_NAMED} offsets, decompressing to nothing written out"
    );
    assert_eq!(
        matched(
            &damaged_streams_named_at_every_group(),
            &["--max-scan-time", "10", "--alert-exceeds-max"]
        ),
        [MAX_SCAN_TIME],
        "{REQUIREMENT}: {DAMAGED_STREAMS} streams of {DAMAGED_STREAM_COPIES} copies ending in a copy with no token, each named at every group"
    );
    let within_a_second = |document: &[u8]| {
        !matched(
            document,
            &[
                "--max-scan-time",
                "1000",
                "--max-scan-size",
                "1048576",
                "--alert-exceeds-max",
            ],
        )
        .contains(&MAX_SCAN_TIME.to_owned())
    };
    assert!(
        within_a_second(&a_stream_of_windows_named_at(
            WINDOWS_1252,
            WINDOWS_CONVERTED,
            1
        )),
        "{REQUIREMENT}: {WINDOWS_CONVERTED} windows of ASCII"
    );
    assert!(
        within_a_second(&a_stream_of_windows_named_at(
            WINDOWS_1252,
            WINDOWS_CONVERTED,
            MODULES_OF_ONE_STREAM
        )),
        "{REQUIREMENT}: a stream {MODULES_OF_ONE_STREAM} modules name, checked once"
    );
    assert!(
        !within_a_second(&a_stream_of_windows_named_at(EBCDIC, WINDOWS_CONVERTED, 1)),
        "{REQUIREMENT}: {WINDOWS_CONVERTED} windows converted a character at a time"
    );
    writing_a_source_out_is_charged_for_converting_and_for_normalising_it(REQUIREMENT, matched);
    looking_for_a_source_is_charged_for_each_place_it_is_looked_for(REQUIREMENT, &compiled.image);
    let records = dir_stream(
        "VBAProject",
        &[Module {
            name: "Module1".to_owned(),
            source: Vec::new(),
        }],
    );
    let source = b"Sub AutoOpen()\r\n    MsgBox \"Hello World\"\r\nEnd Sub\r\n";
    let cycling_dir = ole2_document(&[Node::storage(
        "VBA",
        vec![
            Node::stream("_VBA_PROJECT", &minimal_vba_project_stream()),
            Node::stream(
                "dir",
                &written_after_cycling((16 << 20) / WINDOW + 1, &records),
            ),
            Node::stream("Module1", &compressed(source)),
        ],
    )]);
    assert_eq!(
        matched(&cycling_dir, &[]),
        [HELLO],
        "{REQUIREMENT}: a dir stream decompressed through 16 MiB of positions into {} bytes",
        records.len()
    );
}

const DAMAGED_STREAMS: usize = 10;
const DAMAGED_STREAM_COPIES: usize = 239;
const GROUP_BYTES: usize = 17;

const FIRST_GROUP_BYTES: usize = 16;

const fn group_start(group: usize) -> usize {
    match group {
        0 => 0,
        _ => FIRST_GROUP_BYTES + (group - 1) * GROUP_BYTES,
    }
}

fn damaged_streams_named_at_every_group() -> Vec<u8> {
    let mut items = vec![Item::Literal(b'a')];
    items.extend((0..DAMAGED_STREAM_COPIES).map(|_| Item::CopyOfThePrevious(WINDOW)));
    let mut damaged = packed(&items);
    damaged.push(0x01);
    let groups = (DAMAGED_STREAM_COPIES + 1) / 8;
    let names: Vec<String> = (0..DAMAGED_STREAMS)
        .map(|stream| format!("M{stream}"))
        .collect();
    let streams_at: Vec<(&str, u32)> = names
        .iter()
        .flat_map(|name| {
            (0..groups)
                .map(move |group| (name.as_str(), u32::try_from(group_start(group)).unwrap()))
        })
        .collect();
    let mut children = vec![
        Node::stream("_VBA_PROJECT", &minimal_vba_project_stream()),
        Node::stream(
            "dir",
            &compressed(&dir_stream_naming_streams_at(&streams_at)),
        ),
    ];
    children.extend(names.iter().map(|name| Node::stream(name, &damaged)));
    ole2_document(&[Node::storage("VBA", children)])
}

const HELLO_SOURCE: &[u8] = b"Sub AutoOpen()\r\n    MsgBox \"Hello World\"\r\nEnd Sub\r\n";
const SCANNED_CHUNK_BYTES: usize = 128 * 1024;

fn hello_past_one_scanned_chunk() -> Vec<u8> {
    let mut items = Vec::new();
    window_items(HELLO_SOURCE, &mut items);
    for _ in 0..2 * SCANNED_CHUNK_BYTES / WINDOW {
        items.push(Item::NextWindow);
        letters_window(&mut items);
    }
    items.push(Item::NextWindow);
    items.push(Item::Literal(b'\n'));
    packed(&items)
}

fn letters_window(into: &mut Vec<Item>) {
    into.extend(LETTERS.iter().map(|letter| Item::Literal(*letter)));
    into.push(Item::CopyFromBack {
        length: WINDOW - LETTERS.len(),
        distance: LETTERS.len(),
    });
}

const CYCLING_COPIES: usize = (1 << 20) - (1 << 13);
const READS_OF_A_PROJECT_IN_A_STORAGE_AT_THE_ROOT: u128 = 2;
const LETTER_WINDOWS: usize = 4352;
const LETTERS: &[u8] = b"abcdefgh";
const WORK_UNITS_A_MILLISECOND: u128 = 31_590;
const REFERENCE_PICOSECONDS_A_POSITION: u128 = 1_274;
const REFERENCE_PICOSECONDS_A_TOKEN: u128 = 187_000;

struct Decompressed {
    positions: u128,
    tokens: u128,
}

impl Decompressed {
    const fn charged(&self) -> u128 {
        (self.positions + self.tokens * 128).div_ceil(512)
    }

    const fn charged_from_its_start(&self) -> u128 {
        self.charged() + 1
    }

    const fn reference_work_units(&self) -> u128 {
        (self.positions * REFERENCE_PICOSECONDS_A_POSITION
            + self.tokens * REFERENCE_PICOSECONDS_A_TOKEN)
            * WORK_UNITS_A_MILLISECOND
            / 1_000_000_000
    }
}

struct CyclingThenLetters {
    stream: Vec<u8>,
    letters_offset: u32,
    whole: Decompressed,
    cycling: Decompressed,
}

fn cycling_then_windows_of_letters() -> CyclingThenLetters {
    let cycling: Vec<Item> = (0..CYCLING_COPIES)
        .map(|_| Item::CopyOfThePrevious(WINDOW))
        .collect();
    let mut stream = packed(&cycling);
    stream.extend(packed(&[Item::NextWindow]).get(3..).unwrap());
    let letters_offset = u32::try_from(stream.len() - 3).unwrap();
    let mut letters = Vec::new();
    for window in 0..LETTER_WINDOWS {
        if window > 0 {
            letters.push(Item::NextWindow);
        }
        letters_window(&mut letters);
    }
    letters.push(Item::NextWindow);
    letters.push(Item::Literal(b'\n'));
    stream.extend(packed(&letters).get(3..).unwrap());
    let windows = u128::try_from(LETTER_WINDOWS).unwrap();
    let cycling = Decompressed {
        positions: u128::try_from(CYCLING_COPIES * WINDOW).unwrap(),
        tokens: u128::try_from(CYCLING_COPIES).unwrap(),
    };
    let whole = Decompressed {
        positions: cycling.positions + windows * u128::try_from(WINDOW).unwrap() + 1,
        tokens: cycling.tokens + windows * 9 + 1,
    };
    CyclingThenLetters {
        stream,
        letters_offset,
        whole,
        cycling,
    }
}

fn project_of_hello_and_one_stream_at(stream: &[u8], offset: u32) -> Vec<u8> {
    ole2_document(&[Node::storage(
        "VBA",
        vec![
            Node::stream("_VBA_PROJECT", &minimal_vba_project_stream()),
            Node::stream(
                "dir",
                &compressed(&dir_stream_naming_streams_at(&[
                    ("Module2", 0),
                    ("Module1", offset),
                ])),
            ),
            Node::stream("Module2", &hello_past_one_scanned_chunk()),
            Node::stream("Module1", stream),
        ],
    )])
}

fn work_units_to_scan(image: &Path, input: &Path) -> u64 {
    work_units_to_scan_with(image, &[], input)
}

fn work_units_to_scan_with(image: &Path, options: &[&str], input: &Path) -> u64 {
    let measured = run(Command::new(&release_binaries().unwrap().debar)
        .arg("measure-scan")
        .arg("--image")
        .arg(image)
        .args(options)
        .arg(input))
    .unwrap();
    let measured: Value = serde_json::from_slice(&measured).unwrap();
    assert_eq!(measured["cut_by_the_scan_time_limit"], 0, "{measured}");
    measured["work_units"].as_u64().unwrap()
}

#[test]
fn a_vba_projects_decompression_counts_for_less_than_the_reference_scanners_time() {
    const REQUIREMENT: &str =
        "A VBA Project's Decompression Counts For Less Than The Reference Scanner's Time";
    let (directory, compiled) = databases_with(
        "ole2-vba-reference-time",
        &[("module.ndb", MODULE_PATTERNS)],
    );
    let (unmatched_directory, unmatched) = databases("ole2-vba-reference-time-unmatched");
    let text = cycling_then_windows_of_letters();
    let with_cycling = unmatched_directory.join("with-cycling");
    let letters_only = unmatched_directory.join("letters-only");
    write_file(
        &with_cycling,
        &project_of_hello_and_one_stream_at(&text.stream, 0),
    )
    .unwrap();
    write_file(
        &letters_only,
        &project_of_hello_and_one_stream_at(&text.stream, text.letters_offset),
    )
    .unwrap();

    let added = work_units_to_scan(&unmatched.image, &with_cycling)
        - work_units_to_scan(&unmatched.image, &letters_only);
    let decompressions = (u128::from(added) + text.cycling.charged() / 2) / text.cycling.charged();
    let reads = READS_OF_A_PROJECT_IN_A_STORAGE_AT_THE_ROOT;
    let charged = decompressions * text.whole.charged_from_its_start();
    let reference = reads * text.whole.reference_work_units();

    assert_eq!(
        decompressions % reads,
        0,
        "{REQUIREMENT}: {decompressions} decompressions ({added} units added by the cycling) over {reads} reads of the project"
    );
    assert_eq!(
        decompressions / reads,
        2,
        "{REQUIREMENT}: a project text of {LETTER_WINDOWS} windows, checked and written in each of {reads} reads of the project, charged {decompressions} times"
    );
    assert!(
        charged < reference,
        "{REQUIREMENT}: {decompressions} decompressions charged {charged} units, the reference scanner's {reads} reads {reference}"
    );

    read_again_by_triggered_expressions(REQUIREMENT);

    let matched = |document: &[u8], options: &[&str]| {
        let found = objects(&directory, &compiled.image, document, options);
        let mut names = detections(&found[0]);
        names.sort();
        names.dedup();
        names
    };
    assert_eq!(
        matched(
            &heavy_project_the_reference_reads_in_99_seconds(),
            &["--alert-exceeds-max"]
        ),
        [HELLO],
        "{REQUIREMENT}: a project the reference scanner reads in about 99 s of its 120 s, matched within the default limit"
    );
}

const HELD_LETTER_WINDOWS: usize = 256;
const LITERAL_WINDOWS: usize = 512;

fn literal_windows_charge(windows: usize) -> u128 {
    let windows = u128::try_from(windows).unwrap();
    let window = u128::try_from(WINDOW).unwrap();
    let letters = u128::try_from(LETTERS.len()).unwrap();
    let as_literals = Decompressed {
        positions: windows * window,
        tokens: windows * window,
    };
    let as_copies = Decompressed {
        positions: windows * window,
        tokens: windows * (letters + 1),
    };
    as_literals.charged() - as_copies.charged()
}
const LATE_EXPRESSION_COUNT: usize = 8;
const LATE_EXPRESSIONS: &str = "\
Test.Late1;Target:0;1;747269676d61726b;0/[a-h]+lateword/
Test.Late2;Target:0;1;747269676d61726b;0/[a-h]{2,}lateword/
Test.Late3;Target:0;1;747269676d61726b;0/[a-h]{3,}lateword/
Test.Late4;Target:0;1;747269676d61726b;0/[a-h]{4,}lateword/
Test.Late5;Target:0;1;747269676d61726b;0/[a-h]{5,}lateword/
Test.Late6;Target:0;1;747269676d61726b;0/[a-h]{6,}lateword/
Test.Late7;Target:0;1;747269676d61726b;0/[a-h]{7,}latewor[d]/
Test.Early;Target:0;1;747269676d61726b;0/trigmark[0-9]+/
";

fn project_of_a_trigger_and_letters_ending_late(windows: usize) -> Vec<u8> {
    project_of_a_trigger_and_letters_written_as(windows, 0, &["Module2", "Module1"])
}

fn project_of_a_trigger_and_letters_written_as(
    windows: usize,
    literal_windows: usize,
    named: &[&str],
) -> Vec<u8> {
    let mut letters = Vec::new();
    for window in 0..windows {
        if window > 0 {
            letters.push(Item::NextWindow);
        }
        if window < literal_windows {
            letters.extend(
                LETTERS
                    .iter()
                    .cycle()
                    .take(WINDOW)
                    .map(|letter| Item::Literal(*letter)),
            );
        } else {
            letters_window(&mut letters);
        }
    }
    letters.push(Item::NextWindow);
    letters.extend(b"lateword\n".iter().map(|byte| Item::Literal(*byte)));
    ole2_document(&[Node::storage(
        "VBA",
        vec![
            Node::stream("_VBA_PROJECT", &minimal_vba_project_stream()),
            Node::stream(
                "dir",
                &compressed(&dir_stream_naming_streams_at(
                    &named.iter().map(|name| (*name, 0)).collect::<Vec<_>>(),
                )),
            ),
            Node::stream("Module2", &compressed(b"' trigmark42\r\n")),
            Node::stream("Module1", &packed(&letters)),
        ],
    )])
}

fn read_again_by_triggered_expressions(requirement: &str) {
    let (expressions_directory, expressions) = databases_with(
        "ole2-vba-reference-time-expressions",
        &[("expressions.ldb", LATE_EXPRESSIONS)],
    );
    let expressions_matched = |document: &[u8]| {
        let found = objects(
            &expressions_directory,
            &expressions.image,
            document,
            &["--alert-exceeds-max"],
        );
        let mut names = detections(&found[0]);
        names.sort();
        names.dedup();
        names
    };
    let held = expressions_matched(&project_of_a_trigger_and_letters_ending_late(
        HELD_LETTER_WINDOWS,
    ));
    assert_eq!(
        held.len(),
        LATE_EXPRESSION_COUNT,
        "{requirement}: every expression matches a short project text: {held:?}"
    );
    assert_eq!(
        expressions_matched(&project_of_a_trigger_and_letters_ending_late(
            LETTER_WINDOWS
        )),
        held,
        "{requirement}: a project text of {LETTER_WINDOWS} windows, read again by {LATE_EXPRESSION_COUNT} triggered expressions, each searching back from a late match"
    );
    let literals_added = |named: &[&str]| {
        let as_literals = expressions_directory.join("as-literals");
        let as_copies = expressions_directory.join("as-copies");
        write_file(
            &as_literals,
            &project_of_a_trigger_and_letters_written_as(LETTER_WINDOWS, LITERAL_WINDOWS, named),
        )
        .unwrap();
        write_file(
            &as_copies,
            &project_of_a_trigger_and_letters_written_as(LETTER_WINDOWS, 0, named),
        )
        .unwrap();
        u128::from(work_units_to_scan_with(
            &expressions.image,
            &["--every-match"],
            &as_literals,
        )) - u128::from(work_units_to_scan_with(
            &expressions.image,
            &["--every-match"],
            &as_copies,
        ))
    };
    let decompressed_and_scanned = literals_added(&["Module2", "Module1"]);
    let scanned_only = literals_added(&["Module2"]);
    let one_decompression_of_the_literals = literal_windows_charge(LITERAL_WINDOWS);
    let literals_added = decompressed_and_scanned - scanned_only;
    let charged_decompressions = (literals_added + one_decompression_of_the_literals / 2)
        / one_decompression_of_the_literals;
    assert_eq!(
        charged_decompressions,
        2 * READS_OF_A_PROJECT_IN_A_STORAGE_AT_THE_ROOT,
        "{requirement}: {literals_added} units added by writing {LITERAL_WINDOWS} windows as literals, in a project text read again by {LATE_EXPRESSION_COUNT} triggered expressions: charged as a check and a write in each read"
    );
}

const HEAVY_GROUPS: usize = 143_360;
const HEAVY_OFFSETS: usize = 8;

fn heavy_project_the_reference_reads_in_99_seconds() -> Vec<u8> {
    let copies: Vec<Item> = (0..HEAVY_GROUPS * 8)
        .map(|_| Item::CopyOfThePrevious(WINDOW))
        .collect();
    let stream = packed(&copies);
    let mut named = vec![("Module2", 0)];
    named.extend(
        (0..HEAVY_OFFSETS).map(|offset| ("Module1", u32::try_from(offset * GROUP_BYTES).unwrap())),
    );
    ole2_document(&[Node::storage(
        "VBA",
        vec![
            Node::stream("_VBA_PROJECT", &minimal_vba_project_stream()),
            Node::stream("dir", &compressed(&dir_stream_naming_streams_at(&named))),
            Node::stream("Module2", &compressed(HELLO_SOURCE)),
            Node::stream("Module1", &stream),
        ],
    )])
}

#[test]
fn a_comparison_report_is_written_for_a_scan_stopped_while_reading_a_project_text() {
    let (directory, compiled) = databases_with(
        "ole2-vba-report-at-the-limit",
        &[("module.ndb", MODULE_PATTERNS)],
    );
    let text = cycling_then_windows_of_letters();
    let document = project_of_hello_and_one_stream_at(&text.stream, 0);

    let found = objects(
        &directory,
        &compiled.image,
        &document,
        &["--max-scan-time", "2000", "--alert-exceeds-max"],
    );
    let mut names = detections(&found[0]);
    names.sort();
    names.dedup();

    assert_eq!(names, [MAX_SCAN_TIME, HELLO]);
}

const LISTING_HEADER: &[u8] = b"-- BIFF content extracted and disassembled from CL_TYPE_MSXL .xls file because a XLM macro was found in the document\n";
const LISTING_BLOCK: usize = 4096;

const STRING_VALUE: u16 = 0x0207;
const LISTING_MARKERS: &str = "\
Test.ListingHeader:0:*:62656361757365206120584c4d206d6163726f2077617320666f756e64
";

fn narrow_string(text: &[u8]) -> Vec<u8> {
    let mut data = u16::try_from(text.len()).unwrap().to_le_bytes().to_vec();
    data.push(0);
    data.extend_from_slice(text);
    data
}

fn listing_line(opcode: u16, data: &[u8]) -> Vec<u8> {
    let name = match opcode {
        BEGINNING_OF_FILE => "BOF : Beginning of File",
        END_OF_FILE => "EOF : End of File",
        SHEET => "BOUNDSHEET : Sheet Information",
        _ => "STRING : String Value of a Formula",
    };
    let mut line = format!("{opcode:04x} {:6}   {name}", data.len()).into_bytes();
    match opcode {
        SHEET => {
            let kind = ["worksheet or dialog sheet", "Excel 4.0 macro sheet"][usize::from(data[5])];
            let state = ["visible", "hidden"][usize::from(data[4])];
            line.extend_from_slice(format!(" - {kind}, {state}").as_bytes());
        }
        STRING_VALUE => {
            let text = &data[6..];
            let end = text
                .iter()
                .position(|byte| *byte == 0)
                .unwrap_or(text.len());
            line.extend_from_slice(b" - \"");
            line.extend_from_slice(&text[..end]);
            line.push(b'"');
        }
        _ => {}
    }
    line.push(b'\n');
    line
}

fn workbook_and_listing(records: &[(u16, Vec<u8>)]) -> (Vec<u8>, Vec<u8>) {
    let workbook = records
        .iter()
        .flat_map(|(opcode, data)| biff_record(*opcode, data))
        .collect();
    let lines = records
        .iter()
        .flat_map(|(opcode, data)| listing_line(*opcode, data))
        .collect();
    (workbook, lines)
}

fn macro_sheet_records(strings: &[Vec<u8>]) -> Vec<(u16, Vec<u8>)> {
    let mut records = vec![
        (BEGINNING_OF_FILE, beginning_of_file()),
        (SHEET, sheet(b"Macro1", 1, 1)),
    ];
    records.extend(
        strings
            .iter()
            .map(|text| (STRING_VALUE, narrow_string(text))),
    );
    records.push((END_OF_FILE, Vec::new()));
    records
}

fn listing_detections(test: &str, hashes: &str, document: &[u8]) -> Vec<String> {
    listing_detections_and_limits(test, hashes, document).0
}

fn listing_detections_and_limits(
    test: &str,
    hashes: &str,
    document: &[u8],
) -> (Vec<String>, Value) {
    let (directory, compiled) = databases_with(
        test,
        &[("listing.hdb", hashes), ("listing.ndb", LISTING_MARKERS)],
    );
    let found = objects(&directory, &compiled.image, document, &[]);
    let mut names = detections(&found[0]);
    names.sort();
    (names, found[0]["limits"].clone())
}

fn damaged_workbooks(short_workbook: &[u8]) -> [Vec<u8>; 3] {
    let before_the_end = &short_workbook[..short_workbook.len() - 4];
    let mut longer_than_any = before_the_end.to_vec();
    longer_than_any.extend_from_slice(&0x0099u16.to_le_bytes());
    longer_than_any.extend_from_slice(&8229u16.to_le_bytes());
    longer_than_any.resize(longer_than_any.len() + 8229, 0);
    [
        [before_the_end, &biff_record(0x0099, &[0; 20])[..14]].concat(),
        longer_than_any,
        [
            before_the_end,
            &biff_record(DRAWING_GROUP, &[]),
            &biff_record(CONTINUED, &[]),
            &biff_record(END_OF_FILE, &[]),
        ]
        .concat(),
    ]
}

#[test]
fn an_excel_workbooks_macro_sheet_is_matched_as_its_record_listing() {
    const REQUIREMENT: &str = "An Excel Workbook's Macro Sheet Is Matched As Its Record Listing";
    let short_strings = vec![b"XLMSTRINGMARK\0".to_vec()];
    let (short_workbook, short_lines) = workbook_and_listing(&macro_sheet_records(&short_strings));
    let many_strings: Vec<Vec<u8>> = (0..400)
        .map(|index| format!("___FILLER{index:05}\0").into_bytes())
        .collect();
    let (long_workbook, long_lines) = workbook_and_listing(&macro_sheet_records(&many_strings));
    let whole_blocks = long_lines.len() / LISTING_BLOCK * LISTING_BLOCK;
    assert!(whole_blocks >= 2 * LISTING_BLOCK && whole_blocks < long_lines.len());
    let hashes = [
        md5_line(LISTING_HEADER, "Test.HeaderOnly"),
        md5_line(&[LISTING_HEADER, &short_lines].concat(), "Test.ShortWhole"),
        md5_line(
            &[LISTING_HEADER, &long_lines[..whole_blocks]].concat(),
            "Test.WholeBlocks",
        ),
        md5_line(&[LISTING_HEADER, &long_lines].concat(), "Test.LongWhole"),
    ]
    .concat();

    let short = listing_detections(
        "ole2-xlm-short",
        &hashes,
        &ole2_document(&[Node::stream("Workbook", &short_workbook)]),
    );
    let long = listing_detections(
        "ole2-xlm-long",
        &hashes,
        &ole2_document(&[Node::stream("Workbook", &long_workbook)]),
    );
    let as_book = listing_detections(
        "ole2-xlm-book",
        &hashes,
        &ole2_document(&[Node::stream("Book", &short_workbook)]),
    );
    let drawing_only = listing_detections(
        "ole2-xlm-drawing",
        &hashes,
        &ole2_document(&[Node::stream(
            "Workbook",
            &workbook_with_pictures(&png_record()),
        )]),
    );
    let damaged_workbooks = damaged_workbooks(&short_workbook);
    let damaged: Vec<(Vec<String>, Value)> = damaged_workbooks
        .iter()
        .enumerate()
        .map(|(index, workbook)| {
            listing_detections_and_limits(
                &format!("ole2-xlm-damaged-{index}"),
                &hashes,
                &ole2_document(&[Node::stream("Workbook", workbook)]),
            )
        })
        .collect();

    assert_eq!(
        short,
        [
            "Test.HeaderOnly.UNOFFICIAL",
            "Test.ListingHeader.UNOFFICIAL"
        ],
        "{REQUIREMENT}"
    );
    assert_eq!(
        long,
        [
            "Test.ListingHeader.UNOFFICIAL",
            "Test.WholeBlocks.UNOFFICIAL"
        ],
        "{REQUIREMENT}"
    );
    assert_eq!(
        drawing_only,
        [
            "Test.HeaderOnly.UNOFFICIAL",
            "Test.ListingHeader.UNOFFICIAL"
        ],
        "{REQUIREMENT}"
    );
    assert!(as_book.is_empty(), "{REQUIREMENT}: {as_book:?}");
    for (names, limits) in damaged {
        assert!(names.is_empty(), "{REQUIREMENT}: {names:?}");
        assert_eq!(
            limits,
            serde_json::json!(["damaged-structure"]),
            "{REQUIREMENT}"
        );
    }
}

fn sheet_beginning_at(at: usize) -> Vec<u8> {
    let mut data = sheet(b"Macro1", 1, 1);
    data[..4].copy_from_slice(&u32::try_from(at).unwrap().to_le_bytes());
    data
}

struct WorkbookOfOneSheet {
    bytes: Vec<u8>,
    ends_its_sheet_at: usize,
}

fn workbook_of_one_sheet(
    drawing_group: &[u8],
    sheet_begins_at: Option<usize>,
) -> WorkbookOfOneSheet {
    let beginning = biff_record(BEGINNING_OF_FILE, &beginning_of_file());
    let end = biff_record(END_OF_FILE, &[]);
    let globals = beginning.len() + sheet_beginning_at(0).len() + 4 + drawing_group.len() + 4;
    let named = biff_record(
        SHEET,
        &sheet_beginning_at(sheet_begins_at.unwrap_or(globals)),
    );
    let chart = [beginning.clone(), end.clone()].concat();
    let bytes = [
        &beginning,
        &named,
        drawing_group,
        &end,
        &beginning,
        &chart,
        &end,
    ]
    .concat();
    WorkbookOfOneSheet {
        ends_its_sheet_at: bytes.len(),
        bytes,
    }
}

fn bytes_that_are_no_records() -> [Vec<u8>; 3] {
    [
        biff_record(0x0099, &[0; 20])[..14].to_vec(),
        [&[0, 0, 0xff, 0xff][..], &[7; 300]].concat(),
        [
            biff_record(END_OF_FILE, &[]),
            vec![0, 0, 0, 0xa0],
            vec![0; 40],
        ]
        .concat(),
    ]
}

#[test]
fn bytes_behind_the_last_sheet_of_a_workbook_keep_neither_its_listing_nor_its_pictures_back() {
    const REQUIREMENT: &str =
        "Bytes Behind The Last Sheet Of A Workbook Keep Neither Its Listing Nor Its Pictures Back";
    let store = office_art(0xf, 1, 0xf001, &png_record());
    let drawing_group = biff_record(DRAWING_GROUP, &office_art(0xf, 0, 0xf000, &store));
    let whole = workbook_of_one_sheet(&drawing_group, None);
    let (directory, compiled) = databases_with(
        "ole2-xlm-bytes-behind-the-last-sheet",
        &[
            ("listing.ndb", LISTING_MARKERS),
            ("picture.hdb", &md5_line(PNG_PICTURE, "Test.Picture")),
        ],
    );
    let both = ["Test.ListingHeader.UNOFFICIAL", "Test.Picture.UNOFFICIAL"];

    for (index, behind) in bytes_that_are_no_records().iter().enumerate() {
        let document = |workbook: &[u8]| ole2_document(&[Node::stream("Workbook", workbook)]);
        let with_bytes_behind = document(&[&whole.bytes, &behind[..]].concat());

        for read in [
            with_bytes_behind.clone(),
            with_a_letter_behind_the_name("Workbook", &with_bytes_behind),
        ] {
            let (names, findings) = detected_natively(&directory, &compiled.image, &read);
            assert_eq!(names, both, "{REQUIREMENT}: {index}");
            assert_eq!(limits_named(&findings), [""; 0], "{REQUIREMENT}: {index}");
        }

        let as_the_reference_reads = objects(&directory, &compiled.image, &with_bytes_behind, &[]);
        assert!(
            detections(&as_the_reference_reads[0]).is_empty(),
            "{REQUIREMENT}: {index}"
        );
        assert_eq!(
            as_the_reference_reads[0]["limits"],
            serde_json::json!([]),
            "{REQUIREMENT}: {index}"
        );

        let in_the_last_sheet = whole.ends_its_sheet_at - 8;
        let cut_into = [&whole.bytes[..in_the_last_sheet], &behind[..]].concat();
        let names_a_sheet_behind =
            workbook_of_one_sheet(&drawing_group, Some(whole.ends_its_sheet_at + 4)).bytes;
        let ends_before_it_begins = [
            &biff_record(END_OF_FILE, &[])[..],
            &biff_record(BEGINNING_OF_FILE, &beginning_of_file()),
            &biff_record(DRAWING_GROUP, &store)[..8],
        ]
        .concat();
        for damaged in [
            cut_into,
            [&names_a_sheet_behind, &behind[..]].concat(),
            ends_before_it_begins,
        ] {
            let (names, findings) =
                detected_natively(&directory, &compiled.image, &document(&damaged));
            assert!(names.is_empty(), "{REQUIREMENT}: {index}: {names:?}");
            assert_eq!(
                limits_named(&findings),
                ["damaged-structure"],
                "{REQUIREMENT}: {index}"
            );
        }
    }
}

#[test]
fn a_workbook_with_bytes_behind_its_last_sheet_that_lies_in_two_places_is_named() {
    const REQUIREMENT: &str =
        "Bytes Behind The Last Sheet Of A Workbook Keep Neither Its Listing Nor Its Pictures Back";
    const MINI_STREAM_CUTOFF_FIELD: usize = 56;
    let whole = workbook_of_one_sheet(&[], None).bytes;
    let (directory, compiled) = databases_with(
        "ole2-xlm-workbook-in-two-places",
        &[("listing.ndb", LISTING_MARKERS)],
    );
    for behind in bytes_that_are_no_records() {
        let workbook = [&whole, &behind[..]].concat();
        let mut held = workbook.clone();
        held.resize(8192, 0);
        let mut in_the_mini_stream = [
            biff_record(BEGINNING_OF_FILE, &beginning_of_file()),
            biff_record(END_OF_FILE, &[]),
        ]
        .concat();
        in_the_mini_stream.resize(workbook.len(), 0);
        let mut document = (1..16)
            .find_map(|mini_sectors_before| {
                let (document, layout) = ole2_document_with_layout(&[
                    Node::stream("Before", &vec![0x20; mini_sectors_before * 64]),
                    Node::stream("Held", &held),
                    Node::stream("Workbook", &in_the_mini_stream),
                ]);
                let [held_at, workbook_at] = [2, 3]
                    .map(|entry| entry_field(&document, layout, entry, DIRECTORY_START_FIELD));
                (held_at == workbook_at).then_some(document)
            })
            .unwrap();
        document[MINI_STREAM_CUTOFF_FIELD..MINI_STREAM_CUTOFF_FIELD + 4]
            .copy_from_slice(&64u32.to_le_bytes());
        let (names, findings) = detected_natively(&directory, &compiled.image, &document);
        assert_eq!(names, ["Test.ListingHeader.UNOFFICIAL"], "{REQUIREMENT}");
        assert_eq!(
            limits_named(&findings),
            ["damaged-structure"],
            "{REQUIREMENT}"
        );
    }
}

fn with_a_letter_behind_the_name(name: &str, document: &[u8]) -> Vec<u8> {
    let named: Vec<u8> = name.encode_utf16().flat_map(u16::to_le_bytes).collect();
    let at = document
        .windows(named.len())
        .position(|bytes| bytes == named)
        .unwrap();
    let mut document = document.to_vec();
    document[at + named.len()] = b'X';
    document
}

const PNG_PICTURE: &[u8] =
    b"\x89PNG\r\n\x1a\n\0\0\0\x0dIHDR\0\0\0\x01\0\0\0\x01\x08\x02\0\0\0PNGMARKERXYZ";

fn png_record() -> Vec<u8> {
    picture_record(PNG_PICTURE)
}

#[test]
fn the_pictures_in_an_excel_workbooks_drawing_group_are_scanned_as_objects_of_their_own() {
    const REQUIREMENT: &str =
        "The Pictures In An Excel Workbook's Drawing Group Are Scanned As Objects Of Their Own";
    let picture = png_record();
    let mut entry = vec![6, 6];
    entry.extend_from_slice(&[0x11; 16]);
    entry.extend_from_slice(&0u16.to_le_bytes());
    entry.extend_from_slice(&u32::try_from(picture.len()).unwrap().to_le_bytes());
    entry.extend_from_slice(&[1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    entry.extend_from_slice(&picture);
    let in_an_entry = workbook_with_pictures(&office_art(2, 6, 0xf007, &entry));
    let trailing = office_art(0, 0, 0xf00b, b"TRAILINGBYTES-0123456789");
    let directly = workbook_with_pictures(&[picture.as_slice(), &trailing].concat());
    let (directory, compiled) = databases("ole2-xlm-pictures");

    let entry_found = objects(
        &directory,
        &compiled.image,
        &ole2_document(&[Node::stream("Workbook", &in_an_entry)]),
        &[],
    );
    let direct_found = objects(
        &directory,
        &compiled.image,
        &ole2_document(&[Node::stream("Workbook", &directly)]),
        &[],
    );

    let png_and_trail = [PNG_PICTURE, &trailing[..17]].concat();
    assert_eq!(
        sorted_hashes(&children_of(&entry_found, &entry_found[0]["id"])),
        sorted(&[PNG_PICTURE]),
        "{REQUIREMENT}"
    );
    assert_eq!(
        sorted_hashes(&children_of(&direct_found, &direct_found[0]["id"])),
        sorted(&[&png_and_trail]),
        "{REQUIREMENT}"
    );
}

#[test]
fn the_pictures_of_a_drawing_group_are_scanned_in_its_order_until_the_file_count_ends_them() {
    const REQUIREMENT: &str =
        "The Pictures In An Excel Workbook's Drawing Group Are Scanned As Objects Of Their Own";
    const PICTURES: usize = 300;
    let pictures: Vec<Vec<u8>> = (0..PICTURES)
        .map(|index| text_holding(PNG_PICTURE, &format!("picture {index}"), 200))
        .collect();
    let store = pictures
        .iter()
        .map(|picture| picture_record(picture))
        .chain([office_art(0, 0, 0xf00b, &[0; BYTES_BEFORE_A_PNG_PICTURE])])
        .collect::<Vec<_>>()
        .concat();
    let (directory, compiled) = databases("ole2-xlm-pictures-in-order");
    let document = ole2_document(&[
        Node::stream("Workbook", &workbook_with_pictures(&store)),
        Node::stream("Zlast", b"a stream after the workbook"),
    ]);
    let handed_on: Vec<String> = pictures
        .iter()
        .enumerate()
        .map(|(index, picture)| {
            let following: Vec<u8> = pictures.get(index + 1).map_or_else(
                || office_art(0, 0, 0xf00b, &[0; BYTES_BEFORE_A_PNG_PICTURE]),
                |next| picture_record(next),
            );
            sha256(&[picture, &following[..BYTES_BEFORE_A_PNG_PICTURE]].concat())
        })
        .collect();

    let all = objects(&directory, &compiled.image, &document, &[]);
    let cut = objects(
        &directory,
        &compiled.image,
        &document,
        &["--max-files", "100"],
    );

    let pictures_of = |found: &[Value]| -> Vec<String> {
        children_of(found, &found[0]["id"])
            .iter()
            .map(|object| object["sha256"].as_str().unwrap().to_owned())
            .filter(|hash| handed_on.contains(hash))
            .collect()
    };
    assert_eq!(pictures_of(&all), handed_on, "{REQUIREMENT}");
    let before_the_limit = pictures_of(&cut);
    assert!(
        !before_the_limit.is_empty() && before_the_limit.len() < 100,
        "{REQUIREMENT}: {}",
        before_the_limit.len()
    );
    assert_eq!(
        before_the_limit,
        handed_on[..before_the_limit.len()],
        "{REQUIREMENT}"
    );
}

#[test]
fn the_pictures_of_a_drawing_group_larger_than_the_produced_bytes_held_are_scanned_from_the_spill()
{
    let large_picture = text_holding(PNG_PICTURE, "a large picture", 256 * 1024);
    let store = [
        picture_record(&large_picture),
        office_art(0, 0, 0xf00b, &[]),
        png_record(),
    ]
    .concat();
    let (directory, compiled) = databases("ole2-xlm-pictures-spilled");
    let input = directory.join("workbook");
    let document = ole2_document(&[Node::stream("Workbook", &workbook_with_pictures(&store))]);
    write_file(&input, &document).unwrap();

    let held = seen_by_signatures(&compiled.image, &input, "16MiB").unwrap();
    let spilled = seen_by_signatures(&compiled.image, &input, "64KiB").unwrap();

    let large_length = u64::try_from(large_picture.len() + BYTES_BEFORE_A_PNG_PICTURE).unwrap();
    let small_length = u64::try_from(PNG_PICTURE.len()).unwrap();
    for seen in [&held, &spilled] {
        assert!(hands_matching_a_part_whole(seen, large_length), "{seen:?}");
        assert!(hands_matching_a_part_whole(seen, small_length), "{seen:?}");
    }
    assert_eq!(pages_opened_from_the_spill(&held), 0);
    assert!(pages_opened_from_the_spill(&spilled) > 0);
}

const LARGER_THAN_THE_EXTRA_BYTES_HELD: usize = 5 << 20;
const ZIP_TYPE: &str = "0:0:504b0304:ZIP:CL_TYPE_ANY:CL_TYPE_ZIP\n";

struct WorkbookBesideOtherStreams {
    document: Vec<u8>,
    workbook: Vec<u8>,
    small: Vec<u8>,
    nested: Vec<u8>,
    large: Vec<u8>,
}

fn workbook_beside_other_streams() -> WorkbookBesideOtherStreams {
    let small = text_holding(b"a small stream", "small", 700);
    let nested = text_holding(b"a nested stream", "nested", 5000);
    let large: Vec<u8> = (0..LARGER_THAN_THE_EXTRA_BYTES_HELD)
        .map(|at| u8::try_from((at / 251 + at) % 256).unwrap())
        .collect();
    let workbook = workbook_with_pictures(&png_record());
    let document = ole2_document(&[
        Node::stream("Workbook", &workbook),
        Node::stream("Small", &small),
        Node::storage(
            "Outer",
            vec![Node::storage(
                "Inner",
                vec![Node::stream("Nested", &nested)],
            )],
        ),
        Node::stream("Large", &large),
    ]);
    WorkbookBesideOtherStreams {
        document,
        workbook,
        small,
        nested,
        large,
    }
}

fn native_scan(image: &Path, input: &Path, settings: &[&str]) -> Value {
    let output = Command::new(&release_binaries().unwrap().debar)
        .arg("scan")
        .arg("--image")
        .arg(image)
        .args(settings)
        .arg(input)
        .output()
        .unwrap();
    let results = String::from_utf8(output.stdout).unwrap();
    serde_json::from_str(results.lines().next().unwrap()).unwrap()
}

fn sorted_native_detections(result: &Value) -> Vec<String> {
    let mut names: Vec<String> = result["detections"]
        .as_array()
        .unwrap()
        .iter()
        .map(|detection| detection["name"].as_str().unwrap().to_owned())
        .collect();
    names.sort();
    names
}

fn limits_leaving_content_out(result: &Value) -> Vec<(String, String)> {
    result["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|finding| {
            (
                finding["kind"].as_str().unwrap().to_owned(),
                finding["limit"].as_str().unwrap().to_owned(),
            )
        })
        .collect()
}

fn beside_pictures(streams: Vec<Node>) -> Vec<Node> {
    let workbook = Node::stream("Workbook", &workbook_with_pictures(&png_record()));
    [vec![workbook], streams].concat()
}

fn limits_named(findings: &Value) -> Vec<&str> {
    findings
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|finding| finding["limit"].as_str())
        .collect()
}

fn times_scanned(directory: &Path, image: &Path, document: &[u8], contents: &[u8]) -> usize {
    objects(directory, image, document, &["--unproved-extra-content"])
        .iter()
        .filter(|object| object["sha256"] == sha256(contents))
        .count()
}

fn limits_named_under(directory: &Path, image: &Path, document: &[u8], setting: &str) -> Value {
    let input = directory.join("document");
    write_file(&input, document).unwrap();
    native_scan(image, &input, &[setting])["findings"].clone()
}

#[test]
fn every_stream_of_an_excel_workbook_is_scanned_in_native_mode_whatever_else_it_holds() {
    const REQUIREMENT: &str =
        "Every Stream Of An Excel Workbook Is Scanned In Native Mode, Whatever Else It Holds";
    const EVERY_MATCH: &str = "--matching.every-match=true";
    let workbook = workbook_beside_other_streams();
    let hashes = [
        md5_line(&workbook.small, "Test.Small"),
        md5_line(&workbook.nested, "Test.Nested"),
        md5_line(&workbook.large, "Test.Large"),
    ]
    .concat();
    let (directory, compiled) = databases_with(
        "ole2-workbook-streams",
        &[("streams.hdb", hashes.as_str()), ("zip.ftm", ZIP_TYPE)],
    );
    let (clean_directory, clean) = databases("ole2-workbook-streams-clean");
    let input = directory.join("workbook");
    write_file(&input, &workbook.document).unwrap();

    let detected = native_scan(&compiled.image, &input, &[EVERY_MATCH]);
    assert_eq!(
        sorted_native_detections(&detected),
        [
            "Test.Large.UNOFFICIAL",
            "Test.Nested.UNOFFICIAL",
            "Test.Small.UNOFFICIAL"
        ],
        "{REQUIREMENT}: {detected}"
    );
    let unmatched = native_scan(&clean.image, &input, &[]);
    assert_eq!(unmatched["verdict"], "clean", "{REQUIREMENT}: {unmatched}");

    let left_out = native_scan(&clean.image, &input, &["--limits.extra-content-objects=0"]);
    assert_eq!(left_out["verdict"], "incomplete", "{REQUIREMENT}");
    assert_eq!(
        limits_leaving_content_out(&left_out),
        [(
            "extra-not-scanned".to_owned(),
            "extra-content-objects".to_owned()
        )],
        "{REQUIREMENT}"
    );

    let archive = clean_directory.join("archive");
    write_file(&archive, &zip_of_one_member(&workbook.document)).unwrap();
    let inside = native_scan(&compiled.image, &archive, &[EVERY_MATCH]);
    assert_eq!(
        sorted_native_detections(&inside),
        ["Test.Nested.UNOFFICIAL", "Test.Small.UNOFFICIAL"],
        "{REQUIREMENT}: {inside}"
    );
    assert_eq!(
        limits_leaving_content_out(&inside),
        [("extra-not-scanned".to_owned(), "extra-content".to_owned())],
        "{REQUIREMENT}: a stream not read from the scanned file is held to be scanned"
    );

    let reported = objects(&directory, &compiled.image, &workbook.document, &[]);
    assert_eq!(
        sorted_hashes(&children_of(&reported, &reported[0]["id"])),
        sorted(&[PNG_PICTURE]),
        "{REQUIREMENT}: a comparison report holds what the reference reaches"
    );
    assert_eq!(
        reported[0]["limits"],
        serde_json::json!([]),
        "{REQUIREMENT}"
    );
    let unproved = objects(
        &directory,
        &compiled.image,
        &workbook.document,
        &["--unproved-extra-content"],
    );
    assert_eq!(
        sorted_hashes(&children_of(&unproved, &unproved[0]["id"])),
        sorted(&[
            PNG_PICTURE,
            &workbook.workbook,
            &workbook.small,
            &workbook.nested,
            &workbook.large
        ]),
        "{REQUIREMENT}: once each, whatever storages hold it"
    );
    assert_a_compressed_stream_is_inflated_too(REQUIREMENT);
    assert_damage_in_a_compressed_stream_is_named(REQUIREMENT);
    assert_waiting_streams_take_nothing_from_the_rest_of_the_file(REQUIREMENT);
    assert_streams_the_reference_scans_are_no_extra_content(REQUIREMENT);
}

struct StreamsLeftWaiting {
    archive: Vec<u8>,
    streams: usize,
    last_member: Vec<u8>,
}

fn archive_of_workbooks_before_a_document() -> StreamsLeftWaiting {
    const WORKBOOKS: usize = 60;
    const STREAMS_IN_EACH: usize = 20;
    let workbook = workbook_with_pictures(&png_record());
    let members: Vec<Vec<u8>> = (0..WORKBOOKS)
        .map(|which| {
            let large = text_holding(b"nothing", &format!("large {which}"), 100_000);
            let small: Vec<(String, Vec<u8>)> = (1..STREAMS_IN_EACH)
                .map(|stream| {
                    let name = format!("S{stream}");
                    let body = text_holding(b"nothing", &format!("{which} {stream}"), 300);
                    (name, body)
                })
                .collect();
            let mut nodes = vec![
                Node::stream("Workbook", &workbook),
                Node::stream("Large", &large),
            ];
            nodes.extend(small.iter().map(|(name, body)| Node::stream(name, body)));
            ole2_document(&nodes)
        })
        .collect();
    let last_member = text_holding(b"the last member", "last", 60_000);
    let last = ole2_document(&[Node::stream("Last", &last_member)]);
    let entries: Vec<Entry> = members
        .iter()
        .chain([&last])
        .enumerate()
        .map(|(at, member)| Entry::file(&format!("{at}.doc"), member))
        .collect();
    StreamsLeftWaiting {
        archive: tar_archive(&entries),
        streams: WORKBOOKS * STREAMS_IN_EACH,
        last_member,
    }
}

fn assert_waiting_streams_take_nothing_from_the_rest_of_the_file(requirement: &str) {
    let waiting = archive_of_workbooks_before_a_document();
    let hash = md5_line(&waiting.last_member, "Test.Last");
    let (directory, compiled) = databases_with(
        "ole2-workbook-streams-waiting",
        &[
            ("last.hdb", hash.as_str()),
            (
                "tar.ftm",
                "0:257:7573746172:POSIX tar:CL_TYPE_ANY:CL_TYPE_POSIX_TAR\n",
            ),
        ],
    );
    let input = directory.join("archive");
    write_file(&input, &waiting.archive).unwrap();
    let detected = |settings: &[&str]| {
        let result = native_scan(&compiled.image, &input, settings);
        (
            sorted_native_detections(&result) == ["Test.Last.UNOFFICIAL"],
            limits_leaving_content_out(&result),
        )
    };

    assert_eq!(
        detected(&["--memory.container-reading=64KiB"]),
        (true, Vec::new()),
        "{requirement}: {} streams wait",
        waiting.streams
    );

    let (mut too_little, mut enough) = (0u32, 2_000u32);
    while enough - too_little > 1 {
        let tried = too_little.midpoint(enough);
        let scan_time = format!("--limits.scan-work={tried}ms");
        if detected(&[&scan_time, "--limits.extra-content-objects=0"]).0 {
            enough = tried;
        } else {
            too_little = tried;
        }
    }
    assert!(
        detected(&[&format!("--limits.scan-work={enough}ms")]).0,
        "{requirement}: found in {enough}ms when no stream waits"
    );
}

fn assert_a_compressed_stream_is_inflated_too(requirement: &str) {
    let inflated = text_holding(MEMBER_BODY, "a compressed stream", 3000);
    let compressed = [&3000u32.to_le_bytes()[..], &zlib(&inflated)].concat();
    let broken = [&[0u8, 0, 0, 0, 0x78, 0x9c][..], b"not deflate data at all"].concat();
    let workbook = workbook_with_pictures(&png_record());
    let document = ole2_document(&[
        Node::stream("Workbook", &workbook),
        Node::stream("Compressed", &compressed),
        Node::stream("Broken", &broken),
    ]);
    let (directory, compiled) = databases("ole2-workbook-compressed-streams");
    let input = directory.join("workbook");
    write_file(&input, &document).unwrap();

    let result = native_scan(&compiled.image, &input, &[]);
    assert_eq!(
        sorted_native_detections(&result),
        ["Test.Member.UNOFFICIAL"],
        "{requirement}: {result}"
    );
    let unproved = objects(
        &directory,
        &compiled.image,
        &document,
        &["--unproved-extra-content"],
    );
    assert_eq!(
        sorted_hashes(&children_of(&unproved, &unproved[0]["id"])),
        sorted(&[PNG_PICTURE, &workbook, &compressed, &inflated, &broken]),
        "{requirement}"
    );
}

fn assert_damage_in_a_compressed_stream_is_named(requirement: &str) {
    let numbers: Vec<String> = (0u32..3000)
        .map(|at| (at * 7919 % 100_003).to_string())
        .collect();
    let numbers = numbers.join(" ");
    let whole = zlib(&[MEMBER_BODY, numbers.as_bytes()].concat());
    let mut failing_only_its_check = zlib(&[numbers.as_bytes(), MEMBER_BODY].concat());
    *failing_only_its_check.last_mut().unwrap() ^= 1;
    let mut flushing = ZlibEncoder::new(Vec::new(), Compression::default());
    flushing
        .write_all(&[numbers.as_bytes(), MEMBER_BODY].concat())
        .unwrap();
    flushing.flush().unwrap();
    let damaged_at_its_end = [flushing.get_ref().as_slice(), &[0x07]].concat();
    let cut_part_way = &whole[..whole.len() / 2];
    let mut damaged_at_its_start = whole.clone();
    damaged_at_its_start[2] = 0x07;
    let (directory, compiled) = databases("ole2-workbook-damaged-compressed-streams");
    let input = directory.join("workbook");
    let damage = (
        "extra-not-scanned".to_owned(),
        "damaged-structure".to_owned(),
    );
    for (compressed, verdict, detections, left_out) in [
        (
            whole.as_slice(),
            "detected",
            ["Test.Member.UNOFFICIAL"].as_slice(),
            [].as_slice(),
        ),
        (
            &failing_only_its_check,
            "detected",
            &["Test.Member.UNOFFICIAL"],
            std::slice::from_ref(&damage),
        ),
        (
            cut_part_way,
            "detected",
            &["Test.Member.UNOFFICIAL"],
            std::slice::from_ref(&damage),
        ),
        (
            &damaged_at_its_end,
            "detected",
            &["Test.Member.UNOFFICIAL"],
            std::slice::from_ref(&damage),
        ),
        (
            &damaged_at_its_start,
            "incomplete",
            &[],
            std::slice::from_ref(&damage),
        ),
    ] {
        let document = ole2_document(&[
            Node::stream("Workbook", &workbook_with_pictures(&png_record())),
            Node::stream("Compressed", &[&[0u8; 4][..], compressed].concat()),
        ]);
        write_file(&input, &document).unwrap();
        let result = native_scan(&compiled.image, &input, &["--matching.every-match=true"]);
        assert_eq!(result["verdict"], verdict, "{requirement}: {result}");
        assert_eq!(
            sorted_native_detections(&result),
            detections,
            "{requirement}: {result}"
        );
        assert_eq!(
            limits_leaving_content_out(&result),
            left_out,
            "{requirement}: {result}"
        );
        let reported = objects(&directory, &compiled.image, &document, &[]);
        assert_eq!(
            reported[0]["limits"],
            serde_json::json!([]),
            "{requirement}: a comparison report names nothing the reference does not reach"
        );
    }
}

fn assert_streams_the_reference_scans_are_no_extra_content(requirement: &str) {
    let stream = text_holding(b"a stream the reference scans", "scanned", 700);
    let (macro_sheet, _) = workbook_and_listing(&macro_sheet_records(&[]));
    let hash = md5_line(&stream, "Test.Stream");
    let (directory, compiled) = databases_with(
        "ole2-streams-the-reference-scans",
        &[("stream.hdb", hash.as_str())],
    );
    for (holding, contents) in [
        ("WordDocument", stream.as_slice()),
        ("Workbook", macro_sheet.as_slice()),
        ("Another", stream.as_slice()),
    ] {
        let input = directory.join(holding);
        let document = ole2_document(&[
            Node::stream(holding, contents),
            Node::stream("Stream", &stream),
        ]);
        write_file(&input, &document).unwrap();
        let result = native_scan(
            &compiled.image,
            &input,
            &["--limits.extra-content-objects=0"],
        );
        assert_eq!(
            sorted_native_detections(&result),
            ["Test.Stream.UNOFFICIAL"],
            "{requirement}: {holding}: {result}"
        );
        assert_eq!(limits_leaving_content_out(&result), [], "{requirement}");
    }
}

fn zip_of_one_member(contents: &[u8]) -> Vec<u8> {
    acceptance::zip_archive::zip_archive(&[acceptance::zip_archive::Member::deflated(
        "workbook.xls",
        contents,
    )])
}

fn numbered_streams(count: usize, length: usize) -> Vec<Vec<u8>> {
    (0..count)
        .map(|number| {
            let name = format!("stream {number}");
            text_holding(name.as_bytes(), &name, length)
        })
        .collect()
}

fn nodes(streams: &[Vec<u8>]) -> Vec<Node> {
    streams
        .iter()
        .enumerate()
        .map(|(number, contents)| Node::stream(&format!("Stream {number}"), contents))
        .collect()
}

fn hash_databases(
    test: &str,
    streams: &[Vec<u8>],
) -> (acceptance::ScratchDirectory, CompiledImage) {
    let hashes: String = streams
        .iter()
        .enumerate()
        .map(|(number, contents)| md5_line(contents, &format!("Test.Stream{number}")))
        .collect();
    databases_with(test, &[("streams.hdb", hashes.as_str())])
}

fn names_of_the_streams(numbers: impl IntoIterator<Item = usize>) -> Vec<String> {
    let mut names: Vec<String> = numbers
        .into_iter()
        .map(|number| format!("Test.Stream{number}.UNOFFICIAL"))
        .collect();
    names.sort();
    names
}

fn detected_natively(directory: &Path, image: &Path, document: &[u8]) -> (Vec<String>, Value) {
    let input = directory.join("document");
    write_file(&input, document).unwrap();
    let mut result = native_scan(image, &input, &["--matching.every-match=true"]);
    (sorted_native_detections(&result), result["findings"].take())
}

#[test]
fn every_stream_of_a_document_with_4096_byte_sectors_is_scanned_in_native_mode() {
    const REQUIREMENT: &str =
        "Every Stream Of A Document With 4,096-Byte Sectors Is Scanned In Native Mode";
    const STREAMS: usize = 40;
    const PAST_THE_FIRST_PIECE_OF_THE_TABLE: usize = 200 * LARGE_SECTOR_BYTES;
    let mut streams = numbered_streams(STREAMS, 700);
    streams[1] = (0..PAST_THE_FIRST_PIECE_OF_THE_TABLE)
        .map(|at| u8::try_from((at / 251 + at) % 256).unwrap())
        .collect();
    let (document, _) = ole2_document_in_sectors_of(LARGE_SECTOR_BYTES, &nodes(&streams));
    let (directory, compiled) = hash_databases("ole2-large-sectors", &streams);

    let (names, findings) = detected_natively(&directory, &compiled.image, &document);
    assert_eq!(names, names_of_the_streams(0..STREAMS), "{REQUIREMENT}");
    assert_eq!(findings, serde_json::json!([]), "{REQUIREMENT}");

    let reported = objects(&directory, &compiled.image, &document, &[]);
    let hashes = sorted_hashes(&children_of(&reported, &reported[0]["id"]));
    assert_eq!(hashes.len(), 4, "{REQUIREMENT}: what the reference reaches");
    for (number, stream) in streams.iter().enumerate() {
        assert_eq!(
            hashes.contains(&sha256(stream)),
            [0, 2].contains(&number),
            "{REQUIREMENT}: stream {number} whole in the comparison report"
        );
    }
    assert_eq!(
        reported[0]["limits"],
        serde_json::json!([]),
        "{REQUIREMENT}"
    );
}

struct DamagedDirectory {
    name: &'static str,
    document: Vec<u8>,
    scanned: Vec<usize>,
    names_damage: bool,
}

fn damaged_directories(streams: &[Vec<u8>]) -> Vec<DamagedDirectory> {
    let (whole, layout) = ole2_document_with_layout(&nodes(streams));
    let damaged = |damage: &dyn Fn(&mut Vec<u8>)| {
        let mut document = whole.clone();
        damage(&mut document);
        document
    };
    let set_type = |document: &mut Vec<u8>, index: usize, kind: u8| {
        document[directory_entry_offset(layout, index) + DIRECTORY_TYPE_FIELD] = kind;
    };
    vec![
        DamagedDirectory {
            name: "an entry of no known type",
            document: damaged(&|document| set_type(document, 2, 3)),
            scanned: vec![0, 2, 3, 4, 5],
            names_damage: true,
        },
        DamagedDirectory {
            name: "an entry marked empty",
            document: damaged(&|document| set_type(document, 2, 0)),
            scanned: vec![0, 2, 3, 4, 5],
            names_damage: false,
        },
        DamagedDirectory {
            name: "a second root",
            document: damaged(&|document| set_type(document, 2, 5)),
            scanned: vec![0, 2, 3, 4, 5],
            names_damage: true,
        },
        DamagedDirectory {
            name: "a name longer than its field",
            document: damaged(&|document| {
                document[directory_entry_offset(layout, 2) + DIRECTORY_NAME_LENGTH_FIELD] = 7;
            }),
            scanned: vec![0, 1, 2, 3, 4, 5],
            names_damage: false,
        },
        DamagedDirectory {
            name: "an entry linked to twice",
            document: damaged(&|document| {
                set_entry_field(document, layout, 2, DIRECTORY_RIGHT_FIELD, 1);
            }),
            scanned: vec![0, 1, 2, 3, 4, 5],
            names_damage: true,
        },
        DamagedDirectory {
            name: "a link past the directory",
            document: damaged(&|document| {
                set_entry_field(document, layout, 2, DIRECTORY_RIGHT_FIELD, 900);
            }),
            scanned: vec![0, 1, 2, 3, 4, 5],
            names_damage: true,
        },
        DamagedDirectory {
            name: "a chain that ends early",
            document: damaged(&|document| {
                let start = entry_field(document, layout, 6, DIRECTORY_START_FIELD);
                set_fat_entry(document, start + 3, u32::MAX);
            }),
            scanned: vec![0, 1, 2, 3, 4],
            names_damage: true,
        },
    ]
}

#[test]
fn a_stream_or_directory_entry_that_cannot_be_followed_takes_no_other_stream_with_it_and_is_named()
{
    const REQUIREMENT: &str = "A Stream Or Directory Entry That Cannot Be Followed Takes No Other Stream With It And Is Named";
    let mut streams = numbered_streams(5, 700);
    streams.extend(numbered_streams(6, 9000).pop());
    let (directory, compiled) = hash_databases("ole2-damaged-directory", &streams);

    for damaged in damaged_directories(&streams) {
        let (names, findings) = detected_natively(&directory, &compiled.image, &damaged.document);
        let case = damaged.name;
        assert_eq!(
            names,
            names_of_the_streams(damaged.scanned),
            "{REQUIREMENT}: {case}"
        );
        let damage_is_named = findings
            .as_array()
            .unwrap()
            .iter()
            .any(|finding| finding["limit"] == "damaged-structure");
        assert_eq!(
            damage_is_named, damaged.names_damage,
            "{REQUIREMENT}: {case}: {findings}"
        );
    }

    assert_streams_sharing_sectors_are_each_read_whole(REQUIREMENT);
    assert_what_sharing_leaves_out_is_named(REQUIREMENT);
    assert_what_the_documents_end_cuts_is_named(REQUIREMENT);

    let (cut, layout) = ole2_document_with_layout(&nodes(&streams));
    let mut cut = cut;
    let start = entry_field(&cut, layout, 6, DIRECTORY_START_FIELD);
    set_fat_entry(&mut cut, start + 3, u32::MAX);
    let reported = objects(&directory, &compiled.image, &cut, &[]);
    assert_eq!(
        reported[0]["limits"],
        serde_json::json!([]),
        "{REQUIREMENT}: a comparison report names what the reference names"
    );
}

fn assert_streams_sharing_sectors_are_each_read_whole(requirement: &str) {
    let streams = numbered_streams(3, 9000);
    let sectors_in = 9;
    let from_within = streams[1][sectors_in * SMALL_SECTOR_BYTES..].to_vec();
    let hashes = md5_line(&streams[1], "Test.Whole") + &md5_line(&from_within, "Test.Within");
    let (directory, compiled) =
        databases_with("ole2-shared-sectors", &[("local.hdb", hashes.as_str())]);
    for pointing_within in [2, 4] {
        for first in ["Workbook", "WordDocument"] {
            let mut held = vec![
                Node::stream(first, &workbook_with_pictures(&png_record())),
                Node::stream("Other", &streams[0]),
                Node::stream("Payload", &streams[1]),
                Node::stream("Another", &streams[2]),
            ];
            if first == "WordDocument" {
                held[0] = Node::stream(first, &[0x20; 5000]);
            }
            let (mut document, layout) = ole2_document_with_layout(&held);
            let start = entry_field(&document, layout, 3, DIRECTORY_START_FIELD);
            let within = start + u32::try_from(sectors_in).unwrap();
            let length = u32::try_from(from_within.len()).unwrap();
            set_entry_field(
                &mut document,
                layout,
                pointing_within,
                DIRECTORY_START_FIELD,
                within,
            );
            set_entry_field(
                &mut document,
                layout,
                pointing_within,
                DIRECTORY_SIZE_FIELD,
                length,
            );
            let (names, findings) = detected_natively(&directory, &compiled.image, &document);
            assert_eq!(
                names,
                ["Test.Whole.UNOFFICIAL", "Test.Within.UNOFFICIAL"],
                "{requirement}: entry {pointing_within} points into another's chain beside {first}"
            );
            assert!(
                first == "WordDocument" || limits_named(&findings) == ["damaged-structure"],
                "{requirement}: {first}: {findings}"
            );
        }
    }
}

fn assert_what_sharing_leaves_out_is_named(requirement: &str) {
    const STREAMS: usize = 40;
    const LENGTH: usize = 20_000;
    let small = "--memory.extra-content=256KiB";
    let (directory, compiled) = databases("ole2-streams-sharing-everything");
    let shared = text_holding(b"nothing", "a stream many entries name", LENGTH);
    let sharing = |further: u32| {
        let mut streams = vec![Node::stream("First", &shared)];
        streams.extend((1..STREAMS).map(|number| Node::stream(&format!("S{number}"), &[])));
        let (mut document, layout) = ole2_document_with_layout(&beside_pictures(streams));
        let start = entry_field(&document, layout, 2, DIRECTORY_START_FIELD);
        for (index, place) in (3..STREAMS + 2).zip(1u32..) {
            let start = start + place * further;
            let left = LENGTH - usize::try_from(place * further).unwrap() * SMALL_SECTOR_BYTES;
            let left = u32::try_from(left).unwrap();
            set_entry_field(&mut document, layout, index, DIRECTORY_START_FIELD, start);
            set_entry_field(&mut document, layout, index, DIRECTORY_SIZE_FIELD, left);
        }
        document
    };

    let naming_one_chain = sharing(0);
    let findings = limits_named_under(&directory, &compiled.image, &naming_one_chain, small);
    assert_eq!(findings, serde_json::json!([]), "{requirement}: one chain");
    assert_eq!(
        times_scanned(&directory, &compiled.image, &naming_one_chain, &shared),
        1,
        "{requirement}: one chain is one object"
    );

    let mut looping = naming_one_chain;
    let (_, layout) =
        ole2_document_with_layout(&beside_pictures(vec![Node::stream("First", &shared)]));
    let start = entry_field(&looping, layout, 2, DIRECTORY_START_FIELD);
    set_fat_entry(&mut looping, start + 9, start);
    assert_eq!(
        times_scanned(
            &directory,
            &compiled.image,
            &looping,
            &shared[..10 * SMALL_SECTOR_BYTES]
        ),
        1,
        "{requirement}: a chain that comes back to its start holds each sector once"
    );

    let findings = limits_named_under(&directory, &compiled.image, &sharing(1), small);
    assert!(
        limits_named(&findings).contains(&"extra-content"),
        "{requirement}: more shared than may be read again: {findings}"
    );
    let nothing_held = "--memory.extra-content=64B";
    let findings = limits_named_under(&directory, &compiled.image, &sharing(0), nothing_held);
    assert_eq!(limits_named(&findings), ["extra-content"], "{requirement}");
}

fn assert_what_the_documents_end_cuts_is_named(requirement: &str) {
    let (directory, compiled) = databases("ole2-cut-by-its-end");
    let streams = beside_pictures(vec![Node::stream("Last", &[0x20; 9000])]);
    let (whole, layout) = ole2_document_with_layout(&streams);
    let past_the_last = u32::try_from(whole.len() / SMALL_SECTOR_BYTES - 1).unwrap();
    let stream_starts = entry_field(&whole, layout, 2, DIRECTORY_START_FIELD);
    let ending_in_a_part_of_a_sector = |chain_end: u32, bytes: &[u8]| {
        let mut document = whole.clone();
        set_fat_entry(&mut document, chain_end, past_the_last);
        document.extend(bytes);
        document
    };
    let mut stream = ending_in_a_part_of_a_sector(stream_starts + 17, &[0x20; 100]);
    set_entry_field(&mut stream, layout, 2, DIRECTORY_SIZE_FIELD, 9700);
    let mut entry = [0u8; 100];
    entry[DIRECTORY_TYPE_FIELD] = 2;
    let directory_sector = layout.first_directory_sector;
    let mut broken = whole.clone();
    set_fat_entry(&mut broken, directory_sector, u32::MAX);
    for (case, document) in [
        ("a stream", stream),
        (
            "a directory entry",
            ending_in_a_part_of_a_sector(directory_sector, &entry),
        ),
        ("the directory's chain", broken),
    ] {
        let (_, findings) = detected_natively(&directory, &compiled.image, &document);
        assert_eq!(
            limits_named(&findings),
            ["damaged-structure"],
            "{requirement}: {case}: {findings}"
        );
    }
}

const SMALL_SECTOR_BYTES: usize = 512;
const STORAGE_ATOM: u16 = 0x1011;
const PLAIN_ATOM: u16 = 0x0fa0;
const PERSIST_DIRECTORY_ATOM: u16 = 0x1772;
const USER_EDIT_ATOM: u16 = 0x0ff5;
const CURRENT_USER_ATOM: u16 = 0x0ff6;
const RECORDS_CONTAINER: u16 = 0x03e8;
const COMPRESSED_STORAGE: u16 = 1;
const ZLIB_CHECKSUM_BYTES: usize = 4;
const OFFSET_OF_THE_FIRST_BLOCK: usize = 14;
const BLOCK_OF_NO_KNOWN_KIND: u8 = 0x07;
const PLAIN_STORAGE: u16 = 0;

fn compressed_storage(contents: &[u8]) -> Vec<u8> {
    storage_numbered(COMPRESSED_STORAGE, contents)
}

fn storage_numbered(instance: u16, contents: &[u8]) -> Vec<u8> {
    let mut body = u32::try_from(contents.len())
        .unwrap()
        .to_le_bytes()
        .to_vec();
    body.extend(zlib(contents));
    office_art(0, instance, STORAGE_ATOM, &body)
}

fn presentation(records: &[Vec<u8>]) -> Vec<u8> {
    ole2_document(&presentation_listing_its_storages(records))
}

fn presentation_listing_its_storages(records: &[Vec<u8>]) -> [Node; 2] {
    let mut places = Vec::new();
    let mut at = 0usize;
    for record in records {
        if record[2..4] == STORAGE_ATOM.to_le_bytes() {
            places.push(at);
        }
        at += record.len();
    }
    presentation_listing(&records.concat(), &places)
}

fn presentation_listing(slides: &[u8], places: &[usize]) -> [Node; 2] {
    let word = |value: usize| u32::try_from(value).unwrap().to_le_bytes();
    let mut listed = word(places.len() << 20 | 1).to_vec();
    listed.extend(places.iter().flat_map(|place| word(*place)));
    let mut stream = slides.to_vec();
    let listed_at = stream.len();
    stream.extend(office_art(0, 0, PERSIST_DIRECTORY_ATOM, &listed));
    let edit_at = stream.len();
    let edit = [[0; 8].as_slice(), &word(0), &word(listed_at), &[0; 12]].concat();
    stream.extend(office_art(0, 0, USER_EDIT_ATOM, &edit));
    let user = [
        [0x14, 0, 0, 0, 0x5f, 0xc0, 0x91, 0xe3].as_slice(),
        &word(edit_at),
        &[0; 8],
    ]
    .concat();
    [
        Node::stream("PowerPoint Document", &stream),
        Node::stream("Current User", &office_art(0, 0, CURRENT_USER_ATOM, &user)),
    ]
}

#[test]
fn the_storages_a_powerpoint_document_holds_compressed_are_scanned_as_objects_of_their_own() {
    const REQUIREMENT: &str =
        "The Storages A PowerPoint Document Holds Compressed Are Scanned As Objects Of Their Own";
    let contents = numbered_streams(3, 6000);
    let (directory, compiled) = hash_databases("ole2-presentation", &contents);
    let text = office_art(0, 0, PLAIN_ATOM, b"some text of a slide");
    let mut without_its_checksum = u32::try_from(contents[0].len())
        .unwrap()
        .to_le_bytes()
        .to_vec();
    without_its_checksum.extend(zlib(&contents[0]));
    without_its_checksum.truncate(without_its_checksum.len() - ZLIB_CHECKSUM_BYTES);
    let whole = presentation(&[
        text.clone(),
        office_art(0, COMPRESSED_STORAGE, STORAGE_ATOM, &without_its_checksum),
        compressed_storage(&contents[1]),
        text.clone(),
    ]);

    let reported = objects(&directory, &compiled.image, &whole, &[]);
    let hashes = sorted_hashes(&children_of(&reported, &reported[0]["id"]));
    for storage in &contents[..2] {
        assert!(hashes.contains(&sha256(storage)), "{REQUIREMENT}");
    }
    let (names, findings) = detected_natively(&directory, &compiled.image, &whole);
    assert_eq!(names, names_of_the_streams(0..2), "{REQUIREMENT}");
    assert_eq!(findings, serde_json::json!([]), "{REQUIREMENT}");

    let with_an_empty_record = presentation(&[
        compressed_storage(&contents[0]),
        office_art(0, 0, PLAIN_ATOM, &[]),
        compressed_storage(&contents[1]),
        office_art(0, PLAIN_STORAGE, STORAGE_ATOM, &contents[2]),
    ]);
    let reported = objects(&directory, &compiled.image, &with_an_empty_record, &[]);
    let hashes = sorted_hashes(&children_of(&reported, &reported[0]["id"]));
    assert!(
        contents
            .iter()
            .all(|storage| !hashes.contains(&sha256(storage))),
        "{REQUIREMENT}: the reference reads no storage of such a document"
    );
    let (names, findings) = detected_natively(&directory, &compiled.image, &with_an_empty_record);
    assert_eq!(names, names_of_the_streams(0..3), "{REQUIREMENT}");
    assert_eq!(findings, serde_json::json!([]), "{REQUIREMENT}");

    for instance in [0, 2, 3, 4095] {
        let numbered_otherwise = presentation(&[
            text.clone(),
            storage_numbered(instance, &contents[0]),
            text.clone(),
        ]);
        let reported = objects(&directory, &compiled.image, &numbered_otherwise, &[]);
        assert!(
            sorted_hashes(&children_of(&reported, &reported[0]["id"]))
                .contains(&sha256(&contents[0])),
            "{REQUIREMENT}: a storage whose record is numbered {instance}"
        );
    }
    storages_after_one_that_does_not_inflate(REQUIREMENT, &directory, &compiled.image, &contents);
    assert_a_storage_of_nothing_is_damage_only_without_its_compressed_data(
        REQUIREMENT,
        &directory,
        &compiled.image,
    );
    storages_after_one_larger_than_a_limit(REQUIREMENT, &directory, &compiled.image, &contents);
    storages_the_records_do_not_lead_to(REQUIREMENT, &directory, &compiled.image, &contents);
    storages_that_are_damaged_or_left_out_are_named(REQUIREMENT, &directory, &compiled.image);
    storages_listed_by_an_earlier_edit(REQUIREMENT, &directory, &compiled.image, &contents);
}

fn storages_that_are_damaged_or_left_out_are_named(
    requirement: &str,
    directory: &Path,
    image: &Path,
) {
    let slides = office_art(0, 0, PLAIN_ATOM, &[]);
    let contents = text_holding(b"nothing", "a storage", 3000);
    let whole = compressed_storage(&contents);
    let mut of_another_length = whole.clone();
    of_another_length[8] ^= 1;
    let mut of_another_checksum = whole.clone();
    *of_another_checksum.last_mut().unwrap() ^= 1;
    let mut past_the_end = office_art(0, PLAIN_STORAGE, STORAGE_ATOM, &[0x20; 700]);
    past_the_end[4..8].copy_from_slice(&1_000_000u32.to_le_bytes());
    for (case, storage) in [
        ("held uncompressed and cut short", past_the_end),
        ("another length than it declares", of_another_length),
        ("another checksum", of_another_checksum),
    ] {
        let document = presentation(&[slides.clone(), storage]);
        let (_, findings) = detected_natively(directory, image, &document);
        assert_eq!(
            limits_named(&findings),
            ["damaged-structure"],
            "{requirement}: {case}: {findings}"
        );
    }
    let whole = presentation(&[slides.clone(), whole]);
    let left_out = limits_named_under(directory, image, &whole, "--limits.extra-content-objects=0");
    assert_eq!(
        limits_named(&left_out),
        ["extra-content-objects"],
        "{requirement}"
    );
    let whole = presentation(&[compressed_storage(&contents)]);
    assert_eq!(
        times_scanned(directory, image, &whole, &contents),
        1,
        "{requirement}: a storage the reference reads is scanned once"
    );

    let slides = office_art(0, 0, PLAIN_ATOM, &[0x20; 700]);
    let past_the_end = ole2_document(&presentation_listing(&slides, &[1 << 20]));
    let (_, findings) = detected_natively(directory, image, &past_the_end);
    assert_eq!(
        limits_named(&findings),
        ["damaged-structure"],
        "{requirement}: a listed place past the stream's end"
    );

    let before_1997 = [&[3, 0, 0, 0, 0xff, 0xff, 0, 0][..], &[0x20; 6000]].concat();
    let before_1997 = ole2_document(&[Node::stream("PowerPoint Document", &before_1997)]);
    let (_, findings) = detected_natively(directory, image, &before_1997);
    assert_eq!(findings, serde_json::json!([]), "{requirement}");

    let mut each_reaching_the_end = slides;
    let mut places = Vec::new();
    for left in (0..60usize).rev() {
        places.push(each_reaching_the_end.len());
        let mut record = office_art(0, PLAIN_STORAGE, STORAGE_ATOM, &[0x20; 92]);
        let reaching = u32::try_from(92 + left * 100).unwrap();
        record[4..8].copy_from_slice(&reaching.to_le_bytes());
        each_reaching_the_end.extend(record);
    }
    let document = ole2_document(&presentation_listing(&each_reaching_the_end, &places));
    let (_, findings) = detected_natively(directory, image, &document);
    assert!(
        limits_named(&findings).contains(&"extra-content"),
        "{requirement}: storages each holding the next: {findings}"
    );
}

fn contents_of(node: Node) -> Vec<u8> {
    match node {
        Node::Stream { contents, .. } => contents,
        Node::Storage { .. } => Vec::new(),
    }
}

fn storages_listed_by_an_earlier_edit(
    requirement: &str,
    directory: &Path,
    image: &Path,
    contents: &[Vec<u8>],
) {
    const EARLIER_EDIT_FIELD: usize = 16;
    const LAST_EDIT_BYTES: usize = 8 + 28;
    const FIRST_EDIT_BYTES: usize = LAST_EDIT_BYTES;
    let container = office_art(0xf, 0, RECORDS_CONTAINER, &compressed_storage(&contents[0]));
    let [first, _] = presentation_listing(&container, &[8]);
    let first = contents_of(first);
    let [both, user] = presentation_listing(&first, &[]);
    let mut both = contents_of(both);
    let earlier_at = both.len() - LAST_EDIT_BYTES + EARLIER_EDIT_FIELD;
    let first_edit_at = u32::try_from(first.len() - FIRST_EDIT_BYTES).unwrap();
    both[earlier_at..earlier_at + 4].copy_from_slice(&first_edit_at.to_le_bytes());
    let mut astray = both.clone();
    let document =
        |slides: &[u8]| ole2_document(&[Node::stream("PowerPoint Document", slides), user.clone()]);
    let (names, findings) = detected_natively(directory, image, &document(&both));
    assert_eq!(
        names,
        names_of_the_streams(0..1),
        "{requirement}: an earlier edit"
    );
    assert_eq!(findings, serde_json::json!([]), "{requirement}");

    astray[earlier_at] ^= 1;
    let (_, findings) = detected_natively(directory, image, &document(&astray));
    assert_eq!(
        limits_named(&findings),
        ["damaged-structure"],
        "{requirement}: an earlier edit that is not where it should be"
    );
}

fn storages_the_records_do_not_lead_to(
    requirement: &str,
    directory: &Path,
    image: &Path,
    contents: &[Vec<u8>],
) {
    const RECORD_HEADER_BYTES: usize = 8;
    let slides = office_art(0, 0, PLAIN_ATOM, &[0x20; 5000]);
    let storage = compressed_storage(&contents[0]);
    let mut longer_than_the_stream = office_art(0, 0, PLAIN_ATOM, b"zz");
    longer_than_the_stream[4..8].copy_from_slice(&10_000_000u32.to_le_bytes());
    let container = office_art(0xf, 0, RECORDS_CONTAINER, &storage);
    for (case, before, holding, at) in [
        (
            "a record longer than the stream",
            longer_than_the_stream,
            storage.clone(),
            0,
        ),
        ("bytes that are no record", vec![1, 2, 3], storage, 0),
        (
            "a record holding the storage",
            Vec::new(),
            container,
            RECORD_HEADER_BYTES,
        ),
    ] {
        let place = slides.len() + before.len() + at;
        let stream = [slides.clone(), before, holding].concat();
        let document = ole2_document(&presentation_listing(&stream, &[place]));
        let (names, findings) = detected_natively(directory, image, &document);
        assert_eq!(names, names_of_the_streams(0..1), "{requirement}: {case}");
        assert_eq!(findings, serde_json::json!([]), "{requirement}: {case}");
        let reported = objects(directory, image, &document, &[]);
        assert!(
            !sorted_hashes(&children_of(&reported, &reported[0]["id"]))
                .contains(&sha256(&contents[0])),
            "{requirement}: {case}: a comparison report leaves it out"
        );

        let unlisted = ole2_document(&[Node::stream("PowerPoint Document", &stream)]);
        let (_, findings) = detected_natively(directory, image, &unlisted);
        assert_eq!(
            findings,
            serde_json::json!([{"kind": "extra-not-scanned", "limit": "damaged-structure"}]),
            "{requirement}: {case}, and no list of the storages"
        );
    }
}

fn assert_a_storage_of_nothing_is_damage_only_without_its_compressed_data(
    requirement: &str,
    directory: &Path,
    image: &Path,
) {
    let without_data = office_art(0, COMPRESSED_STORAGE, STORAGE_ATOM, &[0; 4]);
    for (storage, named) in [(without_data, true), (compressed_storage(&[]), false)] {
        let document = presentation(&[storage, office_art(0, 0, PLAIN_ATOM, &[0x20; 700])]);
        let (_, findings) = detected_natively(directory, image, &document);
        let damage_is_named = findings
            .as_array()
            .unwrap()
            .iter()
            .any(|finding| finding["limit"] == "damaged-structure");
        assert_eq!(damage_is_named, named, "{requirement}: {findings}");
    }
}

fn storages_after_one_larger_than_a_limit(
    requirement: &str,
    directory: &Path,
    image: &Path,
    contents: &[Vec<u8>],
) {
    const LIMIT: usize = 1 << 20;
    let mut larger_than_the_limit = vec![0u8; 2 * LIMIT];
    larger_than_the_limit.extend((0..3_000u32).flat_map(|at| Sha256::digest(at.to_le_bytes())));
    let document = presentation(&[
        compressed_storage(&larger_than_the_limit),
        compressed_storage(&contents[1]),
    ]);
    assert!(document.len() < LIMIT);
    let limit = LIMIT.to_string();
    let reported = objects(
        directory,
        image,
        &document,
        &["--max-file-size", &limit, "--max-scan-size", "0"],
    );
    assert_eq!(
        reported[0]["limits"],
        serde_json::json!(["file-size"]),
        "{requirement}"
    );
    let hashes = sorted_hashes(&children_of(&reported, &reported[0]["id"]));
    assert!(
        !hashes.contains(&sha256(&larger_than_the_limit)),
        "{requirement}"
    );
    assert!(
        hashes.contains(&sha256(&contents[1])),
        "{requirement}: {reported:?}"
    );
}

fn storages_after_one_that_does_not_inflate(
    requirement: &str,
    directory: &Path,
    image: &Path,
    contents: &[Vec<u8>],
) {
    let noise: Vec<u8> = (0..1_000u32)
        .flat_map(|at| Sha256::digest(at.to_le_bytes()))
        .collect();
    let mut damaged = compressed_storage(&noise);
    damaged[OFFSET_OF_THE_FIRST_BLOCK] = BLOCK_OF_NO_KNOWN_KIND;
    let document = presentation(&[
        compressed_storage(&contents[0]),
        damaged,
        compressed_storage(&contents[1]),
    ]);
    let (names, findings) = detected_natively(directory, image, &document);
    assert_eq!(names, names_of_the_streams(0..2), "{requirement}");
    assert!(
        findings
            .as_array()
            .unwrap()
            .iter()
            .any(|finding| finding["limit"] == "damaged-structure"),
        "{requirement}: {findings}"
    );
    let reported = objects(directory, image, &document, &[]);
    let hashes = sorted_hashes(&children_of(&reported, &reported[0]["id"]));
    assert!(hashes.contains(&sha256(&contents[0])), "{requirement}");
    assert!(
        !hashes.contains(&sha256(&contents[1])),
        "{requirement}: the reference loses its place after a storage that does not inflate"
    );
}

const LINKS_AND_STREAMS_OF_NO_ROOT: u32 = u32::MAX;

fn work_on(directory: &Path, image: &Path, document: &[u8]) -> f64 {
    let input = directory.join("hostile");
    write_file(&input, document).unwrap();
    let output = run(Command::new(&release_binaries().unwrap().debar)
        .arg("measure-scan")
        .arg("--image")
        .arg(image)
        .arg(&input))
    .unwrap();
    let measured: Value = serde_json::from_slice(&output).unwrap();
    measured["work_units"].as_f64().unwrap()
}

type Hostile = (&'static str, fn(&mut Vec<u8>, Layout, usize));

fn directories_that_multiply_work() -> [Hostile; 5] {
    [
        (
            "every entry names one chain",
            |document, layout, entries| {
                let start = entry_field(document, layout, 1, DIRECTORY_START_FIELD);
                for index in 1..entries {
                    set_entry_field(document, layout, index, DIRECTORY_START_FIELD, start);
                }
            },
        ),
        (
            "every entry starts one sector further along one chain",
            |document, layout, entries| {
                let start = entry_field(document, layout, 1, DIRECTORY_START_FIELD);
                for index in 1..entries {
                    let further = start + u32::try_from(index).unwrap() - 1;
                    set_entry_field(document, layout, index, DIRECTORY_START_FIELD, further);
                }
            },
        ),
        ("a chain that never ends", |document, layout, entries| {
            let start = entry_field(document, layout, 1, DIRECTORY_START_FIELD);
            set_fat_entry(document, start + 7, start);
            for index in 1..entries {
                set_entry_field(document, layout, index, DIRECTORY_START_FIELD, start);
                set_entry_field(document, layout, index, DIRECTORY_SIZE_FIELD, u32::MAX);
            }
        }),
        ("a directory that never ends", |document, layout, _| {
            let first = layout.first_directory_sector;
            set_fat_entry(document, first + 1, first);
        }),
        ("links to links", |document, layout, entries| {
            for index in 1..entries {
                let next = u32::try_from((index * 7) % entries).unwrap();
                set_entry_field(document, layout, index, DIRECTORY_RIGHT_FIELD, next);
            }
        }),
    ]
}

type DocumentOf = fn(usize) -> Vec<u8>;

fn directory_streams_and_modules(directories: &[Vec<u8>], modules: usize) -> Vec<u8> {
    let module = |number: usize| {
        let source = format!("Attribute VB_Name = \"Module1\"\r\nx = {number}\r\n");
        Node::stream("Module1", &compressed(source.as_bytes()))
    };
    let held = directories
        .iter()
        .map(|directory| Node::stream("dir", &compressed(directory)))
        .chain((0..modules).map(module))
        .collect();
    ole2_document(&[Node::storage("VBA", held)])
}

fn caches_and_modules(caches: &[Vec<u8>], modules: usize) -> Vec<u8> {
    let held = caches
        .iter()
        .map(|cache| Node::stream("_VBA_PROJECT", cache))
        .chain((0..modules).map(|number| {
            let source = format!("Attribute VB_Name = \"Module1\"\r\nx = {number}\r\n");
            Node::stream("Module1", &compressed(source.as_bytes()))
        }))
        .collect();
    ole2_document(&[Node::storage("VBA", held)])
}

fn documents_whose_streams_multiply_work() -> [(&'static str, DocumentOf); 9] {
    [
        (
            "performance caches beside as many streams of one name",
            |streams| {
                let cache =
                    vba_project_stream_caching(CacheNumbers::LittleEndian, &[("Module1", 0)]);
                caches_and_modules(&vec![cache; streams], streams)
            },
        ),
        (
            "performance caches naming places past the end of as many streams",
            |streams| {
                let cache = |number: usize| {
                    let offset = 100_000 + u32::try_from(number).unwrap();
                    vba_project_stream_caching(CacheNumbers::LittleEndian, &[("Module1", offset)])
                };
                caches_and_modules(&(0..streams).map(cache).collect::<Vec<_>>(), streams)
            },
        ),
        ("modules beside as many streams of their name", |streams| {
            let directory = dir_stream_naming_one_stream_at("Module1", &vec![0; streams]);
            directory_streams_and_modules(&[directory], streams)
        }),
        (
            "modules at as many offsets as there are streams",
            |streams| {
                let offsets: Vec<u32> = (0..u32::try_from(streams).unwrap()).collect();
                let directory = dir_stream_naming_one_stream_at("Module1", &offsets);
                directory_streams_and_modules(&[directory], streams)
            },
        ),
        ("projects beside as many streams of one name", |streams| {
            let directory = dir_stream_naming_one_stream_at("Module1", &[0]);
            directory_streams_and_modules(&vec![directory; streams], streams)
        }),
        ("compressed streams beside pictures", |streams| {
            let compressed = |number: usize| {
                let contents = Sha256::digest(number.to_le_bytes());
                Node::stream(
                    &format!("S{number}"),
                    &[&32u32.to_le_bytes()[..], &zlib(&contents), &[0; 1000]].concat(),
                )
            };
            let mut nodes = vec![Node::stream(
                "Workbook",
                &workbook_with_pictures(&png_record()),
            )];
            nodes.extend((0..streams).map(compressed));
            ole2_document(&nodes)
        }),
        ("compressed streams that fill what may be held", |streams| {
            let compressed = |number: usize| {
                let noise: Vec<u8> = (0..115usize)
                    .flat_map(|part| Sha256::digest((number * 1000 + part).to_le_bytes()))
                    .collect();
                let length = u32::try_from(noise.len()).unwrap().to_le_bytes();
                Node::stream(
                    &format!("S{number}"),
                    &[&length[..], &zlib(&noise)].concat(),
                )
            };
            ole2_document(&beside_pictures((0..streams).map(compressed).collect()))
        }),
        ("projects whose modules have one name", |streams| {
            let project = |number: usize| {
                let held = vec![project_the_reference_reads_nothing_of(MODULE_SOURCE)];
                Node::storage(&format!("S{number}"), held)
            };
            ole2_document(&(0..streams).map(project).collect::<Vec<Node>>())
        }),
        ("presentations sharing one stream", |streams| {
            let records: Vec<Vec<u8>> = (0..streams)
                .map(|number| compressed_storage(&Sha256::digest(number.to_le_bytes())))
                .collect();
            let [slides, user] = presentation_listing_its_storages(&records);
            let empty = Node::stream("PowerPoint Document", &[]);
            let mut nodes = vec![slides, user];
            nodes.extend(std::iter::repeat_n(empty, streams));
            let (mut document, layout) = ole2_document_with_layout(&nodes);
            for field in [DIRECTORY_START_FIELD, DIRECTORY_SIZE_FIELD] {
                let shared = entry_field(&document, layout, 1, field);
                for index in 3..streams + 3 {
                    set_entry_field(&mut document, layout, index, field, shared);
                }
            }
            document
        }),
    ]
}

fn entries_named(document: &[u8], layout: Layout, entries: usize, name: &str) -> Vec<usize> {
    let written: Vec<u8> = name.encode_utf16().flat_map(u16::to_le_bytes).collect();
    (1..entries)
        .filter(|&index| {
            let at = directory_entry_offset(layout, index);
            let length = entry_field(document, layout, index, DIRECTORY_NAME_LENGTH_FIELD) & 0xffff;
            document[at..].starts_with(&written)
                && usize::try_from(length).unwrap() == written.len() + 2
        })
        .collect()
}

fn sharing_the_first_stream_named(
    name: &str,
    nodes: &[Node],
    entries: usize,
    size_of: fn(u32, usize) -> u32,
) -> Vec<u8> {
    let (mut document, layout) = ole2_document_with_layout(nodes);
    let named = entries_named(&document, layout, entries, name);
    let whole = |field| {
        named
            .iter()
            .map(|index| {
                (
                    entry_field(&document, layout, *index, DIRECTORY_SIZE_FIELD),
                    *index,
                )
            })
            .max()
            .map(|(_, index)| entry_field(&document, layout, index, field))
            .unwrap()
    };
    let (start, size) = (whole(DIRECTORY_START_FIELD), whole(DIRECTORY_SIZE_FIELD));
    for (number, index) in named.into_iter().enumerate() {
        set_entry_field(&mut document, layout, index, DIRECTORY_START_FIELD, start);
        let shared = size_of(size, number);
        set_entry_field(&mut document, layout, index, DIRECTORY_SIZE_FIELD, shared);
    }
    document
}

const THE_SAME_SIZE: fn(u32, usize) -> u32 = |size, _| size;
const A_BYTE_LESS_EACH: fn(u32, usize) -> u32 =
    |size, number| size - u32::try_from(number).unwrap();

fn word_document_of_macros(macros: usize, bytes_after_them: usize) -> Vec<u8> {
    let entries: Vec<[u8; 24]> = (0..macros)
        .map(|at| macro_entry(9, 40, 0x300 + at % 64))
        .collect();
    let commands = [&[0xff], macro_table(macros, &entries.concat()).as_slice()].concat();
    word_document_stream(WordVersion::Six, &commands, &vec![0; bytes_after_them])
}

fn without_its_macros(mut word_document: Vec<u8>) -> Vec<u8> {
    const COMMANDS_LENGTH_AT: usize = 0x11c;
    word_document[COMMANDS_LENGTH_AT..COMMANDS_LENGTH_AT + 4].fill(0);
    word_document
}

fn documents_beside_each_other(contents: &[u8], size_of: fn(u32, usize) -> u32) -> Vec<u8> {
    let streams = contents.len() / 24;
    let mut nodes = vec![Node::stream("WordDocument", contents)];
    nodes.extend(std::iter::repeat_n(
        Node::stream("WordDocument", &[]),
        streams - 1,
    ));
    sharing_the_first_stream_named("WordDocument", &nodes, streams + 1, size_of)
}

fn in_folders_sharing(shared: &str, folders: usize, held: &[(&str, &[u8])]) -> Vec<u8> {
    let nodes: Vec<Node> = (0..folders)
        .map(|number| {
            let streams = held
                .iter()
                .map(|(name, contents)| {
                    let is_empty = number > 0 && *name == shared;
                    Node::stream(name, if is_empty { &[] } else { contents })
                })
                .collect();
            Node::storage(&format!("S{number}"), streams)
        })
        .collect();
    let entries = folders * (held.len() + 1) + 1;
    sharing_the_first_stream_named(shared, &nodes, entries, THE_SAME_SIZE)
}

struct WithAndWithoutMacros {
    with: Vec<u8>,
    without: Vec<u8>,
}

type WithAndWithoutMacrosOf = fn(usize) -> WithAndWithoutMacros;

fn one_module_named_at(places: usize, module: &[u8]) -> WithAndWithoutMacros {
    one_module_named_from(0, places, module)
}

fn one_module_named_from(first: usize, places: usize, module: &[u8]) -> WithAndWithoutMacros {
    let caches: Vec<Vec<u8>> = (first..first + places)
        .map(|place| ("One", u32::try_from(place).unwrap()))
        .collect::<Vec<_>>()
        .chunks(1000)
        .map(|modules| vba_project_stream_caching(CacheNumbers::LittleEndian, modules))
        .collect();
    let of = |caches: Vec<Vec<u8>>| {
        let mut nodes: Vec<Node> = caches
            .iter()
            .map(|cache| Node::stream("_VBA_PROJECT", cache))
            .collect();
        nodes.push(Node::stream("One", module));
        ole2_document(&[Node::storage("VBA", nodes)])
    };
    WithAndWithoutMacros {
        without: of(caches.iter().map(|cache| vec![0; cache.len()]).collect()),
        with: of(caches),
    }
}

fn macros_over_one_another(macros: usize) -> WithAndWithoutMacros {
    let bytes = 24 * macros;
    let place = 0x400 + 4 + bytes;
    let entries: Vec<[u8; 24]> = (0..macros)
        .map(|at| macro_entry(9, bytes - at, place + at))
        .collect();
    let commands = [&[0xff], macro_table(macros, &entries.concat()).as_slice()].concat();
    let stream = word_document_stream(WordVersion::Six, &commands, &vec![b'a'; bytes]);
    WithAndWithoutMacros {
        without: ole2_document(&[Node::stream(
            "WordDocument",
            &without_its_macros(stream.clone()),
        )]),
        with: ole2_document(&[Node::stream("WordDocument", &stream)]),
    }
}

fn modules_beside_streams_of_one_name(streams: usize) -> WithAndWithoutMacros {
    let at: Vec<(&str, u32)> = (0..u32::try_from(streams).unwrap())
        .map(|at| ("One", at))
        .collect();
    let caches: Vec<Vec<u8>> = at
        .chunks(100)
        .map(|modules| vba_project_stream_caching(CacheNumbers::LittleEndian, modules))
        .collect();
    let of = |contents: &dyn Fn(&[u8]) -> Vec<u8>| {
        let mut nodes: Vec<Node> = caches
            .iter()
            .map(|cache| Node::stream("_VBA_PROJECT", &contents(cache)))
            .collect();
        nodes.extend(vec![Node::stream("One", &[1; 64]); streams]);
        ole2_document(&[Node::storage("VBA", nodes)])
    };
    WithAndWithoutMacros {
        without: of(&|cache| vec![0; cache.len()]),
        with: of(&<[u8]>::to_vec),
    }
}

fn folders_sharing_a_cache_of_many_modules(folders: usize) -> WithAndWithoutMacros {
    let names: Vec<String> = (0..folders / 2).map(|at| format!("Gone{at}")).collect();
    let modules: Vec<(&str, u32)> = names.iter().map(|name| (name.as_str(), 0)).collect();
    let cache = vba_project_stream_caching(CacheNumbers::LittleEndian, &modules);
    let of_no_module = [&[0], &cache[1..]].concat();
    projects_in_folders("_VBA_PROJECT", folders, [&cache, &of_no_module], &[])
}

fn documents_whose_macros_are_shared() -> [(&'static str, WithAndWithoutMacrosOf); 12] {
    [
        ("macros that lie over one another", macros_over_one_another),
        ("many places in a module of plain bytes", |places| {
            let chunk = [&[1, 0xff, 0xbf], [b'a'; 4096].as_slice()].concat();
            one_module_named_at(places, &chunk.repeat(places / 100))
        }),
        ("many places in a module of copies", |places| {
            let run = compressed(&vec![b'a'; 4096]);
            one_module_named_at(places, &run.repeat(40 * places / run.len()))
        }),
        (
            "many places in a module that never decompresses",
            |places| one_module_named_at(places, &vec![1; 40 * places]),
        ),
        ("many places at the end of a module", |places| {
            one_module_named_from(399 * places, places, &vec![0; 400 * places])
        }),
        (
            "modules each beside every stream of one name",
            modules_beside_streams_of_one_name,
        ),
        (
            "projects in folders sharing one cache of many modules",
            folders_sharing_a_cache_of_many_modules,
        ),
        ("Word documents sharing one stream of macros", |streams| {
            let stream = word_document_of_macros(streams, 0);
            WithAndWithoutMacros {
                with: documents_beside_each_other(&stream, THE_SAME_SIZE),
                without: documents_beside_each_other(&without_its_macros(stream), THE_SAME_SIZE),
            }
        }),
        (
            "Word documents sharing one stream of macros, each saying it is a byte shorter",
            |streams| {
                let stream = word_document_of_macros(streams, 2 * streams);
                let shorter = A_BYTE_LESS_EACH;
                WithAndWithoutMacros {
                    with: documents_beside_each_other(&stream, shorter),
                    without: documents_beside_each_other(&without_its_macros(stream), shorter),
                }
            },
        ),
        (
            "folders of Word documents sharing one stream of macros",
            |folders| {
                let stream = word_document_of_macros(folders, 0);
                let of = |contents: &[u8]| {
                    in_folders_sharing("WordDocument", folders, &[("WordDocument", contents)])
                };
                WithAndWithoutMacros {
                    with: of(&stream),
                    without: of(&without_its_macros(stream.clone())),
                }
            },
        ),
        ("projects in folders sharing one module", |folders| {
            let source: Vec<u8> = (0..40 * folders)
                .map(|at| b'a' + u8::try_from((at * at + at / 7) % 26).unwrap())
                .collect();
            let cache = vba_project_stream_caching(CacheNumbers::LittleEndian, &[("Module1", 0)]);
            let mut of_no_module = vba_project_stream_caching(CacheNumbers::LittleEndian, &[]);
            of_no_module.resize(cache.len(), 0);
            projects_in_folders(
                "Module1",
                folders,
                [&cache, &of_no_module],
                &compressed(&source),
            )
        }),
        ("projects in folders sharing one cache", |folders| {
            let cache = vba_project_stream_caching(CacheNumbers::LittleEndian, &[]);
            let reference = &cache[34..36 + usize::from(cache[34])];
            let long = [&cache[..34], &reference.repeat(folders)].concat();
            let of_no_module = [&[0], &long[1..]].concat();
            projects_in_folders("_VBA_PROJECT", folders, [&long, &of_no_module], &[])
        }),
    ]
}

fn projects_in_folders(
    shared: &str,
    folders: usize,
    [cache, cache_of_no_module]: [&[u8]; 2],
    module: &[u8],
) -> WithAndWithoutMacros {
    let of = |cache: &[u8]| {
        let held = [("_VBA_PROJECT", cache), ("Module1", module)];
        in_folders_sharing(shared, folders, &held)
    };
    WithAndWithoutMacros {
        with: of(cache),
        without: of(cache_of_no_module),
    }
}

#[test]
fn work_on_an_ole2_directory_grows_with_the_file_whatever_the_directory_says() {
    const REQUIREMENT: &str =
        "Work On An OLE2 Directory Grows With The File, Whatever The Directory Says";
    const FEWER: usize = 400;
    const MOST_GROWTH_WHEN_DOUBLED: f64 = 2.5;
    const MACROS: usize = 1000;
    const MOST_GROWTH_OF_THE_WORK_ON_MACROS: f64 = 2.2;
    let (directory, compiled) = databases("ole2-hostile-directory");
    for (case, document) in documents_whose_streams_multiply_work() {
        let work = |streams| work_on(&directory, &compiled.image, &document(streams));
        let growth = work(4 * FEWER) / work(2 * FEWER);
        assert!(
            growth <= MOST_GROWTH_WHEN_DOUBLED,
            "{REQUIREMENT}: {case}: twice the file took {growth} times the work"
        );
    }
    for (case, documents) in documents_whose_macros_are_shared() {
        let work = |streams| {
            let WithAndWithoutMacros { with, without } = documents(streams);
            let a = work_on(&directory, &compiled.image, &with);
            let b = work_on(&directory, &compiled.image, &without);
            println!("{case} {streams} {a} {b}");
            a - b
        };
        let growth = work(2 * MACROS) / work(MACROS);
        assert!(
            growth <= MOST_GROWTH_OF_THE_WORK_ON_MACROS,
            "{REQUIREMENT}: {case}: twice the file took {growth} times the work on its macros"
        );
    }
    for (case, damage) in directories_that_multiply_work() {
        let work = |streams: usize| {
            let mut contents = numbered_streams(streams, 40);
            contents[0] = vec![0x5a; streams * 512];
            let (mut document, layout) = ole2_document_with_layout(&nodes(&contents));
            damage(&mut document, layout, streams + 1);
            set_entry_field(
                &mut document,
                layout,
                0,
                DIRECTORY_CHILD_FIELD,
                LINKS_AND_STREAMS_OF_NO_ROOT,
            );
            for index in 1..=streams {
                set_entry_field(&mut document, layout, index, DIRECTORY_SIZE_FIELD, 1 << 20);
            }
            work_on(&directory, &compiled.image, &document)
        };
        let growth = work(4 * FEWER) / work(2 * FEWER);
        assert!(
            growth <= MOST_GROWTH_WHEN_DOUBLED,
            "{REQUIREMENT}: {case}: twice the file took {growth} times the work"
        );
    }
}

#[test]
fn no_compressed_ole2_stream_goes_unscanned_in_native_mode() {
    const REQUIREMENT: &str = "No Compressed OLE2 Stream Goes Unscanned In Native Mode";
    let plain = text_holding(b"nothing", "a plain stream", 700);
    let inflated = text_holding(MEMBER_BODY, "a compressed stream", 3000);
    let compressed = [&3000u32.to_le_bytes()[..], &zlib(&inflated)].concat();
    let broken = [&[0u8, 0, 0, 0, 0x78, 0x9c, 0xff, 0xff][..], MEMBER_BODY].concat();
    let before_other_bytes = [
        &120u32.to_le_bytes()[..],
        &zlib(&text_holding(b"nothing", "a compressed text", 120)),
        &text_holding(MEMBER_BODY, "after the compressed text", 3000),
    ]
    .concat();
    let (macro_sheet, _) = workbook_and_listing(&macro_sheet_records(&[]));
    let (directory, compiled) = databases("ole2-every-compressed-stream");
    let nested = |stream: &[u8]| {
        Node::storage(
            "Outer",
            vec![Node::storage("Inner", vec![Node::stream("Held", stream)])],
        )
    };

    for (holding, contents, held, beyond_the_reference) in [
        ("WordDocument", &plain, &compressed, &inflated),
        ("Workbook", &macro_sheet, &compressed, &inflated),
        ("Another", &plain, &broken, &broken),
        ("Another", &plain, &before_other_bytes, &before_other_bytes),
    ] {
        let document = ole2_document(&[Node::stream(holding, contents), nested(held)]);
        let input = directory.join(holding);
        write_file(&input, &document).unwrap();
        let result = native_scan(&compiled.image, &input, &[]);
        assert_eq!(
            sorted_native_detections(&result),
            ["Test.Member.UNOFFICIAL"],
            "{REQUIREMENT}: {holding}: {result}"
        );
        let left_out = native_scan(
            &compiled.image,
            &input,
            &["--limits.extra-content-objects=0"],
        );
        assert!(
            limits_leaving_content_out(&left_out).contains(&(
                "extra-not-scanned".to_owned(),
                "extra-content-objects".to_owned()
            )),
            "{REQUIREMENT}: {holding}: {left_out}"
        );

        let times_scanned = |options: &[&str]| {
            let found = objects(&directory, &compiled.image, &document, options);
            found
                .iter()
                .filter(|object| object["sha256"] == sha256(beyond_the_reference))
                .count()
        };
        assert_eq!(times_scanned(&[]), 0, "{REQUIREMENT}: {holding}");
        assert_eq!(
            times_scanned(&["--unproved-extra-content"]),
            1,
            "{REQUIREMENT}: {holding}"
        );
    }
}

const NATIVE_STREAM: &str = "\u{1}Ole10Native";

fn native_stream(native: &[u8]) -> Vec<u8> {
    let length = u32::try_from(native.len()).unwrap();
    [&length.to_le_bytes()[..], native].concat()
}

#[test]
fn a_file_packaged_in_an_ole2_document_is_scanned_as_an_object_of_its_own() {
    const REQUIREMENT: &str =
        "A File Packaged In An OLE2 Document Is Scanned As An Object Of Its Own";
    const BLOCK: usize = 8192;
    let (directory, compiled) = databases_with("ole2-packaged-files", &[("zip.ftm", ZIP_TYPE)]);
    let slide = text_holding(b"nothing", "a slide", 700);
    let holding = |stream: &[u8]| {
        ole2_document(&[
            Node::stream("PowerPoint Document", &slide),
            Node::storage(
                "ObjectPool",
                vec![Node::storage(
                    "Object",
                    vec![Node::stream(NATIVE_STREAM, stream)],
                )],
            ),
        ])
    };
    let scanned = |stream: &[u8]| {
        let found = objects(&directory, &compiled.image, &holding(stream), &[]);
        let children: Vec<Value> = children_of(&found, &found[0]["id"])
            .into_iter()
            .filter(|child| child["sha256"] != sha256(stream) && child["sha256"] != sha256(&slide))
            .cloned()
            .collect();
        let as_stored = found
            .iter()
            .filter(|object| object["sha256"] == sha256(stream))
            .count();
        assert_eq!(as_stored, 3, "{REQUIREMENT}: once for each storage");
        (children, found[0]["limits"].clone(), found)
    };

    let member = text_holding(MEMBER_BODY, "attached", 3000);
    let attached = zip_of_one_member(&member);
    let (children, limits, found) = scanned(&native_stream(&package("a.zip", &attached)));
    assert_eq!(
        sorted_hashes(&children.iter().collect::<Vec<_>>()),
        sorted(&[&attached]),
        "{REQUIREMENT}"
    );
    assert_eq!(children[0]["depth"], 1, "{REQUIREMENT}");
    assert_eq!(children[0]["type"], "CL_TYPE_ZIP", "{REQUIREMENT}");
    assert_eq!(
        sorted_hashes(&children_of(&found, &children[0]["id"])),
        sorted(&[&member]),
        "{REQUIREMENT}: what the file holds is scanned too"
    );
    assert_eq!(limits, serde_json::json!([]), "{REQUIREMENT}");

    let long = text_holding(b"nothing", "cut short", 2 * BLOCK + 100);
    let declaring_more =
        package_declaring("long.txt", &long, u32::try_from(long.len() + 1).unwrap());
    let (children, limits, _) = scanned(&native_stream(&declaring_more));
    assert_eq!(
        sorted_hashes(&children.iter().collect::<Vec<_>>()),
        sorted(&[&long[..2 * BLOCK]]),
        "{REQUIREMENT}"
    );
    assert_eq!(
        limits,
        serde_json::json!(["damaged-structure"]),
        "{REQUIREMENT}"
    );

    let whole = package("a.zip", &attached);
    let without_an_end = whole[..whole.len() - attached.len() - 2].to_vec();
    let equation = [&[0x1c_u8, 0][..], &[b'e'; 600]].concat();
    let equation_of_another_version =
        [&[2u8, 0, 1, 1, 0, 0x0a, 1, 0, 0x12][..], &[0x83; 600]].concat();
    for (native, named) in [
        (without_an_end, serde_json::json!(["damaged-structure"])),
        (equation, serde_json::json!([])),
        (equation_of_another_version, serde_json::json!([])),
    ] {
        let (children, limits, _) = scanned(&native_stream(&native));
        assert!(children.is_empty(), "{REQUIREMENT}");
        assert_eq!(limits, named, "{REQUIREMENT}");
    }

    for package_type in [0u16, 1, 2, 3] {
        let mut native = whole.clone();
        native[..2].copy_from_slice(&package_type.to_le_bytes());
        let mut stream = native_stream(&native);
        let more_than_it_holds = u32::try_from(native.len() + 3000).unwrap();
        stream[..4].copy_from_slice(&more_than_it_holds.to_le_bytes());
        let (_, limits, _) = scanned(&stream);
        assert_eq!(
            limits,
            serde_json::json!(["damaged-structure"]),
            "{REQUIREMENT}: a package of type {package_type} that says it is larger than its stream"
        );
    }

    assert_a_package_only_native_mode_reaches_is_unpacked(
        REQUIREMENT,
        &directory,
        &compiled.image,
        &attached,
    );
}

fn assert_a_package_only_native_mode_reaches_is_unpacked(
    requirement: &str,
    directory: &Path,
    image: &Path,
    attached: &[u8],
) {
    let noise: Vec<u8> = (0..1_000u32)
        .flat_map(|at| Sha256::digest(at.to_le_bytes()))
        .collect();
    let (installer, _) = ole2_document_in_sectors_of(
        LARGE_SECTOR_BYTES,
        &[
            Node::stream("Noise", &noise),
            Node::stream(NATIVE_STREAM, &native_stream(&package("a.zip", attached))),
        ],
    );
    let input = directory.join("installer");
    write_file(&input, &installer).unwrap();
    let result = native_scan(image, &input, &[]);
    assert_eq!(
        sorted_native_detections(&result),
        ["Test.Member.UNOFFICIAL"],
        "{requirement}: a stream only native mode reaches: {result}"
    );
}

struct ReachedByNativeModeAlone {
    name: &'static str,
    held: Node,
    decoded_to: Vec<u8>,
}

fn held_by_streams_native_mode_alone_reaches() -> Vec<ReachedByNativeModeAlone> {
    let (macro_sheet, _) = workbook_and_listing(&macro_sheet_records(&[]));
    let storage = text_holding(b"nothing", "a storage of a presentation", 3000);
    let slides = office_art(0, 0, PLAIN_ATOM, &[0x20; 5000]);
    let slides = [slides, compressed_storage(&storage)].concat();
    let inflated = text_holding(b"nothing", "a compressed stream", 3000);
    let compressed = [&3000u32.to_le_bytes()[..], &zlib(&inflated)].concat();
    let packaged = text_holding(b"nothing", "a packaged file", 3000);
    vec![
        ReachedByNativeModeAlone {
            name: "a VBA project",
            held: project_storage(MODULE_SOURCE),
            decoded_to: PROJECT_TEXT.to_vec(),
        },
        ReachedByNativeModeAlone {
            name: "a macro sheet",
            held: Node::stream("Workbook", &macro_sheet),
            decoded_to: LISTING_HEADER.to_vec(),
        },
        ReachedByNativeModeAlone {
            name: "a drawing group",
            held: Node::stream("Workbook", &workbook_with_pictures(&png_record())),
            decoded_to: PNG_PICTURE.to_vec(),
        },
        ReachedByNativeModeAlone {
            name: "a presentation",
            held: Node::stream("PowerPoint Document", &slides),
            decoded_to: storage,
        },
        ReachedByNativeModeAlone {
            name: "a packaged file",
            held: Node::stream(NATIVE_STREAM, &native_stream(&package("a.txt", &packaged))),
            decoded_to: packaged,
        },
        ReachedByNativeModeAlone {
            name: "a compressed stream",
            held: Node::stream("Compressed", &compressed),
            decoded_to: inflated,
        },
    ]
}

#[test]
fn what_native_mode_alone_reaches_in_an_ole2_document_is_decoded_as_what_the_reference_scanner_reaches()
 {
    const REQUIREMENT: &str = "What Native Mode Alone Reaches In An OLE2 Document Is Decoded As What The Reference Scanner Reaches";
    const ENTRY_HIDING_THE_NEXT: usize = 2;
    let cases = held_by_streams_native_mode_alone_reaches();
    let hashes: String = cases
        .iter()
        .map(|case| {
            md5_line(
                &case.decoded_to,
                &format!("Test.{}", case.name.replace(' ', "-")),
            )
        })
        .collect();
    let (directory, compiled) =
        databases_with("ole2-decoded-alike", &[("decoded.hdb", hashes.as_str())]);
    let before = numbered_streams(40, 700);

    for case in &cases {
        let expected = format!("Test.{}.UNOFFICIAL", case.name.replace(' ', "-"));
        let after_many: Vec<Node> = nodes(&before)
            .into_iter()
            .chain([case.held.clone()])
            .collect();
        let (large_sectors, _) = ole2_document_in_sectors_of(LARGE_SECTOR_BYTES, &after_many);
        let (mut hidden, layout) = ole2_document_with_layout(&[
            Node::stream("Before", &before[0]),
            Node::stream("Damaged", &before[1]),
            case.held.clone(),
        ]);
        hidden[directory_entry_offset(layout, ENTRY_HIDING_THE_NEXT) + DIRECTORY_TYPE_FIELD] = 3;
        for (reached, document) in [
            ("late in a directory of 4,096-byte sectors", large_sectors),
            ("behind an entry of an unknown kind", hidden),
        ] {
            let input = directory.join("document");
            write_file(&input, &document).unwrap();
            let result = native_scan(&compiled.image, &input, &["--matching.every-match=true"]);
            assert!(
                sorted_native_detections(&result).contains(&expected),
                "{REQUIREMENT}: {} {reached}: {result}",
                case.name
            );
            let reported = objects(&directory, &compiled.image, &document, &[]);
            assert!(
                reported.iter().all(|object| detections(object).is_empty()),
                "{REQUIREMENT}: {} {reached}: a comparison report holds none of it",
                case.name
            );
        }
    }
    assert_a_late_mark_of_encryption_is_named(REQUIREMENT, &before);
    assert_a_project_is_read_whatever_lies_beside_it(REQUIREMENT);
    assert_a_project_is_read_whatever_else_links_to_its_streams(REQUIREMENT);
    assert_a_stream_a_limit_leaves_undecoded_names_it(REQUIREMENT);
    assert_each_project_is_read_with_its_own_modules_and_every_one_of_a_name(REQUIREMENT);
}

fn project_and_a_storage_before_it() -> (Vec<u8>, Layout) {
    ole2_document_with_layout(&[
        Node::storage("Aside", vec![Node::stream("Note", &[0x20; 700])]),
        project_storage(MODULE_SOURCE),
        Node::stream("WordDocument", &[0x20; 5000]),
    ])
}

fn index_of_the_entry(document: &[u8], layout: Layout, name: &str) -> usize {
    let name: Vec<u8> = name.encode_utf16().flat_map(u16::to_le_bytes).collect();
    (0..64)
        .find(|index| {
            let entry = &document[directory_entry_offset(layout, *index)..];
            entry.starts_with(&name) && entry[name.len()..name.len() + 2] == [0, 0]
        })
        .unwrap()
}

fn assert_a_project_is_read_whatever_else_links_to_its_streams(requirement: &str) {
    let hash = md5_line(PROJECT_TEXT, "Test.ProjectText");
    let (directory, compiled) =
        databases_with("ole2-project-shared", &[("local.hdb", hash.as_str())]);
    let input = directory.join("document");
    let scanned = |document: &[u8]| {
        write_file(&input, document).unwrap();
        native_scan(&compiled.image, &input, &[])
    };
    let (whole, layout) = project_and_a_storage_before_it();
    let entry = |name| index_of_the_entry(&whole, layout, name);
    let (aside, note) = (entry("Aside"), entry("Note"));
    for (linking, field) in [
        (aside, DIRECTORY_CHILD_FIELD),
        (note, DIRECTORY_RIGHT_FIELD),
        (0, DIRECTORY_CHILD_FIELD),
    ] {
        for linked in ["Module1", "dir"] {
            let mut document = whole.clone();
            let linked_at = u32::try_from(entry(linked)).unwrap();
            set_entry_field(&mut document, layout, linking, field, linked_at);
            let result = scanned(&document);
            assert_eq!(
                sorted_native_detections(&result),
                ["Test.ProjectText.UNOFFICIAL"],
                "{requirement}: entry {linking} links to {linked}: {result}"
            );
        }
    }

    let mut linked_by_nothing = whole.clone();
    set_entry_field(
        &mut linked_by_nothing,
        layout,
        entry("dir"),
        DIRECTORY_RIGHT_FIELD,
        u32::MAX,
    );
    let result = scanned(&linked_by_nothing);
    assert_eq!(
        sorted_native_detections(&result),
        ["Test.ProjectText.UNOFFICIAL"],
        "{requirement}: nothing links to the module: {result}"
    );

    for most_extra in [1u32, 2, 4, 6, 8, 12, 16, 24, 32, 64, 128] {
        let setting = format!("--memory.extra-content={most_extra}KiB");
        let document = &linked_by_nothing;
        let findings = limits_named_under(&directory, &compiled.image, document, &setting);
        let found = native_scan(&compiled.image, &input, &[&setting])["verdict"] == "detected";
        assert!(
            found || limits_named(&findings).contains(&"extra-content"),
            "{requirement}: the project neither read nor named within {most_extra} KiB"
        );
    }

    let mut without_its_source = whole.clone();
    let source = compressed(MODULE_SOURCE);
    let stored_at = without_its_source
        .windows(source.len())
        .position(|bytes| bytes == source)
        .unwrap();
    without_its_source[stored_at + FIRST_FLAG_BYTE] = 0xff;
    let result = scanned(&without_its_source);
    assert_eq!(result["verdict"], "incomplete", "{requirement}: {result}");
    assert!(
        limits_named(&result["findings"]).contains(&"damaged-structure"),
        "{requirement}: a module that does not decompress: {result}"
    );

    let mut without_its_module = whole.clone();
    let renamed = directory_entry_offset(layout, entry("Module1"));
    without_its_module[renamed] = b'N';
    let result = scanned(&without_its_module);
    assert_eq!(result["verdict"], "incomplete", "{requirement}: {result}");
    assert_eq!(
        limits_leaving_content_out(&result),
        [(
            "extra-not-scanned".to_owned(),
            "damaged-structure".to_owned()
        )],
        "{requirement}: a module's stream found nowhere"
    );
}

fn with_another_stream(mut storage: Node, stream: Node) -> Node {
    if let Node::Storage { children, .. } = &mut storage {
        children.push(stream);
    }
    storage
}

fn assert_each_project_is_read_with_its_own_modules_and_every_one_of_a_name(requirement: &str) {
    const OTHER_SOURCE: &[u8] =
        b"Attribute VB_Name = \"Module1\"\r\nSub AutoClose()\r\nEnd Sub\r\n";
    let hash = md5_line(PROJECT_TEXT, "Test.ProjectText");
    let patterns = "Test.Opens:0:*:6175746f6f70656e\nTest.Closes:0:*:6175746f636c6f7365\n";
    let (directory, compiled) = databases_with(
        "ole2-modules-of-one-name",
        &[("local.hdb", hash.as_str()), ("local.ndb", patterns)],
    );
    let input = directory.join("document");
    let detected = |document: &[u8]| {
        write_file(&input, document).unwrap();
        let result = native_scan(&compiled.image, &input, &["--matching.every-match=true"]);
        sorted_native_detections(&result)
    };
    let project = project_the_reference_reads_nothing_of;
    let two_projects = ole2_document(&[
        Node::storage("One", vec![project(MODULE_SOURCE)]),
        Node::storage("Other", vec![project(OTHER_SOURCE)]),
    ]);
    assert!(
        detected(&two_projects).contains(&"Test.ProjectText.UNOFFICIAL".to_owned()),
        "{requirement}: each project gives the text of its own module"
    );

    let another = |source| Node::stream("Module1", &compressed(source));
    let streams = with_another_stream(project(MODULE_SOURCE), another(OTHER_SOURCE));
    let two_modules = detected(&ole2_document(&[streams]));
    for name in ["Test.Opens.UNOFFICIAL", "Test.Closes.UNOFFICIAL"] {
        assert!(
            two_modules.contains(&name.to_owned()),
            "{requirement}: two streams of one name: {two_modules:?}"
        );
    }

    for (first, second) in [(OTHER_SOURCE, MODULE_SOURCE), (MODULE_SOURCE, OTHER_SOURCE)] {
        let named_alike = detected(&ole2_document(&[with_another_stream(
            project_storage(first),
            another(second),
        )]));
        for name in ["Test.Opens.UNOFFICIAL", "Test.Closes.UNOFFICIAL"] {
            assert!(
                named_alike.contains(&name.to_owned()),
                "{requirement}: two streams of one name beside a project the reference reads: {named_alike:?}"
            );
        }
    }

    let directory = |modules| {
        Node::stream(
            "dir",
            &compressed(&dir_stream_naming_one_stream_at("Module1", modules)),
        )
    };
    let many_modules = detected(&ole2_document(&[Node::storage(
        "VBA",
        vec![
            directory(&[0; 300]),
            directory(&[0]),
            another(OTHER_SOURCE),
            another(MODULE_SOURCE),
        ],
    )]));
    for name in ["Test.Opens.UNOFFICIAL", "Test.Closes.UNOFFICIAL"] {
        assert_eq!(
            many_modules.iter().filter(|found| *found == name).count(),
            1,
            "{requirement}: a stream many modules and projects name gives its text once"
        );
    }

    let holding_a_decoy =
        with_another_stream(project_storage(OTHER_SOURCE), another(MODULE_SOURCE));
    let (mut document, layout) = ole2_document_with_layout(&[
        Node::storage("Aside", vec![Node::stream("Note", &[0x20; 700])]),
        holding_a_decoy,
        Node::stream("WordDocument", &[0x20; 5000]),
    ]);
    let aside = index_of_the_entry(&document, layout, "Aside");
    let after_the_decoy = 1 + index_of_the_entry(&document, layout, "Module1");
    let linked = u32::try_from(after_the_decoy).unwrap();
    set_entry_field(&mut document, layout, aside, DIRECTORY_CHILD_FIELD, linked);
    let found = detected(&document);
    assert!(
        found.contains(&"Test.Opens.UNOFFICIAL".to_owned()),
        "{requirement}: a module another storage links to as well: {found:?}"
    );
}

fn assert_a_stream_a_limit_leaves_undecoded_names_it(requirement: &str) {
    const MOST_EXTRA_BYTES: usize = 1 << 20;
    let (directory, compiled) = databases("ole2-undecoded-for-a-limit");
    let inflating_past_it = vec![0x20; 2 * MOST_EXTRA_BYTES];
    let length = u32::try_from(inflating_past_it.len()).unwrap();
    let compressed_stream = [&length.to_le_bytes()[..], &zlib(&inflating_past_it)].concat();
    let macro_source = [MODULE_SOURCE, b"\r\n' ", &vec![b'x'; 2 * MOST_EXTRA_BYTES]].concat();
    let text = office_art(0, 0, PLAIN_ATOM, &[]);
    let presentation = [text, compressed_storage(&inflating_past_it)];
    for (case, nodes) in [
        (
            "a compressed stream",
            beside_pictures(vec![Node::stream("Compressed", &compressed_stream)]),
        ),
        (
            "a storage of a presentation",
            presentation_listing_its_storages(&presentation).to_vec(),
        ),
        (
            "a VBA project",
            beside_pictures(vec![project_the_reference_reads_nothing_of(&macro_source)]),
        ),
    ] {
        let input = directory.join("document");
        write_file(&input, &ole2_document(&nodes)).unwrap();
        let settings = format!("--memory.extra-content={MOST_EXTRA_BYTES}B");
        let result = native_scan(&compiled.image, &input, &[&settings]);
        assert_eq!(result["verdict"], "incomplete", "{requirement}: {case}");
        assert_eq!(
            limits_leaving_content_out(&result),
            [("extra-not-scanned".to_owned(), "extra-content".to_owned())],
            "{requirement}: {case}: {result}"
        );
    }
}

fn assert_a_late_mark_of_encryption_is_named(requirement: &str, before: &[Vec<u8>]) {
    let (directory, compiled) = databases("ole2-late-encryption");
    let after_many: Vec<Node> = nodes(before)
        .into_iter()
        .chain([
            Node::stream("EncryptionInfo", &before[0]),
            Node::stream("EncryptedPackage", &before[1]),
        ])
        .collect();
    let (document, _) = ole2_document_in_sectors_of(LARGE_SECTOR_BYTES, &after_many);
    let input = directory.join("document");
    write_file(&input, &document).unwrap();
    let result = native_scan(&compiled.image, &input, &[]);
    assert!(
        result["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|finding| finding["what"] == "encrypted-document"),
        "{requirement}: {result}"
    );
}

fn project_the_reference_reads_nothing_of(source: &[u8]) -> Node {
    let module = Module {
        name: "Module1".to_owned(),
        source: source.to_vec(),
    };
    Node::storage(
        "VBA",
        vec![
            Node::stream("dir", &compressed(&dir_stream("VBAProject", &[module]))),
            Node::stream("Module1", &compressed(source)),
        ],
    )
}

fn assert_a_project_is_read_whatever_lies_beside_it(requirement: &str) {
    let hash = md5_line(PROJECT_TEXT, "Test.ProjectText");
    let (directory, compiled) =
        databases_with("ole2-project-alone", &[("local.hdb", hash.as_str())]);
    let document = ole2_document(&[project_the_reference_reads_nothing_of(MODULE_SOURCE)]);
    let input = directory.join("document");
    write_file(&input, &document).unwrap();
    let result = native_scan(&compiled.image, &input, &[]);
    assert_eq!(
        sorted_native_detections(&result),
        ["Test.ProjectText.UNOFFICIAL"],
        "{requirement}: {result}"
    );
}

#[test]
fn a_short_ole2_stream_is_read_from_the_mini_stream_whatever_the_header_says() {
    const REQUIREMENT: &str =
        "A Short OLE2 Stream Is Read From The Mini Stream Whatever The Header Says";
    const MINI_STREAM_CUTOFF_FIELD: usize = 56;
    let mut streams = numbered_streams(3, 700);
    streams.extend(numbered_streams(4, 9000).pop());
    let (directory, compiled) = hash_databases("ole2-mini-stream-cutoff", &streams);
    for cutoff in [0u32, 64, 512, 8192, u32::MAX] {
        for word_document in [None, Some("WordDocument")] {
            let mut nodes = nodes(&streams);
            nodes.extend(word_document.map(|name| Node::stream(name, &[0x20; 5000])));
            let mut document = ole2_document(&nodes);
            document[MINI_STREAM_CUTOFF_FIELD..MINI_STREAM_CUTOFF_FIELD + 4]
                .copy_from_slice(&cutoff.to_le_bytes());
            let (names, findings) = detected_natively(&directory, &compiled.image, &document);
            assert_eq!(
                names,
                names_of_the_streams(0..4),
                "{REQUIREMENT}: a cutoff of {cutoff} beside {word_document:?}: {findings}"
            );
        }
    }
}

#[test]
fn a_stream_the_header_puts_in_the_mini_stream_is_scanned_whole_though_both_places_start_alike() {
    const MINI_STREAM_CUTOFF_FIELD: usize = 56;
    const STREAM_SECTOR: u32 = 64;
    const ROOT: usize = 0;
    let payload = text_holding(
        MEMBER_BODY,
        "past the first mini sector",
        LARGE_SECTOR_BYTES,
    );
    let with_filler_of = |sectors: usize| {
        ole2_document_in_sectors_of(
            LARGE_SECTOR_BYTES,
            &[
                Node::stream("WordDocument", &vec![0x20; sectors * LARGE_SECTOR_BYTES]),
                Node::stream("Payload", &payload),
                Node::stream("Small", &[0x20; 100]),
            ],
        )
    };
    let (document, layout) = with_filler_of(2);
    let start = entry_field(&document, layout, 2, DIRECTORY_START_FIELD);
    let missing = usize::try_from(STREAM_SECTOR - start).unwrap();
    let (mut document, layout) = with_filler_of(2 + missing);
    assert_eq!(
        entry_field(&document, layout, 2, DIRECTORY_START_FIELD),
        STREAM_SECTOR
    );
    let mini_stream = entry_field(&document, layout, ROOT, DIRECTORY_START_FIELD);
    let next_of_the_mini_stream = LARGE_SECTOR_BYTES + 4 * usize::try_from(mini_stream).unwrap();
    document[next_of_the_mini_stream..next_of_the_mini_stream + 4]
        .copy_from_slice(&STREAM_SECTOR.to_le_bytes());
    document[MINI_STREAM_CUTOFF_FIELD..MINI_STREAM_CUTOFF_FIELD + 4]
        .copy_from_slice(&8192u32.to_le_bytes());

    let hash = md5_line(&payload, "Test.Payload");
    let (directory, compiled) = databases_with("ole2-two-places", &[("local.hdb", hash.as_str())]);
    let (names, findings) = detected_natively(&directory, &compiled.image, &document);
    assert_eq!(
        names,
        ["Test.Member.UNOFFICIAL", "Test.Payload.UNOFFICIAL"],
        "{findings}"
    );
}

#[test]
fn a_cut_stream_of_an_excel_workbook_with_pictures_is_named() {
    let streams = numbered_streams(1, 9000);
    let mut nodes = nodes(&streams);
    nodes.insert(
        0,
        Node::stream("Workbook", &workbook_with_pictures(&png_record())),
    );
    let (mut document, layout) = ole2_document_with_layout(&nodes);
    let start = entry_field(&document, layout, 2, DIRECTORY_START_FIELD);
    set_fat_entry(&mut document, start + 3, u32::MAX);
    let (directory, compiled) = databases("ole2-cut-stream-beside-pictures");
    let input = directory.join("workbook");
    write_file(&input, &document).unwrap();
    let result = native_scan(&compiled.image, &input, &[]);
    assert_eq!(result["verdict"], "incomplete", "{result}");
    assert_eq!(
        limits_leaving_content_out(&result),
        [(
            "extra-not-scanned".to_owned(),
            "damaged-structure".to_owned()
        )]
    );
}

struct InALanguage {
    language: &'static str,
    codepage: u16,
    module: (&'static [u8], &'static str),
    greeting: (&'static [u8], &'static str),
}

const LANGUAGES: [InALanguage; 19] = [
    InALanguage {
        language: "Japanese",
        codepage: 932,
        module: (
            b"\x95W\x8f\x80\x83\x82\x83W\x83\x85\x81[\x83\x8b",
            "標準モジュール",
        ),
        greeting: (
            b"\x82\xb1\x82\xf1\x82\xc9\x82\xbf\x82\xcd\x90\xa2\x8aE",
            "こんにちは世界",
        ),
    },
    InALanguage {
        language: "simplified Chinese",
        codepage: 936,
        module: (b"\xc4\xa3\xbf\xe9", "模块"),
        greeting: (b"\xc4\xe3\xba\xc3\xca\xc0\xbd\xe7", "你好世界"),
    },
    InALanguage {
        language: "traditional Chinese",
        codepage: 950,
        module: (b"\xbc\xd2\xb2\xd5", "模組"),
        greeting: (b"\xb1z\xa6n\xa5@\xac\xc9", "您好世界"),
    },
    InALanguage {
        language: "Korean",
        codepage: 949,
        module: (b"\xb8\xf0\xb5\xe2", "모듈"),
        greeting: (
            b"\xbe\xc8\xb3\xe7\xc7\xcf\xbc\xbc\xbf\xe4 \xbc\xbc\xb0\xe8",
            "안녕하세요 세계",
        ),
    },
    InALanguage {
        language: "Korean of combined letters",
        codepage: 1361,
        module: (b"\xa1\xa1\x97I", "모듈"),
        greeting: (b"\xb4e\x91w\xd0a\xadA\xb6a", "안녕하세요"),
    },
    InALanguage {
        language: "Russian",
        codepage: 1251,
        module: (b"\xcc\xee\xe4\xf3\xeb\xfc", "Модуль"),
        greeting: (b"\xcf\xf0\xe8\xe2\xe5\xf2 \xec\xe8\xf0", "Привет мир"),
    },
    InALanguage {
        language: "Greek",
        codepage: 1253,
        module: (
            b"\xcb\xe5\xe9\xf4\xef\xf5\xf1\xe3\xe9\xea\xde",
            "Λειτουργική",
        ),
        greeting: (
            b"\xc3\xe5\xe9\xdc \xf3\xef\xf5 \xea\xfc\xf3\xec\xe5",
            "Γειά σου κόσμε",
        ),
    },
    InALanguage {
        language: "Polish",
        codepage: 1250,
        module: (b"Modu\xb3", "Moduł"),
        greeting: (
            b"Za\xbf\xf3\xb3\xe6 g\xea\x9cl\xb9 ja\x9f\xf1",
            "Zażółć gęślą jaźń",
        ),
    },
    InALanguage {
        language: "Turkish",
        codepage: 1254,
        module: (b"Mod\xfcl", "Modül"),
        greeting: (b"G\xfcnayd\xfdn d\xfcnya", "Günaydın dünya"),
    },
    InALanguage {
        language: "Hebrew",
        codepage: 1255,
        module: (b"\xee\xe5\xe3\xe5\xec", "מודול"),
        greeting: (b"\xf9\xec\xe5\xed \xf2\xe5\xec\xed", "שלום עולם"),
    },
    InALanguage {
        language: "Arabic",
        codepage: 1256,
        module: (b"\xe6\xcd\xcf\xc9", "وحدة"),
        greeting: (
            b"\xe3\xd1\xcd\xc8\xc7 \xc8\xc7\xe1\xda\xc7\xe1\xe3",
            "مرحبا بالعالم",
        ),
    },
    InALanguage {
        language: "Lithuanian",
        codepage: 1257,
        module: (b"Modulis_\xeb", "Modulis_ė"),
        greeting: (b"Labas pasauli \xe0\xe8\xe6", "Labas pasauli ąčę"),
    },
    InALanguage {
        language: "Vietnamese",
        codepage: 1258,
        module: (b"M\xf4_\xf0un", "Mô_đun"),
        greeting: (b"Ch\xe0o th\xea\xec gi\xf5\xeci", "Chào thế giới"),
    },
    InALanguage {
        language: "Thai",
        codepage: 874,
        module: (b"\xe2\xc1\xb4\xd9\xc5", "โมดูล"),
        greeting: (
            b"\xca\xc7\xd1\xca\xb4\xd5\xaa\xd2\xc7\xe2\xc5\xa1",
            "สวัสดีชาวโลก",
        ),
    },
    InALanguage {
        language: "Western",
        codepage: 10000,
        module: (b"Mod\x8fle", "Modèle"),
        greeting: (b"O\x9d \x90tes-vous", "Où êtes-vous"),
    },
    InALanguage {
        language: "Japanese by escapes",
        codepage: 50220,
        module: (b"\x1b$BI8=`\x1b(B1", "\u{6a19}\u{6e96}1"),
        greeting: (
            b"\x1b$B$3$s$K$A$O\x1b(B",
            "\u{3053}\u{3093}\u{306b}\u{3061}\u{306f}",
        ),
    },
    InALanguage {
        language: "Japanese and Korean by escapes",
        codepage: 50221,
        module: (b"\x1b$(C8p5b\x1b(B", "\u{baa8}\u{b4c8}"),
        greeting: (b"\x1b$B$3\x1b$(C>H3g\x1b(B", "\u{3053}\u{c548}\u{b155}"),
    },
    InALanguage {
        language: "Japanese of two planes by escapes",
        codepage: 50222,
        module: (b"\x1b$(QF|K\\\x1b(B", "\u{65e5}\u{672c}"),
        greeting: (b"\x1b$(P!!\x1b(B", "\u{20089}"),
    },
    InALanguage {
        language: "Korean by shifts",
        codepage: 50225,
        module: (b"\x1b$)C\x0e8p5b\x0f", "\u{baa8}\u{b4c8}"),
        greeting: (b"\x0e>H3g\x0f", "\u{c548}\u{b155}"),
    },
];
const ASCII_PATH: &[u8] = b"C:\\Temp\\Report.txt";
const PATH_FOUND: &str = "Test.Path.UNOFFICIAL";
const NO_TEXT_FOUND: &str = "Test.Undecodable.UNOFFICIAL";

fn source_greeting(greeting: &[u8]) -> Vec<u8> {
    [
        b"Sub AutoOpen()\r\n    MsgBox \"".as_slice(),
        greeting,
        b"\"\r\n    Kill \"",
        ASCII_PATH,
        b"\"\r\nEnd Sub\r\n",
    ]
    .concat()
}

fn project_with_a_module_named(
    codepage: u16,
    (written, unicode): (&[u8], &str),
    source: &[u8],
) -> Vec<u8> {
    let name = NameInACodepage {
        written: written.to_vec(),
        unicode: unicode.to_owned(),
    };
    ole2_document(&[Node::storage(
        "VBA",
        vec![
            Node::stream("_VBA_PROJECT", &minimal_vba_project_stream()),
            Node::stream(
                "dir",
                &compressed(&dir_stream_naming_a_module_in(codepage, name)),
            ),
            Node::stream(unicode, &compressed(source)),
        ],
    )])
}

fn patterns_of_project_texts() -> String {
    let pattern = |name: &str, text: &[u8]| format!("{name}:0:*:{}\n", lowercase_hex(text));
    let languages = LANGUAGES.iter().enumerate().map(|(number, language)| {
        let greeting = format!("msgbox \"{}\"", language.greeting.1);
        pattern(&format!("Test.Greeting{number}"), greeting.as_bytes())
    });
    languages
        .chain([
            pattern("Test.Path", ASCII_PATH),
            pattern("Test.Undecodable", b"<Error decoding module data>"),
        ])
        .collect()
}

#[test]
fn a_vba_projects_text_is_converted_from_the_code_page_it_names() {
    const REQUIREMENT: &str = "A VBA Project's Text Is Converted From The Code Page It Names";
    let patterns = patterns_of_project_texts();
    let (directory, compiled) =
        databases_with("ole2-vba-code-pages", &[("text.ndb", patterns.as_str())]);
    let found_by_the_reference = |document: &[u8]| {
        let mut names = detections(&objects(&directory, &compiled.image, document, &[])[0]);
        names.sort();
        names.dedup();
        names
    };
    let found_natively = |document: &[u8]| {
        let (mut names, findings) = detected_natively(&directory, &compiled.image, document);
        names.dedup();
        (names, findings)
    };
    for (number, language) in LANGUAGES.iter().enumerate() {
        let greeting = format!("Test.Greeting{number}.UNOFFICIAL");
        let document = project_with_a_module_named(
            language.codepage,
            language.module,
            &source_greeting(language.greeting.0),
        );
        let of_the_reference = found_by_the_reference(&document);
        let (natively, findings) = found_natively(&document);
        let what = language.language;
        assert!(
            of_the_reference.contains(&greeting),
            "{REQUIREMENT}: {what} in a comparison report: {of_the_reference:?}"
        );
        assert_eq!(
            of_the_reference.iter().any(|name| name == PATH_FOUND),
            !matches!(language.codepage, 932 | 1361),
            "{REQUIREMENT}: {what}: a backslash the code page gives another character"
        );
        assert_eq!(
            natively,
            [greeting, PATH_FOUND.to_owned()],
            "{REQUIREMENT}: {what} in native mode"
        );
        assert_eq!(
            findings,
            serde_json::json!([]),
            "{REQUIREMENT}: {what} is decoded whole"
        );
    }
    assert_text_a_code_page_does_not_define_is_matched_as_written(
        REQUIREMENT,
        &found_by_the_reference,
        &found_natively,
    );
    assert_a_code_page_debar_does_not_decode_is_named(REQUIREMENT, &directory, &compiled.image);
}

type DetectedAndNamed<'s> = dyn Fn(&[u8]) -> (Vec<String>, Value) + 's;

fn assert_text_a_code_page_does_not_define_is_matched_as_written(
    requirement: &str,
    found_by_the_reference: &dyn Fn(&[u8]) -> Vec<String>,
    found_natively: &DetectedAndNamed<'_>,
) {
    for (codepage, undefined) in [
        (932, b"\x87\x40".as_slice()),
        (932, b"\x82"),
        (936, b"\x81\x40"),
        (949, b"\xff"),
        (950, b"\xfe\xfe"),
        (1252, b"\x81"),
        (1253, b"\xaa"),
        (1200, b"of an odd length"),
    ] {
        let document = project_with_a_module_named(
            codepage,
            (b"Module1", "Module1"),
            &source_greeting(undefined),
        );
        assert_eq!(
            found_by_the_reference(&document),
            [NO_TEXT_FOUND],
            "{requirement}: {undefined:02x?} in {codepage}"
        );
        let (natively, findings) = found_natively(&document);
        assert_eq!(
            natively,
            [PATH_FOUND, NO_TEXT_FOUND],
            "{requirement}: {undefined:02x?} in {codepage} in native mode"
        );
        assert_eq!(
            findings,
            serde_json::json!([]),
            "{requirement}: {undefined:02x?} in {codepage} leaves nothing out"
        );
    }
}

fn assert_a_code_page_debar_does_not_decode_is_named(
    requirement: &str,
    directory: &Path,
    image: &Path,
) {
    let (clean_directory, clean) = databases("ole2-vba-code-pages-clean");
    for (codepage, greeting) in [
        (0, b"\xe9".as_slice()),
        (999, b"Hello"),
        (10007, b"\x8f\xf0\xe8\xe2\xe5\xf2"),
        (u16::MAX, b"Hello"),
    ] {
        let document = project_with_a_module_named(
            codepage,
            (b"Module1", "Module1"),
            &source_greeting(greeting),
        );
        let (names, _) = detected_natively(directory, image, &document);
        assert!(
            names.iter().any(|name| name == PATH_FOUND),
            "{requirement}: the text in code page {codepage} is matched as written: {names:?}"
        );
        let input = clean_directory.join("document");
        write_file(&input, &document).unwrap();
        let result = native_scan(&clean.image, &input, &[]);
        assert_eq!(
            result["verdict"], "incomplete",
            "{requirement}: code page {codepage}: {result}"
        );
        assert!(
            result["findings"]
                .as_array()
                .unwrap()
                .iter()
                .any(|finding| finding["what"] == "vba-project-code-page"),
            "{requirement}: code page {codepage}: {result}"
        );
    }
    let input = clean_directory.join("document");
    write_file(
        &input,
        &project_with_a_module_named(0, (b"Module1", "Module1"), &source_greeting(b"Hello")),
    )
    .unwrap();
    let result = native_scan(&clean.image, &input, &[]);
    assert_eq!(
        result["verdict"], "clean",
        "{requirement}: a project of ASCII that names code page 0: {result}"
    );
}

const MACRO_PATTERNS: &str = "\
Test.AnyKind:0:*:5368656c6c202022434d442e455845
Test.InDocuments:2:*:5368656c6c202022434d442e455845
Test.Second:2:*:5365636f6e64204d6f64756c65
Test.InScripts:7:*:5368656c6c202022434d442e455845
";
const LOGICAL_MACRO_PATTERNS: &str =
    "Test.Logical;Engine:81-255,Target:2;0&1;5368656c6c202022434d44;456e6420537562\n";
const FIRST_AS_WRITTEN: &[u8] =
    b"Attribute VB_Name = \"One\"\r\nSub AutoOpen()\r\n    Shell  \"CMD.EXE\"\r\nEnd Sub\r\n";
const SECOND_AS_WRITTEN: &[u8] =
    b"Attribute VB_Name = \"Two\"\r\n' Second Module\r\nSub Other()\r\nEnd Sub\r\n";
const FOUND_IN_THE_FIRST: [&str; 3] = [
    "Test.AnyKind.UNOFFICIAL",
    "Test.InDocuments.UNOFFICIAL",
    "Test.Logical.UNOFFICIAL",
];
const FOUND_IN_THE_SECOND: &str = "Test.Second.UNOFFICIAL";

struct MacroScans {
    directory: acceptance::ScratchDirectory,
    compiled: CompiledImage,
}

impl MacroScans {
    fn of(test: &str) -> Self {
        Self::with_hashes(test, &md5_line(b"in no document", "Test.Absent"))
    }

    fn with_hashes(test: &str, hashes: &str) -> Self {
        let (directory, compiled) = databases_with(
            test,
            &[
                ("macros.ndb", MACRO_PATTERNS),
                ("macros.ldb", LOGICAL_MACRO_PATTERNS),
                ("macros.hdb", hashes),
                ("archives.ftm", ARCHIVE_TYPE),
            ],
        );
        Self {
            directory,
            compiled,
        }
    }

    fn detected(&self, document: &[u8]) -> Vec<String> {
        let mut names =
            detections(&objects(&self.directory, &self.compiled.image, document, &[])[0]);
        names.sort();
        names.dedup();
        names
    }

    fn verdict_and_limits(&self, document: &[u8], settings: &[&str]) -> (String, Vec<String>) {
        let input = self.directory.join("scanned");
        write_file(&input, document).unwrap();
        let record = native_scan(&self.compiled.image, &input, settings);
        let mut limits: Vec<String> = limits_named(&record["findings"])
            .into_iter()
            .map(str::to_owned)
            .collect();
        limits.dedup();
        (record["verdict"].as_str().unwrap().to_owned(), limits)
    }
}

fn whole() -> (String, Vec<String>) {
    ("clean".to_owned(), Vec::new())
}

fn incomplete_for(limit: &str) -> (String, Vec<String>) {
    ("incomplete".to_owned(), vec![limit.to_owned()])
}

fn project_compiled_as(cache: &[u8], streams: Vec<Node>) -> Vec<u8> {
    let held = [vec![Node::stream("_VBA_PROJECT", cache)], streams].concat();
    ole2_document(&[Node::storage("VBA", held)])
}

fn found_in(first: bool, second: bool) -> Vec<&'static str> {
    let mut names = Vec::new();
    if first {
        names.extend(FOUND_IN_THE_FIRST);
    }
    if second {
        names.push(FOUND_IN_THE_SECOND);
    }
    names
}

#[test]
fn the_modules_a_vba_projects_performance_cache_names_are_matched_as_they_are_written() {
    const REQUIREMENT: &str =
        "The Modules A VBA Project's Performance Cache Names Are Matched As They Are Written";
    const COMPILED_CODE: [u8; 37] = [0x16; 37];
    let hashes = md5_line(FIRST_AS_WRITTEN, "Test.WholeModule");
    let scans = MacroScans::with_hashes("ole2-performance-cache", &hashes);
    let behind_code = |source: &[u8]| [&COMPILED_CODE, compressed(source).as_slice()].concat();
    let first = Node::stream("One", &behind_code(FIRST_AS_WRITTEN));
    let second = Node::stream("Two", &behind_code(SECOND_AS_WRITTEN));
    let both = vec![first.clone(), second.clone()];

    for numbers in [CacheNumbers::LittleEndian, CacheNumbers::BigEndian] {
        let cache = vba_project_stream_caching(numbers, &[("One", 37), ("TWO", 37)]);
        assert_eq!(
            scans.detected(&project_compiled_as(&cache, both.clone())),
            found_in(true, true),
            "{REQUIREMENT}: {numbers:?}"
        );
    }
    let cache =
        |modules: &[(&str, u32)]| vba_project_stream_caching(CacheNumbers::LittleEndian, modules);
    let harmless = Node::stream("One", &compressed(b"Sub Harmless()\r\nEnd Sub\r\n"));
    for streams in [
        vec![first.clone(), harmless.clone()],
        vec![harmless, first.clone()],
    ] {
        assert_eq!(
            scans.detected(&project_compiled_as(&cache(&[("One", 37)]), streams)),
            found_in(true, false),
            "{REQUIREMENT}: each stream of a module's name"
        );
    }
    assert_eq!(
        scans.detected(&project_compiled_as(
            &cache(&[("One", 36), ("Two", 37)]),
            both.clone()
        )),
        found_in(false, true),
        "{REQUIREMENT}: beside a module that does not decompress"
    );
    assert_eq!(
        scans.detected(&project_compiled_as(
            &cache(&[("One", 37), ("Three", 37)]),
            both.clone()
        )),
        found_in(true, false),
        "{REQUIREMENT}: a cache that names a stream the document does not hold"
    );
    let mut cut = cache(&[("One", 37), ("Two", 37)]);
    cut.truncate(cut.len() - 10);
    assert_eq!(
        scans.detected(&project_compiled_as(&cut, both.clone())),
        found_in(true, false),
        "{REQUIREMENT}: a cache cut short"
    );
    for (count, expected) in [(1000, found_in(true, false)), (1001, Vec::new())] {
        assert_eq!(
            scans.detected(&project_compiled_as(
                &cache(&vec![("One", 37); count]),
                both.clone()
            )),
            expected,
            "{REQUIREMENT}: a cache of {count} modules"
        );
    }

    let in_the_directory = Node::stream(
        "dir",
        &compressed(&dir_stream_naming_streams_at(&[("One", 37)])),
    );
    let (directory, compiled) = databases_with(
        "ole2-performance-cache-and-text",
        &[
            ("macros.ndb", MACRO_PATTERNS),
            ("text.ndb", PATTERN_OF_THE_NORMALISED_SOURCE),
        ],
    );
    let document = project_compiled_as(&cache(&[("One", 37)]), vec![in_the_directory, first]);
    let mut names = detections(&objects(&directory, &compiled.image, &document, &[])[0]);
    names.sort();
    names.dedup();
    assert_eq!(
        names,
        [
            "Test.AnyKind.UNOFFICIAL",
            "Test.InDocuments.UNOFFICIAL",
            "Test.Normalised.UNOFFICIAL"
        ],
        "{REQUIREMENT}: the project's text beside its modules"
    );
}

const PATTERN_OF_THE_NORMALISED_SOURCE: &str = "Test.Normalised:0:*:7368656c6c2022434d442e455845\n";

#[test]
fn a_module_the_performance_cache_names_that_is_not_read_is_named() {
    const REQUIREMENT: &str = "A Module The Performance Cache Names That Is Not Read Is Named";
    let scans = MacroScans::of("ole2-performance-cache-named");
    let harmless = compressed(HARMLESS_SOURCE);
    let named =
        |modules: &[(&str, u32)]| vba_project_stream_caching(CacheNumbers::LittleEndian, modules);
    let directory = Node::stream(
        "dir",
        &compressed(&dir_stream_naming_streams_at(&[("One", 0)])),
    );
    let one = Node::stream("One", &harmless);
    let cut = Node::stream("Cut", &harmless[..harmless.len() - 2]);
    let limits = |cache: &[u8], streams: &[&Node]| {
        let streams = streams.iter().copied().cloned().collect();
        scans.verdict_and_limits(&project_compiled_as(cache, streams), &[])
    };

    assert_eq!(
        limits(&named(&[("One", 0)]), &[&directory, &one]),
        whole(),
        "{REQUIREMENT}: a whole project"
    );
    assert_eq!(
        limits(&minimal_vba_project_stream(), &[&directory, &one]),
        whole(),
        "{REQUIREMENT}: a cache other programs than Office leave empty"
    );
    assert_eq!(
        limits(&[], &[]),
        whole(),
        "{REQUIREMENT}: a project of nothing but an empty cache"
    );
    assert_eq!(
        limits(&named(&[("One", 0)]), &[]),
        whole(),
        "{REQUIREMENT}: a cache that still names a module taken out of the document"
    );
    assert_eq!(
        limits(&named(&[("One", 0), ("Two", 0)]), &[&directory, &one]),
        whole(),
        "{REQUIREMENT}: a cache naming a stream the document does not hold, beside a directory of its own"
    );
    for (what, cache, streams) in [
        (
            "a module that does not decompress",
            named(&[("One", 0), ("One", 10_000)]),
            [&directory, &one].as_slice(),
        ),
        (
            "a module of nothing",
            named(&[("Nothing", 0)]),
            &[&directory, &one, &Node::stream("Nothing", &[1, 0, 0xb0, 0])],
        ),
        (
            "a module that copies from before its start",
            named(&[("Early", 0)]),
            &[
                &directory,
                &one,
                &Node::stream("Early", &[1, 2, 0xb0, 1, 0, 0]),
            ],
        ),
        (
            "a module whose last chunk is longer than what its stream holds of it",
            named(&[("Cut", 0)]),
            &[&directory, &one, &cut],
        ),
        (
            "a cache naming a stream the document does not hold",
            named(&[("One", 0), ("Two", 0)]),
            &[&one],
        ),
        (
            "a cache that names no module, beside no directory",
            minimal_vba_project_stream().to_vec(),
            &[&one],
        ),
    ] {
        assert_eq!(
            limits(&cache, streams),
            incomplete_for("damaged-structure"),
            "{REQUIREMENT}: {what}"
        );
    }
}

fn plain(text: &[u8]) -> WordBasicMacro {
    WordBasicMacro {
        text: text.to_vec(),
        key: 0,
    }
}

fn enciphered(text: &[u8], key: u8) -> WordBasicMacro {
    WordBasicMacro {
        text: text.to_vec(),
        key,
    }
}

fn word_file(stream: &[u8]) -> Vec<u8> {
    ole2_document(&[Node::stream("WordDocument", stream)])
}

#[test]
fn a_macro_whose_source_a_database_trusts_keeps_what_signatures_of_one_body_find_in_it() {
    const REQUIREMENT: &str =
        "A Macro Whose Source A Database Trusts Keeps What Signatures Of One Body Find In It";
    let stream =
        word_document_with_macros(WordVersion::Six, &[], &[enciphered(FIRST_AS_WRITTEN, 0x5a)]);
    let document = word_file(&stream);
    let of_one_body: &[&str] = &["Test.AnyKind.UNOFFICIAL", "Test.InDocuments.UNOFFICIAL"];

    for (trusted, reported) in [
        (FIRST_AS_WRITTEN, of_one_body),
        (SECOND_AS_WRITTEN, &FOUND_IN_THE_FIRST),
        (&document, &[]),
    ] {
        let (directory, compiled) = databases_with(
            "ole2-trusted-macro",
            &[
                ("macros.ndb", MACRO_PATTERNS),
                ("macros.ldb", LOGICAL_MACRO_PATTERNS),
                ("macros.fp", &md5_line(trusted, "Test.Listed")),
                ("archives.ftm", ARCHIVE_TYPE),
            ],
        );
        let scans = MacroScans {
            directory,
            compiled,
        };

        assert_eq!(scans.detected(&document), reported, "{REQUIREMENT}");
        let first_match = scans.verdict_and_limits(&document, &[]).0;
        let verdict = if reported.is_empty() {
            "clean"
        } else {
            "detected"
        };
        assert_eq!(first_match, verdict, "{REQUIREMENT}");
    }
}

#[test]
fn the_macros_of_a_word_6_or_95_document_are_matched_deciphered() {
    const REQUIREMENT: &str = "The Macros Of A Word 6 Or 95 Document Are Matched Deciphered";
    const COMMANDS_BEFORE_THE_TABLE: &[&[u8]] = &[
        &[],
        &[0x03, 1, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 0],
        &[0x03, 0, 1, 8, 8, 8, 8, 8],
        &[0x03, 0, 0, 2, 1, 8, 8, 8, 8, 8],
        &[0x05, 1, 0, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6],
        &[0x10, 5, 0, 2, b'a', b'b', 0, 0],
        &[0x10, 0xff, 0xff, 5, 0, 1, b'a', 0, 0, 0, 0],
        &[0x10, 0, 0],
        &[0x10, 0, 0x80],
        &[0x11, 2, 0, 0, 0, 1, b'a', 0, 1, 0, 1, b'b', 0],
    ];
    let hashes = md5_line(FIRST_AS_WRITTEN, "Test.WholeMacro");
    let scans = MacroScans::with_hashes("ole2-word-6-macros", &hashes);

    for before_the_table in COMMANDS_BEFORE_THE_TABLE {
        let stream = word_document_with_macros(
            WordVersion::Six,
            before_the_table,
            &[
                enciphered(FIRST_AS_WRITTEN, 0x5a),
                enciphered(SECOND_AS_WRITTEN, 0xc3),
            ],
        );
        assert_eq!(
            scans.detected(&word_file(&stream)),
            found_in(true, true),
            "{REQUIREMENT}: behind {before_the_table:02x?}"
        );
    }
    let stream = word_document_with_macros(
        WordVersion::NinetySeven,
        &[],
        &[enciphered(FIRST_AS_WRITTEN, 9)],
    );
    assert_eq!(
        scans.detected(&word_file(&stream)),
        found_in(true, false),
        "{REQUIREMENT}: whatever version the document says it is of"
    );
    let stream = word_document_with_macros(WordVersion::Six, &[], &[plain(FIRST_AS_WRITTEN)]);
    let twice = scans.detected(&word_file(&stream));
    assert_eq!(twice, found_in(true, false), "{REQUIREMENT}: without a key");
    let stream = word_document_with_macros(
        WordVersion::Six,
        &[],
        &[
            enciphered(FIRST_AS_WRITTEN, 7),
            enciphered(SECOND_AS_WRITTEN, 7),
        ],
    );
    let folders = [
        Node::stream("WordDocument", &stream),
        Node::stream("WordDocument", &[]),
    ]
    .map(|document| Node::storage("S", vec![document]));
    let size_of: [fn(u32, usize) -> u32; 2] =
        [
            A_BYTE_LESS_EACH,
            |size, number| if number == 0 { size - 1 } else { size },
        ];
    for size_of in size_of {
        let document = sharing_the_first_stream_named("WordDocument", &folders, 5, size_of);
        assert_eq!(
            scans.detected(&document),
            found_in(true, true),
            "{REQUIREMENT}: listed twice, once cut short"
        );
    }
}

#[test]
fn a_command_table_whose_place_passes_the_largest_number_starts_from_the_first_byte() {
    const REQUIREMENT: &str =
        "A Command Table Whose Place Passes The Largest Number Starts From The First Byte";
    const COMMANDS_PLACE_AT: usize = 0x118;
    let scans = MacroScans::of("ole2-word-6-wrapped-place");
    for version in [0x65_u8, 0xc1] {
        let table = macro_table(1, &macro_entry(9, FIRST_AS_WRITTEN.len(), 0x500));
        let key_assignments = [0x03, 0, version, 0];
        let table_at = 4 + usize::from(version) * 4;
        let mut stream = vec![0; 0x500];
        stream[..4].copy_from_slice(&key_assignments);
        stream[table_at..table_at + table.len()].copy_from_slice(&table);
        stream[COMMANDS_PLACE_AT..COMMANDS_PLACE_AT + 8]
            .copy_from_slice(&[0xff, 0xff, 0xff, 0xff, 0, 8, 0, 0]);
        stream.extend(FIRST_AS_WRITTEN.iter().map(|byte| byte ^ 9));
        assert_eq!(
            scans.detected(&word_file(&stream)),
            found_in(true, false),
            "{REQUIREMENT}: version {version:#x}"
        );
    }
}

const TOOLBARS: [u8; 13] = [0x12, 3, 0, 6, 0x12, 0, 0x0e, 0, 1, 0, 1, 0, 0x40];

fn commands_of_a_word_6_document_are_judged_by_what_they_hold(
    requirement: &str,
    scans: &MacroScans,
) {
    let limits = |stream: &[u8]| scans.verdict_and_limits(&word_file(stream), &[]);
    let mut ending_before_their_place = word_document_stream(WordVersion::Six, &[0xff, 0x40], &[]);
    ending_before_their_place[0x11c..0x120].fill(0xff);
    assert_eq!(
        limits(&ending_before_their_place),
        incomplete_for("damaged-structure"),
        "{requirement}: commands that end before their place"
    );
    for (what, table) in [
        ("an empty macro", macro_table(1, &macro_entry(0, 0, 0x300))),
        (
            "what looks like a table longer than the commands",
            macro_table(9, &macro_entry(7, 8, 0x300)),
        ),
    ] {
        let commands = [&[0xff], TOOLBARS.as_slice(), &table].concat();
        assert_eq!(
            limits(&word_document_stream(
                WordVersion::Six,
                &commands,
                &[0; 512]
            )),
            whole(),
            "{requirement}: toolbars before {what}"
        );
    }
}

#[test]
fn a_macro_of_a_word_6_or_95_document_that_is_not_read_is_named() {
    const REQUIREMENT: &str = "A Macro Of A Word 6 Or 95 Document That Is Not Read Is Named";
    let scans = MacroScans::of("ole2-word-6-named");
    let limits = |stream: &[u8]| scans.verdict_and_limits(&word_file(stream), &[]);
    let harmless = b"Sub MAIN\r\nEnd Sub\r\n";
    let past_the_end = macro_table(1, &macro_entry(7, 1 << 20, 0x500));
    let table_cut_short = macro_table(3, &macro_entry(7, 8, 0x500));
    let unknown_commands = [0x77, 1, 2, 3];
    let there = macro_entry(7, 8, 0x300);
    let behind_toolbars = [
        macro_table(1, &there),
        macro_table(2, &[macro_entry(0, 0, 0), there].concat()),
        macro_table(2, &[macro_entry(0, 5, 1 << 20), there].concat()),
        macro_table(1, &macro_entry(7, 8, 0x20)),
    ]
    .map(|table| [&TOOLBARS, table.as_slice()].concat());

    for version in [WordVersion::Six, WordVersion::NinetySeven] {
        assert_eq!(
            limits(&word_document_without_macros(version)),
            whole(),
            "{REQUIREMENT}: {version:?} without macros"
        );
        assert_eq!(
            limits(&word_document_stream(
                version,
                &[&[0xff], TOOLBARS.as_slice()].concat(),
                &[0; 512]
            )),
            whole(),
            "{REQUIREMENT}: {version:?} with toolbars of its own"
        );
        let with_one = word_document_with_macros(version, &[], &[enciphered(harmless, 7)]);
        assert_eq!(
            limits(&with_one),
            whole(),
            "{REQUIREMENT}: {version:?} with one macro"
        );
        let expected = match version {
            WordVersion::Six => incomplete_for("damaged-structure"),
            WordVersion::NinetySeven => whole(),
        };
        for (what, commands) in [
            ("a macro past the document's end", past_the_end.as_slice()),
            ("a table cut short", &table_cut_short),
            ("commands of no known kind", &unknown_commands),
            ("a macro listed behind the toolbars", &behind_toolbars[0]),
            (
                "a macro listed behind the toolbars and an empty one",
                &behind_toolbars[1],
            ),
            (
                "a macro listed behind the toolbars and one past the end",
                &behind_toolbars[2],
            ),
            (
                "a macro behind the toolbars that lies among the first numbers",
                &behind_toolbars[3],
            ),
        ] {
            let commands = [&[0xff], commands].concat();
            assert_eq!(
                limits(&word_document_stream(version, &commands, &[])),
                expected,
                "{REQUIREMENT}: {version:?}, {what}"
            );
        }
    }

    let commands = [&[0xff], past_the_end.as_slice()].concat();
    let mut of_the_first_word_97 = word_document_stream(WordVersion::NinetySeven, &commands, &[]);
    of_the_first_word_97[2..4].copy_from_slice(&0xc0_u16.to_le_bytes());
    assert_eq!(
        limits(&of_the_first_word_97),
        whole(),
        "{REQUIREMENT}: the first version of Word 97"
    );
    commands_of_a_word_6_document_are_judged_by_what_they_hold(REQUIREMENT, &scans);
    let past_the_commands = word_document_stream(WordVersion::Six, &[0xff, 5, 0, 0], &past_the_end);
    assert_eq!(
        limits(&past_the_commands),
        whole(),
        "{REQUIREMENT}: a table past the end of the commands"
    );

    let readable_beside_it = [
        macro_entry(0, 1 << 20, 0x500).as_slice(),
        &macro_entry(0, FIRST_AS_WRITTEN.len(), 0x400 + 4 + 48),
    ]
    .concat();
    let commands = [&[0xff], macro_table(2, &readable_beside_it).as_slice()].concat();
    let stream = word_document_stream(WordVersion::Six, &commands, FIRST_AS_WRITTEN);
    assert_eq!(
        scans.detected(&word_file(&stream)),
        found_in(true, false),
        "{REQUIREMENT}: the macro beside it is matched"
    );
}

#[test]
fn a_module_or_macro_past_a_limit_names_that_limit() {
    const REQUIREMENT: &str = "A Module Or Macro Past A Limit Names That Limit";
    const LARGEST_FILE: &str = "--limits.file-size=100KiB";
    let scans = MacroScans::of("ole2-macros-past-a-limit");
    let spaces = vec![b' '; 256 * 1024 + 9];
    let cache = vba_project_stream_caching(CacheNumbers::LittleEndian, &[("One", 0)]);
    let project = project_compiled_as(&cache, vec![Node::stream("One", &compressed(&spaces))]);
    let found_first = [FIRST_AS_WRITTEN, &spaces].concat();
    let found_last = [&spaces, FIRST_AS_WRITTEN].concat();
    for (source, verdict) in [(&found_first, "detected"), (&found_last, "incomplete")] {
        let module = Node::stream("One", &compressed(source));
        let project = project_compiled_as(&cache, vec![module]);
        let (found, limits) = scans.verdict_and_limits(&project, &[LARGEST_FILE]);
        assert_eq!(found, verdict, "{REQUIREMENT}: what fits is matched");
        assert_eq!(limits, ["file-size"], "{REQUIREMENT}: the rest is named");
    }
    let mut on_a_window = FIRST_AS_WRITTEN.to_vec();
    on_a_window.extend((on_a_window.len()..3 * WINDOW).map(|at| b"ab cd"[at * at % 97 % 5]));
    let past_the_largest_module = objects(
        &scans.directory,
        &scans.compiled.image,
        &project_compiled_as(&cache, vec![Node::stream("One", &compressed(&on_a_window))]),
        &["--max-vba-module-size", "4097"],
    );
    assert_eq!(
        past_the_largest_module[0]["limits"],
        serde_json::json!(["vba-module-size"]),
        "{REQUIREMENT}: the largest module decompressed"
    );
    assert!(
        !detections(&past_the_largest_module[0]).is_empty(),
        "{REQUIREMENT}: what fits of the largest module is matched"
    );
    assert!(project.len() < 100 * 1024);
    assert_eq!(
        scans.verdict_and_limits(&project, &[]),
        whole(),
        "{REQUIREMENT}: a module within them"
    );
    assert_eq!(
        scans.verdict_and_limits(&project, &[LARGEST_FILE]),
        incomplete_for("file-size"),
        "{REQUIREMENT}: a module"
    );
    let stream = word_document_with_macros(WordVersion::Six, &[], &[enciphered(&spaces, 7)]);
    let (verdict, limits) = scans.verdict_and_limits(&word_file(&stream), &[LARGEST_FILE]);
    assert_eq!(verdict, "incomplete", "{REQUIREMENT}: a macro");
    assert!(
        limits.contains(&"file-size".to_owned()),
        "{REQUIREMENT}: a macro: {limits:?}"
    );
    a_module_refused_its_memory_names_it(REQUIREMENT, &scans);
}

fn a_module_refused_its_memory_names_it(requirement: &str, scans: &MacroScans) {
    let document = modules_at_many_places();
    let within = |memory: &str| {
        scans.verdict_and_limits(
            &document,
            &[
                &format!("--memory.container-reading={memory}"),
                "--limits.scan-work=600000ms",
            ],
        )
    };
    assert_eq!(within("8MiB"), whole(), "{requirement}: enough memory");
    assert_eq!(
        within("95KiB"),
        incomplete_for("container-reading"),
        "{requirement}: too little to open every module again"
    );
}

fn modules_at_many_places() -> Vec<u8> {
    const STREAMS: usize = 100;
    const PLACES: usize = 9;
    let a_window_ending_in_the_next_ones_mark = {
        let copied = u16::try_from(WINDOW - 2 - 3).unwrap().to_le_bytes();
        [1, 4, 0xb0, 2, b'a', copied[0], copied[1]]
    };
    let modules = [
        a_window_ending_in_the_next_ones_mark
            .repeat(PLACES)
            .as_slice(),
        &compressed(b"abc"),
    ]
    .concat();
    let names: Vec<String> = (0..STREAMS).map(|number| format!("M{number}")).collect();
    let caches = (0..PLACES).map(|place| {
        let place = u32::try_from(place * a_window_ending_in_the_next_ones_mark.len()).unwrap();
        let listed: Vec<(&str, u32)> = names.iter().map(|name| (name.as_str(), place)).collect();
        Node::stream(
            "_VBA_PROJECT",
            &vba_project_stream_caching(CacheNumbers::LittleEndian, &listed),
        )
    });
    let held = caches
        .chain(names.iter().map(|name| Node::stream(name, &modules)))
        .collect();
    ole2_document(&[Node::storage("VBA", held)])
}

#[test]
fn every_form_a_performance_cache_is_written_in_leads_to_its_modules() {
    const REQUIREMENT: &str = "Every Form A Performance Cache Is Written In Leads To Its Modules";
    const BETWEEN_RUNS: [[u8; 20]; 2] = [
        [
            0x00, 0x01, 0x0d, 0x45, 0x2e, 0xe1, 0xe0, 0x8f, 0x10, 0x1a, 0x85, 0x2e, 0x02, 0x60,
            0x8c, 0x4d, 0x0b, 0xb4, 0x00, 0x00,
        ],
        [
            0x00, 0x00, 0xe1, 0x2e, 0x45, 0x0d, 0x8f, 0xe0, 0x1a, 0x10, 0x85, 0x2e, 0x02, 0x60,
            0x8c, 0x4d, 0x0b, 0xb4, 0x00, 0x00,
        ],
    ];
    const ENDED_BY_NO_LENGTH: [u8; 12] = [0xff; 12];
    let scans = MacroScans::of("ole2-forms-of-a-cache");
    let first = Node::stream("One", &compressed(FIRST_AS_WRITTEN));
    let second = Node::stream("Two", &compressed(SECOND_AS_WRITTEN));
    let both = || vec![first.clone(), second.clone()];
    let assert_both = |cache: &CacheOfModules, form: &str| {
        assert_eq!(
            scans.detected(&project_compiled_as(&cache.stream(), both())),
            found_in(true, true),
            "{REQUIREMENT}: {:?}, {form}",
            cache.numbers
        );
    };
    for numbers in [CacheNumbers::LittleEndian, CacheNumbers::BigEndian] {
        let cache = || CacheOfModules::naming(numbers, &[("One", 0), ("Two", 0)]);
        for reference in ["*\\G{0}", "*\\h{0}", "*\\C{0}", "*\\d{0}"] {
            let mut of_one_reference = cache();
            of_one_reference.runs = vec![RunOfReferences::to(&[reference, reference], numbers)];
            assert_both(&of_one_reference, reference);
        }
        let holding_the_mark = || {
            let mut run = RunOfReferences::to(&["*\\G{0}"], numbers);
            run.references[0].extend_from_slice(&[0xff; 4]);
            run
        };
        for between in [&[], BETWEEN_RUNS[0].as_slice(), &BETWEEN_RUNS[1]] {
            for ends_with in [[0; 12], ENDED_BY_NO_LENGTH] {
                let mut of_two_runs = cache();
                of_two_runs.runs[0].ends_with = ends_with;
                of_two_runs.runs[0].before_the_next = between.to_vec();
                of_two_runs.runs.push(holding_the_mark());
                assert_both(&of_two_runs, "two runs of references");
            }
        }
        let mut at_an_odd_place = cache();
        at_an_odd_place.zeros_before_the_mark += 1;
        assert_both(&at_an_odd_place, "a mark at an odd place");
        let mut with_lengths = cache();
        with_lengths.before_the_count = [Some(vec![3; 5]), Some(vec![4; 6])];
        assert_both(&with_lengths, "lengths before the count");
        let mut with_longer_modules = cache();
        with_longer_modules.modules[0].name_again = vec![b'x'; 9];
        with_longer_modules.modules[0].in_the_longer_form = true;
        with_longer_modules.modules[0].eights_before_the_offset = 3;
        assert_both(&with_longer_modules, "a module of the longer form");
    }
}

#[test]
fn a_modules_stream_is_found_by_the_name_its_cache_writes() {
    const REQUIREMENT: &str = "A Module's Stream Is Found By The Name Its Cache Writes";
    let scans = MacroScans::of("ole2-names-in-a-cache");
    let detected = |numbers, names: &[&[u8]], streams: &[(&str, &[u8])]| {
        let mut cache = CacheOfModules::naming(numbers, &vec![("", 0); names.len()]);
        for (module, name) in cache.modules.iter_mut().zip(names) {
            module.name = name.to_vec();
        }
        let streams = streams
            .iter()
            .map(|(name, source)| Node::stream(name, &compressed(source)))
            .collect();
        scans.detected(&project_compiled_as(&cache.stream(), streams))
    };
    let little = |name: &str| CacheNumbers::LittleEndian.text(name);
    for (numbers, name, stream) in [
        (CacheNumbers::LittleEndian, little("oNE"), "One"),
        (CacheNumbers::LittleEndian, little("\u{5}One"), "\u{5}One"),
        (CacheNumbers::LittleEndian, little("\u{e9}"), "_aaaaa_"),
        (
            CacheNumbers::LittleEndian,
            little("\u{e9}t\u{e9}"),
            "_aaaaa_t_aaaaa_",
        ),
        (CacheNumbers::LittleEndian, little("\u{41f}"), "_eapaa_"),
        (
            CacheNumbers::LittleEndian,
            [little("One"), vec![b'x']].concat(),
            "One",
        ),
        (CacheNumbers::BigEndian, b"\x1c\x04".to_vec(), "_eamaa__4_"),
        (CacheNumbers::BigEndian, b"\x1c\xe9".to_vec(), "_jopaa_"),
        (CacheNumbers::BigEndian, b"On\xe9".to_vec(), "On"),
    ] {
        assert_eq!(
            detected(numbers, &[&name], &[(stream, FIRST_AS_WRITTEN)]),
            found_in(true, false),
            "{REQUIREMENT}: {name:02x?} as {stream:?}"
        );
    }
    for unusable in [&[0, 0, b'O', 0][..], &[], b"x"] {
        assert_eq!(
            detected(
                CacheNumbers::LittleEndian,
                &[unusable, &little("Gone"), &little("Two")],
                &[("_0_o", FIRST_AS_WRITTEN), ("Two", SECOND_AS_WRITTEN)]
            ),
            found_in(false, true),
            "{REQUIREMENT}: a name that leads nowhere takes no other module with it: {unusable:02x?}"
        );
    }
}

#[test]
fn a_module_or_macro_is_judged_as_an_object_inside_its_document() {
    const REQUIREMENT: &str = "A Module Or Macro Is Judged As An Object Inside Its Document";
    let marker = lowercase_hex(b"CMD.EXE");
    let length = FIRST_AS_WRITTEN.len();
    let from_the_end = length
        - FIRST_AS_WRITTEN
            .windows(7)
            .position(|bytes| bytes == b"CMD.EXE")
            .unwrap();
    let from_the_start = length - from_the_end;
    let logical: String = [
        ("InOle2", "Container:CL_TYPE_MSOLE2,"),
        ("InZip", "Container:CL_TYPE_ZIP,"),
        ("BelowOle2", "Intermediates:CL_TYPE_MSOLE2,"),
        (
            "BelowOle2InZip",
            "Intermediates:CL_TYPE_ZIP>CL_TYPE_MSOLE2,",
        ),
        ("OfItsLength", &format!("FileSize:{length}-{length},")),
    ]
    .iter()
    .map(|(name, wanted)| format!("Test.{name};Engine:81-255,{wanted}Target:2;0;{marker}\n"))
    .chain([format!(
        "Test.EndLogical;Engine:81-255,Target:2;0;EOF-{from_the_end}:{marker}\n"
    )])
    .collect();
    let patterns = format!(
        "Test.FromTheStart:2:{from_the_start}:{marker}\nTest.FromTheEnd:2:EOF-{from_the_end}:{marker}\nTest.FromTheEndOfAnyKind:0:EOF-{from_the_end},9:{marker}\n"
    );
    let (directory, compiled) = databases_with(
        "ole2-macros-inside-their-document",
        &[
            ("places.ndb", &patterns),
            ("containers.ldb", &logical),
            ("zip.ftm", "0:0:504b0304:ZIP:CL_TYPE_ANY:CL_TYPE_ZIP\n"),
        ],
    );
    let detected = |document: &[u8]| {
        let mut names = detections(&objects(&directory, &compiled.image, document, &[])[0]);
        names.sort();
        names.dedup();
        names
    };
    let cache = vba_project_stream_caching(CacheNumbers::LittleEndian, &[("One", 0)]);
    let project = project_compiled_as(
        &cache,
        vec![Node::stream("One", &compressed(FIRST_AS_WRITTEN))],
    );
    let word = word_file(&word_document_with_macros(
        WordVersion::Six,
        &[],
        &[enciphered(FIRST_AS_WRITTEN, 7)],
    ));
    for (what, document) in [("a module", &project), ("a macro", &word)] {
        assert_eq!(
            detected(document),
            [
                "Test.BelowOle2.UNOFFICIAL",
                "Test.FromTheStart.UNOFFICIAL",
                "Test.InOle2.UNOFFICIAL",
                "Test.OfItsLength.UNOFFICIAL"
            ],
            "{REQUIREMENT}: {what}"
        );
        let mut in_an_archive: Vec<String> = objects(
            &directory,
            &compiled.image,
            &zip_archive(&[Member::stored("held", document)]),
            &[],
        )
        .iter()
        .flat_map(detections)
        .collect();
        in_an_archive.sort();
        in_an_archive.dedup();
        assert_eq!(
            in_an_archive,
            [
                "Test.BelowOle2.UNOFFICIAL",
                "Test.BelowOle2InZip.UNOFFICIAL",
                "Test.FromTheStart.UNOFFICIAL",
                "Test.InOle2.UNOFFICIAL",
                "Test.OfItsLength.UNOFFICIAL"
            ],
            "{REQUIREMENT}: {what} in an archive"
        );
    }
}

#[test]
fn a_stream_whose_modules_no_text_and_no_cache_gives_is_named() {
    const REQUIREMENT: &str = "A Stream Whose Modules No Text And No Cache Gives Is Named";
    let scans = MacroScans::of("ole2-modules-nobody-gives");
    let one = Node::stream("One", &compressed(HARMLESS_SOURCE));
    let limits = |document: &[u8]| scans.verdict_and_limits(document, &[]);
    let naming = |modules: &[(&str, u32)]| {
        Node::stream("dir", &compressed(&dir_stream_naming_streams_at(modules)))
    };
    let of_no_module = minimal_vba_project_stream();
    let counting_none = vba_project_stream_caching(CacheNumbers::LittleEndian, &[]);
    for (what, directory) in [
        ("no container", Node::stream("dir", b"nothing here")),
        ("empty", Node::stream("dir", &[])),
        ("naming no module", naming(&[])),
        ("naming another module", naming(&[("Two", 0)])),
    ] {
        let two = Node::stream("Two", &compressed(HARMLESS_SOURCE));
        for cache in [of_no_module.as_slice(), &counting_none, &[]] {
            let streams = vec![one.clone(), two.clone(), directory.clone()];
            assert_eq!(
                limits(&project_compiled_as(cache, streams)),
                incomplete_for("damaged-structure"),
                "{REQUIREMENT}: beside a `dir` stream {what}"
            );
        }
    }
    let of_two = vba_project_stream_caching(CacheNumbers::LittleEndian, &[("One", 0), ("Gone", 0)]);
    let its_code = Node::stream("__SRP_0", &[7; 90]);
    assert_eq!(
        limits(&project_compiled_as(
            &of_two,
            vec![one.clone(), its_code, naming(&[("One", 0)])]
        )),
        whole(),
        "{REQUIREMENT}: a project whose text gives every stream"
    );
    let two = Node::stream("Two", &compressed(HARMLESS_SOURCE));
    for (what, cache, streams) in [
        (
            "one stream that the text gives and one that the cache gives",
            of_two.as_slice(),
            vec![one.clone(), two, naming(&[("Two", 0)])],
        ),
        ("no stream but its own", &of_no_module, vec![naming(&[])]),
        (
            "an empty stream",
            &of_no_module,
            vec![Node::stream("One", &[])],
        ),
    ] {
        assert_eq!(
            limits(&project_compiled_as(cache, streams)),
            whole(),
            "{REQUIREMENT}: a project of {what}"
        );
    }
    assert_eq!(
        limits(&ole2_document(&[
            Node::storage(
                "VBA",
                vec![
                    Node::stream("_VBA_PROJECT", &of_no_module),
                    one.clone(),
                    naming(&[("One", 0)])
                ]
            ),
            Node::storage(
                "Other",
                vec![Node::stream("_VBA_PROJECT", &of_no_module), one.clone()]
            ),
        ])),
        incomplete_for("damaged-structure"),
        "{REQUIREMENT}: a project beside one whose text gives its modules"
    );
}

fn with_an_entry_nothing_leads_to(nodes: &[Node], name: &str) -> Vec<u8> {
    const LINKS: [usize; 3] = [68, DIRECTORY_RIGHT_FIELD, DIRECTORY_CHILD_FIELD];
    let (mut document, layout) = ole2_document_with_layout(nodes);
    let taken_out = index_of_the_entry(&document, layout, name);
    let after_it = entry_field(&document, layout, taken_out, DIRECTORY_RIGHT_FIELD);
    for index in 0..8 {
        for field in LINKS {
            if entry_field(&document, layout, index, field) == u32::try_from(taken_out).unwrap() {
                set_entry_field(&mut document, layout, index, field, after_it);
            }
        }
    }
    document
}

type NothingLeadsTo = (&'static str, Vec<Node>, &'static str, bool);

fn projects_with_an_entry_nothing_leads_to() -> Vec<NothingLeadsTo> {
    let cache = Node::stream(
        "_VBA_PROJECT",
        &vba_project_stream_caching(CacheNumbers::LittleEndian, &[("One", 0)]),
    );
    let empty_cache = Node::stream("_VBA_PROJECT", &minimal_vba_project_stream());
    let one = Node::stream("One", &compressed(HARMLESS_SOURCE));
    let directory = Node::stream(
        "dir",
        &compressed(&dir_stream_naming_streams_at(&[("One", 0)])),
    );
    let two = Node::stream("Two", &compressed(HARMLESS_SOURCE));
    let both = [("One", 0), ("Two", 0)];
    let cache_of_two = Node::stream(
        "_VBA_PROJECT",
        &vba_project_stream_caching(CacheNumbers::LittleEndian, &both),
    );
    let directory_of_two = Node::stream("dir", &compressed(&dir_stream_naming_streams_at(&both)));
    let empty = Node::stream("Two", &[]);
    let counting_none = Node::stream(
        "_VBA_PROJECT",
        &vba_project_stream_caching(CacheNumbers::LittleEndian, &[]),
    );
    let project = |held: &[&Node]| {
        let held = held.iter().copied().cloned().collect();
        vec![Node::stream("Plain", b"hello"), Node::storage("VBA", held)]
    };
    vec![
        ("a project", project(&[&cache, &one]), "VBA", true),
        (
            "a project whose text gives its modules",
            project(&[&cache, &one, &directory]),
            "VBA",
            false,
        ),
        (
            "a project whose text gives one of two modules",
            project(&[&cache, &one, &two, &directory]),
            "VBA",
            true,
        ),
        (
            "a project whose text gives its modules, beside an empty stream",
            project(&[&cache, &one, &empty, &directory]),
            "VBA",
            false,
        ),
        (
            "a module that its cache names",
            project(&[&cache, &one]),
            "One",
            true,
        ),
        (
            "a module that its cache and its text name",
            project(&[&cache, &one, &directory]),
            "One",
            true,
        ),
        (
            "one of the two modules that its cache and its text name",
            project(&[&cache_of_two, &one, &two, &directory_of_two]),
            "Two",
            true,
        ),
        (
            "a stream beside a project that was read whole",
            project(&[&cache, &one, &two, &directory]),
            "Two",
            false,
        ),
        ("a cache", project(&[&one, &cache]), "_VBA_PROJECT", true),
        (
            "a cache that counts no module, beside a stream",
            project(&[&one, &counting_none]),
            "_VBA_PROJECT",
            false,
        ),
        (
            "a cache that names no module",
            project(&[&one, &empty_cache, &directory]),
            "_VBA_PROJECT",
            false,
        ),
    ]
}

#[test]
fn a_project_or_word_document_no_storage_leads_to_is_named() {
    const REQUIREMENT: &str = "A Project Or Word Document No Storage Leads To Is Named";
    let scans = MacroScans::of("ole2-macros-nothing-leads-to");
    let limits = |document: &[u8]| scans.verdict_and_limits(document, &[]);
    let plain_stream = Node::stream("Plain", b"hello");
    let word = |stream: &[u8]| vec![plain_stream.clone(), Node::stream("WordDocument", stream)];
    let with_a_macro =
        word_document_with_macros(WordVersion::Six, &[], &[enciphered(HARMLESS_SOURCE, 7)]);
    let of_word_documents = [
        (
            "a Word document with a macro",
            word(&with_a_macro),
            "WordDocument",
            true,
        ),
        (
            "a Word document without one",
            word(&word_document_without_macros(WordVersion::Six)),
            "WordDocument",
            false,
        ),
    ];
    for (what, nodes, name, is_named) in projects_with_an_entry_nothing_leads_to()
        .into_iter()
        .chain(of_word_documents)
    {
        let expected = if is_named {
            incomplete_for("damaged-structure")
        } else {
            whole()
        };
        assert_eq!(
            limits(&with_an_entry_nothing_leads_to(&nodes, name)),
            expected,
            "{REQUIREMENT}: {what}"
        );
    }
}

fn a_stream_in_the_open() -> Node {
    Node::stream("Open", &[MEMBER_BODY, b" stands in the open"].concat())
}

fn word_document_of_overlapping_macros(lists: usize, bytes: usize) -> Vec<u8> {
    let place = 0x400 + 4 + lists * 24;
    let entries: Vec<[u8; 24]> = (0..lists)
        .map(|at| macro_entry(9, bytes - at, place + at))
        .collect();
    let commands = [&[0xff], macro_table(lists, &entries.concat()).as_slice()].concat();
    word_document_stream(WordVersion::Six, &commands, &vec![b'a'; bytes])
}

fn overlapping_macros(lists: usize, bytes: usize) -> Vec<u8> {
    let document = word_document_of_overlapping_macros(lists, bytes);
    ole2_document(&[
        a_stream_in_the_open(),
        Node::stream("WordDocument", &document),
    ])
}

fn overlapping_modules(places: u32, bytes: usize) -> Vec<u8> {
    let at: Vec<(&str, u32)> = (0..places).map(|at| ("One", at)).collect();
    let cache = vba_project_stream_caching(CacheNumbers::LittleEndian, &at);
    ole2_document(&[
        a_stream_in_the_open(),
        Node::storage(
            "VBA",
            vec![
                Node::stream("_VBA_PROJECT", &cache),
                Node::stream("One", &vec![0; bytes]),
            ],
        ),
    ])
}

fn streams_each_a_byte_shorter(name: &str, contents: &[u8]) -> Vec<u8> {
    const STORAGES: usize = 100;
    let mut nodes = vec![a_stream_in_the_open()];
    nodes.extend((0..STORAGES).map(|number| {
        let contents = if number == 0 { contents } else { &[] };
        Node::storage(&format!("S{number}"), vec![Node::stream(name, contents)])
    }));
    let entries = 2 * STORAGES + 2;
    sharing_the_first_stream_named(name, &nodes, entries, A_BYTE_LESS_EACH)
}

fn a_word_document_in_the_sectors_of_another() -> Vec<u8> {
    let mut inside_another = overlapping_macros(8, 60_000);
    let (_, layout) = ole2_document_with_layout(&[a_stream_in_the_open(), a_stream_in_the_open()]);
    let entries = entries_named(&inside_another, layout, 3, "WordDocument");
    assert_eq!(entries.len(), 1);
    let open = entries_named(&inside_another, layout, 3, "Open")[0];
    let of_the_first = directory_entry_offset(layout, entries[0]);
    let entry = inside_another[of_the_first..of_the_first + 128].to_vec();
    let start = entry_field(&inside_another, layout, entries[0], DIRECTORY_START_FIELD);
    let size = entry_field(&inside_another, layout, entries[0], DIRECTORY_SIZE_FIELD);
    let of_the_open = directory_entry_offset(layout, open);
    inside_another[of_the_open..of_the_open + 66].copy_from_slice(&entry[..66]);
    set_entry_field(
        &mut inside_another,
        layout,
        open,
        DIRECTORY_START_FIELD,
        start + 1,
    );
    set_entry_field(
        &mut inside_another,
        layout,
        open,
        DIRECTORY_SIZE_FIELD,
        size - 512,
    );
    inside_another
}

fn modules_each_starting_a_sector_later(storages: u32) -> Vec<u8> {
    const SECTOR: usize = 512;
    const SECTORS: usize = 128;
    let chunk_header: u16 = 0xb000 | u16::try_from(SECTOR - 3).unwrap();
    let copied = WINDOW - 451;
    let tokens = [
        &[2, b'a'][..],
        &u16::try_from(copied - 3).unwrap().to_le_bytes(),
        &[b'a'; 6],
        &[&[0][..], &[b'a'; 8]].concat().repeat(SECTOR / 9),
    ]
    .concat();
    let sector = [&[1][..], &chunk_header.to_le_bytes(), &tokens[..SECTOR - 3]].concat();
    let module = [sector.repeat(SECTORS).as_slice(), &compressed(b"abc")].concat();
    let cache = vba_project_stream_caching(CacheNumbers::LittleEndian, &[("One", 0)]);
    let nodes: Vec<Node> = (0..storages)
        .map(|number| {
            let module: &[u8] = if number == 0 { &module } else { &[] };
            let held = vec![
                Node::stream("_VBA_PROJECT", &cache),
                Node::stream("One", module),
            ];
            Node::storage(&format!("S{number}"), held)
        })
        .collect();
    let (mut document, layout) = ole2_document_with_layout(&nodes);
    let entries = usize::try_from(3 * storages + 1).unwrap();
    let modules = entries_named(&document, layout, entries, "One");
    let (start, size) = modules
        .iter()
        .map(|entry| {
            (
                entry_field(&document, layout, *entry, DIRECTORY_START_FIELD),
                entry_field(&document, layout, *entry, DIRECTORY_SIZE_FIELD),
            )
        })
        .max_by_key(|(_, size)| *size)
        .unwrap();
    for (later, entry) in (0..).zip(modules) {
        let shorter = size - later * u32::try_from(SECTOR).unwrap();
        set_entry_field(
            &mut document,
            layout,
            entry,
            DIRECTORY_START_FIELD,
            start + later,
        );
        set_entry_field(&mut document, layout, entry, DIRECTORY_SIZE_FIELD, shorter);
    }
    document
}

fn what_lies_beside_macros_is_scanned_when_their_work_ends(requirement: &str, scans: &MacroScans) {
    let input = scans.directory.join("scanned");
    let held = word_file(&word_document_of_overlapping_macros(20_000, 200_000));
    for (what, document, names) in [
        (
            "in a compound document",
            ole2_document(&[
                Node::stream("A", FIRST_AS_WRITTEN),
                Node::stream("Held", &held),
                Node::stream("Z", SECOND_AS_WRITTEN),
            ]),
            ["Test.Before.UNOFFICIAL", "Test.Behind.UNOFFICIAL"].as_slice(),
        ),
        (
            "in an archive",
            zip_archive(&[
                Member::deflated("held", &held),
                Member::deflated("z", SECOND_AS_WRITTEN),
            ]),
            &["Test.Behind.UNOFFICIAL"],
        ),
    ] {
        write_file(&input, &document).unwrap();
        let record = native_scan(
            &scans.compiled.image,
            &input,
            &["--limits.scan-work=1000ms", "--matching.every-match=true"],
        );
        for name in names {
            assert!(
                sorted_native_detections(&record).contains(&(*name).to_owned()),
                "{requirement}: what lies beside it {what} is scanned: {record}"
            );
        }
        assert!(
            limits_named(&record["findings"]).contains(&"scan-work"),
            "{requirement}: the end of their own work {what} is named: {record}"
        );
    }
}

fn macros_read_once() -> [(&'static str, Vec<u8>); 5] {
    let the_same_macro = macro_entry(9, 9_000, 0x400 + 4 + 200 * 24);
    let commands = [
        &[0xff],
        macro_table(200, &the_same_macro.repeat(200)).as_slice(),
    ]
    .concat();
    let one_macro = word_document_stream(WordVersion::Six, &commands, &vec![b'a'; 9_000]);
    let shared = |name: &str, held: &[(&str, &[u8])]| in_folders_sharing(name, 60, held);
    let harmless = compressed(HARMLESS_SOURCE);
    let of_one = |count: usize| {
        vba_project_stream_caching(CacheNumbers::LittleEndian, &vec![("One", 0); count])
    };
    [
        ("one macro listed two hundred times", word_file(&one_macro)),
        (
            "one Word document in sixty storages",
            shared("WordDocument", &[("WordDocument", &one_macro)]),
        ),
        (
            "one module named a thousand times",
            project_compiled_as(&of_one(1000), vec![Node::stream("One", &harmless)]),
        ),
        (
            "one module in sixty storages",
            shared("One", &[("_VBA_PROJECT", &of_one(1)), ("One", &harmless)]),
        ),
        (
            "one cache in sixty storages",
            shared(
                "_VBA_PROJECT",
                &[("_VBA_PROJECT", &of_one(1)), ("One", &harmless)],
            ),
        ),
    ]
}

#[test]
fn streams_are_read_again_for_their_macros_in_proportion_to_their_length() {
    const REQUIREMENT: &str =
        "Streams Are Read Again For Their Macros In Proportion To Their Length";
    let scans = MacroScans::with_hashes(
        "ole2-macros-read-again",
        &[
            md5_line(FIRST_AS_WRITTEN, "Test.Before"),
            md5_line(SECOND_AS_WRITTEN, "Test.Behind"),
        ]
        .concat(),
    );
    let names = |document: &[u8]| {
        let (verdict, limits) =
            scans.verdict_and_limits(document, &["--matching.every-match=true"]);
        assert_eq!(
            verdict, "detected",
            "{REQUIREMENT}: what stands in the open"
        );
        limits
    };
    let nothing: Vec<u8> = (0..1000).flat_map(|at| macro_entry(0, 0, at)).collect();
    let a_table_of_nothing = word_document_stream(
        WordVersion::Six,
        &[&[0xff], macro_table(1000, &nothing).as_slice()].concat(),
        &[0; 200],
    );
    let many_references = {
        let mut cache = CacheOfModules::naming(CacheNumbers::LittleEndian, &[]);
        let reference = cache.runs[0].references[0].clone();
        cache.runs[0].references = vec![reference; 200];
        cache.stream()
    };
    for document in [
        overlapping_macros(12, 9000),
        overlapping_modules(12, 90_000),
    ] {
        assert_eq!(names(&document), Vec::<String>::new(), "{REQUIREMENT}");
    }
    for document in [
        overlapping_macros(2_000, 9_000),
        overlapping_macros(20_000, 200_000),
        overlapping_modules(1000, 90_000),
        overlapping_modules(100, 90_000),
        streams_each_a_byte_shorter("WordDocument", &a_table_of_nothing),
        streams_each_a_byte_shorter("_VBA_PROJECT", &many_references),
    ] {
        assert_eq!(
            names(&document),
            ["damaged-structure"],
            "{REQUIREMENT}: far more than its length"
        );
    }

    assert_eq!(
        names(&a_word_document_in_the_sectors_of_another()),
        Vec::<String>::new(),
        "{REQUIREMENT}: a Word document in the sectors of another"
    );

    for (storages, expected) in [(2, whole()), (100, incomplete_for("damaged-structure"))] {
        assert_eq!(
            scans.verdict_and_limits(&modules_each_starting_a_sector_later(storages), &[]),
            expected,
            "{REQUIREMENT}: sectors that {storages} modules share count for each"
        );
    }

    what_lies_beside_macros_is_scanned_when_their_work_ends(REQUIREMENT, &scans);

    for (what, document) in macros_read_once() {
        assert_eq!(
            scans.verdict_and_limits(&document, &[]),
            whole(),
            "{REQUIREMENT}: {what} is read once"
        );
    }
}

#[test]
fn a_module_or_macro_of_the_same_bytes_is_matched_once() {
    const REQUIREMENT: &str = "A Module Or Macro Of The Same Bytes Is Matched Once";
    let scans = MacroScans::of("ole2-macros-of-the-same-bytes");
    let source = |last: u8| {
        let mut source: Vec<u8> = (0..60_000_usize)
            .map(|at| b'a' + u8::try_from((at * at + at / 7) % 26).unwrap())
            .collect();
        source.push(last);
        source
    };
    let holding = |sources: &[Vec<u8>]| {
        let cache = vba_project_stream_caching(CacheNumbers::LittleEndian, &[("One", 0)]);
        let nodes: Vec<Node> = (0..)
            .zip(sources)
            .map(|(number, source)| {
                let held = vec![
                    Node::stream("_VBA_PROJECT", &cache),
                    Node::stream("One", &compressed(source)),
                ];
                Node::storage(&format!("S{number}"), held)
            })
            .collect();
        ole2_document(&nodes)
    };
    let work =
        |sources: &[Vec<u8>]| work_on(&scans.directory, &scans.compiled.image, &holding(sources));
    let once = work(&[source(b'0')]);
    let for_others = work(&[source(b'0'), source(b'1'), source(b'2'), source(b'3')]) - once;
    let for_copies = work(&vec![source(b'0'); 4]) - once;
    assert!(
        for_copies < for_others * 0.7,
        "{REQUIREMENT}: copies cost {for_copies}, others {for_others}"
    );

    let copies = holding(&vec![FIRST_AS_WRITTEN.to_vec(); 3]);
    let input = scans.directory.join("copies");
    write_file(&input, &copies).unwrap();
    let every = native_scan(
        &scans.compiled.image,
        &input,
        &["--matching.every-match=true"],
    );
    assert_eq!(
        sorted_native_detections(&every),
        FOUND_IN_THE_FIRST,
        "{REQUIREMENT}: copies of a module something is found in"
    );
}

#[test]
fn an_office_document_protected_with_the_default_password_is_scanned_decrypted() {
    const REQUIREMENT: &str =
        "An Office Document Protected With The Default Password Is Scanned Decrypted";
    default_password::assert_a_document_is_scanned_decrypted(REQUIREMENT);
}

#[test]
fn a_document_s_encryption_information_is_also_read_where_the_reference_scanner_reads_it() {
    const REQUIREMENT: &str =
        "A Document's Encryption Information Is Also Read Where The Reference Scanner Reads It";
    default_password::assert_the_reference_decrypts(REQUIREMENT);
}

#[test]
fn every_package_the_directory_names_is_tried_with_the_default_password() {
    const REQUIREMENT: &str =
        "Every Package The Directory Names Is Tried With The Default Password";
    default_password::assert_every_package_is_tried(REQUIREMENT);
}

#[test]
fn nothing_is_lost_in_native_mode_where_a_stream_that_was_not_encrypted_is_decrypted() {
    const REQUIREMENT: &str =
        "Nothing Is Lost In Native Mode Where A Stream That Was Not Encrypted Is Decrypted";
    default_password::assert_nothing_is_lost_beside_the_package(REQUIREMENT);
}

#[test]
fn macros_beside_or_inside_a_decrypted_package_are_read_as_in_any_document() {
    const REQUIREMENT: &str =
        "Macros Beside Or Inside A Decrypted Package Are Read As In Any Document";
    default_password::assert_macros_are_read_as_in_any_document(REQUIREMENT);
}

#[test]
fn a_protected_document_is_named_whether_or_not_it_is_decrypted() {
    const REQUIREMENT: &str = "A Protected Document Is Named Whether Or Not It Is Decrypted";
    default_password::assert_a_protected_document_is_named(REQUIREMENT);
}

const CABINET_TYPES: &str = "\
0:0:1f8b:GZip:CL_TYPE_ANY:CL_TYPE_GZ
0:0:4d534346:MS CAB:CL_TYPE_ANY:CL_TYPE_MSCAB
1:*:4d534346:CAB-SFX:CL_TYPE_ANY:CL_TYPE_CABSFX
1:*:60ea{7}0002:ARJ-SFX:CL_TYPE_ANY:CL_TYPE_ARJSFX
";
const MINI_STREAM_CUTOFF_BYTES: usize = 4096;
const BYTES_OF_A_FILE_PAST_THE_EXTRA_MEMORY: usize = 6 << 20;
const BYTES_OF_A_FILE_PAST_WHAT_THE_REFERENCE_READS: usize = 640 << 10;

fn bytes_that_do_not_compress(length: usize) -> Vec<u8> {
    let mut state = 0x2545_f491_4f6c_dd1du64;
    std::iter::repeat_with(|| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state.to_le_bytes()
    })
    .flatten()
    .take(length)
    .collect()
}

fn large_sector_at(sector: usize) -> usize {
    (sector + 1) * LARGE_SECTOR_BYTES
}

fn with_two_sectors_exchanged(mut document: Vec<u8>, first: usize) -> Vec<u8> {
    let second = first + 1;
    let (one, other) = (large_sector_at(first), large_sector_at(second));
    for byte in 0..LARGE_SECTOR_BYTES {
        document.swap(one + byte, other + byte);
    }
    let entry_of = |sector: usize| large_sector_at(0) + 4 * sector;
    let mut link = |from: usize, to: usize| {
        document[entry_of(from)..entry_of(from) + 4]
            .copy_from_slice(&u32::try_from(to).unwrap().to_le_bytes());
    };
    link(first - 1, second);
    link(second, first);
    link(first, second + 1);
    document
}

fn scanned_at_the_defaults(
    directory: &Path,
    compiled: &CompiledImage,
    contents: &[u8],
) -> (String, Vec<String>, Vec<String>) {
    let input = directory.join("installer");
    write_file(&input, contents).unwrap();
    let output = Command::new(&release_binaries().unwrap().debar)
        .arg("scan")
        .arg("--image")
        .arg(&compiled.image)
        .arg(&input)
        .output()
        .unwrap();
    let record: Value = serde_json::from_slice(&output.stdout).unwrap();
    let texts = |field: &str, keys: &[&str]| -> Vec<String> {
        record[field]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|entry| keys.iter().find_map(|key| entry[*key].as_str()))
            .map(str::to_owned)
            .collect()
    };
    (
        record["verdict"].as_str().unwrap().to_owned(),
        texts("detections", &["name"]),
        texts("findings", &["limit", "what"]),
    )
}

fn installer_of(packed: &[u8]) -> (Vec<u8>, usize) {
    let (document, _) =
        ole2_document_in_sectors_of(LARGE_SECTOR_BYTES, &[Node::stream("installed.cab", packed)]);
    let starts = document
        .windows(packed.len().min(64))
        .position(|window| packed.starts_with(window))
        .unwrap();
    (document, starts / LARGE_SECTOR_BYTES - 1)
}

fn small_cabinet(contents: &[u8]) -> Vec<u8> {
    cabinet(&[Folder::of(
        CabinetCompression::Mszip,
        vec![File::new("small.txt", contents)],
    )])
    .unwrap()
}

fn gzip_file_with_a_field_of(field: &[u8]) -> Vec<u8> {
    let mut packed = GzBuilder::new()
        .extra(field)
        .write(Vec::new(), Compression::default());
    packed
        .write_all(&bytes_that_do_not_compress(MINI_STREAM_CUTOFF_BYTES))
        .unwrap();
    packed.finish().unwrap()
}

fn with_a_free_sector_before_the_last(
    mut document: Vec<u8>,
    last: usize,
    in_the_free_sector: &[u8],
) -> Vec<u8> {
    let moved_to = document.len() / LARGE_SECTOR_BYTES - 1;
    assert_eq!(moved_to, last + 1);
    let freed = large_sector_at(last)..large_sector_at(last + 1);
    document.extend_from_within(freed.clone());
    let mut held = in_the_free_sector.to_vec();
    held.resize(LARGE_SECTOR_BYTES, 0);
    document[freed].copy_from_slice(&held);
    let first_entry = large_sector_at(0);
    let entry = |sector: usize| first_entry + 4 * sector..first_entry + 4 * (sector + 1);
    let end_of_the_chain: [u8; 4] = document[entry(last)].try_into().unwrap();
    let free: [u8; 4] = document[entry(moved_to)].try_into().unwrap();
    document[entry(last - 1)].copy_from_slice(&u32::try_from(moved_to).unwrap().to_le_bytes());
    document[entry(moved_to)].copy_from_slice(&end_of_the_chain);
    document[entry(last)].copy_from_slice(&free);
    document
}

#[test]
fn a_cabinet_in_an_installer_is_scanned_whole_wherever_its_sectors_lie() {
    const REQUIREMENT: &str = "A Cabinet In An Installer Is Scanned Whole Wherever Its Sectors Lie";
    let (directory, compiled) =
        databases_with("ole2-installer-cabinet", &[("cabinets.ftm", CABINET_TYPES)]);
    let installed = |last: &[u8]| {
        let mut contents = bytes_that_do_not_compress(BYTES_OF_A_FILE_PAST_THE_EXTRA_MEMORY);
        contents.extend_from_slice(last);
        cabinet(&[Folder::of(
            CabinetCompression::Mszip,
            vec![File::new("installed.bin", &contents)],
        )])
        .unwrap()
    };
    let scanned = |contents: &[u8]| scanned_at_the_defaults(&directory, &compiled, contents);
    let ordinary = installed(b"an ordinary end");

    let (in_order, cabinet_starts) = installer_of(&ordinary);
    let (verdict, _, named) = scanned(&in_order);
    assert_eq!(
        (verdict.as_str(), named),
        ("clean", vec![]),
        "{REQUIREMENT}"
    );

    for exchanged in [cabinet_starts + 1, cabinet_starts + 700] {
        let exchanged = with_two_sectors_exchanged(in_order.clone(), exchanged);
        let (verdict, _, named) = scanned(&exchanged);
        assert_eq!(
            (verdict.as_str(), named),
            ("clean", vec![]),
            "{REQUIREMENT}"
        );
    }

    let (carrying, cabinet_starts) = installer_of(&installed(MEMBER_BODY));
    let exchanged = with_two_sectors_exchanged(carrying, cabinet_starts + 1);
    let (verdict, detected, _) = scanned(&exchanged);
    assert_eq!(verdict, "detected", "{REQUIREMENT}");
    assert_eq!(detected, ["Test.Member.UNOFFICIAL"], "{REQUIREMENT}");

    let mut damaged_cabinet = ordinary.clone();
    let middle = damaged_cabinet.len() / 2;
    damaged_cabinet[middle..middle + 64].fill(0xff);
    let (damaged, cabinet_starts) = installer_of(&damaged_cabinet);
    for damaged in [
        with_two_sectors_exchanged(damaged.clone(), cabinet_starts + 1),
        damaged,
    ] {
        let (verdict, _, named) = scanned(&damaged);
        assert_eq!(verdict, "incomplete", "{REQUIREMENT}");
        assert_eq!(named, ["damaged-structure"], "{REQUIREMENT}");
    }

    let behind_other_bytes = |packed: &[u8]| {
        let (document, starts) = installer_of(&[&[b'x'; 100][..], packed].concat());
        scanned(&with_two_sectors_exchanged(document, starts + 1))
    };
    let (verdict, _, named) = behind_other_bytes(&ordinary);
    assert_eq!(
        (verdict.as_str(), named),
        ("clean", vec![]),
        "{REQUIREMENT}"
    );
    let (_, detected, _) = behind_other_bytes(&installed(MEMBER_BODY));
    assert_eq!(detected, ["Test.Member.UNOFFICIAL"], "{REQUIREMENT}");
    let (verdict, _, named) = behind_other_bytes(&damaged_cabinet);
    assert_eq!(verdict, "incomplete", "{REQUIREMENT}");
    assert!(
        named.contains(&"damaged-structure".to_owned()),
        "{REQUIREMENT}"
    );
}

const MAIL_AND_ARCHIVE_TYPES: &str = "\
0:0:46726f6d3a20:Mail:CL_TYPE_ANY:CL_TYPE_MAIL
0:0:504b0304:ZIP:CL_TYPE_ANY:CL_TYPE_ZIP
";

fn bounce_returning_an_archive_of_a_file_cut_short() -> Vec<u8> {
    const DEFLATED: u16 = 8;
    let contents = b"a line of the file returned\r\n".repeat(1_000);
    let whole = deflate(&contents);
    let archive = zip_archive(&[Member::coded(
        "returned.txt",
        DEFLATED,
        0,
        &whole[..whole.len() / 2],
        &contents,
    )]);
    format!(
        "From: a@b.example\nTo: c@d.example\nMIME-Version: 1.0\nContent-Type: text/plain\n\n\
         could not be delivered\n\n--- Below this line is a copy of the message.\n\n\
         From: c@d.example\nMIME-Version: 1.0\n\
         Content-Type: multipart/mixed; boundary=\"xx\"\n\n--xx\n\
         Content-Type: text/plain\n\nhello\n--xx\n\
         Content-Type: application/octet-stream; name=\"a.zip\"\n\
         Content-Transfer-Encoding: base64\n\n{}\n--xx--\n",
        base64_lines(&archive)
    )
    .into_bytes()
}

const FORWARDED_IN_QUOTED_PRINTABLE: &[u8] =
    b"From: a@b.example\nTo: c@d.example\nMIME-Version: 1.0\n\
Content-Type: multipart/mixed; boundary=\"o\"\n\n--o\n\
Content-Type: message/rfc822\nContent-Transfer-Encoding: quoted-printable\n\n\
From: c@d.example\nSubject: y\n\
Content-Type: multipart/mixed; boundary=3D\"--=3D_x\"\n\n----=3D_x\n\
Content-Type: text/plain\n\nhello\n----=3D_x--\n\n--o--\n";

#[test]
fn a_mail_in_an_installer_names_what_the_same_mail_names_alone() {
    const REQUIREMENT: &str = "A Mail In An Installer Names What The Same Mail Names Alone";
    let (directory, compiled) = databases_with(
        "ole2-installer-mail",
        &[(
            "mails.ftm",
            &[CABINET_TYPES, MAIL_AND_ARCHIVE_TYPES].concat(),
        )],
    );
    let scanned = |contents: &[u8]| scanned_at_the_defaults(&directory, &compiled, contents);
    let beside_the_mail = bytes_that_do_not_compress(BYTES_OF_A_FILE_PAST_WHAT_THE_REFERENCE_READS);
    for (mail, verdict_expected, names_expected) in [
        (
            bounce_returning_an_archive_of_a_file_cut_short(),
            "incomplete",
            vec!["damaged-structure".to_owned()],
        ),
        (FORWARDED_IN_QUOTED_PRINTABLE.to_vec(), "clean", vec![]),
    ] {
        let alone = File::new("returned.eml", &mail);
        let beside = File::new("beside.bin", &beside_the_mail);
        let installers = [vec![alone.clone()], vec![alone, beside]].map(|files| {
            let mut packed = cabinet(&[Folder::of(CabinetCompression::Mszip, files)]).unwrap();
            packed.resize(packed.len().max(MINI_STREAM_CUTOFF_BYTES), 0);
            installer_of(&packed).0
        });
        for contents in std::iter::once(mail).chain(installers) {
            let (verdict, _, mut named) = scanned(&contents);
            named.dedup();
            assert_eq!(
                (verdict.as_str(), &named),
                (verdict_expected, &names_expected),
                "{REQUIREMENT}: {} bytes",
                contents.len()
            );
        }
    }
}

fn what_lies_in_a_free_sector_of_a_cabinet_is_named(
    requirement: &str,
    hidden: &[u8],
    (directory, compiled): (&Path, &CompiledImage),
) {
    let archive_of = |contents: &[u8]| {
        arj_archive::arj_archive(&[arj_archive::Entry::compressed("a.txt", 1, contents)])
    };
    let archive = archive_of(MEMBER_BODY);
    let marks_of_no_archive = |count: usize| b"\x60\xea\x20\0\x1e\x0b\x01\0\0\0\x02".repeat(count);
    let past_the_count = [marks_of_no_archive(12), archive.clone()].concat();
    let one_of_many = [past_the_count.clone(), marks_of_no_archive(330)].concat();
    let in_the_stream_too = archive_of(b"an ordinary file");
    let random = bytes_that_do_not_compress(3 * LARGE_SECTOR_BYTES);
    let holding = |compression: CabinetCompression, files: Vec<File>| {
        cabinet(&[Folder::of(compression, files)]).unwrap()
    };
    let only_random = || vec![File::new("random.bin", &random)];
    let stored = holding(CabinetCompression::Stored, only_random());
    let stating = |length: usize| {
        let mut stating = stored.clone();
        stating[8..12].copy_from_slice(&u32::try_from(length).unwrap().to_le_bytes());
        stating
    };
    let one_byte_short = stating(stored.len() + 1);
    let digits = lowercase_hex(&bytes_that_do_not_compress(13_000));
    let packed = holding(
        CabinetCompression::Mszip,
        vec![File::new("digits.txt", digits.as_bytes())],
    );
    let with_an_archive = holding(
        CabinetCompression::Stored,
        vec![
            File::new("a.arj", &in_the_stream_too),
            File::new("random.bin", &random),
        ],
    );
    for (its_cabinet, in_the_free_sector, verdict_expected, names_expected) in [
        (&stored, &[][..], "clean", vec![]),
        (
            &one_byte_short,
            &[],
            "incomplete",
            vec!["damaged-structure"],
        ),
        (&with_an_archive, &[], "clean", vec![]),
        (&stored, hidden, "incomplete", vec!["damaged-structure"]),
        (&packed, &archive, "incomplete", vec!["damaged-structure"]),
        (&packed, &marks_of_no_archive(100), "clean", vec![]),
        (
            &packed,
            &past_the_count,
            "incomplete",
            vec!["damaged-structure"],
        ),
        (
            &packed,
            &one_of_many,
            "incomplete",
            vec!["damaged-structure"],
        ),
    ] {
        let (document, starts) = installer_of(its_cabinet);
        let (verdict, _, named) = scanned_at_the_defaults(
            directory,
            compiled,
            &with_a_free_sector_before_the_last(document, starts + 3, in_the_free_sector),
        );
        assert_eq!(
            (verdict.as_str(), named),
            (
                verdict_expected,
                names_expected.into_iter().map(str::to_owned).collect()
            ),
            "{requirement}: {} bytes in the free sector",
            in_the_free_sector.len()
        );
    }
}

#[test]
fn what_a_search_of_a_documents_raw_bytes_meets_is_named_unless_a_stream_holds_it_whole() {
    const REQUIREMENT: &str =
        "What A Search Of A Document's Raw Bytes Meets Is Named Unless A Stream Holds It Whole";
    let (directory, compiled) =
        databases_with("ole2-raw-search", &[("cabinets.ftm", CABINET_TYPES)]);
    let scanned = |contents: &[u8]| scanned_at_the_defaults(&directory, &compiled, contents);
    let hidden = small_cabinet(MEMBER_BODY);
    what_lies_in_a_free_sector_of_a_cabinet_is_named(REQUIREMENT, &hidden, (&directory, &compiled));

    let marks = |count: usize| {
        let mark = [
            &[1, 2, 3, 0xfe, 0xff, 0, 0x10, 0x11][..],
            &small_cabinet(b"an ordinary file"),
        ]
        .concat();
        let mut stream = [b"\0\x01binary", &mark.repeat(count)[..]].concat();
        stream.resize(MINI_STREAM_CUTOFF_BYTES, 1);
        stream
    };
    let past_the_count_is_named = |first: usize, second: usize, in_no_stream: usize| {
        let (mut document, _) = ole2_document_in_sectors_of(
            LARGE_SECTOR_BYTES,
            &[
                Node::stream("first", &marks(first)),
                Node::stream("second", &marks(second)),
            ],
        );
        if in_no_stream > 0 {
            document.extend_from_slice(&marks(in_no_stream));
        }
        scanned(&document)
            .2
            .contains(&"object-found-past-the-recorded-count".to_owned())
    };
    assert_eq!(
        [
            past_the_count_is_named(6, 6, 0),
            past_the_count_is_named(11, 0, 0),
            past_the_count_is_named(6, 0, 6),
        ],
        [false, true, true],
        "{REQUIREMENT}"
    );

    let unsearched = gzip_file_with_a_field_of(&hidden);
    for (before, behind) in [(2, 0), (30, 30)] {
        let streams: Vec<(String, Vec<u8>)> = (0..before)
            .map(|_| marks(6))
            .chain([unsearched.clone()])
            .chain((0..behind).map(|_| marks(6)))
            .enumerate()
            .map(|(number, stream)| (format!("stream {number}"), stream))
            .collect();
        let nodes: Vec<Node> = streams
            .iter()
            .map(|(name, stream)| Node::stream(name, stream))
            .collect();
        let (document, _) = ole2_document_in_sectors_of(LARGE_SECTOR_BYTES, &nodes);
        let (verdict, _, named) = scanned(&document);
        assert_eq!(verdict, "incomplete", "{REQUIREMENT}");
        assert_eq!(
            named,
            ["object-found-past-the-recorded-count"],
            "{REQUIREMENT}: {before} streams before the one that is not searched, {behind} behind"
        );
    }
}
