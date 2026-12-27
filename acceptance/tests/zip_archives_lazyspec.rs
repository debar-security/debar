#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

#[path = "builders/cpio_archive.rs"]
#[allow(dead_code)]
mod cpio_archive;
#[path = "builders/zip_of_any_fields.rs"]
#[allow(dead_code)]
mod zip_of_any_fields;

use std::io::Write as _;
use std::path::Path;
use std::process::Command;

use crate::cpio_archive::{Entry, Variant, cpio_archive};
use crate::zip_of_any_fields::{
    AnyMember, ENCRYPTED, NO_MEANING, TOLD_ELSEWHERE, archive_of, end_of, laid_out, zip64_ends,
};
use acceptance::bzip2_files::bzip2_file;
use acceptance::coded_streams::{
    ImplodeShape, deflate64_fixed, imploded, imploded_with_a_copy_of_no_length,
};
use acceptance::seven_zip_archive::{self, seven_zip_archive};
use acceptance::xz_files::{Check, xz_file};
use acceptance::zip_archive::{Member, deflate, end_record, zip_archive, zip_archive_listing};
use acceptance::{
    CompiledImage, comparison_report_objects, compile, detections, lowercase_hex, release_binaries,
    scratch_directory, write_file,
};
use flate2::Compression;
use flate2::write::GzEncoder;
use serde_json::Value;
use sha2::{Digest as _, Sha256};

const FILE_TYPES: &str = "\
0:0:504b0304:ZIP:CL_TYPE_ANY:CL_TYPE_ZIP
1:*:504b0304:ZIP-SFX:CL_TYPE_ANY:CL_TYPE_ZIPSFX
";
const MEMBER_BODY: &[u8] = b"MEMBERBODY";
const INNER_BODY: &[u8] = b"INNERBODYTEXT";
const BODIES: &str = "\
Test.Member:0:*:4d454d424552424f4459
Test.Inner:0:*:494e4e4552424f445954455854
";
const OVERLAPPING_FILES: &str = "Heuristics.Zip.OverlappingFiles";
const STORED: u16 = 0;
const DEFLATED: u16 = 8;
const DEFLATED_64: u16 = 9;
const BZIP2: u16 = 12;
const IMPLODED: u16 = 6;
const BZIP2_TEXT: &[u8] = b"plain text of a bzip2 member .... MEMBERBODY ....\n";
const BZIP2_STREAM: &str = "425a6839314159265359e177128c0000175f80401040011000160290203327d45020002229ed243d4c986a19a21400001932108e5816a2bdd4b6893d59855b80192f807f4dedaa3ae4cf29a808fe2ee48a70a121c2ee2518";

fn databases(
    test: &str,
    container_signatures: &str,
) -> (acceptance::ScratchDirectory, CompiledImage) {
    let directory = scratch_directory(test).unwrap();
    let databases = directory.join("databases");
    std::fs::create_dir(&databases).unwrap();
    let mut files = vec![("types.ftm", FILE_TYPES), ("local.ndb", BODIES)];
    if !container_signatures.is_empty() {
        files.push(("local.cdb", container_signatures));
    }
    for (name, contents) in files {
        write_file(&databases.join(name), contents.as_bytes()).unwrap();
    }
    let compiled = compile(&databases, &directory, "loose").unwrap();
    (directory, compiled)
}

fn text_holding(body: &[u8], tag: &str) -> Vec<u8> {
    [
        format!("plain text of {tag} .... ").as_bytes(),
        body,
        b" ....\n".as_slice(),
    ]
    .concat()
}

fn objects(directory: &Path, image: &Path, contents: &[u8], options: &[&str]) -> Vec<Value> {
    let input = directory.join("input");
    write_file(&input, contents).unwrap();
    let mut all = vec!["--every-match"];
    all.extend_from_slice(options);
    comparison_report_objects(image, &all, &input, directory).unwrap()
}

fn distinct(object: &Value) -> Vec<String> {
    let mut names = detections(object);
    names.dedup();
    names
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

fn hashes(objects: &[&Value]) -> Vec<String> {
    objects
        .iter()
        .map(|object| object["sha256"].as_str().unwrap().to_owned())
        .collect()
}

#[test]
fn a_zips_members_are_scanned_as_objects_of_their_own() {
    const REQUIREMENT: &str = "A ZIP's Members Are Scanned As Objects Of Their Own";
    let (directory, compiled) = databases("zip-members", "");
    let stored = text_holding(MEMBER_BODY, "a stored member");
    let deflated = text_holding(
        b"nothing",
        "a deflated member, repeated, repeated, repeated",
    );
    let innermost = text_holding(INNER_BODY, "a member of a member");
    let inner = zip_archive(&[Member::deflated("c.txt", &innermost)]);
    let archive = zip_archive(&[
        Member::stored("a.txt", &stored),
        Member::deflated("b.txt", &deflated),
        Member::stored("inner.zip", &inner),
    ]);

    let found = objects(&directory, &compiled.image, &archive, &[]);

    assert_eq!(found[0]["type"], "CL_TYPE_ZIP", "{REQUIREMENT}");
    let members = children_of(&found, &found[0]["id"]);
    assert_eq!(
        hashes(&members),
        [sha256(&stored), sha256(&deflated), sha256(&inner)],
        "{REQUIREMENT}"
    );
    for member in &members {
        assert_eq!(member["depth"], 1, "{REQUIREMENT}");
    }
    assert_eq!(members[0]["type"], "CL_TYPE_TEXT_ASCII", "{REQUIREMENT}");
    assert_eq!(
        detections(members[0]),
        ["Test.Member.UNOFFICIAL"],
        "{REQUIREMENT}"
    );
    assert_eq!(members[2]["type"], "CL_TYPE_ZIP", "{REQUIREMENT}");
    let deeper = children_of(&found, &members[2]["id"]);
    assert_eq!(hashes(&deeper), [sha256(&innermost)], "{REQUIREMENT}");
    assert_eq!(deeper[0]["depth"], 2, "{REQUIREMENT}");
    assert_eq!(
        detections(deeper[0]),
        ["Test.Inner.UNOFFICIAL"],
        "{REQUIREMENT}"
    );
}

#[test]
fn a_zip_member_compressed_with_deflate64_bzip2_or_implode_is_decoded_and_scanned() {
    const REQUIREMENT: &str =
        "A ZIP Member Compressed With Deflate64, Bzip2 Or Implode Is Decoded And Scanned";
    let (directory, compiled) = databases("coded-members", "");
    let far: Vec<u8> = (0..40_000u32)
        .map(|at| u8::try_from((at * 7919 + at / 8 * 31) % 251).unwrap())
        .collect();
    let deflated_64 = [far.as_slice(), MEMBER_BODY, &far[..33_000], &[0u8; 300]].concat();
    let implode_text = text_holding(MEMBER_BODY, "an imploded member, imploded, imploded");
    let mut members = vec![
        Member::coded(
            "far.bin",
            DEFLATED_64,
            0,
            &deflate64_fixed(&deflated_64),
            &deflated_64,
        ),
        Member::coded("b.txt", BZIP2, 0, &hex_bytes(BZIP2_STREAM), BZIP2_TEXT),
    ];
    for (large_window, literal_code) in [(true, true), (false, false), (true, false), (false, true)]
    {
        let shape = ImplodeShape {
            large_window,
            literal_code,
        };
        members.push(Member::coded(
            "i.txt",
            IMPLODED,
            shape.flags(),
            &imploded(&implode_text, shape),
            &implode_text,
        ));
    }
    let archive = zip_archive(&members);

    let found = objects(&directory, &compiled.image, &archive, &[]);

    let scanned = children_of(&found, &found[0]["id"]);
    let expected: Vec<String> = members
        .iter()
        .map(|member| sha256(&member.contents))
        .collect();
    assert_eq!(hashes(&scanned), expected, "{REQUIREMENT}");
    for member in &scanned {
        assert_eq!(member["depth"], 1, "{REQUIREMENT}");
        assert_eq!(
            detections(member),
            ["Test.Member.UNOFFICIAL"],
            "{REQUIREMENT}"
        );
    }

    let literals_only = ImplodeShape {
        large_window: false,
        literal_code: false,
    };
    let deflated_64_stream = deflate64_fixed(&implode_text);
    let imploded_stream = imploded(&implode_text, literals_only);
    for (code, flags, stream, case) in [
        (DEFLATED_64, 0, &deflated_64_stream, "deflate64"),
        (IMPLODED, literals_only.flags(), &imploded_stream, "implode"),
    ] {
        let cut = &stream[..stream.len() / 2];
        let archive = zip_archive(&[Member::coded("cut.txt", code, flags, cut, &implode_text)]);
        let found = objects(&directory, &compiled.image, &archive, &[]);
        let scanned = children_of(&found, &found[0]["id"]);
        assert_eq!(scanned.len(), 1, "{REQUIREMENT}: {case} cut short");
        let length = usize::try_from(scanned[0]["size"].as_u64().unwrap()).unwrap();
        assert!(
            length > 5 && length < implode_text.len(),
            "{REQUIREMENT}: {case} cut short"
        );
        assert_eq!(
            scanned[0]["sha256"],
            sha256(&implode_text[..length]),
            "{REQUIREMENT}: {case} cut short"
        );
    }

    let bzip2_stream = hex_bytes(BZIP2_STREAM);
    let mut block_type_3 = deflated_64_stream.clone();
    block_type_3[0] |= 0x06;
    let mut wrong_check_value = bzip2_stream.clone();
    wrong_check_value[10] ^= 0xff;
    for (code, stream, case) in [
        (
            BZIP2,
            &bzip2_stream[..bzip2_stream.len() / 2],
            "bzip2 cut in its only block",
        ),
        (DEFLATED_64, block_type_3.as_slice(), "deflate64 corrupt"),
        (
            BZIP2,
            wrong_check_value.as_slice(),
            "bzip2 check value wrong",
        ),
    ] {
        let archive = zip_archive(&[Member::coded("bad.txt", code, 0, stream, BZIP2_TEXT)]);
        let found = objects(&directory, &compiled.image, &archive, &[]);
        assert!(
            children_of(&found, &found[0]["id"]).is_empty(),
            "{REQUIREMENT}: {case}"
        );
    }
}

struct DamagedMember {
    case: &'static str,
    code: u16,
    data: Vec<u8>,
}

fn members_damaged_after(text: &[u8]) -> Vec<DamagedMember> {
    const COPY_FROM_FARTHER_BACK_THAN_THE_START: &[u8] = &[0x03, 0xde, 0xff, 0x0f, 0x00];
    const BLOCK_WITH_NO_CODE_TO_END_IT: &[u8] = &{
        let mut block = [0u8; 50];
        block[0] = 0x05;
        block
    };
    const BLOCK_OF_NO_KIND: &[u8] = &[0x07];
    let mut encoder =
        flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(text).unwrap();
    encoder.flush().unwrap();
    let before_the_damage = encoder.get_ref().clone();
    let deflated_then = |damage: &[u8]| [before_the_damage.as_slice(), damage].concat();
    vec![
        DamagedMember {
            case: "a deflate copy from before the start",
            code: DEFLATED,
            data: deflated_then(COPY_FROM_FARTHER_BACK_THAN_THE_START),
        },
        DamagedMember {
            case: "a deflate block with no code to end it",
            code: DEFLATED,
            data: deflated_then(BLOCK_WITH_NO_CODE_TO_END_IT),
        },
        DamagedMember {
            case: "a deflate64 block of no kind",
            code: DEFLATED_64,
            data: deflated_then(BLOCK_OF_NO_KIND),
        },
    ]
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

fn native_detections(result: &Value) -> Vec<&str> {
    result["detections"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|detection| detection["name"].as_str().unwrap())
        .collect()
}

fn named_limits(result: &Value) -> Vec<&str> {
    result["findings"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|finding| finding["limit"].as_str())
        .collect()
}

#[test]
fn what_a_zip_member_decodes_to_before_its_damage_is_scanned_in_native_mode() {
    const REQUIREMENT: &str =
        "What A ZIP Member Decodes To Before Its Damage Is Scanned In Native Mode";
    const MARKED: [&str; 1] = ["Test.Member.UNOFFICIAL"];
    const UNPROVED: &str = "--unproved-extra-content";
    let (directory, compiled) = databases("zip-before-the-damage", "");
    let input = directory.join("archive");
    let text = text_holding(
        MEMBER_BODY,
        &"a member damaged after its marker, ".repeat(6),
    );
    let native = |archive: &[u8], settings: &[&str]| {
        write_file(&input, archive).unwrap();
        native_scan(&compiled.image, &input, settings)
    };
    let mut wrong_check_value = hex_bytes(BZIP2_STREAM);
    *wrong_check_value.last_mut().unwrap() ^= 0x80;
    let imploded = DamagedMember {
        case: "an imploded copy of a length no code gives",
        code: IMPLODED,
        data: imploded_with_a_copy_of_no_length(&text),
    };
    let bzip2 = DamagedMember {
        case: "a bzip2 stream failing its last check",
        code: BZIP2,
        data: wrong_check_value,
    };

    for (member, before_the_damage) in members_damaged_after(&text)
        .iter()
        .map(|member| (member, text.as_slice()))
        .chain([(&bzip2, BZIP2_TEXT), (&imploded, text.as_slice())])
    {
        let case = member.case;
        let coded = Member::coded("m.txt", member.code, 0, &member.data, before_the_damage);
        let archive = zip_archive(std::slice::from_ref(&coded));
        assert!(
            !archive
                .windows(MEMBER_BODY.len())
                .any(|bytes| bytes == MEMBER_BODY),
            "{case}: the archive's own bytes hold the marker"
        );

        let proved = member.code == DEFLATED;
        let scanned = native(&archive, &[]);
        assert_eq!(
            native_detections(&scanned),
            if proved { &MARKED[..] } else { &[] },
            "{REQUIREMENT}: {case}: {scanned}"
        );

        let left_out = native(&archive, &["--limits.extra-content-objects=0"]);
        assert_eq!(
            left_out["verdict"], "incomplete",
            "{REQUIREMENT}: {case}: {left_out}"
        );
        assert_eq!(
            named_limits(&left_out),
            if proved {
                &["damaged-structure", "extra-content-objects"][..]
            } else {
                &["damaged-structure"]
            },
            "{REQUIREMENT}: {case}: {left_out}"
        );

        let reported = objects(&directory, &compiled.image, &archive, &[]);
        assert!(
            children_of(&reported, &reported[0]["id"]).is_empty(),
            "{REQUIREMENT}: {case}"
        );
        let unproved = objects(&directory, &compiled.image, &archive, &[UNPROVED]);
        assert_eq!(
            hashes(&children_of(&unproved, &unproved[0]["id"])),
            [sha256(before_the_damage)],
            "{REQUIREMENT}: {case}"
        );

        let locked = native(&zip_archive(&[coded.flagged_encrypted()]), &[]);
        assert!(
            native_detections(&locked).is_empty(),
            "{REQUIREMENT}: {case}, encrypted: {locked}"
        );
        let larger = [member.data.as_slice(), &member.data].concat();
        let stored = native(
            &zip_archive(&[Member::coded("m.txt", STORED, 0, &member.data, &larger)]),
            &[],
        );
        assert!(
            native_detections(&stored).is_empty(),
            "{REQUIREMENT}: {case}, stored: {stored}"
        );
    }

    what_the_limits_leave_of_a_damaged_member_is_named(REQUIREMENT);
    a_member_cut_inside_a_block_header_is_scanned_as_any_cut_short(REQUIREMENT);
}

fn what_the_limits_leave_of_a_damaged_member_is_named(requirement: &str) {
    let (directory, compiled) = databases("zip-damage-and-the-limits", "");
    let input = directory.join("archive");
    let limits_named_for = |before_the_damage: &[u8], setting: &str| {
        let member = &members_damaged_after(before_the_damage)[0];
        let coded = Member::coded("m.txt", member.code, 0, &member.data, before_the_damage);
        let scanned = {
            write_file(&input, &zip_archive(&[coded])).unwrap();
            native_scan(&compiled.image, &input, &[setting])
        };
        named_limits(&scanned)
            .into_iter()
            .map(str::to_owned)
            .collect::<Vec<_>>()
    };
    assert_eq!(
        limits_named_for(b"small", "--limits.extra-content-objects=0"),
        ["damaged-structure"],
        "{requirement}: too few bytes to scan"
    );
    assert_eq!(
        limits_named_for(&b"words, ".repeat(1800), "--limits.file-size=10KiB"),
        ["damaged-structure", "file-size"],
        "{requirement}: more than a file may hold"
    );
}

fn a_member_cut_inside_a_block_header_is_scanned_as_any_cut_short(requirement: &str) {
    let (directory, compiled) = databases("zip-cut-inside-a-block-header", "");
    let text = text_holding(MEMBER_BODY, "a member cut after its marker");
    let cut_inside_a_block_header = &members_damaged_after(&text)[1].data;
    let cut_inside_a_block_header =
        &cut_inside_a_block_header[..cut_inside_a_block_header.len() - 40];
    let archive = zip_archive(&[Member::coded(
        "cut.txt",
        DEFLATED,
        0,
        cut_inside_a_block_header,
        &text,
    )]);
    let reported = objects(&directory, &compiled.image, &archive, &[]);
    assert_eq!(
        hashes(&children_of(&reported, &reported[0]["id"])),
        [sha256(&text)],
        "{requirement}: data that only ends early"
    );
}

#[test]
fn an_office_open_xml_document_is_typed_as_its_kind_and_its_members_are_scanned() {
    const REQUIREMENT: &str =
        "An Office Open XML Document Is Typed As Its Kind And Its Members Are Scanned";
    let (directory, compiled) = databases("office-open", "");
    let content_types = b"<?xml version=\"1.0\"?><Types/>".to_vec();
    let part = text_holding(MEMBER_BODY, "a document part");
    for (folder, kind) in [
        ("word/", "CL_TYPE_OOXML_WORD"),
        ("xl/", "CL_TYPE_OOXML_XL"),
        ("ppt/", "CL_TYPE_OOXML_PPT"),
    ] {
        let document = zip_archive(&[
            Member::deflated("[Content_Types].xml", &content_types),
            Member::deflated(&format!("{folder}document.xml"), &part),
        ]);

        let found = objects(&directory, &compiled.image, &document, &[]);

        assert_eq!(found[0]["type"], kind, "{REQUIREMENT}: {folder}");
        let members = children_of(&found, &found[0]["id"]);
        assert_eq!(
            hashes(&members),
            [sha256(&content_types), sha256(&part)],
            "{REQUIREMENT}: {folder}"
        );
        assert_eq!(
            detections(members[1]),
            ["Test.Member.UNOFFICIAL"],
            "{REQUIREMENT}: {folder}"
        );
    }
}

#[test]
fn each_zip_entry_is_tested_against_container_signatures_by_its_name_sizes_encryption_and_position()
{
    const REQUIREMENT: &str = "Each ZIP Entry Is Tested Against Container Signatures By Its Name, Sizes, Encryption And Position";
    let evil = b"seventeen bytes!\n";
    let size = evil.len();
    let signatures = format!(
        "\
Test.Entry:CL_TYPE_ZIP:*:^dir/evil\\.exe$:{size}:{size}:0:2:*:
Test.Basename:CL_TYPE_ZIP:*:^evil\\.exe$:*:*:*:*:*:
Test.FirstPosition:CL_TYPE_ZIP:*:evil:*:*:*:1:*:
Test.Encrypted:CL_TYPE_ZIP:*:^locked\\.txt$:*:*:1:1:*:
Test.Document:CL_TYPE_OOXML_WORD:*:^word/:*:*:0:*:*:
Test.DocumentAsZip:CL_TYPE_ZIP:*:^word/:*:*:*:*:*:
"
    );
    let (directory, compiled) = databases("container-signatures", &signatures);
    let archive = zip_archive(&[
        Member::stored("readme.txt", b"a readme to come first\n"),
        Member::stored("dir/evil.exe", evil),
    ]);
    let locked =
        zip_archive(&[Member::stored("locked.txt", b"locked away inside\n").flagged_encrypted()]);
    let document = zip_archive(&[Member::deflated(
        "word/document.xml",
        b"<document>words</document>",
    )]);

    let named = objects(&directory, &compiled.image, &archive, &[]);
    let encrypted = objects(&directory, &compiled.image, &locked, &[]);
    let in_a_document = objects(&directory, &compiled.image, &document, &[]);

    assert_eq!(
        distinct(&named[0]),
        ["Test.Entry.UNOFFICIAL"],
        "{REQUIREMENT}"
    );
    assert_eq!(
        distinct(&encrypted[0]),
        ["Test.Encrypted.UNOFFICIAL"],
        "{REQUIREMENT}: encrypted"
    );
    assert_eq!(
        in_a_document[0]["type"], "CL_TYPE_OOXML_WORD",
        "{REQUIREMENT}"
    );
    assert_eq!(
        distinct(&in_a_document[0]),
        ["Test.Document.UNOFFICIAL"],
        "{REQUIREMENT}: a document"
    );
}

#[test]
fn a_zip_entry_is_tested_against_container_signatures_wherever_its_header_is_read() {
    const REQUIREMENT: &str =
        "A ZIP Entry Is Tested Against Container Signatures Wherever Its Header Is Read";
    let signatures = "\
Test.Refused:CL_TYPE_ZIP:*:^hidden\\.exe$:11:22:0:2:*:
Test.Host:CL_TYPE_BINARY_DATA:*:^empty\\.txt$:0:0:0:0:*:
Test.Typing:*:*:^customXml/item\\.xml$:*:*:*:3:*:
";
    let (directory, compiled) = databases("entries-wherever-read", signatures);

    let mut refused =
        Member::stored("a.txt", b"the member before a refused header\n").local_record();
    refused.extend_from_slice(b"PK\x03\x04");
    for value in [20u16, 0x2000, 0, 0, 0] {
        refused.extend_from_slice(&value.to_le_bytes());
    }
    for value in [0u32, 11, 22] {
        refused.extend_from_slice(&value.to_le_bytes());
    }
    for value in [u16::try_from("hidden.exe".len()).unwrap(), 0] {
        refused.extend_from_slice(&value.to_le_bytes());
    }
    refused.extend_from_slice(b"hidden.exe and some bytes after it");
    let found = objects(&directory, &compiled.image, &refused, &[]);
    assert_eq!(
        distinct(&found[0]),
        ["Test.Refused.UNOFFICIAL"],
        "{REQUIREMENT}: refused"
    );

    let host = [
        b"\x00\x00\x00\x00binary data before an archive ".as_slice(),
        &zip_archive(&[Member::stored("empty.txt", b"")]),
    ]
    .concat();
    let found = objects(&directory, &compiled.image, &host, &[]);
    assert_eq!(found.len(), 1, "{REQUIREMENT}: the host");
    assert_eq!(
        distinct(&found[0]),
        ["Test.Host.UNOFFICIAL"],
        "{REQUIREMENT}: the host"
    );

    let document = zip_archive(&[
        Member::stored("[Content_Types].xml", b"<Types/>"),
        Member::stored("docProps/core.xml", b"<core/>"),
        Member::stored("customXml/item.xml", b"<item/>"),
        Member::stored("word/document.xml", b"<document/>"),
    ]);
    let found = objects(&directory, &compiled.image, &document, &["--raw-only"]);
    assert_eq!(
        distinct(&found[0]),
        ["Test.Typing.UNOFFICIAL"],
        "{REQUIREMENT}: typing"
    );
}

#[test]
fn a_zip_member_over_the_file_size_limit_is_cut_to_it() {
    const REQUIREMENT: &str = "A ZIP Member Over The File-Size Limit Is Cut To It";
    let (directory, compiled) = databases("member-cut", "");
    let lines: Vec<u8> = (0..700)
        .flat_map(|line| {
            format!("line {line:05} of a long member with nothing in it\n").into_bytes()
        })
        .collect();
    let archive = zip_archive(&[Member::deflated("long.txt", &lines)]);
    assert!(archive.len() < 10_000 && lines.len() > 30_000);

    let found = objects(
        &directory,
        &compiled.image,
        &archive,
        &["--max-file-size", "20000"],
    );

    let members = children_of(&found, &found[0]["id"]);
    assert_eq!(members.len(), 1, "{REQUIREMENT}");
    assert_eq!(members[0]["size"], 16_384, "{REQUIREMENT}");
    assert_eq!(
        members[0]["sha256"],
        sha256(&lines[..16_384]),
        "{REQUIREMENT}"
    );

    let shape = ImplodeShape {
        large_window: true,
        literal_code: true,
    };
    let imploded_archive = zip_archive(&[Member::coded(
        "long.txt",
        IMPLODED,
        shape.flags(),
        &imploded(&lines, shape),
        &lines,
    )]);
    let found = objects(
        &directory,
        &compiled.image,
        &imploded_archive,
        &["--max-file-size", "20000"],
    );
    let members = children_of(&found, &found[0]["id"]);
    assert_eq!(members.len(), 1, "{REQUIREMENT}: implode");
    assert_eq!(members[0]["size"], 16_384, "{REQUIREMENT}: implode");
    assert_eq!(
        members[0]["sha256"],
        sha256(&lines[..16_384]),
        "{REQUIREMENT}: implode"
    );
}

#[test]
fn a_zip_stops_extracting_at_the_file_count_limit() {
    const REQUIREMENT: &str = "A ZIP Stops Extracting At The File-Count Limit";
    let (directory, compiled) = databases("member-count", "");
    let contents: Vec<Vec<u8>> = (0..5)
        .map(|member| text_holding(b"nothing", &format!("member {member}")))
        .collect();
    let members: Vec<Member> = contents
        .iter()
        .enumerate()
        .map(|(index, contents)| Member::deflated(&format!("m{index}.txt"), contents))
        .collect();
    let archive = zip_archive(&members);

    let found = objects(&directory, &compiled.image, &archive, &["--max-files", "3"]);

    let scanned = children_of(&found, &found[0]["id"]);
    assert_eq!(
        hashes(&scanned),
        [sha256(&contents[0]), sha256(&contents[1])],
        "{REQUIREMENT}"
    );
}

#[test]
fn a_zip_inside_another_file_is_an_object_for_each_of_its_local_headers() {
    const REQUIREMENT: &str =
        "A ZIP Inside Another File Is An Object For Each Of Its Local Headers";
    let (directory, compiled) = databases("zip-inside", "");
    let members: Vec<Member> = (0..12)
        .map(|member| {
            Member::stored(
                &format!("m{member:02}.txt"),
                &text_holding(MEMBER_BODY, &format!("member {member}")),
            )
        })
        .collect();
    let host = [
        b"\x00\x00\x00\x00binary data before an archive ".as_slice(),
        &zip_archive(&members),
    ]
    .concat();

    let found = objects(&directory, &compiled.image, &host, &[]);

    let archives = children_of(&found, &found[0]["id"]);
    let expected: Vec<String> = members
        .iter()
        .map(|member| sha256(&member.local_record()))
        .collect();
    assert_eq!(hashes(&archives), expected, "{REQUIREMENT}");
    for (archive, member) in archives.iter().zip(&members) {
        assert_eq!(archive["type"], "CL_TYPE_ZIP", "{REQUIREMENT}");
        let held = children_of(&found, &archive["id"]);
        assert_eq!(hashes(&held), [sha256(&member.contents)], "{REQUIREMENT}");
    }
}

#[test]
fn a_zip_with_a_duplicate_or_overlapping_record_has_no_member_scanned() {
    const REQUIREMENT: &str = "A ZIP With A Duplicate Or Overlapping Record Has No Member Scanned";
    let (directory, compiled) = databases("zip-duplicates", "");
    let members = [
        Member::deflated("a.txt", &text_holding(MEMBER_BODY, "a")),
        Member::deflated("b.txt", &text_holding(MEMBER_BODY, "b")),
    ];
    let duplicated = zip_archive_listing(&members, &[0, 0, 1]);
    let overlapping = chain_of_overlapping_records(3);

    for (archive, case) in [(duplicated, "a duplicate"), (overlapping, "two overlaps")] {
        let found = objects(&directory, &compiled.image, &archive, &[]);
        assert_eq!(found.len(), 1, "{REQUIREMENT}: {case}");
        assert!(detections(&found[0]).is_empty(), "{REQUIREMENT}: {case}");
    }
}

#[test]
fn more_than_five_overlapping_zip_records_raise_an_alert_and_are_read_from_their_local_headers() {
    const REQUIREMENT: &str = "More Than Five Overlapping ZIP Records Raise An Alert And Are Read From Their Local Headers";
    let (directory, compiled) = databases("zip-overlaps", "");
    let archive = chain_of_overlapping_records(7);

    let found = objects(&directory, &compiled.image, &archive, &[]);

    assert_eq!(detections(&found[0]), [OVERLAPPING_FILES], "{REQUIREMENT}");
    let outer = children_of(&found, &found[0]["id"]);
    let outer_data_starts = 30 + "link0".len();
    let outer_ends = archive.len() - central_directory_length(&archive);
    assert_eq!(
        hashes(&outer),
        [sha256(&archive[outer_data_starts..outer_ends])],
        "{REQUIREMENT}"
    );
}

#[test]
fn a_damaged_zip_yields_the_members_its_local_headers_still_hold() {
    const REQUIREMENT: &str = "A Damaged ZIP Yields The Members Its Local Headers Still Hold";
    let (directory, compiled) = databases("zip-damaged", "");
    let first = text_holding(MEMBER_BODY, "the first member");
    let second = text_holding(
        b"nothing",
        "the second member, which is longer than the first",
    );
    let members = [
        Member::stored("first.txt", &first),
        Member::stored("second.txt", &second),
    ];
    let archive = zip_archive(&members);
    let local_records = members[0].local_record().len() + members[1].local_record().len();
    let without_a_directory = archive[..local_records].to_vec();
    let cut_short = archive[..local_records - 10].to_vec();
    let mut corrupt = Member::deflated("corrupt.txt", &first).local_record();
    corrupt[30 + "corrupt.txt".len()] = 0x07;
    let corrupt_archive = [
        corrupt,
        Member::stored("second.txt", &second).local_record(),
    ]
    .concat();

    for (damaged, expected, case) in [
        (
            without_a_directory,
            vec![sha256(&first), sha256(&second)],
            "no central directory",
        ),
        (cut_short, vec![sha256(&first)], "cut short"),
        (corrupt_archive, vec![sha256(&second)], "corrupt"),
    ] {
        let found = objects(&directory, &compiled.image, &damaged, &[]);
        let members = children_of(&found, &found[0]["id"]);
        assert_eq!(hashes(&members), expected, "{REQUIREMENT}: {case}");
    }
}

#[test]
fn an_encrypted_zip_member_is_scanned_as_the_bytes_it_stores() {
    const REQUIREMENT: &str = "An Encrypted ZIP Member Is Scanned As The Bytes It Stores";
    let (directory, compiled) = databases("zip-encrypted", "");
    let stored = text_holding(MEMBER_BODY, "a member flagged as encrypted");
    let archive = zip_archive(&[Member::stored("locked.txt", &stored).flagged_encrypted()]);

    let found = objects(&directory, &compiled.image, &archive, &[]);

    let members = children_of(&found, &found[0]["id"]);
    assert_eq!(hashes(&members), [sha256(&stored)], "{REQUIREMENT}");
    assert_eq!(
        detections(members[0]),
        ["Test.Member.UNOFFICIAL"],
        "{REQUIREMENT}"
    );
}

fn hex_bytes(hex: &str) -> Vec<u8> {
    hex.as_bytes()
        .chunks(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

fn chain_of_overlapping_records(records: usize) -> Vec<u8> {
    let mut members = Vec::new();
    let mut held = text_holding(b"nothing", "the innermost link");
    for link in (0..records).rev() {
        let member = Member::stored(&format!("link{link}"), &held);
        held = member.local_record();
        members.push(member);
    }
    members.reverse();
    let chain = held;
    let mut central = Vec::new();
    let mut offset = 0u32;
    for member in &members {
        central.extend_from_slice(&member.central_record(offset));
        offset += u32::try_from(30 + member.name.len()).unwrap();
    }
    let central_offset = u32::try_from(chain.len()).unwrap();
    [
        chain,
        central.clone(),
        acceptance::zip_archive::end_record(members.len(), &central, central_offset),
    ]
    .concat()
}

fn central_directory_length(archive: &[u8]) -> usize {
    let end = archive.len() - 22;
    let offset = u32::from_le_bytes(archive[end + 16..end + 20].try_into().unwrap());
    archive.len() - usize::try_from(offset).unwrap()
}

const CABINET_TYPES: &str = "\
1:*:377abcaf271c:7Z-SFX:CL_TYPE_ANY:CL_TYPE_7ZSFX
0:0:4d534346:MS CAB:CL_TYPE_ANY:CL_TYPE_MSCAB
1:*:4d534346:CAB-SFX:CL_TYPE_ANY:CL_TYPE_CABSFX
0:0:303730373031:CPIO-NEWC:CL_TYPE_ANY:CL_TYPE_CPIO_NEWC
0:0:303730373037:CPIO-ODC:CL_TYPE_ANY:CL_TYPE_CPIO_ODC
";
const HOST: &[u8] = b"\x01\x02 bytes of a file that holds an archive \xff\x00";
const HEADER_TO_ITS_NAME: usize = 30;
const FLAGS_AT: usize = 6;
const COMPRESSED_SIZE_AT: usize = 18;
const REAL_SIZE_AT: usize = 22;

fn named_by_a_native_scan(
    image: &Path,
    directory: &Path,
    contents: &[u8],
) -> (String, Vec<String>) {
    let input = directory.join("accounted-for");
    write_file(&input, contents).unwrap();
    let result = native_scan(image, &input, &[]);
    let mut named: Vec<String> = result["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|finding| finding["kind"] == "not-scanned")
        .map(|finding| {
            finding["what"]
                .as_str()
                .or_else(|| finding["limit"].as_str())
                .unwrap()
                .to_owned()
        })
        .collect();
    named.sort();
    named.dedup();
    (result["verdict"].as_str().unwrap().to_owned(), named)
}

fn plain_members() -> [Member; 2] {
    [
        Member::deflated("a.txt", &text_holding(b"nothing", "the first member")),
        Member::deflated("b.txt", &text_holding(b"nothing", "the second member")),
    ]
}

fn with_the_first_header(archive: &[u8], at: usize, value: &[u8]) -> Vec<u8> {
    let start = archive
        .windows(4)
        .position(|window| window == b"PK\x03\x04")
        .unwrap();
    let mut changed = archive.to_vec();
    changed[start + at..start + at + value.len()].copy_from_slice(value);
    changed
}

fn where_other_end_records_or_headers_lie(
    archive: &[u8],
    first: &Member,
    second: &Member,
) -> [(Vec<u8>, Option<&'static str>, &'static str); 4] {
    let end_at = archive.len() - 22;
    let last_listed_at = archive
        .windows(4)
        .rposition(|window| window == b"PK\x01\x02")
        .unwrap();
    let telling_of_one = end_record(
        1,
        &archive[last_listed_at..end_at],
        u32::try_from(last_listed_at).unwrap(),
    );
    let mut commented = [archive, &telling_of_one].concat();
    let comment_length = u16::try_from(telling_of_one.len()).unwrap();
    commented[end_at + 20..end_at + 22].copy_from_slice(&comment_length.to_le_bytes());
    let passed_over = zip_archive(&[Member::stored("\0a.txt", b"plain words"), second.clone()]);
    let damaged = Some("damaged-structure");
    [
        (
            zip_archive(&[Member::stored("inner.zip", archive), first.clone()]),
            None,
            "an archive carried in another",
        ),
        (commented, damaged, "another end record in the comment"),
        (
            [HOST, &passed_over].concat(),
            damaged,
            "a first name that goes on behind a zero byte, inside a file",
        ),
        (
            passed_over,
            damaged,
            "a first name that goes on behind a zero byte",
        ),
    ]
}

fn with_bytes_in_no_member(first: &Member, second: &Member) -> [(Vec<u8>, &'static str); 2] {
    let members = [
        first.clone(),
        Member::deflated("lost", &text_holding(b"nothing", "the lost member")),
        second.clone(),
    ];
    let lost_at = first.local_record().len();
    let hiding = |header: &[u8]| {
        let mut archive = zip_archive_listing(&members, &[0, 2]);
        archive[lost_at..lost_at + header.len()].copy_from_slice(header);
        archive
    };
    [
        (hiding(b"PX"), "a member whose header is damaged"),
        (hiding(&[0x5b; 34]), "data between members"),
    ]
}

fn bytes_in_no_member_are_named_behind_other_bytes_too(
    named: impl Fn(&[u8]) -> (String, Vec<String>),
    requirement: &str,
) {
    let [first, second] = plain_members();
    for (file, says) in with_bytes_in_no_member(&first, &second) {
        for before in [&b""[..], HOST] {
            assert_eq!(
                named(&[before, &file].concat()),
                ("incomplete".to_owned(), vec!["bytes-in-use".to_owned()]),
                "{requirement}: {says}, {} bytes before it",
                before.len()
            );
        }
    }
    assert_eq!(
        named(&[HOST, &zip_archive(&[first, second])].concat()),
        ("clean".to_owned(), Vec::new()),
        "{requirement}: intact behind other bytes"
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn a_zip_archive_holding_content_no_member_was_scanned_from_is_incomplete_naming_it() {
    const REQUIREMENT: &str =
        "A ZIP Archive Holding Content No Member Was Scanned From Is Incomplete, Naming It";
    let (directory, compiled) = databases("zip-accounted-for", "");
    let named = |contents: &[u8]| named_by_a_native_scan(&compiled.image, &directory, contents);
    let [first, second] = plain_members();
    let archive = zip_archive(&[first.clone(), second.clone()]);
    let clean = ("clean".to_owned(), Vec::new());
    let incomplete = |what: &str| ("incomplete".to_owned(), vec![what.to_owned()]);

    assert_eq!(named(&archive), clean, "{REQUIREMENT}: intact");
    let folder = [
        Member::stored("folder/", b""),
        first.clone(),
        Member::deflated("empty", b""),
    ];
    assert_eq!(
        named(&zip_archive(&folder)),
        clean,
        "{REQUIREMENT}: empty entries"
    );

    let hidden = [first.stored_data(), second.stored_data()].concat();
    let two_streams = Member::coded("a.txt", DEFLATED, 0, &hidden, &first.contents);
    assert_eq!(
        named(&zip_archive(&[two_streams, second.clone()])),
        incomplete("bytes-in-use"),
        "{REQUIREMENT}: data after a member's stream"
    );
    let shorter = u32::try_from(second.stored_data().len() / 2).unwrap();
    for (at, value, change) in [
        (COMPRESSED_SIZE_AT, shorter.to_le_bytes(), "half the data"),
        (COMPRESSED_SIZE_AT, [0; 4], "no data"),
        (REAL_SIZE_AT, shorter.to_le_bytes(), "another size"),
    ] {
        assert_eq!(
            named(&with_the_first_header(&archive, at, &value)),
            incomplete("damaged-structure"),
            "{REQUIREMENT}: a local header saying {change}"
        );
    }
    let last_listed_at = archive
        .windows(4)
        .rposition(|window| window == b"PK\x01\x02")
        .unwrap();
    let listed_offset_at = last_listed_at + 42;
    let end_at = archive.len() - 22;
    for (at, value, change, whats) in [
        (
            last_listed_at + 8,
            &[1, 0][..],
            "a member listed as encrypted",
            &["damaged-structure", "encrypted-archive-member"][..],
        ),
        (
            listed_offset_at,
            &[3, 0],
            "a member listed where none is",
            &["damaged-structure"],
        ),
        (
            end_at + 12,
            &[0; 8],
            "a directory where none is",
            &["damaged-structure"],
        ),
    ] {
        let mut changed = archive.clone();
        changed[at..at + value.len()].copy_from_slice(value);
        let expected = (
            "incomplete".to_owned(),
            whats.iter().map(|what| (*what).to_owned()).collect(),
        );
        assert_eq!(named(&changed), expected, "{REQUIREMENT}: {change}");
        assert_eq!(
            named(&[HOST, &changed].concat()),
            expected,
            "An Archive Found Inside Another File And Not Opened Is Named: {change}"
        );
    }
    assert_eq!(
        named(&[&archive[..], &hidden].concat()),
        clean,
        "{REQUIREMENT}: bytes behind the end record"
    );
    bytes_in_no_member_are_named_behind_other_bytes_too(named, REQUIREMENT);
    for (file, what, says) in where_other_end_records_or_headers_lie(&archive, &first, &second) {
        assert_eq!(
            named(&file),
            what.map_or_else(|| clean.clone(), incomplete),
            "{REQUIREMENT}: {says}"
        );
    }
    let hiding = zip_archive(&[Member::coded(
        "a.txt",
        DEFLATED,
        0,
        &hidden,
        &first.contents,
    )]);
    assert_eq!(
        objects(&directory, &compiled.image, &hiding, &[])[0]["limits"],
        serde_json::json!([]),
        "{REQUIREMENT}: the comparison report"
    );
}

const REFUSED_HEADERS: [(&str, usize, &[u8], &str); 5] = [
    (
        "a masked header",
        FLAGS_AT,
        &[1, 0x20],
        "encrypted-archive-member",
    ),
    ("no data", COMPRESSED_SIZE_AT, &[0; 4], "damaged-structure"),
    ("no size", REAL_SIZE_AT, &[0; 4], "damaged-structure"),
    (
        "data past the end",
        COMPRESSED_SIZE_AT,
        &[0xff, 0xff, 0xf, 0],
        "damaged-structure",
    ),
    (
        "ZIP64 sizes",
        COMPRESSED_SIZE_AT,
        &[0xff; 4],
        "zip64-member-sizes",
    ),
];

fn databases_typing_archives_inside_other_files() -> (acceptance::ScratchDirectory, CompiledImage) {
    let directory = scratch_directory("zip-found-and-refused").unwrap();
    let databases = directory.join("databases");
    std::fs::create_dir(&databases).unwrap();
    for (name, contents) in [
        ("types.ftm", [FILE_TYPES, CABINET_TYPES].concat()),
        ("local.ndb", BODIES.to_owned()),
    ] {
        write_file(&databases.join(name), contents.as_bytes()).unwrap();
    }
    let compiled = compile(&databases, &directory, "loose").unwrap();
    (directory, compiled)
}

#[test]
fn a_find_is_named_by_what_is_left_of_its_header() {
    const REQUIREMENT: &str = "An Archive Found Inside Another File And Not Opened Is Named";
    const VERSION_AT: usize = 4;
    let (directory, compiled) = databases_typing_archives_inside_other_files();
    let named = |contents: &[u8]| named_by_a_native_scan(&compiled.image, &directory, contents);
    let incomplete = (
        "incomplete".to_owned(),
        vec!["damaged-structure".to_owned()],
    );
    let [first, second] = plain_members();
    let alone = |member: &Member| [HOST, &member.local_record()].concat();

    let streamed = with_the_first_header(&alone(&first), FLAGS_AT, &[8, 0]);
    for (field, version) in [("no field", 20), ("its version", 0xff)] {
        assert_eq!(
            named(&with_the_first_header(&streamed, VERSION_AT, &[version, 0])),
            incomplete,
            "{REQUIREMENT}: {field} damaged"
        );
    }

    let two_bytes_too_many = u32::try_from(first.stored_data().len() + 2).unwrap();
    let reaching_into_the_next = with_the_first_header(
        &[&alone(&first)[..], &second.local_record()].concat(),
        COMPRESSED_SIZE_AT,
        &two_bytes_too_many.to_le_bytes(),
    );
    assert_eq!(
        named(&reaching_into_the_next),
        (
            "incomplete".to_owned(),
            vec!["bytes-in-use".to_owned(), "damaged-structure".to_owned()]
        ),
        "{REQUIREMENT}: a header the member before it reaches into"
    );

    let whole = zip_archive(&[first.clone(), second]);
    let sizes_in_its_directory_alone = with_the_first_header(&whole, FLAGS_AT, &[8, 0]);
    for variant in [Variant::Newc, Variant::Odc] {
        let entry = Entry::file("archive.zip", &sizes_in_its_directory_alone);
        assert_eq!(
            named(&cpio_archive(variant, &[entry, Entry::trailer()])),
            ("clean".to_owned(), Vec::new()),
            "{REQUIREMENT}: a ZIP scanned whole as an entry of a {}",
            variant.type_name()
        );
    }

    let one_member = [HOST, &zip_archive(std::slice::from_ref(&first))].concat();
    assert_eq!(
        named(&with_the_first_header(&one_member, 3, &[5])),
        incomplete,
        "{REQUIREMENT}: the only member listed, not found"
    );

    let mut hidden_behind_a_lie = with_the_first_header(&[HOST, &whole].concat(), 3, &[5]);
    let second_listed_at = hidden_behind_a_lie
        .windows(4)
        .rposition(|window| window == b"PK\x01\x02")
        .unwrap();
    let size_listed_at = second_listed_at + 20;
    hidden_behind_a_lie[size_listed_at..size_listed_at + 4].fill(0);
    assert_eq!(
        named(&hidden_behind_a_lie),
        incomplete,
        "{REQUIREMENT}: a member not found beside one listed as empty"
    );

    let inside = [HOST, &whole].concat();
    let smaller = u32::try_from(first.contents.len() - 1).unwrap();
    assert_eq!(
        named(&with_the_first_header(
            &inside,
            REAL_SIZE_AT,
            &smaller.to_le_bytes()
        )),
        incomplete,
        "{REQUIREMENT}: a member found with another size than the directory lists"
    );
}

#[test]
fn members_only_the_directory_of_a_zip_tells_of_are_scanned_in_native_mode() {
    const REQUIREMENT: &str =
        "Members Only The Directory Of A ZIP Tells Of Are Scanned In Native Mode";
    const LISTED_IN_ALL_AT: usize = 10;
    let (directory, compiled) = databases("zip-told-of-by-its-directory", "");
    let contents = text_holding(MEMBER_BODY, "a member behind a mark").repeat(4);
    let member = Member::deflated("classes/A.class", &contents);
    let mut archive = zip_archive(&[member, plain_members()[0].clone()]);
    archive[FLAGS_AT] = 8;
    archive[COMPRESSED_SIZE_AT..REAL_SIZE_AT + 4].fill(0);
    let settled = [b"JM\x01\x00", &archive[..]].concat();
    let mut unsettled = settled.clone();
    let end_at = unsettled.len() - 22;
    unsettled[end_at + LISTED_IN_ALL_AT] += 1;

    let scan = |contents: &[u8], options: &[&str]| {
        let input = directory.join("input");
        write_file(&input, contents).unwrap();
        native_scan(&compiled.image, &input, options)
    };
    let named = |result: &Value| -> Vec<String> {
        result["findings"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|finding| finding["what"].as_str().or(finding["limit"].as_str()))
            .map(str::to_owned)
            .collect()
    };
    let found = scan(&settled, &[]);
    assert_eq!(found["verdict"], "detected", "{REQUIREMENT}");
    assert_eq!(named(&found), Vec::<String>::new(), "{REQUIREMENT}");
    let found = scan(&settled, &["--limits.extra-content-objects=0"]);
    assert_eq!(found["verdict"], "incomplete", "{REQUIREMENT}");
    assert_eq!(named(&found), ["extra-content-objects"], "{REQUIREMENT}");
    let found = scan(&unsettled, &[]);
    assert_eq!(found["verdict"], "detected", "{REQUIREMENT}");
    assert_eq!(named(&found), ["damaged-structure"], "{REQUIREMENT}");

    let in_a_report = |file: &[u8], options: &[&str]| {
        objects(&directory, &compiled.image, file, options)
            .iter()
            .any(|object| object["sha256"] == sha256(&contents))
    };
    for file in [&settled, &unsettled] {
        assert!(!in_a_report(file, &[]), "{REQUIREMENT}");
        assert!(
            in_a_report(file, &["--unproved-extra-content"]),
            "{REQUIREMENT}"
        );
    }
}

struct ListedApart {
    before: usize,
    bytes: Vec<u8>,
    shown: Vec<u8>,
    held: Vec<u8>,
}

impl ListedApart {
    fn holding(member: &AnyMember, before: &[u8]) -> Self {
        let record = member.local_record();
        let length = u16::try_from(record.len()).unwrap();
        let shown = AnyMember::deflated("shown.txt", &text_holding(b"nothing", "what all extract"))
            .whose(|shown| {
                shown.local.extra = [&b"BB"[..], &length.to_le_bytes(), &record].concat();
            });
        let held_at = 30 + shown.local.name.len() + 4;
        Self {
            before: before.len(),
            bytes: [before, &shown.local_record()].concat(),
            shown: shown.central_record(0),
            held: member.central_record(held_at),
        }
    }

    fn told_by_an_end_record_before_the_last(&self) -> Vec<u8> {
        let end = end_of(1, self.held.len(), self.bytes.len() - self.before, b"");
        let bytes = [&self.bytes[..], &self.held, &end].concat();
        let last = end_of(1, self.shown.len(), bytes.len() - self.before, b"");
        [&bytes[..], &self.shown, &last].concat()
    }

    fn told_where_it_is_said_to_start(&self) -> Vec<u8> {
        let said = self.bytes.len() - self.before;
        let end = end_of(1, self.shown.len(), said, b"");
        [&self.bytes[..], &self.held, &self.shown, &end].concat()
    }

    fn told_by_the_next_record_there_is(&self) -> Vec<u8> {
        const EARLIER: usize = 7;
        let place_at = 42;
        let mut held = self.held.clone();
        held[place_at] -= u8::try_from(EARLIER).unwrap();
        let said = self.bytes.len() - self.before - EARLIER;
        let end = end_of(1, held.len() + EARLIER, said, b"");
        [&self.bytes[..], &held, &end].concat()
    }

    fn told_by_a_zip64_record(&self) -> Vec<u8> {
        let starts_at = self.bytes.len();
        let ends = zip64_ends(1, self.held.len(), starts_at, starts_at + self.held.len());
        let bytes = [&self.bytes[..], &self.held, &ends].concat();
        let last = end_of(1, self.shown.len(), bytes.len(), b"");
        [&bytes[..], &self.shown, &last].concat()
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn what_any_reading_of_a_zip_extracts_is_scanned_in_native_mode() {
    const REQUIREMENT: &str = "What Any Reading Of A ZIP Extracts Is Scanned In Native Mode";
    let (directory, compiled) = databases("zip-read-as-each-program-does", "");
    let contents = text_holding(MEMBER_BODY, "what some extract").repeat(4);
    let member = AnyMember::deflated("held.txt", &contents);
    let scan = |file: &[u8], options: &[&str]| {
        let input = directory.join("input");
        write_file(&input, file).unwrap();
        native_scan(&compiled.image, &input, options)
    };
    let named = |result: &Value| -> Vec<String> {
        let mut named: Vec<String> = result["findings"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|finding| finding["what"].as_str().or(finding["limit"].as_str()))
            .map(str::to_owned)
            .collect();
        named.dedup();
        named
    };
    let is_in_a_report = |file: &[u8], options: &[&str]| {
        objects(&directory, &compiled.image, file, options)
            .iter()
            .any(|object| object["sha256"] == sha256(&contents))
    };

    let at_the_start = ListedApart::holding(&member, b"");
    let behind_bytes = ListedApart::holding(&member, b"#!/bin/sh\nexit 0\n");
    for (told, file) in [
        (
            "before the last",
            at_the_start.told_by_an_end_record_before_the_last(),
        ),
        (
            "before the last, behind bytes",
            behind_bytes.told_by_an_end_record_before_the_last(),
        ),
        (
            "where it is said to start",
            at_the_start.told_where_it_is_said_to_start(),
        ),
        (
            "counted from the first local header",
            behind_bytes.told_where_it_is_said_to_start(),
        ),
        (
            "by the next record",
            at_the_start.told_by_the_next_record_there_is(),
        ),
        ("by a ZIP64 record", at_the_start.told_by_a_zip64_record()),
    ] {
        let found = scan(&file, &[]);
        assert_eq!(native_detections(&found).len(), 1, "{REQUIREMENT} {told}");
        assert!(!is_in_a_report(&file, &[]), "{REQUIREMENT} {told}");
        assert!(
            is_in_a_report(&file, &["--unproved-extra-content"]),
            "{REQUIREMENT} {told}"
        );
        let found = scan(&file, &["--limits.extra-content-objects=0"]);
        assert_eq!(found["verdict"], "incomplete", "{REQUIREMENT} {told}");
    }

    let carried = archive_of(&[AnyMember::deflated(
        "inside.txt",
        &text_holding(b"nothing", "a carried archive"),
    )]);
    let carrying = archive_of(&[
        AnyMember::stored("one.zip", &carried),
        AnyMember::stored("two.zip", &carried),
    ]);
    let found = scan(&carrying, &["--limits.extra-content-objects=0"]);
    assert_eq!(found["verdict"], "clean", "{REQUIREMENT}");

    let damaged = |told: fn(&ListedApart) -> Vec<u8>| {
        let member = AnyMember::deflated("held.txt", &contents).whose(|member| {
            member.data = [
                &in_a_stored_block(&contents)[..],
                &[0b0000_0111],
                &member.data,
            ]
            .concat();
            let packed = u32::try_from(member.data.len()).unwrap();
            for header in [&mut member.local, &mut member.listed] {
                header.compressed = packed;
            }
        });
        scan(&told(&ListedApart::holding(&member, b"")), &[])
    };
    let found = damaged(ListedApart::told_where_it_is_said_to_start);
    assert_eq!(native_detections(&found).len(), 1, "{REQUIREMENT}");

    let past_the_end = {
        let member = AnyMember::deflated("held.txt", &contents);
        let end = end_of(1, member.central_record(0).len(), 0, b"");
        [&member.central_record(1_000_000)[..], &end].concat()
    };
    let file = [&member.local_record()[..], &past_the_end].concat();
    let found = scan(&file, &[]);
    assert!(
        named(&found).contains(&"damaged-structure".to_owned()),
        "{REQUIREMENT} {found}"
    );

    let encrypted = AnyMember::deflated("held.txt", &contents).whose(|member| {
        for header in [&mut member.local, &mut member.listed] {
            header.flags = 1;
        }
    });
    let found = scan(
        &ListedApart::holding(&encrypted, b"").told_where_it_is_said_to_start(),
        &[],
    );
    assert!(
        named(&found).contains(&"encrypted-archive-member".to_owned()),
        "{REQUIREMENT} {found}"
    );

    let more_than_is_read = {
        let plain = AnyMember::stored("plain.txt", &vec![b'p'; 40_000]);
        let bytes = plain.local_record();
        let listed: Vec<u8> = (0..40)
            .flat_map(|index| {
                plain
                    .clone()
                    .whose(|member| {
                        member.listed.compressed = 39_000 - index;
                        member.listed.real = 39_000 - index;
                    })
                    .central_record(0)
            })
            .collect();
        let end = end_of(40, listed.len(), bytes.len(), b"");
        [bytes, listed, end].concat()
    };
    let found = scan(&more_than_is_read, &[]);
    assert_eq!(found["verdict"], "incomplete", "{REQUIREMENT}");
    assert_eq!(named(&found), ["damaged-structure"], "{REQUIREMENT}");
}

const LISTED_METHOD_AT: usize = 10;
const LISTED_PLACE_AT: usize = 42;

impl ListedApart {
    fn listing_another_method(mut self) -> Self {
        self.held[LISTED_METHOD_AT] = 12;
        self
    }

    fn listed_by_its_place_in_the_file(mut self) -> Self {
        for (record, at) in [
            (&mut self.held, 30 + "shown.txt".len() + 4),
            (&mut self.shown, 0),
        ] {
            let place = u32::try_from(self.before + at).unwrap();
            record[LISTED_PLACE_AT..LISTED_PLACE_AT + 4].copy_from_slice(&place.to_le_bytes());
        }
        self
    }

    fn told_where_the_last_says_and_its_length_misleads(&self, length: usize) -> Vec<u8> {
        let end = end_of(1, length, self.bytes.len(), b"");
        [&self.bytes[..], &self.held, &self.shown, &end].concat()
    }

    fn told_by_the_length_of_the_last_alone(&self) -> Vec<u8> {
        let end = end_of(1, self.held.len(), self.bytes.len() - 2 * self.before, b"");
        [&self.bytes[..], &self.held, &end].concat()
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn a_member_one_program_alone_extracts_from_a_zip_is_scanned_in_native_mode() {
    const REQUIREMENT: &str = "What Any Reading Of A ZIP Extracts Is Scanned In Native Mode";
    const HELD_AT: usize = 30 + "shown.txt".len() + 4;
    let (directory, compiled) = databases("zip-read-as-one-program-does", "");
    let contents = text_holding(MEMBER_BODY, "what one extracts").repeat(4);
    let member = AnyMember::deflated("held.txt", &contents);
    let another_mark = |mark: [u8; 4]| member.clone().whose(|member| member.local.mark = mark);
    let at_the_start = || ListedApart::holding(&member, b"");
    let behind_bytes =
        || ListedApart::holding(&member, b"#!/bin/sh\nexit 0\n").listed_by_its_place_in_the_file();

    let past_what_a_place_counts_to = {
        let mut apart = at_the_start();
        let told = u32::MAX - 1;
        apart.held[LISTED_PLACE_AT..LISTED_PLACE_AT + 4].copy_from_slice(&told.to_le_bytes());
        let said = apart.bytes.len() - HELD_AT - 2;
        let end = end_of(1, apart.held.len(), said, b"");
        let bytes = [&apart.bytes[..], &apart.held, &end].concat();
        let last = end_of(1, apart.shown.len(), bytes.len(), b"");
        [&bytes[..], &apart.shown, &last].concat()
    };
    let with_a_zip64_record = |mark: &[u8]| {
        let apart = at_the_start();
        let starts_at = apart.bytes.len();
        let mut ends = zip64_ends(1, apart.held.len(), starts_at, starts_at + apart.held.len());
        ends[..4].copy_from_slice(mark);
        [&apart.bytes[..], &apart.held, &ends].concat()
    };
    let with_another_mark_in_the_directory = {
        let mut apart = at_the_start();
        apart.held[..4].copy_from_slice(b"PK\x07\x08");
        let end = end_of(1, apart.held.len(), apart.bytes.len(), b"");
        [&apart.bytes[..], &apart.held, &end].concat()
    };
    let an_end_record_read_as_a_header = [
        &another_mark(*b"PK\x05\x06").local_record()[..],
        &vec![0; 70_000],
    ]
    .concat();
    let sharing_bytes = {
        let holding = AnyMember::stored("holding.bin", &member.local_record());
        let listed = [
            holding.central_record(0),
            member.central_record(30 + "holding.bin".len()),
        ]
        .concat();
        let bytes = holding.local_record();
        let end = end_of(2, listed.len(), bytes.len(), b"");
        [bytes, listed, end].concat()
    };
    let in_a_stored_member = {
        const DATA_AT: usize = 30 + "inside.zip".len();
        let mut apart = at_the_start();
        let place = u32::try_from(DATA_AT + HELD_AT).unwrap();
        apart.held[LISTED_PLACE_AT..LISTED_PLACE_AT + 4].copy_from_slice(&place.to_le_bytes());
        let end = end_of(1, apart.shown.len(), DATA_AT + apart.bytes.len(), b"");
        let inside = [&apart.bytes[..], &apart.held, &apart.shown, &end].concat();
        archive_of(&[AnyMember::stored("inside.zip", &inside)])
    };

    let with_sizes_only_the_listing_tells = {
        let member = member.clone().streamed(b"").whose(|member| {
            let sizes = [&member.listed.real, &member.listed.compressed]
                .map(|size| u64::from(*size).to_le_bytes())
                .concat();
            member.listed.flags = 0;
            member.listed.compressed = u32::MAX;
            member.listed.real = u32::MAX;
            member.listed_at = Some(u32::MAX);
            member.listed.extra = [&[1, 0, 24, 0][..], &sizes, &[0; 8]].concat();
            member.then = Vec::new();
        });
        let listed = member.central_record(0);
        let bytes = member.local_record();
        let end = end_of(1, listed.len(), bytes.len(), b"");
        [bytes, listed, end].concat()
    };

    for (told, file) in [
        (
            "as its header tells",
            at_the_start()
                .listing_another_method()
                .told_by_an_end_record_before_the_last(),
        ),
        (
            "with no mark on its header",
            ListedApart::holding(&another_mark(*b"PK\x03\x05"), b"")
                .told_where_it_is_said_to_start(),
        ),
        ("past what a place counts to", past_what_a_place_counts_to),
        (
            "by a ZIP64 record with no mark",
            with_a_zip64_record(b"PK\x06\x05"),
        ),
        ("by a ZIP64 record whose end record is cut off", {
            let whole = with_a_zip64_record(b"PK\x06\x06");
            whole[..whole.len() - 22].to_vec()
        }),
        (
            "by its place in the file",
            behind_bytes().told_by_the_length_of_the_last_alone(),
        ),
        (
            "where the last says",
            behind_bytes()
                .listing_another_method()
                .told_where_the_last_says_and_its_length_misleads(at_the_start().shown.len()),
        ),
        (
            "where the last says, of no length",
            behind_bytes()
                .listing_another_method()
                .told_where_the_last_says_and_its_length_misleads(0),
        ),
        (
            "past another mark in the directory",
            with_another_mark_in_the_directory,
        ),
        (
            "by an end record read as a header",
            an_end_record_read_as_a_header,
        ),
        ("sharing bytes with another", sharing_bytes),
        (
            "by its place in the file, as its header tells",
            behind_bytes()
                .listing_another_method()
                .told_by_the_length_of_the_last_alone(),
        ),
        (
            "with sizes only the listing tells",
            with_sizes_only_the_listing_tells,
        ),
        ("in a stored member", in_a_stored_member),
        (
            "damaged and listed as plain, its header telling it is encrypted",
            archive_of(&[member.clone().whose(|member| {
                member.data[0] &= !1;
                member.data.extend_from_slice(&[7; 8]);
                let packed = u32::try_from(member.data.len()).unwrap();
                for header in [&mut member.local, &mut member.listed] {
                    header.compressed = packed;
                }
                member.local.flags = 1;
            })]),
        ),
        (
            "by the method of its header and the size of its listing",
            archive_of(&[member.clone().streamed(b"").whose(|member| {
                member.listed.flags = 0;
                member.listed.method = 12;
                member.then = Vec::new();
            })]),
        ),
    ] {
        let input = directory.join("input");
        write_file(&input, &file).unwrap();
        let found = native_scan(&compiled.image, &input, &[]);
        assert!(
            native_detections(&found).contains(&"Test.Member.UNOFFICIAL"),
            "{REQUIREMENT}: {told}: {found}"
        );
    }
}

#[test]
fn a_further_reading_of_a_zip_that_fails_names_a_file_only_where_a_program_writes_past_the_fault() {
    const REQUIREMENT: &str = "What Any Reading Of A ZIP Extracts Is Scanned In Native Mode";
    let (directory, compiled) = databases("zip-read-further-and-failing", "");
    let contents = text_holding(MEMBER_BODY, "what decodes").repeat(4);
    let member = AnyMember::deflated("held.txt", &contents);
    let that_does_not_decode = {
        member.clone().whose(|member| {
            member.data = vec![0b0000_0111; 40];
            for header in [&mut member.local, &mut member.listed] {
                header.compressed = 40;
            }
        })
    };
    let where_the_last_misleads = |member: &AnyMember| {
        let apart =
            ListedApart::holding(member, b"#!/bin/sh\nexit 0\n").listed_by_its_place_in_the_file();
        apart.told_where_the_last_says_and_its_length_misleads(apart.shown.len())
    };
    let behind_an_archive_of = |first: AnyMember| {
        let plain = AnyMember::deflated("plain.txt", &text_holding(b"nothing", "a sound archive"));
        [archive_of(&[first]), archive_of(&[plain])].concat()
    };

    for (told, file, verdict, limits) in [
        (
            "where another archive's member lies, which is no Deflate",
            behind_an_archive_of(AnyMember::stored("empty.txt", b"")),
            "clean",
            &[][..],
        ),
        (
            "where another archive's member lies, which ends early",
            behind_an_archive_of(AnyMember::deflated("short.txt", b"short")),
            "clean",
            &[],
        ),
        (
            "Deflate a program goes on past",
            where_the_last_misleads(&that_does_not_decode),
            "incomplete",
            &["damaged-structure", "damaged-structure"],
        ),
    ] {
        let input = directory.join("input");
        write_file(&input, &file).unwrap();
        let found = native_scan(&compiled.image, &input, &[]);
        assert_eq!(found["verdict"], verdict, "{REQUIREMENT}: {told}: {found}");
        assert_eq!(
            named_limits(&found),
            limits,
            "{REQUIREMENT}: {told}: {found}"
        );
    }
}

fn in_a_stored_block(bytes: &[u8]) -> Vec<u8> {
    let length = u16::try_from(bytes.len()).unwrap();
    [
        &[0][..],
        &length.to_le_bytes(),
        &(!length).to_le_bytes(),
        bytes,
    ]
    .concat()
}

#[test]
fn a_member_only_the_directory_tells_of_is_scanned_in_a_zip_held_in_another_archive() {
    const REQUIREMENT: &str =
        "Members Only The Directory Of A ZIP Tells Of Are Scanned In Native Mode";
    const SEVEN_ZIP_TYPE: &str = "0:0:377abcaf271c:7-Zip:CL_TYPE_ANY:CL_TYPE_7Z\n";
    let directory = scratch_directory("zip-told-of-in-a-member").unwrap();
    let databases = directory.join("databases");
    std::fs::create_dir(&databases).unwrap();
    for (name, contents) in [
        ("types.ftm", [FILE_TYPES, SEVEN_ZIP_TYPE].concat()),
        ("local.ndb", BODIES.to_owned()),
    ] {
        write_file(&databases.join(name), contents.as_bytes()).unwrap();
    }
    let compiled = compile(&databases, &directory, "loose").unwrap();
    let contents = text_holding(MEMBER_BODY, "a member behind a program").repeat(4);
    let mut archive = zip_archive(&[Member::deflated("a.bin", &contents)]);
    archive[FLAGS_AT] = 8;
    archive[COMPRESSED_SIZE_AT..REAL_SIZE_AT + 4].fill(0);
    let program = [&b"MZ\x90\0"[..], &[0x90; 600], &archive].concat();
    let in_seven_zip = seven_zip_archive(&seven_zip_archive::Archive::new(
        &[seven_zip_archive::Folder::of(
            seven_zip_archive::Method::Lzma2,
        )],
        vec![seven_zip_archive::Entry::file("program.exe", &program, 0)],
    ))
    .unwrap()
    .bytes;

    for (holder, file) in [
        (
            "a ZIP",
            zip_archive(&[Member::deflated("program.exe", &program)]),
        ),
        ("a 7z", in_seven_zip),
    ] {
        let input = directory.join("input");
        write_file(&input, &file).unwrap();

        let result = native_scan(&compiled.image, &input, &[]);

        assert_eq!(result["verdict"], "detected", "{REQUIREMENT}: {holder}");
        assert_eq!(
            named_limits(&result),
            Vec::<&str>::new(),
            "{REQUIREMENT}: {holder}"
        );
    }
}

#[test]
fn an_archive_a_compressed_file_stores_in_blocks_names_nothing_in_that_files_own_bytes() {
    const REQUIREMENT: &str = "An Archive Found Inside Another File And Not Opened Is Named";
    const COMPRESSED_TYPES: &str = "\
0:0:1f8b:GZip:CL_TYPE_ANY:CL_TYPE_GZ
0:0:fd377a585a00:XZ container file:CL_TYPE_ANY:CL_TYPE_XZ
0:0:425a68:BZip:CL_TYPE_ANY:CL_TYPE_BZ
0:0:377abcaf271c:7-Zip:CL_TYPE_ANY:CL_TYPE_7Z
";
    let directory = scratch_directory("zip-stored-in-blocks").unwrap();
    let databases = directory.join("databases");
    std::fs::create_dir(&databases).unwrap();
    for (name, contents) in [
        ("types.ftm", [FILE_TYPES, COMPRESSED_TYPES].concat()),
        ("local.ndb", BODIES.to_owned()),
    ] {
        write_file(&databases.join(name), contents.as_bytes()).unwrap();
    }
    let compiled = compile(&databases, &directory, "loose").unwrap();
    let named = |contents: &[u8]| named_by_a_native_scan(&compiled.image, &directory, contents);

    let members: Vec<Member> = (0..8usize)
        .map(|number| {
            let contents: Vec<u8> = (0..20_000usize)
                .map(|at| {
                    Sha256::digest([number, at / 32].map(usize::to_le_bytes).concat())[at % 32]
                })
                .collect();
            Member::stored(&format!("{number}.bin"), &contents)
        })
        .collect();
    let whole = zip_archive(&members);
    let mut gzip = GzEncoder::new(Vec::new(), Compression::none());
    gzip.write_all(&whole).unwrap();
    let gzip = gzip.finish().unwrap();
    let seven_zip = seven_zip_archive(&seven_zip_archive::Archive::new(
        &[seven_zip_archive::Folder::of(
            seven_zip_archive::Method::Lzma2Stored { cut_after: None },
        )],
        vec![seven_zip_archive::Entry::file("whole.zip", &whole, 0)],
    ))
    .unwrap()
    .bytes;

    for (holder, file) in [
        ("a gzip file", gzip),
        ("an xz file", xz_file(&whole, Check::Crc32)),
        ("a 7z", seven_zip.clone()),
    ] {
        assert_eq!(
            named(&file),
            ("clean".to_owned(), Vec::new()),
            "{REQUIREMENT}: {holder}"
        );
    }

    let hidden = with_the_first_header(&[HOST, &zip_archive(&plain_members())].concat(), 3, &[5]);
    for (holder, file) in [("a 7z", seven_zip), ("a bzip2 file", bzip2_file(HOST))] {
        assert_eq!(
            named(&[file, hidden.clone()].concat()).0,
            "incomplete",
            "{REQUIREMENT}: an archive behind {holder}"
        );
    }
}

#[test]
fn an_archive_found_inside_another_file_and_not_opened_is_named() {
    const REQUIREMENT: &str = "An Archive Found Inside Another File And Not Opened Is Named";
    let (directory, compiled) = databases_typing_archives_inside_other_files();
    let named = |contents: &[u8]| named_by_a_native_scan(&compiled.image, &directory, contents);
    let clean = ("clean".to_owned(), Vec::new());
    let incomplete = |what: &str| ("incomplete".to_owned(), vec![what.to_owned()]);

    let archive = [HOST, &zip_archive(&plain_members()), HOST].concat();
    assert_eq!(named(&archive), clean, "{REQUIREMENT}: every member opened");
    for (change, at, value, what) in REFUSED_HEADERS {
        let (verdict, found) = named(&with_the_first_header(&archive, at, value));
        assert_eq!(verdict, "incomplete", "{REQUIREMENT}: {change}");
        assert!(
            found.contains(&what.to_owned()),
            "{REQUIREMENT}: {change}: {found:?}"
        );
    }

    let [first, second] = plain_members();
    let members = [first.local_record(), second.local_record()].concat();
    let split_at = members.len() - second.stored_data().len() / 2;
    let first_volume = [b"PK\x07\x08", &members[..split_at]].concat();
    assert_eq!(
        named(&first_volume),
        incomplete("damaged-structure"),
        "{REQUIREMENT}: the first volume of a split archive"
    );
    let central = second.central_record(0);
    let mut end = end_record(1, &central, 0);
    end[4] = 1;
    let last_volume = [&members[split_at..], &central, &end].concat();
    assert_eq!(
        named(&last_volume),
        incomplete("damaged-structure"),
        "{REQUIREMENT}: the last volume of a split archive"
    );
    let header_cut = [HOST, &first.local_record()[..HEADER_TO_ITS_NAME - 5]].concat();
    assert_eq!(
        named(&header_cut),
        incomplete("damaged-structure"),
        "{REQUIREMENT}: a header cut short"
    );
    let unmarked = with_the_first_header(&archive, 3, &[5]);
    assert_eq!(
        named(&unmarked),
        incomplete("damaged-structure"),
        "{REQUIREMENT}: a member listed and not found"
    );

    let mut cabinet =
        b"MSCF\0\0\0\0\x40\0\0\0\0\0\0\0\x2c\0\0\0\0\0\0\0\x03\x01\x01\0\x01\0".to_vec();
    cabinet.extend_from_slice(&[0; 40]);
    assert_eq!(
        named(&[HOST, &cabinet].concat()),
        incomplete("damaged-structure"),
        "{REQUIREMENT}: a cabinet whose file has no name"
    );

    for nothing in [
        &b"PK\x03\x04 is what a ZIP starts with, and more words follow it here"[..],
        b"PK\x03\x04",
        b"MSCF is what a cabinet starts with, and more words follow it here",
    ] {
        assert_eq!(
            named(&[HOST, nothing].concat()),
            clean,
            "{REQUIREMENT}: a mark with nothing after it"
        );
    }
    assert_eq!(
        objects(&directory, &compiled.image, &first_volume, &[])[0]["limits"],
        serde_json::json!([]),
        "{REQUIREMENT}: the comparison report"
    );
}

fn sizes_in_a_zip64_field(real: usize, compressed: usize) -> Vec<u8> {
    let wide = |size: usize| u64::try_from(size).unwrap().to_le_bytes();
    [&[1, 0, 16, 0][..], &wide(real), &wide(compressed)].concat()
}

fn told_by_a_zip64_field(member: AnyMember) -> AnyMember {
    member.whose(|member| {
        let header = &mut member.local;
        let sizes = [header.real, header.compressed].map(|size| usize::try_from(size).unwrap());
        header.version = 45;
        header.extra = sizes_in_a_zip64_field(sizes[0], sizes[1]);
        (header.compressed, header.real) = (TOLD_ELSEWHERE, TOLD_ELSEWHERE);
    })
}

const MEMBERS_THAT_TELL_OF_MORE_THAN_IS_READ: usize = 5;
const INNERMOST_DATA_BLOCKS: usize = 17_000;

fn archive_of_members_inside_each_other(
    before: &[AnyMember],
    members: usize,
    after: &[AnyMember],
) -> Vec<u8> {
    let mut nested = vec![told_by_a_zip64_field(AnyMember::stored(
        "in",
        &b"nothing to find ".repeat(INNERMOST_DATA_BLOCKS),
    ))];
    for _ in 1..members {
        let inside = nested.last().unwrap().local_record();
        nested.push(told_by_a_zip64_field(AnyMember::stored("in", &inside)));
    }
    let mut laid = laid_out(before);
    let outermost = nested.last().unwrap().local_record();
    let ends_at = laid.members.len() + outermost.len();
    laid.members.extend_from_slice(&outermost);
    for member in &nested {
        laid.directory
            .extend(member.central_record(ends_at - member.local_record().len()));
    }
    for member in after {
        laid.directory
            .extend(member.central_record(laid.members.len()));
        laid.members.extend(member.local_record());
    }
    laid.entries += u16::try_from(members + after.len()).unwrap();
    laid.ended(b"")
}

#[test]
#[allow(clippy::too_many_lines)]
fn a_zip_member_whose_local_header_tells_its_sizes_in_a_zip64_field_is_scanned_in_native_mode() {
    const REQUIREMENT: &str = "A ZIP Member Whose Local Header Tells Its Sizes In A ZIP64 Field Is Scanned In Native Mode";
    let (directory, compiled) = databases_typing_archives_inside_other_files();
    let named = |contents: &[u8]| named_by_a_native_scan(&compiled.image, &directory, contents);
    let clean = ("clean".to_owned(), Vec::new());
    let contents = text_holding(MEMBER_BODY, "a member told in eight bytes").repeat(4);
    let plain = text_holding(b"nothing", "a plain member").repeat(4);
    let first = AnyMember::stored("metadata.json", &plain);
    let holding = told_by_a_zip64_field(AnyMember::deflated("held.txt", &contents));
    let innocent = told_by_a_zip64_field(AnyMember::deflated("plain.txt", &plain));
    let innocent_stored = told_by_a_zip64_field(AnyMember::stored("stored.txt", &plain));

    for (which, archive) in [
        (
            "every member told so",
            archive_of(&[innocent.clone(), innocent_stored.clone()]),
        ),
        (
            "behind a member told as usual",
            archive_of(&[first.clone(), innocent.clone(), innocent_stored]),
        ),
        (
            "behind bytes of another file",
            [HOST, &innocent.local_record(), HOST].concat(),
        ),
    ] {
        assert_eq!(named(&archive), clean, "{REQUIREMENT}: {which}");
    }

    for (which, archive) in [
        ("alone", archive_of(std::slice::from_ref(&holding))),
        (
            "behind a member told as usual",
            archive_of(&[first.clone(), holding.clone()]),
        ),
        (
            "not listed",
            archive_of(&[first.clone(), holding.clone().unlisted()]),
        ),
        ("without a directory", holding.local_record()),
        (
            "listed as empty",
            archive_of(&[
                first.clone(),
                holding.clone().whose(|member| {
                    (member.listed.compressed, member.listed.real) = (0, 0);
                }),
            ]),
        ),
        (
            "behind bytes of another file",
            [HOST, &holding.local_record(), HOST].concat(),
        ),
    ] {
        assert_eq!(named(&archive).0, "detected", "{REQUIREMENT}: {which}");
        let in_a_report = |options: &[&str]| {
            objects(&directory, &compiled.image, &archive, options)
                .iter()
                .any(|object| object["sha256"] == sha256(&contents))
        };
        assert!(!in_a_report(&[]), "{REQUIREMENT}: {which}");
        assert!(
            in_a_report(&["--unproved-extra-content"]),
            "{REQUIREMENT}: {which}"
        );
    }

    let hidden_beside_them = archive_of(&[
        first.clone(),
        innocent.clone(),
        AnyMember::deflated("held.txt", &contents).unlisted(),
    ]);
    assert_eq!(
        named(&hidden_beside_them).0,
        "detected",
        "{REQUIREMENT}: a member told as usual that is not listed beside one told so"
    );

    let another_size = |real: usize| sizes_in_a_zip64_field(real, innocent.data.len());
    for (which, field) in [
        ("no field", Vec::new()),
        (
            "two fields that disagree",
            [another_size(plain.len()), another_size(plain.len() + 1)].concat(),
        ),
        (
            "a field cut short",
            another_size(plain.len())[..12].to_vec(),
        ),
        ("a field telling of nothing", sizes_in_a_zip64_field(0, 0)),
        (
            "a field telling of data that makes nothing",
            another_size(0),
        ),
    ] {
        let member = innocent.clone().whose(|member| member.local.extra = field);
        let (verdict, found) = named(&archive_of(&[first.clone(), member]));
        assert_eq!(verdict, "incomplete", "{REQUIREMENT}: {which}");
        assert!(
            found.contains(&"zip64-member-sizes".to_owned()),
            "{REQUIREMENT}: {which}: {found:?}"
        );
    }

    let stored_in_two_sizes = AnyMember::stored("stored.txt", &plain);
    let stored_in_two_sizes = told_by_a_zip64_field(stored_in_two_sizes)
        .whose(|member| member.local.extra = another_size(plain.len()));
    assert_ne!(innocent.data.len(), plain.len(), "{REQUIREMENT}");
    let (verdict, found) = named(&archive_of(&[first.clone(), stored_in_two_sizes]));
    assert_eq!(
        (
            verdict.as_str(),
            found.contains(&"zip64-member-sizes".to_owned())
        ),
        ("incomplete", true),
        "{REQUIREMENT}: a stored member of two sizes: {found:?}"
    );

    for (members, wanted) in [
        (MEMBERS_THAT_TELL_OF_MORE_THAN_IS_READ - 1, clean),
        (
            MEMBERS_THAT_TELL_OF_MORE_THAN_IS_READ,
            incomplete("zip64-member-sizes"),
        ),
    ] {
        assert_eq!(
            named(&archive_of_members_inside_each_other(
                std::slice::from_ref(&first),
                members,
                &[]
            )),
            wanted,
            "{REQUIREMENT}: {members} members, each in the data of the one before"
        );
    }

    let into_the_next =
        AnyMember::stored("long.txt", &plain.repeat(60_000 / plain.len())).whose(|member| {
            for header in [&mut member.local, &mut member.listed] {
                header.compressed += 1;
                header.real += 1;
            }
        });
    assert_eq!(
        named(&archive_of_members_inside_each_other(
            &[],
            MEMBERS_THAT_TELL_OF_MORE_THAN_IS_READ - 1,
            &[into_the_next, first.clone()],
        )),
        incomplete("damaged-structure"),
        "{REQUIREMENT}: a member told as usual that is past what is read"
    );

    let behind_its_stream = innocent.whose(|member| {
        member.data.extend_from_slice(&deflate(&contents));
        let compressed = member.data.len();
        member.local.extra = sizes_in_a_zip64_field(plain.len(), compressed);
        member.listed.compressed = u32::try_from(compressed).unwrap();
    });
    assert_eq!(
        named(&archive_of(&[first, behind_its_stream])).0,
        "incomplete",
        "{REQUIREMENT}: data behind the end of a member's stream"
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn what_a_program_reads_at_a_zip_mark_inside_another_file_is_scanned_in_native_mode() {
    const REQUIREMENT: &str =
        "What A Program Reads At A ZIP Mark Inside Another File Is Scanned In Native Mode";
    const HEADER_IN_ITS_FIRST_BYTES: usize = 4;
    let (directory, compiled) = databases_typing_archives_inside_other_files();
    let named = |contents: &[u8]| named_by_a_native_scan(&compiled.image, &directory, contents);
    let clean = ("clean".to_owned(), Vec::new());
    let contents = text_holding(MEMBER_BODY, "what stands at a mark").repeat(4);
    let held = |change: fn(&mut AnyMember)| {
        AnyMember::deflated("held.txt", &contents)
            .whose(change)
            .local_record()
    };

    for (which, record) in [
        (
            "a version and flags no format has",
            held(|member| (member.local.version, member.local.flags) = (0x212e, 0xd780)),
        ),
        (
            "sizes said to follow its data, in a version no format has",
            held(|member| {
                (member.local.version, member.local.flags) = (1, 0xd788);
                (member.local.compressed, member.local.real) = (0, 0);
                member.local.name = Vec::new();
            }),
        ),
        (
            "a masked header in a version no format has",
            held(|member| {
                (member.local.version, member.local.flags) = (1, 0x2000);
                member.local.name = Vec::new();
            }),
        ),
        (
            "whole, with neither a version, flags nor a name a header has",
            held(|member| {
                (member.local.version, member.local.flags) = (1, NO_MEANING);
                member.local.name = b"\x01\0".to_vec();
            }),
        ),
    ] {
        assert_eq!(
            named(&[HOST, &record, HOST].concat()).0,
            "detected",
            "{REQUIREMENT}: {which}"
        );
    }

    let constants_of_a_program = |method: u16| {
        let mut code: Vec<u8> = (0..400u16)
            .flat_map(|at| at.wrapping_mul(40_503).to_le_bytes())
            .collect();
        code[..HEADER_IN_ITS_FIRST_BYTES].copy_from_slice(b"PK\x03\x04");
        for (at, value) in [(4, 0x2a18), (6, 0x0580), (8, method), (26, 9), (28, 0)] {
            code[at..at + 2].copy_from_slice(&u16::to_le_bytes(value));
        }
        for (at, value) in [(18, 500u32), (22, 700)] {
            code[at..at + 4].copy_from_slice(&value.to_le_bytes());
        }
        code
    };
    assert_eq!(
        named(&[HOST, &constants_of_a_program(0x018d), HOST].concat()),
        clean,
        "{REQUIREMENT}: a mark a program holds, with no method behind it"
    );

    let behind_constants = |hidden: &[u8]| {
        let mut code = constants_of_a_program(0x018d);
        code.splice(100..100, hidden.iter().copied());
        [HOST, &code, HOST].concat()
    };
    assert_eq!(
        named(&behind_constants(&held(|_| ()))).0,
        "detected",
        "{REQUIREMENT}: a member in the bytes a mark that is none spans"
    );
    let mut cabinet =
        b"MSCF\0\0\0\0\x40\0\0\0\0\0\0\0\x2c\0\0\0\0\0\0\0\x03\x01\x01\0\x01\0".to_vec();
    cabinet.extend_from_slice(&[0; 40]);
    let another_archive = [&b"7z\xbc\xaf\x27\x1c\0\x04"[..], &[0; 40]].concat();
    for (which, archive) in [("a cabinet", cabinet), ("another archive", another_archive)] {
        assert_eq!(
            named(&behind_constants(&archive)),
            incomplete("damaged-structure"),
            "{REQUIREMENT}: {which} in the bytes a mark that is none spans"
        );
    }

    let ends_past_the_file = |member: &mut AnyMember| {
        member.local.flags = NO_MEANING;
        member.local.compressed += 100_000;
        member.local.name = b"a\0b".to_vec();
    };
    let another_header = AnyMember::stored("other.txt", b"another member").local_record();
    for (which, before) in [
        ("alone", Vec::new()),
        (
            "behind a header no program reads",
            constants_of_a_program(3),
        ),
        ("behind a member", another_header.clone()),
    ] {
        assert_eq!(
            named(&[HOST, &before, &held(ends_past_the_file), HOST].concat()).0,
            "detected",
            "{REQUIREMENT}: a member some program passes over, {which}"
        );
    }

    names_only_what_is_told_at_a_mark(REQUIREMENT, &named, &constants_of_a_program);
    names_what_is_told_behind_a_long_name(REQUIREMENT, &named);
    names_what_is_past_a_bound_at_marks(REQUIREMENT, &named, &behind_constants);
}

type Told = (String, Vec<String>);

fn incomplete(name: &str) -> Told {
    ("incomplete".to_owned(), vec![name.to_owned()])
}

#[allow(clippy::too_many_lines)]
fn names_only_what_is_told_at_a_mark(
    requirement: &str,
    named: &dyn Fn(&[u8]) -> Told,
    constants_of_a_program: &dyn Fn(u16) -> Vec<u8>,
) {
    const SHRUNK: u16 = 1;
    const LZMA: u16 = 14;
    const DATA_AT: usize = 39;
    const IS_ENCRYPTED: &str = "encrypted-archive-member";
    const IS_NOT_READ: &str = "zip-member-compression-method";
    let code_said_to_be = |method: u16, flags: u16, compressed: u32, name: &[u8; 3]| {
        let mut code = constants_of_a_program(method);
        code[FLAGS_AT..FLAGS_AT + 2].copy_from_slice(&(NO_MEANING | flags).to_le_bytes());
        code[COMPRESSED_SIZE_AT..COMPRESSED_SIZE_AT + 4].copy_from_slice(&compressed.to_le_bytes());
        code[HEADER_TO_ITS_NAME..HEADER_TO_ITS_NAME + 3].copy_from_slice(name);
        code
    };
    let member = AnyMember::stored("other.txt", b"another member");
    let sizes_follow = |length: usize| {
        let mut follows = b"PK\x07\x08".to_vec();
        follows.resize(length, 0);
        [member.local_record(), follows].concat()
    };
    let read_by_none = |name: &[u8; 3]| {
        let code = code_said_to_be(3, 0, 500, name);
        code[..DATA_AT + 500].to_vec()
    };
    let mut told_in_a_zip64_field = member.clone();
    told_in_a_zip64_field.local.extra =
        sizes_in_a_zip64_field(member.data.len(), member.data.len());
    (
        told_in_a_zip64_field.local.compressed,
        told_in_a_zip64_field.local.real,
    ) = (u32::MAX, u32::MAX);

    let mut told_in_two_ways = told_in_a_zip64_field.clone();
    told_in_two_ways
        .local
        .extra
        .extend(sizes_in_a_zip64_field(1, 1));
    let encrypted = code_said_to_be(STORED, ENCRYPTED, 500, b"a\0b");
    assert_eq!(
        named(&[HOST, &told_in_two_ways.local_record(), &encrypted, HOST].concat()).1,
        [IS_ENCRYPTED, "zip64-member-sizes"],
        "{requirement}: right behind a member whose end is told in more than one way"
    );

    for (which, method, flags, compressed, names) in [
        ("encrypted", STORED, ENCRYPTED, 500, &[IS_ENCRYPTED][..]),
        (
            "encrypted and longer than the file",
            STORED,
            ENCRYPTED,
            100_000,
            &[IS_ENCRYPTED][..],
        ),
        (
            "encrypted, of a method that is not read",
            LZMA,
            ENCRYPTED,
            100_000,
            &[IS_ENCRYPTED, IS_NOT_READ][..],
        ),
        ("shrunk", SHRUNK, 0, 500, &[IS_NOT_READ][..]),
        (
            "shrunk and longer than the file",
            SHRUNK,
            0,
            100_000,
            &[IS_NOT_READ][..],
        ),
        (
            "of another method that is not read",
            LZMA,
            0,
            500,
            &[IS_NOT_READ][..],
        ),
    ] {
        let passed_over = code_said_to_be(method, flags, compressed, b"a\0b");
        let first = |code: &[u8]| named(&[HOST, code, HOST].concat());
        assert_eq!(
            first(&code_said_to_be(method, flags, compressed, b"a.b")).1,
            names,
            "{requirement}: data said to be {which}, behind a header programs begin with"
        );
        for (before, bytes) in [
            ("no header", Vec::new()),
            (
                "a byte more than a member",
                [&member.local_record()[..], b"-"].concat(),
            ),
            (
                "a member and sizes with no mark before them",
                [&member.local_record()[..], &[0; 12]].concat(),
            ),
        ] {
            assert_eq!(
                first(&[&bytes[..], &passed_over].concat()),
                ("clean".to_owned(), Vec::new()),
                "{requirement}: data said to be {which}, behind {before}"
            );
        }
        for (before, bytes) in [
            ("a member", member.local_record()),
            (
                "a member told in a ZIP64 field",
                told_in_a_zip64_field.local_record(),
            ),
            ("the sizes of a member", sizes_follow(16)),
            ("the sizes of a member in eight bytes", sizes_follow(24)),
            ("a member no program reads", read_by_none(b"o.b")),
            (
                "a member programs do not begin with, behind another",
                [member.local_record(), read_by_none(b"o\0b")].concat(),
            ),
        ] {
            assert_eq!(
                first(&[&bytes[..], &passed_over].concat()),
                (
                    "incomplete".to_owned(),
                    names.iter().map(ToString::to_string).collect()
                ),
                "{requirement}: data said to be {which}, right behind {before}"
            );
        }
    }
}

fn names_what_is_told_behind_a_long_name(requirement: &str, named: &dyn Fn(&[u8]) -> Told) {
    const SIZES_FOLLOW: u16 = 0x0008;
    const LONGEST_NAME_TAKEN: usize = 16_384;
    let clean = ("clean".to_owned(), Vec::new());
    let encrypted = |name: usize, flags: u16| {
        AnyMember::stored(&"n".repeat(name), b"what is said to be encrypted")
            .whose(|member| {
                (member.local.version, member.local.flags) = (0xff, NO_MEANING | ENCRYPTED | flags);
            })
            .local_record()
    };
    let next = AnyMember::stored("next.txt", b"another member");
    for (which, record, behind, wanted) in [
        (
            "as long as programs take",
            encrypted(LONGEST_NAME_TAKEN, 0),
            Vec::new(),
            incomplete("encrypted-archive-member"),
        ),
        (
            "longer, with no record behind its member",
            encrypted(LONGEST_NAME_TAKEN + 1, 0),
            Vec::new(),
            clean,
        ),
        (
            "longer, before another member",
            encrypted(LONGEST_NAME_TAKEN + 1, 0),
            next.local_record(),
            incomplete("encrypted-archive-member"),
        ),
        (
            "longer, before a directory",
            encrypted(LONGEST_NAME_TAKEN + 1, 0),
            next.central_record(0),
            incomplete("encrypted-archive-member"),
        ),
        (
            "longer, with sizes said to follow its data",
            encrypted(LONGEST_NAME_TAKEN + 1, SIZES_FOLLOW),
            Vec::new(),
            incomplete("encrypted-archive-member"),
        ),
    ] {
        assert_eq!(
            named(&[HOST, &record, &behind, HOST].concat()),
            wanted,
            "{requirement}: a name {which}"
        );
    }
}

fn names_what_is_past_a_bound_at_marks(
    requirement: &str,
    named: &dyn Fn(&[u8]) -> Told,
    behind_constants: &dyn Fn(&[u8]) -> Vec<u8>,
) {
    const CABINET_MARKS_COUNTED: usize = 9;
    let filler = b"nothing to find ".repeat(INNERMOST_DATA_BLOCKS);
    let headers = |count: usize, sizes_are_told: bool| {
        let mut data = filler.clone();
        for _ in 0..count {
            data = AnyMember::stored("in", &data)
                .whose(|member| {
                    (member.local.version, member.local.flags) = (1, NO_MEANING);
                    member.local.name = b"\x01\0".to_vec();
                    if !sizes_are_told {
                        member.local.real = 0;
                    }
                })
                .local_record();
        }
        data
    };
    for (which, sizes_are_told) in [("told whole", true), ("told in part", false)] {
        for (count, wanted) in [
            (
                MEMBERS_THAT_TELL_OF_MORE_THAN_IS_READ - 1,
                ("clean".to_owned(), Vec::new()),
            ),
            (
                MEMBERS_THAT_TELL_OF_MORE_THAN_IS_READ,
                incomplete("damaged-structure"),
            ),
        ] {
            assert_eq!(
                named(&behind_constants(&headers(count, sizes_are_told))),
                wanted,
                "{requirement}: {count} headers over the same data, {which}"
            );
        }
    }
    let cabinet_marks =
        |count: usize| named(&behind_constants(&b"MSCF no cabinet. ".repeat(count)));
    assert_eq!(
        cabinet_marks(CABINET_MARKS_COUNTED),
        ("clean".to_owned(), Vec::new()),
        "{requirement}: as many marks as are counted"
    );
    assert_eq!(
        cabinet_marks(CABINET_MARKS_COUNTED + 1),
        incomplete("object-found-past-the-recorded-count"),
        "{requirement}: more marks than are counted"
    );
}
