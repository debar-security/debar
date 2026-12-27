#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

#[path = "builders/cpio_archive.rs"]
#[allow(dead_code)]
mod cpio_archive;
#[path = "builders/rar_archive.rs"]
#[allow(dead_code, clippy::panic)]
mod rar_archive;

use std::io::Write as _;
use std::path::Path;
use std::process::Command;

use acceptance::bzip2_files::bzip2_file;
use acceptance::cabinet::{self, cabinet};
use acceptance::ole2_document::{Node, ole2_document};
use acceptance::rtf_document::{embedding, hex, ole1_object, package};
use acceptance::seven_zip_archive::{self, Method, seven_zip_archive};
use acceptance::tar_archive::{self, tar_archive};
use acceptance::xz_files::{Check, compressed_xz_file};
use acceptance::zip_archive::{Member, zip_archive};
use acceptance::{
    CompiledImage, comparison_report, comparison_report_objects, compile, detections,
    lowercase_hex, official_image, release_binaries, scratch_directory, write_file,
};
use base64ct::{Base64, Encoding as _};
use cpio_archive::{Variant, cpio_archive};
use flate2::Compression;
use flate2::write::{GzEncoder, ZlibEncoder};
use md5::Md5;
use rar_archive::{Format, rar_archive};
use serde_json::Value;
use sha2::Digest as _;

const FILE_TYPES: &str = "\
0:0:5b616c69617365735d:mirc ini:CL_TYPE_ANY:CL_TYPE_SCRIPT
0:0:5b616c69617365735d:TAR-POSIX-CVE-2012-1419:CL_TYPE_ANY:CL_TYPE_POSIX_TAR
0:0:4d5a:DOS/W32 executable:CL_TYPE_ANY:CL_TYPE_MSEXE
0:0:494433:MP3:CL_TYPE_ANY:CL_TYPE_IGNORED
0:0:000001ba:MPEG sys stream:CL_TYPE_ANY:CL_TYPE_BINARY_DATA
1:*:3c68746d6c3e:HTML data:CL_TYPE_ANY:CL_TYPE_HTML
1:*:255044462d??2e:PDF:CL_TYPE_ANY:CL_TYPE_PDF:55
";

fn databases_with(
    test: &str,
    files: &[(&str, String)],
) -> (acceptance::ScratchDirectory, CompiledImage) {
    let directory = scratch_directory(test).unwrap();
    let databases = directory.join("databases");
    std::fs::create_dir(&databases).unwrap();
    for (name, contents) in files {
        write_file(&databases.join(name), contents.as_bytes()).unwrap();
    }
    let compiled = compile(&databases, &directory, "loose").unwrap();
    (directory, compiled)
}

fn report(directory: &Path, image: &Path, contents: &[u8]) -> Value {
    let input = directory.join("input");
    write_file(&input, contents).unwrap();
    comparison_report(image, &input, directory).unwrap()
}

fn tar_beginning_with_a_binary_data_magic() -> Vec<u8> {
    const CHECKSUM: std::ops::Range<usize> = 148..156;
    let mut archive = tar_archive(&[tar_archive::Entry::file("name", b"text\n").without_magic()]);
    archive[..4].copy_from_slice(b"\x00\x00\x01\xba");
    archive[CHECKSUM].fill(b' ');
    let sum: u32 = archive[..512].iter().map(|byte| u32::from(*byte)).sum();
    archive[CHECKSUM].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
    archive
}

#[test]
fn a_file_is_typed_from_its_first_bytes_as_the_file_type_database_says() {
    const REQUIREMENT: &str = "A File Is Typed From Its First Bytes As The File-Type Database Says";
    let (directory, compiled) = databases_with(
        "typing-first-bytes",
        &[
            ("types.ftm", FILE_TYPES.to_owned()),
            ("own.ndb", OWN_SIGNATURE.to_owned()),
        ],
    );
    let type_of = |contents: &[u8]| {
        report(&directory, &compiled.image, contents)["type"]
            .as_str()
            .unwrap()
            .to_owned()
    };
    let mut binary: Vec<u8> = (0..=255).collect();
    binary.extend(vec![0u8; 100]);
    let mut pdf_in_binary: Vec<u8> = (0..100).collect();
    pdf_in_binary.extend_from_slice(b"%PDF-1.4\n");

    for (contents, expected) in [
        (&b"[aliases]\nnick=x\n"[..], "CL_TYPE_POSIX_TAR"),
        (b"MZ\x90\x00\x03\x00\x00\x00", "CL_TYPE_MSEXE"),
        (b"hello world, nothing to see\n", "CL_TYPE_TEXT_ASCII"),
        (&binary, "CL_TYPE_BINARY_DATA"),
        (b"a page: <html><body>x</body></html>\n", "CL_TYPE_HTML"),
        (&pdf_in_binary, "CL_TYPE_PDF"),
        (&tar_beginning_with_a_binary_data_magic(), "CL_TYPE_OLD_TAR"),
        (b"\x00\x00\x01\xba video", "CL_TYPE_BINARY_DATA"),
        (
            b"\x00\x00\x01\xba<html><body>x</body></html>",
            "CL_TYPE_HTML",
        ),
    ] {
        assert_eq!(
            type_of(contents),
            expected,
            "{REQUIREMENT}: {contents:02x?}"
        );
    }
}

fn utf16_little_endian(narrow: &[u8]) -> Vec<u8> {
    narrow.iter().flat_map(|byte| [*byte, 0]).collect()
}

#[test]
fn every_mark_in_a_files_first_bytes_is_weighed_in_the_order_it_is_found() {
    const REQUIREMENT: &str =
        "Every Mark In A File's First Bytes Is Weighed In The Order It Is Found";
    let official = official_image().unwrap();
    let directory = scratch_directory("typing-every-mark").unwrap();
    let filler: &[u8] = b"xxxxxxxxxx";
    let xdp: &[u8] = b"<xdp:xdp";
    let nsis: &[u8] = b"\xef\xbe\xad\xdeNullsoftInst";
    let html: &[u8] = b"<html>";
    let mut pe = b"MZ".to_vec();
    pe.extend([0u8; 60]);
    pe.extend(b"PE\x00\x00");
    let pe = pe.as_slice();
    let between = |marks: &[&[u8]]| {
        let mut contents = filler.to_vec();
        for mark in marks {
            contents.extend_from_slice(mark);
            contents.extend_from_slice(filler);
        }
        contents
    };
    let mail_around = |content_type_after_pe: bool| {
        let mut contents = b"x\nFrom: a@b\n".to_vec();
        contents.extend_from_slice(xdp);
        contents.extend_from_slice(b"\nContent-Type: a\n");
        contents.extend_from_slice(pe);
        if content_type_after_pe {
            contents.extend_from_slice(b"\nContent-Type: b\n");
        }
        contents.extend_from_slice(filler);
        contents
    };

    for (contents, expected) in [
        (between(&[xdp, nsis, xdp]), "CL_TYPE_XDP"),
        (between(&[nsis, xdp, nsis]), "CL_TYPE_NULSFT"),
        (between(&[xdp, nsis]), "CL_TYPE_NULSFT"),
        (between(&[nsis, xdp]), "CL_TYPE_XDP"),
        (between(&[pe, xdp, pe]), "CL_TYPE_MSEXE"),
        (between(&[pe, xdp, b"PE\x00\x00"]), "CL_TYPE_XDP"),
        (mail_around(true), "CL_TYPE_MAIL"),
        (mail_around(false), "CL_TYPE_MSEXE"),
        (
            utf16_little_endian(&between(&[html, xdp, pe, html])),
            "CL_TYPE_HTML_UTF16",
        ),
        (
            utf16_little_endian(&between(&[html, xdp, pe])),
            "CL_TYPE_BINARY_DATA",
        ),
    ] {
        assert_eq!(
            report(&directory, &official.image, &contents)["type"],
            expected,
            "{REQUIREMENT}: {contents:02x?}"
        );
    }
}

const NEVER_SCANNED_TYPE: &str = "CL_TYPE_IGNORED";
const MARK_OF_A_PICTURE_NEVER_SCANNED: &[u8] = b"/RGB\nID\n";
const FOR_ANY_TYPE: &[u8] = b"FORANYTYPE";
const FOR_DATA: &[u8] = b"FORDATAOFNOOTHERTYPE";
const FOR_PROGRAMS: &[u8] = b"FORPROGRAMS";
const FOR_WEB_PAGES: &[u8] = b"FORWEBPAGES";
const FOR_WHAT_LIES_IN_A_ZIP: &[u8] = b"FORWHATLIESINAZIP";
const BYTES_THAT_HIDE_A_MARK_ONCE_DEFLATED: [u8; 1_000] = [0; 1_000];
const LOGICAL_PARTS: [&[u8]; 2] = [b"FIRSTLOGICALPART", b"SECONDLOGICALPART"];

fn never_scanned_type_databases(more: &[(&str, String)]) -> Vec<(&'static str, String)> {
    let hex = lowercase_hex;
    let types = format!(
        "{FILE_TYPES}0:0:504b0304:ZIP:CL_TYPE_ANY:CL_TYPE_ZIP\n\
         0:0:52617221:RAR:CL_TYPE_ANY:CL_TYPE_RAR\n\
         1:*:526172211a0700:RAR-SFX:CL_TYPE_ANY:CL_TYPE_RARSFX\n\
         1:*:504b0304:ZIP-SFX:CL_TYPE_ANY:CL_TYPE_ZIPSFX\n\
         1:0,128:{}:PDF image:CL_TYPE_ANY:{NEVER_SCANNED_TYPE}\n",
        hex(MARK_OF_A_PICTURE_NEVER_SCANNED)
    );
    let patterns = format!(
        "Test.AnyType:0:*:{}\nTest.Data:14:*:{}\nTest.Program:1:*:{}\nTest.WebPage:3:*:{}\n",
        hex(FOR_ANY_TYPE),
        hex(FOR_DATA),
        hex(FOR_PROGRAMS),
        hex(&FOR_WEB_PAGES.to_ascii_lowercase())
    );
    let logical = format!(
        "Test.Logical;Engine:51-255,Target:0;0&1;{};{}\n\
         Test.InZip;Engine:51-255,Container:CL_TYPE_ZIP,Target:0;0;{}\n",
        hex(LOGICAL_PARTS[0]),
        hex(LOGICAL_PARTS[1]),
        hex(FOR_WHAT_LIES_IN_A_ZIP)
    );
    let mut databases = vec![
        ("types.ftm", types),
        ("local.ndb", patterns),
        ("local.ldb", logical),
    ];
    for (name, contents) in more {
        let name = match *name {
            "local.hdb" => "local.hdb",
            _ => "local.fp",
        };
        databases.push((name, contents.clone()));
    }
    databases
}

fn recording_holding(marks: &[&[u8]]) -> Vec<u8> {
    [
        b"ID3\x03\0\0 a recording ".as_slice(),
        &marks.concat(),
        b" ends\n",
    ]
    .concat()
}

struct NativeScan {
    verdict: String,
    detections: Vec<String>,
    limits_named: Vec<String>,
}

fn native_scan(directory: &Path, image: &Path, contents: &[u8], settings: &[&str]) -> NativeScan {
    let input = directory.join("scanned");
    write_file(&input, contents).unwrap();
    let output = Command::new(&release_binaries().unwrap().debar)
        .env_clear()
        .arg("scan")
        .arg("--image")
        .arg(image)
        .args(settings)
        .arg(&input)
        .output()
        .unwrap();
    let record: Value = serde_json::from_slice(&output.stdout).unwrap();
    let texts = |field: &str, key: &str| -> Vec<String> {
        record[field]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|entry| entry[key].as_str().map(str::to_owned))
            .collect()
    };
    NativeScan {
        verdict: record["verdict"].as_str().unwrap().to_owned(),
        detections: texts("detections", "name"),
        limits_named: texts("findings", "limit"),
    }
}

#[test]
fn a_file_typed_as_never_scanned_is_matched_as_data() {
    const REQUIREMENT: &str = "A File Typed As Never Scanned Is Matched As Data";
    let hashed = recording_holding(&[b"only its hash is listed"]);
    let listed_as_false_positive = recording_holding(&[FOR_ANY_TYPE, b"and trusted"]);
    let archive_listed_as_one = zip_archive(&[Member::deflated(
        "a.mp3",
        &recording_holding(&[FOR_ANY_TYPE, &BYTES_THAT_HIDE_A_MARK_ONCE_DEFLATED]),
    )]);
    let hash_line = |contents: &[u8], name: &str| {
        format!(
            "{}:{}:{name}\n",
            lowercase_hex(&Md5::digest(contents)),
            contents.len()
        )
    };
    let (directory, compiled) = databases_with(
        "typing-never-scanned",
        &never_scanned_type_databases(&[
            ("local.hdb", hash_line(&hashed, "Test.Hash")),
            (
                "local.fp",
                [&listed_as_false_positive, &archive_listed_as_one]
                    .map(|trusted| hash_line(trusted, "Trusted"))
                    .concat(),
            ),
        ]),
    );
    let objects_in = |contents: &[u8]| {
        let input = directory.join("input");
        write_file(&input, contents).unwrap();
        comparison_report_objects(&compiled.image, &["--every-match"], &input, &directory).unwrap()
    };
    let found_in = |contents: &[u8]| {
        let mut names = detections(&objects_in(contents)[0]);
        names.sort();
        names
    };

    for (marks, expected) in [
        (vec![FOR_ANY_TYPE], vec!["Test.AnyType.UNOFFICIAL"]),
        (vec![FOR_DATA], vec!["Test.Data.UNOFFICIAL"]),
        (LOGICAL_PARTS.to_vec(), vec!["Test.Logical.UNOFFICIAL"]),
        (vec![LOGICAL_PARTS[0]], vec![]),
        (vec![FOR_PROGRAMS], vec![]),
        (
            vec![FOR_DATA, FOR_ANY_TYPE],
            vec!["Test.AnyType.UNOFFICIAL", "Test.Data.UNOFFICIAL"],
        ),
    ] {
        let recording = recording_holding(&marks);
        let marked_later = [
            b"\0\x01 a picture ",
            MARK_OF_A_PICTURE_NEVER_SCANNED,
            &marks.concat(),
        ]
        .concat();
        for contents in [&recording, &marked_later] {
            let objects = objects_in(contents);
            assert_eq!(objects.len(), 1, "{REQUIREMENT}: {objects:?}");
            assert_eq!(objects[0]["type"], NEVER_SCANNED_TYPE, "{REQUIREMENT}");
            assert_eq!(found_in(contents), expected, "{REQUIREMENT}");
        }
        let archive = zip_archive(&[Member::deflated("a.mp3", &recording)]);
        let objects = objects_in(&archive);
        assert_eq!(objects.len(), 2, "{REQUIREMENT}: {objects:?}");
        assert_eq!(objects[1]["type"], NEVER_SCANNED_TYPE, "{REQUIREMENT}");
        let mut names = detections(&objects[1]);
        names.sort();
        assert_eq!(names, expected, "{REQUIREMENT}: in an archive");
    }
    assert_eq!(found_in(&hashed), ["Test.Hash.UNOFFICIAL"], "{REQUIREMENT}");
    assert!(
        found_in(&listed_as_false_positive).is_empty(),
        "{REQUIREMENT}: listed as a false positive"
    );

    let data = [[0x90, 1, 2, 3].as_slice(), &[0; 100], FOR_DATA].concat();
    archives_in_it_are_opened_and_pages_are_not(REQUIREMENT, &directory, &compiled.image, &data);
    what_it_lies_in_counts(
        REQUIREMENT,
        &directory,
        &compiled.image,
        &archive_listed_as_one,
    );
    its_detections_wait_for_the_other_objects(REQUIREMENT, &directory, &compiled.image, &data);
}

fn archives_in_it_are_opened_and_pages_are_not(
    requirement: &str,
    directory: &Path,
    image: &Path,
    data: &[u8],
) {
    let objects_in = |contents: &[u8]| {
        let input = directory.join("input");
        write_file(&input, contents).unwrap();
        comparison_report_objects(image, &["--every-match"], &input, directory).unwrap()
    };
    let rar = rar_archive(Format::Rar4, &[rar_archive::Entry::file("a.bin", data)]);
    let rar_behind = [recording_holding(&[]), rar].concat();
    let page_inside = recording_holding(&[b"<html><body>", FOR_WEB_PAGES, b"</body></html>"]);
    for (contents, objects_seen) in [(&rar_behind, 3), (&page_inside, 1)] {
        let objects = objects_in(contents);
        assert_eq!(objects.len(), objects_seen, "{requirement}: {objects:?}");
        assert_eq!(objects[0]["type"], NEVER_SCANNED_TYPE, "{requirement}");
    }
    assert!(
        detections(&objects_in(&page_inside)[0]).is_empty(),
        "{requirement}: a page"
    );
    let page_typed_otherwise = page_inside.strip_prefix(b"ID3").unwrap();
    assert_eq!(
        native_scan(directory, image, page_typed_otherwise, &[]).detections,
        ["Test.WebPage.UNOFFICIAL"],
        "{requirement}: the same page typed as one"
    );
    let zip_behind = [
        recording_holding(&[]),
        zip_archive(&[Member::deflated("a.bin", data)]),
    ]
    .concat();
    assert_eq!(
        native_scan(directory, image, &zip_behind, &[]).detections,
        ["Test.Data.UNOFFICIAL"],
        "{requirement}: a ZIP archive that ends the file is opened"
    );
}

fn what_it_lies_in_counts(
    requirement: &str,
    directory: &Path,
    image: &Path,
    archive_listed_as_a_false_positive: &[u8],
) {
    let archive_holding = |mark: &[u8]| {
        let recording = recording_holding(&[mark, &BYTES_THAT_HIDE_A_MARK_ONCE_DEFLATED]);
        zip_archive(&[Member::deflated("a.mp3", &recording)])
    };
    let inside_another_archive =
        zip_archive(&[Member::stored("a.zip", archive_listed_as_a_false_positive)]);
    let behind_another = |archive: &[u8]| [&recording_holding(&[]), archive].concat();
    for (what, contents, expected) in [
        (
            "in an archive listed as a false positive",
            archive_listed_as_a_false_positive.to_vec(),
            None,
        ),
        (
            "in such an archive inside another",
            inside_another_archive,
            None,
        ),
        (
            "in an archive behind another such file",
            behind_another(&archive_holding(FOR_ANY_TYPE)),
            Some("Test.AnyType.UNOFFICIAL"),
        ),
        (
            "in a ZIP archive, by a signature for what lies in one",
            archive_holding(FOR_WHAT_LIES_IN_A_ZIP),
            Some("Test.InZip.UNOFFICIAL"),
        ),
        (
            "outside a ZIP archive, by a signature for what lies in one",
            recording_holding(&[FOR_WHAT_LIES_IN_A_ZIP]),
            None,
        ),
    ] {
        let scanned = native_scan(directory, image, &contents, &[]);
        let found: Vec<&str> = scanned.detections.iter().map(String::as_str).collect();
        let verdict = if expected.is_some() {
            "detected"
        } else {
            "clean"
        };
        assert_eq!(found, Vec::from_iter(expected), "{requirement}: {what}");
        assert_eq!(scanned.verdict, verdict, "{requirement}: {what}");
    }
}

fn its_detections_wait_for_the_other_objects(
    requirement: &str,
    directory: &Path,
    image: &Path,
    data: &[u8],
) {
    let recording = recording_holding(&[FOR_ANY_TYPE]);
    let recording_first = zip_archive(&[
        Member::stored("a.mp3", &recording),
        Member::stored("b.bin", data),
    ]);
    let scanned =
        |contents: &[u8], settings: &[&str]| native_scan(directory, image, contents, settings);
    assert_eq!(
        scanned(&recording_first, &[]).detections,
        ["Test.Data.UNOFFICIAL"],
        "{requirement}: the archive's other member answers first"
    );
    assert_eq!(
        scanned(&recording_first, &["--matching.every-match=true"])
            .detections
            .len(),
        2,
        "{requirement}"
    );
    let alone = scanned(&recording, &["--memory.extra-content=0B"]);
    assert_eq!(alone.verdict, "detected", "{requirement}");
    assert_eq!(
        alone.detections,
        ["Test.AnyType.UNOFFICIAL"],
        "{requirement}"
    );
    for (setting, limit) in [
        ("--limits.extra-content-objects=0", "extra-content-objects"),
        ("--limits.extra-content-work=0ms", "extra-content-work"),
    ] {
        let left_out = scanned(&recording, &[setting]);
        assert_eq!(left_out.verdict, "incomplete", "{requirement}: {setting}");
        assert_eq!(left_out.limits_named, [limit], "{requirement}: {setting}");
        assert_eq!(
            scanned(&recording_first, &[setting]).detections,
            ["Test.Data.UNOFFICIAL"],
            "{requirement}: {setting}"
        );
    }
}

const LINES_HOLDING_THE_MARKER: usize = 40;
const OWN_SIGNATURE: &str = "Own.Marker:0:*:4f574e2d4d41524b4552\n";
const OWN_DETECTION: &str = "Own.Marker.UNOFFICIAL";
const DEFAULT_TYPES_USED: &str = "the signature format's default types are used";

fn text_holding_the_marker() -> Vec<u8> {
    b"A line of a file with OWN-MARKER in its text\n".repeat(LINES_HOLDING_THE_MARKER)
}

fn deflated(contents: &[u8]) -> Vec<u8> {
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(contents).unwrap();
    encoder.finish().unwrap()
}

fn gzipped(contents: &[u8]) -> Vec<u8> {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(contents).unwrap();
    encoder.finish().unwrap()
}

fn compressed_flash_holding(contents: &[u8]) -> Vec<u8> {
    let mut body = vec![0x08, 0x00, 0x00, 0x0c, 0x01, 0x00];
    body.extend_from_slice(contents);
    let declared = u32::try_from(body.len()).unwrap() + 8;
    [b"CWS\x0a", &declared.to_le_bytes()[..], &deflated(&body)].concat()
}

fn pdf_holding(contents: &[u8]) -> Vec<u8> {
    let stream = deflated(contents);
    [
        b"%PDF-1.4\n1 0 obj\n<< /Type /EmbeddedFile /Filter /FlateDecode /Length ",
        stream.len().to_string().as_bytes(),
        b" >>\nstream\n",
        &stream,
        b"\nendstream\nendobj\ntrailer\n<< /Root 1 0 R >>\n%%EOF\n",
    ]
    .concat()
}

fn mail_attaching(contents: &[u8]) -> Vec<u8> {
    [
        b"From: a@example.com\nMIME-Version: 1.0\nContent-Type: multipart/mixed; boundary=\"b\"\n\n\
          --b\nContent-Type: application/octet-stream; name=\"a.bin\"\n\
          Content-Transfer-Encoding: base64\nContent-Disposition: attachment; filename=\"a.bin\"\n\n"
            .as_slice(),
        Base64::encode_string(contents).as_bytes(),
        b"\n--b--\n",
    ]
    .concat()
}

fn files_holding(contents: &[u8]) -> Vec<(&'static str, Vec<u8>)> {
    vec![
        ("gzip.gz", gzipped(contents)),
        ("bzip2.bz2", bzip2_file(contents)),
        ("xz.xz", compressed_xz_file(contents, Check::Crc32).unwrap()),
        (
            "zip.zip",
            zip_archive(&[Member::deflated("a.txt", contents)]),
        ),
        (
            "seven-zip.7z",
            seven_zip_archive(&seven_zip_archive::Archive::new(
                &[seven_zip_archive::Folder::of(Method::Lzma)],
                vec![seven_zip_archive::Entry::file("a.txt", contents, 0)],
            ))
            .unwrap()
            .bytes,
        ),
        (
            "tar.tar",
            tar_archive(&[tar_archive::Entry::file("a.txt", contents)]),
        ),
        (
            "cpio.cpio",
            cpio_archive(
                Variant::Newc,
                &[cpio_archive::Entry::file("a.txt", contents)],
            ),
        ),
        (
            "rar.rar",
            rar_archive(Format::Rar5, &[rar_archive::Entry::file("a.txt", contents)]),
        ),
        (
            "cabinet.cab",
            cabinet(&[cabinet::Folder::of(
                cabinet::Compression::Mszip,
                vec![cabinet::File::new("a.txt", contents)],
            )])
            .unwrap(),
        ),
        (
            "ole2.doc",
            ole2_document(&[Node::stream("Contents", contents)]),
        ),
        (
            "rtf.rtf",
            embedding(&hex(&ole1_object(b"Package", &package("a.txt", contents)))),
        ),
        ("pdf.pdf", pdf_holding(contents)),
        ("mail.eml", mail_attaching(contents)),
        ("flash.swf", compressed_flash_holding(contents)),
    ]
}

fn link_and_executable(link_ending_after_it: &[u8]) -> Vec<u8> {
    [
        b"some text <a href MZ",
        [0u8; 60].as_slice(),
        b"PE\0\0",
        link_ending_after_it,
    ]
    .concat()
}

struct OwnFolder {
    directory: acceptance::ScratchDirectory,
    compiled: CompiledImage,
    said: String,
}

fn own_folder(test: &str, file_types: Option<&str>) -> OwnFolder {
    let directory = scratch_directory(test).unwrap();
    let databases = directory.join("databases");
    std::fs::create_dir(&databases).unwrap();
    write_file(&databases.join("own.ndb"), OWN_SIGNATURE.as_bytes()).unwrap();
    if let Some(file_types) = file_types {
        write_file(&databases.join("own.ftm"), file_types.as_bytes()).unwrap();
    }
    let image = directory.join("own.image");
    let account = directory.join("own.account.json");
    let output = Command::new(&release_binaries().unwrap().compiler)
        .arg("--databases")
        .arg(&databases)
        .arg("--image")
        .arg(&image)
        .arg("--account")
        .arg(&account)
        .output()
        .unwrap();
    let said = String::from_utf8(output.stderr).unwrap();
    assert!(output.status.success(), "{said}");
    let account = serde_json::from_slice(&std::fs::read(&account).unwrap()).unwrap();
    OwnFolder {
        directory,
        compiled: CompiledImage { image, account },
        said,
    }
}

impl OwnFolder {
    fn detects_inside(&self, name: &str, contents: &[u8]) -> bool {
        let input = self.directory.join(name);
        write_file(&input, contents).unwrap();
        comparison_report_objects(
            &self.compiled.image,
            &["--every-match"],
            &input,
            &self.directory,
        )
        .unwrap()
        .iter()
        .any(|object| object["depth"] != 0 && detections(object) == [OWN_DETECTION])
    }

    fn type_of(&self, contents: &[u8]) -> String {
        report(&self.directory, &self.compiled.image, contents)["type"]
            .as_str()
            .unwrap()
            .to_owned()
    }
}

const UDF_MARK: &[u8] = b"\0BEA01\x01";
const LAST_START_OF_A_UDF_MARK: usize = 32_768;
const LENGTH_BESIDE_A_UDF_MARK: usize = 100_000;
const ARCHIVE_MARKS: &str = "1:*:526172211a0700:RAR:CL_TYPE_ANY:CL_TYPE_RARSFX\n\
                             1:*:377abcaf271c:7z:CL_TYPE_ANY:CL_TYPE_7ZSFX\n";

fn binary_file_holding(parts: &[(usize, &[u8])]) -> Vec<u8> {
    let mut file = vec![0x90u8; LENGTH_BESIDE_A_UDF_MARK];
    file[..8].copy_from_slice(&[0, 1, 2, 3, 0, 1, 2, 3]);
    for (at, bytes) in parts {
        file[*at..*at + bytes.len()].copy_from_slice(bytes);
    }
    file
}

#[test]
fn a_mark_looked_for_over_a_range_of_starts_types_the_file_and_hides_nothing_in_it() {
    const REQUIREMENT: &str =
        "A Mark Looked For Over A Range Of Starts Types The File And Hides Nothing In It";
    let folder = own_folder("typing-udf-marks", None);
    for (start, expected) in [
        (8, "CL_TYPE_UDF"),
        (1_024, "CL_TYPE_UDF"),
        (20_000, "CL_TYPE_UDF"),
        (LAST_START_OF_A_UDF_MARK, "CL_TYPE_UDF"),
        (LAST_START_OF_A_UDF_MARK + 1, "CL_TYPE_BINARY_DATA"),
    ] {
        assert_eq!(
            folder.type_of(&binary_file_holding(&[(start, UDF_MARK)])),
            expected,
            "{REQUIREMENT}: a mark at {start}"
        );
    }

    let mut archives = files_holding(&text_holding_the_marker());
    archives.retain(|(name, _)| ["zip.zip", "seven-zip.7z", "cabinet.cab"].contains(name));
    archives.push((
        "rar.rar",
        rar_archive(
            Format::Rar4,
            &[rar_archive::Entry::file(
                "a.txt",
                &text_holding_the_marker(),
            )],
        ),
    ));
    let mark = LAST_START_OF_A_UDF_MARK;
    for (name, archive) in &archives {
        for (place, start) in [
            ("before the mark", 5_000),
            ("ending at the mark", mark - archive.len()),
            ("starting after the mark", mark + UDF_MARK.len()),
            ("far after the mark", 60_000),
        ] {
            for parts in [
                vec![(start, archive.as_slice())],
                vec![(start, archive.as_slice()), (mark, UDF_MARK)],
                vec![
                    (100, UDF_MARK),
                    (start, archive.as_slice()),
                    (mark, UDF_MARK),
                ],
            ] {
                assert!(
                    folder.detects_inside(name, &binary_file_holding(&parts)),
                    "{REQUIREMENT}: {name} {place}, among {} parts",
                    parts.len()
                );
            }
        }
    }

    for places in ["0,60000", "*"] {
        for (beside, marks) in [
            ("the same byte", ["52617221", "377abcaf"]),
            ("the byte before", ["??52617221", "??377abcaf"]),
            ("the byte after", ["6172211a", "7abcaf27"]),
            (
                "the byte after, to the mark's end",
                ["6172211a0700", "7abcaf271c"],
            ),
        ] {
            let own_marks =
                marks.map(|mark| format!("1:{places}:{mark}:Own:CL_TYPE_ANY:CL_TYPE_ZIPSFX\n"));
            let types = ARCHIVE_MARKS.to_owned() + &own_marks.concat();
            let folder = own_folder("typing-marks-beside-an-archives", Some(&types));
            for (name, archive) in &archives {
                assert!(
                    folder.detects_inside(name, &binary_file_holding(&[(5_000, archive)])),
                    "{REQUIREMENT}: {name} beside a mark over {places} that starts at {beside}"
                );
            }
        }
    }
}

#[test]
fn files_are_typed_by_the_signature_formats_default_types_when_no_database_lists_a_file_magic() {
    const REQUIREMENT: &str = "Files Are Typed By The Signature Format's Default Types When No Database Lists A File Magic";
    const PATTERN: &str = "1:*:4f574e2d4d41524b4552:Own:CL_TYPE_ANY:CL_TYPE_HTML\n";
    const PARTITION: &str = "4:1024:482b0004:HFS+:CL_TYPE_PART_ANY:CL_TYPE_PART_HFSPLUS\n";
    const FILE_MAGIC: &str = "0:0:504b0304:ZIP:CL_TYPE_ANY:CL_TYPE_ZIP\n";

    let text = text_holding_the_marker();
    let alone = own_folder("typing-one-signature-alone", None);
    assert_eq!(
        detections(&report(&alone.directory, &alone.compiled.image, &text)),
        [OWN_DETECTION],
        "{REQUIREMENT}"
    );
    for (name, contents) in files_holding(&text) {
        assert!(
            alone.detects_inside(name, &contents),
            "{REQUIREMENT}: {name}"
        );
    }

    for (test, file_types, plain_text_type) in [
        ("typing-one-signature", None, "CL_TYPE_TEXT_ASCII"),
        ("typing-one-pattern", Some(PATTERN), "CL_TYPE_HTML"),
        (
            "typing-one-partition-magic",
            Some(PARTITION),
            "CL_TYPE_TEXT_ASCII",
        ),
    ] {
        let folder = own_folder(test, file_types);
        assert_eq!(
            folder.type_of(&gzipped(&text)),
            "CL_TYPE_GZ",
            "{REQUIREMENT}: {test}"
        );
        assert_eq!(
            folder.type_of(&text),
            plain_text_type,
            "{REQUIREMENT}: {test}"
        );
        assert!(
            folder.said.contains(DEFAULT_TYPES_USED),
            "{REQUIREMENT}: {test}: {}",
            folder.said
        );
        let types = &folder.compiled.account["default_file_types"];
        assert_eq!(types["used"], true, "{REQUIREMENT}: {test}");
    }

    for (contents, expected) in [
        (link_and_executable(b" HREF"), "CL_TYPE_HTML"),
        (link_and_executable(b" href"), "CL_TYPE_MSEXE"),
        (
            b"\xf3\x0d\x0d\x0a compiled by Python 3.13".to_vec(),
            "CL_TYPE_PYTHON_COMPILED",
        ),
        (
            [
                b"\x2b\x0e\x0d\x0a",
                [0u8; 12].as_slice(),
                b"\xe3",
                &[0u8; 40],
            ]
            .concat(),
            "CL_TYPE_BINARY_DATA",
        ),
        (
            b"\xca\xfe\xba\xbe\0\0\0\x02 two architectures".to_vec(),
            "CL_TYPE_MACHO_UNIBIN",
        ),
        (
            b"\xca\xfe\xba\xbe\0\0\0\x34 class file version 52".to_vec(),
            "CL_TYPE_JAVA",
        ),
    ] {
        assert_eq!(
            alone.type_of(&contents),
            expected,
            "{REQUIREMENT}: {contents:02x?}"
        );
    }

    let own_magic = own_folder(
        "typing-one-file-magic",
        Some(&[FILE_MAGIC, PATTERN].concat()),
    );
    assert_eq!(
        own_magic.type_of(&gzipped(&text)),
        "CL_TYPE_BINARY_DATA",
        "{REQUIREMENT}"
    );
    assert_eq!(
        own_magic.type_of(&zip_archive(&[Member::stored("a", b"nothing")])),
        "CL_TYPE_ZIP",
        "{REQUIREMENT}"
    );
    assert!(
        !own_magic.said.contains(DEFAULT_TYPES_USED),
        "{REQUIREMENT}"
    );
    assert_eq!(
        own_magic.compiled.account["default_file_types"]["used"], false,
        "{REQUIREMENT}"
    );
}
