#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::fmt::Write as _;
use std::path::Path;

use acceptance::{
    CompiledImage, comparison_report_with, compile, detections, scratch_directory, write_file,
};

fn loose_databases(test: &str, ndb: &str) -> (acceptance::ScratchDirectory, CompiledImage) {
    let directory = scratch_directory(test).unwrap();
    let databases = directory.join("databases");
    std::fs::create_dir(&databases).unwrap();
    write_file(&databases.join("local.ndb"), ndb.as_bytes()).unwrap();
    let compiled = compile(&databases, &directory, "loose").unwrap();
    (directory, compiled)
}

fn detected(directory: &Path, image: &Path, contents: &[u8]) -> Vec<String> {
    let input = directory.join("input");
    write_file(&input, contents).unwrap();
    let mut names =
        detections(&comparison_report_with(image, &["--every-match"], &input, directory).unwrap());
    names.dedup();
    names
}

fn file_with(length: usize, at: usize, body: &[u8]) -> Vec<u8> {
    let mut contents = vec![b'.'; length.max(at + body.len())];
    contents[at..at + body.len()].copy_from_slice(body);
    contents
}

const BYTES_OR_NONE: &str = "\
Test.BytesOrNone:0:*:717273(7475|)(|76|77)78(79(7a|)7b|7c)(7d7d|)
Test.NoneAtAPlace:0:EOF-12:373839(2122|)2324
Test.BytesBeforeThree:0:*:3132(33|)343536(37|)
Test.BytesBeforeTheLastPair:0:*:2122(23|)2425??(26|)3f
Test.BytesBehindZeros:0:*:3a3b(3c|)00003d(3e|)
Test.BytesBeforeOthers:0:*:000000(3c|)5b5c5d
";

fn alternatives_may_hold_no_bytes(requirement: &str) {
    let (directory, compiled) = loose_databases("pattern-bytes-or-none", BYTES_OR_NONE);
    let scan = |contents: Vec<u8>| detected(&directory, &compiled.image, &contents);

    for body in ["qrstuvxyz{}}", "qrsxy{", "qrsx|", "qrstuwx|}}", "qrsvxyz{"] {
        assert_eq!(
            scan(file_with(100, 20, body.as_bytes())),
            ["Test.BytesOrNone.UNOFFICIAL"],
            "{requirement}: {body}"
        );
    }
    for body in ["qrstvx|", "qrsvwx|", "qrsxyz", "qrs|"] {
        assert_eq!(
            scan(file_with(100, 20, body.as_bytes())),
            Vec::<String>::new(),
            "{requirement}: {body}"
        );
    }
    for (contents, name) in [
        (&b"...123456..."[..], Some("BytesBeforeThree")),
        (b"...1234567...", Some("BytesBeforeThree")),
        (b"...12456...", None),
        (b"...!\"#$%.&?...", Some("BytesBeforeTheLastPair")),
        (b"...!\"#$%.?...", Some("BytesBeforeTheLastPair")),
        (b"...!\"$%.&?...", None),
        (b"...:;<\0\0=>...", Some("BytesBehindZeros")),
        (b"...:;\0\0=...", Some("BytesBehindZeros")),
        (b"...\0\0\0<[\\]...", Some("BytesBeforeOthers")),
        (b"...\0\0\0[\\]...", None),
    ] {
        let expected: Vec<String> = name
            .map(|name| format!("Test.{name}.UNOFFICIAL"))
            .into_iter()
            .collect();
        assert_eq!(
            scan(contents.to_vec()),
            expected,
            "{requirement}: {}",
            contents.escape_ascii()
        );
    }
    for (contents, found) in [
        (&b"....789!\"#$....."[..], true),
        (b"....789#$.......", true),
        (b"....789#$.....", false),
    ] {
        assert_eq!(!scan(contents.to_vec()).is_empty(), found, "{requirement}");
    }
}

const DATABASE: &str = "\
Test.Anywhere:0:*:414243444546
Test.At32:0:32:4a4b4c4d4e4f
Test.Range:0:30,2:505152535455
Test.Eof:0:EOF-40:565758595a5b
Test.Elements:0:*:6162??64(65|7a)66{2-4}6768*696a6b6c
";

#[test]
fn a_file_holding_an_extended_signatures_body_where_its_offset_allows_is_detected_under_the_signatures_name()
 {
    const REQUIREMENT: &str = "A File Holding An Extended Signature's Body Where Its Offset Allows Is Detected Under The Signature's Name";
    let (directory, compiled) = loose_databases("pattern-offsets", DATABASE);
    let image = &compiled.image;
    let scan = |contents: Vec<u8>| detected(&directory, image, &contents);

    assert_eq!(
        scan(file_with(100, 57, b"ABCDEF")),
        ["Test.Anywhere.UNOFFICIAL"],
        "{REQUIREMENT}"
    );
    assert_eq!(
        scan(file_with(100, 32, b"JKLMNO")),
        ["Test.At32.UNOFFICIAL"],
        "{REQUIREMENT}"
    );
    assert_eq!(
        scan(file_with(100, 33, b"JKLMNO")),
        Vec::<String>::new(),
        "{REQUIREMENT}"
    );
    for at in [30, 31, 32] {
        assert_eq!(
            scan(file_with(100, at, b"PQRSTU")),
            ["Test.Range.UNOFFICIAL"],
            "{REQUIREMENT}: {at}"
        );
    }
    for at in [29, 33] {
        assert_eq!(
            scan(file_with(100, at, b"PQRSTU")),
            Vec::<String>::new(),
            "{REQUIREMENT}: {at}"
        );
    }
    assert_eq!(
        scan(file_with(100, 60, b"VWXYZ[")),
        ["Test.Eof.UNOFFICIAL"],
        "{REQUIREMENT}"
    );
    assert_eq!(
        scan(file_with(100, 61, b"VWXYZ[")),
        Vec::<String>::new(),
        "{REQUIREMENT}"
    );
    assert_eq!(
        scan(file_with(200, 10, b"ab?dzf...gh--ijkl")),
        ["Test.Elements.UNOFFICIAL"],
        "{REQUIREMENT}"
    );
    assert_eq!(
        scan(file_with(200, 10, b"ab?dzf.....gh--ijkl")),
        Vec::<String>::new(),
        "{REQUIREMENT}"
    );
    alternatives_may_hold_no_bytes(REQUIREMENT);
    let input = directory.join("input");
    write_file(&input, &file_with(100, 57, b"ABCDEF")).unwrap();
    assert_eq!(
        comparison_report_with(image, &[], &input, &directory).unwrap()["verdict"],
        "strong_indicator",
        "{REQUIREMENT}"
    );
}

const BOUNDARY_CLASSES: &str = "\
Test.WordEnds:0:*:414243(W)*444546
Test.WordDoesNotEnd:0:*:474849!(W)*4a4b4c
Test.LineStarts:0:*:4d4e4f{1-3}(L)505152
Test.WordStarts:0:*:535455*(B)565758
Test.TestedAndMatched:0:*:616263(W){0-1}2d646566
Test.BesideALoneByte:0:*:676869(W)[1-2]6a
Test.AfterALoneByte:0:*:6b[1-2](W)6c6d6e
Test.BeginsWithALetterOrDigit:0:*:6f7071{1}!(W)727374
";

#[test]
fn a_boundary_class_at_the_edge_of_a_part_of_a_body_is_tested_beside_that_part() {
    const REQUIREMENT: &str =
        "A Boundary Class At The Edge Of A Part Of A Body Is Tested Beside That Part";
    let (directory, compiled) = loose_databases("pattern-boundary-classes", BOUNDARY_CLASSES);
    for (body, name) in [
        (&b"ABC-..DEF"[..], Some("Test.WordEnds.UNOFFICIAL")),
        (b"ABCx..DEF", None),
        (b"GHIx..JKL", Some("Test.WordDoesNotEnd.UNOFFICIAL")),
        (b"GHI-..JKL", None),
        (b"MNO\nPQR", Some("Test.LineStarts.UNOFFICIAL")),
        (b"MNO..\nPQR", Some("Test.LineStarts.UNOFFICIAL")),
        (b"MNO...\nPQR", None),
        (b"MNO.PQR", None),
        (b"STU..<VWX", Some("Test.WordStarts.UNOFFICIAL")),
        (b"STU..>VWX", None),
        (b"abc-def", Some("Test.TestedAndMatched.UNOFFICIAL")),
        (b"abc--def", Some("Test.TestedAndMatched.UNOFFICIAL")),
        (b"abc---def", None),
        (b"ghi-j", Some("Test.BesideALoneByte.UNOFFICIAL")),
        (b"ghi-xj", Some("Test.BesideALoneByte.UNOFFICIAL")),
        (b"ghi--xj", None),
        (b"ghixj", None),
        (b"k-lmn", Some("Test.AfterALoneByte.UNOFFICIAL")),
        (b"kx-lmn", Some("Test.AfterALoneByte.UNOFFICIAL")),
        (b"k-xlmn", None),
        (
            b"opq.xrst",
            Some("Test.BeginsWithALetterOrDigit.UNOFFICIAL"),
        ),
        (b"opqxrst", None),
        (b"opq..rst", None),
    ] {
        assert_eq!(
            detected(&directory, &compiled.image, &file_with(100, 40, body)),
            Vec::from_iter(name),
            "{REQUIREMENT}: {}",
            body.escape_ascii()
        );
    }
}

#[test]
fn a_body_is_detected_wherever_it_lies_in_a_large_file() {
    const REQUIREMENT: &str = "A Body Is Detected Wherever It Lies In A Large File";
    let (directory, compiled) = loose_databases(
        "pattern-boundaries",
        "Test.Long:0:*:3031323334353637383940414243444546474849\nTest.Parts:0:*:616263646566*7071727374{100000-300000}78797a7b\n",
    );
    let body = b"0123456789@ABCDEFGHI";
    for boundary in [65_536usize, 131_072, 262_144, 393_216] {
        for into in 1..body.len() {
            let contents = file_with(400_000, boundary - into, body);
            assert_eq!(
                detected(&directory, &compiled.image, &contents),
                ["Test.Long.UNOFFICIAL"],
                "{REQUIREMENT}: {into} bytes before {boundary}"
            );
        }
    }
    let mut parts = file_with(600_000, 1_000, b"abcdef");
    parts[131_070..131_075].copy_from_slice(b"pqrst");
    parts[400_000..400_004].copy_from_slice(b"xyz{");
    assert_eq!(
        detected(&directory, &compiled.image, &parts),
        ["Test.Parts.UNOFFICIAL"],
        "{REQUIREMENT}"
    );
}

fn databases_with(
    test: &str,
    files: &[(&str, &str)],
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

#[test]
fn a_signature_for_one_kind_of_object_is_not_reported_on_another_kind() {
    const REQUIREMENT: &str = "A Signature For One Kind Of Object Is Not Reported On Another Kind";
    let (directory, compiled) = databases_with(
        "pattern-kinds",
        &[
            (
                "types.ftm",
                "0:0:4d5a:DOS executable:CL_TYPE_ANY:CL_TYPE_MSEXE\n",
            ),
            (
                "local.ndb",
                "Test.Executable:1:*:4558454355544142\nTest.Anything:0:*:414e595448494e47\n",
            ),
        ],
    );
    let image = &compiled.image;
    let scan = |contents: Vec<u8>| detected(&directory, image, &contents);

    assert_eq!(
        scan(file_with(100, 40, b"EXECUTAB ANYTHING")),
        ["Test.Anything.UNOFFICIAL"],
        "{REQUIREMENT}"
    );
    let mut executable = file_with(100, 40, b"EXECUTAB ANYTHING");
    executable[..2].copy_from_slice(b"MZ");
    let mut found = scan(executable);
    found.sort();
    assert_eq!(
        found,
        ["Test.Anything.UNOFFICIAL", "Test.Executable.UNOFFICIAL"],
        "{REQUIREMENT}"
    );
}

#[test]
fn a_body_whose_parts_are_a_bounded_distance_apart_is_detected_from_every_occurrence_of_a_part_in_reach()
 {
    const REQUIREMENT: &str = "A Body Whose Parts Are A Bounded Distance Apart Is Detected From Every Occurrence Of A Part In Reach";
    let (directory, compiled) = databases_with(
        "pattern-part-memory",
        &[(
            "local.ndb",
            "Test.Parts:0:*:41424344{40-100}5a5a5a5a\n\
             Test.Lengths:0:*:45464748(4950|495051525354){2-4}59595959\n\
             Test.Offsets:0:2,40:4b4b4b4b{2-4}58585858\n",
        )],
    );
    let image = &compiled.image;
    let name = |name: &str| vec![format!("{name}.UNOFFICIAL")];
    for too_close in [0, 7, 8, 10] {
        for (in_reach, expected) in [(true, name("Test.Parts")), (false, vec![])] {
            let mut contents = vec![b'.'; 300];
            if in_reach {
                contents.extend_from_slice(b"ABCD");
            }
            let second = 300 + 4 + 90;
            contents.resize(second - 4 * too_close, b'.');
            for _ in 0..too_close {
                contents.extend_from_slice(b"ABCD");
            }
            contents.extend_from_slice(b"ZZZZ");
            contents.extend(vec![b'.'; 10]);
            assert_eq!(
                detected(&directory, image, &contents),
                expected,
                "{REQUIREMENT}: {too_close} occurrences too close, one in reach: {in_reach}"
            );
        }
    }
    for (contents, expected) in [
        (&b"..EFGHIP...YYYY.."[..], name("Test.Lengths")),
        (b"..EFGHIPQRST...YYYY..", name("Test.Lengths")),
        (b"..EFGHIPQRSTYYYY..", name("Test.Lengths")),
        (b"..EFGHIPQRST.YYYY..", vec![]),
        (b"...KKKKKKKKKKKK...XXXX..", name("Test.Offsets")),
        (b"...KKKKKKKKKKKK.....XXXX..", vec![]),
        (b"...KKKK.KKKK.KKKK..XXXX..", name("Test.Offsets")),
        (b"KKKK...XXXX..", vec![]),
    ] {
        assert_eq!(
            detected(&directory, image, contents),
            expected,
            "{REQUIREMENT}: {}",
            contents.escape_ascii()
        );
    }
}

#[test]
fn a_lone_byte_at_a_distance_beside_a_part_is_outside_the_part() {
    const REQUIREMENT: &str = "A Lone Byte At A Distance Beside A Part Is Outside The Part";
    let (directory, compiled) = databases_with(
        "pattern-lone-byte",
        &[(
            "local.ndb",
            "Test.Later:0:*:41424344{4-6}28[1-2]5a5a5a5a\n\
             Test.Earlier:0:*:45464748[1-2]29{4-6}59595959\n\
             Test.Offset:0:6:28[1-2]4b4b4b4b\n",
        )],
    );
    let image = &compiled.image;
    let name = |name: &str| vec![format!("{name}.UNOFFICIAL")];
    for (contents, expected) in [
        (&b"..ABCD..(.ZZZZ.."[..], name("Test.Later")),
        (b"..ABCD...(..ZZZZ..", name("Test.Later")),
        (b"..ABCD....(.ZZZZ..", name("Test.Later")),
        (b"..ABCD.....(.ZZZZ..", vec![]),
        (b"..ABCD.(.ZZZZ..", vec![]),
        (b"..ABCD....(ZZZZ..", vec![]),
        (b"..ABCD.(...ZZZZ..", vec![]),
        (b"..EFGH.)..YYYY..", name("Test.Earlier")),
        (b"..EFGH..)...YYYY..", name("Test.Earlier")),
        (b"..EFGH.).....YYYY..", vec![]),
        (b"..EFGH)....YYYY..", vec![]),
        (b"....(.KKKK..", name("Test.Offset")),
        (b"...(..KKKK..", name("Test.Offset")),
        (b"......(.KKKK..", vec![]),
        (b".....(KKKK..", vec![]),
    ] {
        assert_eq!(
            detected(&directory, image, contents),
            expected,
            "{REQUIREMENT}: {}",
            contents.escape_ascii()
        );
    }
}

const SIGNATURES_SHARING_THE_ANCHOR: usize = 70_000;
const MARKS_AFTER_EACH_GAP: usize = 250;
const SHARED_ANCHOR: &[u8] = b"HITS";
const BEYOND_EVERY_GAP: usize = 300;

struct SharedBody {
    gap: usize,
    mark: u8,
}

fn shared_body(index: usize) -> SharedBody {
    let marks: Vec<u8> = (0..=u8::MAX)
        .filter(|byte| !b"!.HIST".contains(byte))
        .collect();
    SharedBody {
        gap: 1 + index / MARKS_AFTER_EACH_GAP,
        mark: marks[index % MARKS_AFTER_EACH_GAP],
    }
}

fn shared_anchor_signature(index: usize) -> String {
    let body = shared_body(index);
    format!(
        "Shared.{index:05}:0:*:{}{{{}}}{:02x}21\n",
        hex(SHARED_ANCHOR),
        body.gap,
        body.mark
    )
}

fn holding_body(contents: &mut Vec<u8>, index: usize) {
    let body = shared_body(index);
    contents.extend_from_slice(SHARED_ANCHOR);
    contents.extend(std::iter::repeat_n(b'.', body.gap));
    contents.extend_from_slice(&[body.mark, b'!']);
}

fn apart(contents: &mut Vec<u8>) {
    contents.extend(std::iter::repeat_n(b'.', BEYOND_EVERY_GAP));
}

const PARTED_SIGNATURE: &str = "Shared.Parted:0:*:46495253545041525421*5441494c50415254\n";

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut text, byte| {
        write!(text, "{byte:02x}").unwrap();
        text
    })
}

#[test]
fn every_body_in_a_file_is_detected_however_many_signatures_share_its_anchor() {
    const REQUIREMENT: &str =
        "Every Body In A File Is Detected However Many Signatures Share Its Anchor";
    const FILLING: usize = 68_750;
    const NEXT: usize = 7;
    const AT_THE_END: usize = SIGNATURES_SHARING_THE_ANCHOR - 1;
    let held = [FILLING, NEXT, AT_THE_END];
    let mut contents = b"FIRSTPART!".to_vec();
    apart(&mut contents);
    holding_body(&mut contents, FILLING);
    holding_body(&mut contents, NEXT);
    apart(&mut contents);
    for _ in 0..64 {
        contents.extend_from_slice(SHARED_ANCHOR);
        apart(&mut contents);
    }
    contents.extend_from_slice(b"TAILPART");
    apart(&mut contents);
    holding_body(&mut contents, AT_THE_END);
    apart(&mut contents);

    let every: String = (0..SIGNATURES_SHARING_THE_ANCHOR)
        .map(shared_anchor_signature)
        .chain(std::iter::once(PARTED_SIGNATURE.to_owned()))
        .collect();
    let (directory, compiled) = loose_databases("anchor-shared-by-many", &every);
    let mut found = detected(&directory, &compiled.image, &contents);
    found.sort();

    let only_those: String = held
        .iter()
        .map(|index| shared_anchor_signature(*index))
        .chain(std::iter::once(PARTED_SIGNATURE.to_owned()))
        .collect();
    let (alone_directory, alone) = loose_databases("anchor-shared-by-few", &only_those);
    let mut found_alone = detected(&alone_directory, &alone.image, &contents);
    found_alone.sort();

    let mut expected: Vec<String> = held
        .iter()
        .map(|index| format!("Shared.{index:05}.UNOFFICIAL"))
        .collect();
    expected.push("Shared.Parted.UNOFFICIAL".to_owned());
    expected.sort();
    assert_eq!(
        found_alone, expected,
        "{REQUIREMENT}: with few signatures sharing the anchor"
    );
    assert_eq!(
        found, expected,
        "{REQUIREMENT}: with 70,000 signatures sharing the anchor"
    );
}
