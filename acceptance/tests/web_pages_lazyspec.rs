#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::fmt::Write as _;
use std::path::Path;
use std::process::Command;

use acceptance::hostile_pages::{HOSTILE_PAGES, ordinary_code_among_packed_functions};
use acceptance::seven_zip_archive::{Archive, Entry, Folder, Method, seven_zip_archive};
use acceptance::zip_archive::{Member, zip_archive};
use acceptance::{
    CompiledImage, comparison_report_objects, compile, detections, instructions_to_measure_scan,
    lowercase_hex, native_scan_within_memory, release_binaries, run, scratch_directory, write_file,
};
use base64ct::{Base64, Encoding as _};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};

const TYPED_FROM_FIRST_BYTES: &str = "0:0:3c68746d6c3e:HTML data:CL_TYPE_ANY:CL_TYPE_HTML\n";
const SEVEN_ZIP_TYPED_FROM_FIRST_BYTES: &str = "0:0:377abcaf271c:7Zip:CL_TYPE_ANY:CL_TYPE_7Z\n";
const MAIL_TYPED_FROM_FIRST_BYTES: &str = "0:0:46726f6d20:Mail:CL_TYPE_ANY:CL_TYPE_MAIL\n";
const FOUND_WHILE_MATCHED: &str = "1:*:3c68746d6c3e:HTML data:CL_TYPE_ANY:CL_TYPE_HTML\n";
const EVERY_MATCH: &[&str] = &["--every-match"];
const FIRST_MATCH: &[&str] = &[];
const LARGEST_PAGE_NORMALISED: usize = 40 * 1024 * 1024;
const LARGEST_PAGE_WITHOUT_TAGS: usize = 8 * 1024 * 1024;
const LARGEST_FILE: usize = 100 * 1024 * 1024;
const MOST_KIBIBYTES: u64 = 512 * 1024;

fn signature(name: &str, target: u8, offset: &str, bytes: &[u8]) -> String {
    format!("{name}:{target}:{offset}:{}\n", lowercase_hex(bytes))
}

fn databases(
    test: &str,
    file_types: &str,
    files: &[(&str, String)],
) -> (acceptance::ScratchDirectory, CompiledImage) {
    let directory = scratch_directory(test).unwrap();
    let databases = directory.join("databases");
    std::fs::create_dir(&databases).unwrap();
    write_file(&databases.join("types.ftm"), file_types.as_bytes()).unwrap();
    for (name, contents) in files {
        write_file(&databases.join(name), contents.as_bytes()).unwrap();
    }
    let compiled = compile(&databases, &directory, "loose").unwrap();
    (directory, compiled)
}

fn pattern_databases(
    test: &str,
    file_types: &str,
    signatures: &[String],
) -> (acceptance::ScratchDirectory, CompiledImage) {
    databases(test, file_types, &[("local.ndb", signatures.concat())])
}

fn top_level(directory: &Path, image: &Path, options: &[&str], contents: &[u8]) -> Value {
    let input = directory.join("input");
    write_file(&input, contents).unwrap();
    comparison_report_objects(image, options, &input, directory)
        .unwrap()
        .into_iter()
        .next()
        .unwrap()
}

fn sorted_detections(object: &Value) -> Vec<String> {
    let mut names = detections(object);
    names.sort();
    names
}

fn unofficial(names: &[&str]) -> Vec<String> {
    let mut names: Vec<String> = names
        .iter()
        .map(|name| format!("{name}.UNOFFICIAL"))
        .collect();
    names.sort();
    names
}

const PAGE: &[u8] = b"<html><BODY>Alpha  <B>Beta</B> <!-- hidden --> Gamma</BODY></HTML>\n";
const PAGE_WITHOUT_COMMENTS: &[u8] = b"<html><body>alpha <b>beta</b>gamma</body></html>";
const PAGE_WITHOUT_TAGS: &[u8] = b" alpha beta gamma ";

#[test]
fn a_web_page_is_matched_through_its_page_without_comments_and_its_page_without_tags() {
    const REQUIREMENT: &str =
        "A Web Page Is Matched Through Its Page Without Comments And Its Page Without Tags";
    let (directory, compiled) = pattern_databases(
        "web-pages-views",
        TYPED_FROM_FIRST_BYTES,
        &[
            signature("Test.WithoutComments", 3, "*", b"<b>beta</b>gamma"),
            signature("Test.WithoutTags", 3, "*", b" beta gamma "),
            signature("Test.AnyWithoutTags", 0, "*", b"alpha beta"),
            signature("Test.AtTheStart", 3, "0", b"<html><body>alpha"),
            signature("Test.AtTheStartWithoutTags", 3, "0", b" alpha"),
            signature("Test.OwnBytes", 0, "*", b"<BODY>"),
        ],
    );

    let scanned = top_level(&directory, &compiled.image, EVERY_MATCH, PAGE);

    assert_eq!(scanned["type"], "CL_TYPE_HTML", "{REQUIREMENT}");
    assert_eq!(
        sorted_detections(&scanned),
        unofficial(&[
            "Test.WithoutComments",
            "Test.WithoutTags",
            "Test.AnyWithoutTags",
            "Test.AtTheStart",
            "Test.AtTheStartWithoutTags",
        ]),
        "{REQUIREMENT}"
    );
}

#[test]
fn the_page_without_comments_is_the_page_lowercased_with_comments_left_out_and_references_decoded()
{
    const REQUIREMENT: &str = "The Page Without Comments Is The Page Lowercased, With Comments Left Out And References Decoded";
    let page = b"<html><P CLASS='Big'>Fish   &amp; Chips &#65;&#x42;</P><!DOCTYPE x>\n\
<SCRIPT> var a = 'b'; </SCRIPT><STYLE> p { } </STYLE>";
    let expected: &[u8] =
        b"<html><p class=\"big\">fish & chips ab</p><script>vara=\"b\";</script><style>p{}</style>";
    let (directory, compiled) = pattern_databases(
        "web-pages-without-comments",
        TYPED_FROM_FIRST_BYTES,
        &[
            signature("Test.WithoutComments", 3, "0", expected),
            signature("Test.Comment", 3, "*", b"doctype"),
        ],
    );

    let scanned = top_level(&directory, &compiled.image, EVERY_MATCH, page);

    assert_eq!(
        detections(&scanned),
        ["Test.WithoutComments.UNOFFICIAL"],
        "{REQUIREMENT}"
    );
}

#[test]
fn the_page_without_tags_holds_the_pages_text_and_its_links() {
    const REQUIREMENT: &str = "The Page Without Tags Holds The Page's Text And Its Links";
    let page = b"<html><a HREF=\"Http://Example.COM/x\">Click</a> <SCRIPT>secret()</SCRIPT> \
<img src=Pic.gif> End &amp; MORE</html>";
    let expected: &[u8] = b" Http://Example.COM/x click Pic.gif end more ";
    let listed = format!(
        "{}:{}:Test.WithoutTagsHash\n",
        lowercase_hex(&Sha256::digest(expected)),
        expected.len()
    );
    let (directory, compiled) = databases(
        "web-pages-without-tags",
        TYPED_FROM_FIRST_BYTES,
        &[("local.hsb", listed)],
    );

    let scanned = top_level(&directory, &compiled.image, EVERY_MATCH, page);

    assert_eq!(
        detections(&scanned),
        ["Test.WithoutTagsHash.UNOFFICIAL"],
        "{REQUIREMENT}"
    );
}

#[test]
fn a_link_in_a_tag_closed_by_the_last_byte_of_the_page_is_not_written_to_the_page_without_tags() {
    const REQUIREMENT: &str = "The Page Without Tags Holds The Page's Text And Its Links";
    let (directory, compiled) = pattern_databases(
        "web-pages-link-at-the-end",
        TYPED_FROM_FIRST_BYTES,
        &[signature("Test.Link", 3, "*", b"link.gif ")],
    );
    for (ending, written) in [
        (&b"<a href=link.gif>"[..], false),
        (b"<img src=link.gif>", false),
        (b"<script src=link.gif>", false),
        (b"<a href=link.gif>\n", true),
        (b"<a href=link.gif>\n \t", true),
        (b"<img src=link.gif> \r\n", true),
        (b"<a href=link.gif>x", true),
        (b"<a href=link.gif> x", true),
        (b"<img src=link.gif>x", true),
        (b"<img src=link.gif></html>", true),
    ] {
        let mut page = b"<html>text ".to_vec();
        page.extend_from_slice(ending);

        let scanned = top_level(&directory, &compiled.image, EVERY_MATCH, &page);

        assert_eq!(
            detections(&scanned),
            if written {
                vec!["Test.Link.UNOFFICIAL".to_owned()]
            } else {
                Vec::new()
            },
            "{REQUIREMENT}: a page ending {}",
            String::from_utf8_lossy(ending)
        );
    }
}

#[test]
fn bytes_at_or_above_0x80_reach_the_page_without_tags_as_the_supported_format_writes_them() {
    const REQUIREMENT: &str =
        "Bytes At Or Above 0x80 Reach The Page Without Tags As The Supported Format Writes Them";
    let page = b"<html>caf\xc3\xa9 \xe4\xb8\xad x</html>";
    let (directory, compiled) = pattern_databases(
        "web-pages-high-bytes",
        TYPED_FROM_FIRST_BYTES,
        &[
            signature("Test.WithoutTags", 3, "0", b" caf\xc3\xc3 \xe4\xb8\xb8x "),
            signature(
                "Test.WithoutComments",
                3,
                "*",
                b"caf\xc3\xa9 \xe4\xb8\xad x",
            ),
        ],
    );

    let scanned = top_level(&directory, &compiled.image, EVERY_MATCH, page);

    assert_eq!(
        sorted_detections(&scanned),
        unofficial(&["Test.WithoutTags", "Test.WithoutComments"]),
        "{REQUIREMENT}"
    );
}

#[test]
fn a_pages_odd_spellings_are_read_as_the_supported_format_reads_them() {
    const REQUIREMENT: &str = "A Page's Odd Spellings Are Read As The Supported Format Reads Them";
    let spellings: [(&str, &[u8], &[u8]); 8] = [
        ("Test.AfterATagOpening", b"b<'-->", b"<html><style>B<'-->"),
        (
            "Test.ZerosBeforeTheRadix",
            b"<p>oddone",
            b"<html><p>&#0x6f;dd&#x6f;&#00X6E;e",
        ),
        (
            "Test.CaseOfALetterByNumber",
            b" ODD.example ",
            b"<html><a href=\"&#79;&#x44;&#68;.example\">x",
        ),
        (
            "Test.FullStopInALink",
            b" odd.example/two ",
            b"<html><a href=\"odd\xa1Cexample/two\">x",
        ),
        (
            "Test.QuoteInALink",
            b" odd\"three ",
            b"<html><a href=\"odd'three\">x",
        ),
        (
            "Test.SchemeByNumber",
            b"Hello data",
            b"<html><a href=\"data&#58;text/plain;base64,SGVsbG8gZGF0YQ==\">x",
        ),
        (
            "Test.SchemeInLetters",
            b"Second data",
            b"<html><a href=d&#97;ta:text/plain;base64,U2Vjb25kIGRhdGE=>x",
        ),
        (
            "Test.WhitespaceAfterAnEndTag",
            b"</script> \"</script>",
            b"<html><script>'</script> x",
        ),
    ];
    let signatures = spellings.map(|(name, bytes, _)| signature(name, 0, "*", bytes));
    let (directory, compiled) =
        pattern_databases("web-pages-odd-spellings", TYPED_WITH_MAIL, &signatures);
    for (name, _, page) in spellings {
        let scanned = native_result(&directory, &compiled.image, NATIVE_EVERY_MATCH, page);
        assert_eq!(
            scanned.detections,
            unofficial(&[name]),
            "{REQUIREMENT}: {}",
            page.escape_ascii()
        );
    }
}

#[test]
fn a_hash_of_a_pages_view_detects_the_page() {
    const REQUIREMENT: &str = "A Hash Of A Page's View Detects The Page";
    let listed: String = [
        ("Test.WithoutCommentsHash", PAGE_WITHOUT_COMMENTS),
        ("Test.WithoutTagsHash", PAGE_WITHOUT_TAGS),
        ("Test.OwnHash", PAGE),
    ]
    .iter()
    .map(|(name, bytes)| {
        format!(
            "{}:{}:{name}\n",
            lowercase_hex(&Sha256::digest(bytes)),
            bytes.len()
        )
    })
    .collect::<Vec<String>>()
    .concat();
    let (directory, compiled) = databases(
        "web-pages-hashes",
        TYPED_FROM_FIRST_BYTES,
        &[("local.hsb", listed)],
    );

    let scanned = top_level(&directory, &compiled.image, EVERY_MATCH, PAGE);

    assert_eq!(
        sorted_detections(&scanned),
        unofficial(&["Test.WithoutCommentsHash", "Test.WithoutTagsHash"]),
        "{REQUIREMENT}"
    );
}

#[test]
fn a_view_of_a_web_page_a_database_trusts_loses_only_its_own_detections() {
    const REQUIREMENT: &str =
        "A View Of A Web Page A Database Trusts Loses Only Its Own Detections";
    const SCRIPT_AS_NORMALISED: &[u8] = b"<script>var n000=\"ab\";</script>";
    const DATA_FILE: &[u8] = b"what the data file holds";
    const NO_DETECTION: &[&str] = &[];
    let page_with_scripts = format!(
        "<html><i>shown</i><script>var Payload = unescape('%41%42');</script><img src=\"data:image/png;base64,{}\"></html>",
        Base64::encode_string(DATA_FILE)
    );
    let page_with_scripts = page_with_scripts.as_bytes();
    let signatures = [
        signature("Test.WithoutComments", 3, "*", b"alpha <b>beta"),
        signature("Test.WithoutTags", 3, "*", b"alpha beta"),
        signature("Test.Shown", 3, "*", b"<i>shown"),
        signature("Test.ScriptsAsAPage", 3, "*", b"n000=\"ab\";"),
        signature("Test.ScriptsAsText", 7, "*", b"n000=\"ab\";"),
        signature("Test.DataFile", 0, "*", DATA_FILE),
    ]
    .concat();

    for (trusted, page, reported) in [
        (PAGE_WITHOUT_COMMENTS, PAGE, &["Test.WithoutTags"][..]),
        (PAGE_WITHOUT_TAGS, PAGE, &["Test.WithoutComments"]),
        (PAGE, PAGE, NO_DETECTION),
        (
            SCRIPT_AS_NORMALISED,
            page_with_scripts,
            &["Test.DataFile", "Test.Shown"],
        ),
        (page_with_scripts, page_with_scripts, NO_DETECTION),
        (
            b"nothing of either",
            page_with_scripts,
            &[
                "Test.DataFile",
                "Test.ScriptsAsAPage",
                "Test.ScriptsAsText",
                "Test.Shown",
            ],
        ),
    ] {
        let listed = format!(
            "{}:{}:Test.Listed:73\n",
            lowercase_hex(&Sha256::digest(trusted)),
            trusted.len()
        );
        let (directory, compiled) = databases(
            "web-pages-trusted-view",
            &format!("{TYPED_WITH_MAIL}0:0:504b0304:ZIP:CL_TYPE_ANY:CL_TYPE_ZIP\n"),
            &[("local.ndb", signatures.clone()), ("local.sfp", listed)],
        );
        for contents in [page.to_vec(), zip_archive(&[Member::stored("page", page)])] {
            let every_match = &["--matching.every-match=true"];
            let result = native_result(&directory, &compiled.image, every_match, &contents);
            let named = String::from_utf8_lossy(trusted);
            assert_eq!(
                result.detections,
                unofficial(reported),
                "{REQUIREMENT}: {named}"
            );
            let verdict = if reported.is_empty() {
                "clean"
            } else {
                "detected"
            };
            assert_eq!(result.verdict, verdict, "{REQUIREMENT}: {named}");
            let first = native_result(&directory, &compiled.image, &[], &contents);
            assert_eq!(first.verdict, verdict, "{REQUIREMENT}: {named}");
        }
    }
}

struct WidePage {
    encoding: &'static str,
    written: fn(&str) -> Vec<u8>,
    read_without_a_mark: &'static [&'static str],
    ideograph_in_the_views: &'static [u8],
    own_bytes_matched: bool,
}

const WIDE_PAGES: [WidePage; 4] = [
    WidePage {
        encoding: "little-endian UTF-16",
        written: |page| page.encode_utf16().flat_map(u16::to_le_bytes).collect(),
        read_without_a_mark: &["", "<?xml version=\"1.0\"?>", "Words before "],
        ideograph_in_the_views: b"1",
        own_bytes_matched: true,
    },
    WidePage {
        encoding: "big-endian UTF-16",
        written: |page| page.encode_utf16().flat_map(u16::to_be_bytes).collect(),
        read_without_a_mark: &["<?xml version=\"1.0\"?>"],
        ideograph_in_the_views: b"\x8a\x91",
        own_bytes_matched: false,
    },
    WidePage {
        encoding: "little-endian UTF-32",
        written: |page| {
            page.chars()
                .flat_map(|character| u32::from(character).to_le_bytes())
                .collect()
        },
        read_without_a_mark: &["", "<?xml version=\"1.0\"?>"],
        ideograph_in_the_views: b"\x91\x8a",
        own_bytes_matched: false,
    },
    WidePage {
        encoding: "big-endian UTF-32",
        written: |page| {
            page.chars()
                .flat_map(|character| u32::from(character).to_be_bytes())
                .collect()
        },
        read_without_a_mark: &["", "<?xml version=\"1.0\"?>"],
        ideograph_in_the_views: b"\x8a\x91",
        own_bytes_matched: false,
    },
];

const PAGE_TO_WIDEN: &str = "<html><BODY>Alpha <B>Beta</B> caf\u{e9} \u{8a91} \
<script>var a = 'Gam' + 'ma';</script></BODY></html>";

#[test]
fn a_web_page_in_utf_16_or_utf_32_is_matched_through_the_same_views() {
    const REQUIREMENT: &str = "A Web Page In UTF-16 Or UTF-32 Is Matched Through The Same Views";
    for wide in &WIDE_PAGES {
        let own_bytes = (wide.written)("BODY");
        let (directory, compiled) = pattern_databases(
            "web-pages-wide",
            FOUND_WHILE_MATCHED,
            &[
                signature("Test.WithoutComments", 3, "*", b"<body>alpha <b>beta</b>"),
                signature("Test.WithoutTags", 3, "*", b" alpha beta "),
                signature("Test.Scripts", 3, "*", b"=\"gamma\""),
                signature("Test.ScriptsAsText", 7, "*", b"=\"gamma\""),
                signature("Test.Accent", 3, "*", b"caf\xe9 "),
                signature(
                    "Test.Ideograph",
                    3,
                    "*",
                    &[b"\xe9 ", wide.ideograph_in_the_views].concat(),
                ),
                signature("Test.OwnBytes", 0, "*", &own_bytes),
                signature("Test.OwnBytesOfAPage", 3, "*", &own_bytes),
            ],
        );
        let mut expected = unofficial(&[
            "Test.WithoutComments",
            "Test.WithoutTags",
            "Test.Scripts",
            "Test.ScriptsAsText",
            "Test.Accent",
            "Test.Ideograph",
        ]);
        if wide.own_bytes_matched {
            expected.extend(unofficial(&["Test.OwnBytes"]));
            expected.sort();
        }
        let starts = ["\u{feff}", "\u{feff}Words before "]
            .into_iter()
            .chain(wide.read_without_a_mark.iter().copied());
        for start in starts {
            let page = (wide.written)(&format!("{start}{PAGE_TO_WIDEN}"));
            let every_match = ["--matching.every-match=true"];
            let alone = native_result(&directory, &compiled.image, &every_match, &page);
            assert_eq!(
                alone.detections, expected,
                "{REQUIREMENT}: {} after {start:?}",
                wide.encoding
            );
            let archive = zip_archive(&[Member::deflated("page.html", &page)]);
            let archived = native_result(&directory, &compiled.image, &every_match, &archive);
            assert_eq!(
                archived.detections, expected,
                "{REQUIREMENT}: {} after {start:?}, in an archive",
                wide.encoding
            );
        }
        let mut cut_inside_its_last_character = (wide.written)(&format!("\u{feff}{PAGE_TO_WIDEN}"));
        cut_inside_its_last_character.pop();
        let cut = native_result(
            &directory,
            &compiled.image,
            &["--matching.every-match=true"],
            &cut_inside_its_last_character,
        );
        assert_eq!(
            cut.detections, expected,
            "{REQUIREMENT}: {} cut inside a character",
            wide.encoding
        );
        let clean = (wide.written)("\u{feff}<html>Nothing to detect</html>");
        let result = native_result(&directory, &compiled.image, &[], &clean);
        assert_eq!(result.verdict, "clean", "{REQUIREMENT}: {}", wide.encoding);
    }
}

#[test]
fn a_file_in_a_little_endian_page_is_reported_two_levels_below_the_page() {
    let (directory, compiled) = pattern_databases(
        "web-pages-wide-holding-a-file",
        FOUND_WHILE_MATCHED,
        &[signature("Test.InTheFile", 0, "0", b"From html-normalise")],
    );
    let page = "<html><img src=\"data:text/plain,FILEMARK of a file\">";
    let wide: Vec<u8> = page.encode_utf16().flat_map(u16::to_le_bytes).collect();
    for (contents, depth) in [(page.as_bytes(), 1), (&wide, 2)] {
        let input = directory.join("input");
        write_file(&input, contents).unwrap();
        let found =
            comparison_report_objects(&compiled.image, EVERY_MATCH, &input, &directory).unwrap();
        assert_eq!(found[1]["parent"], found[0]["id"], "{found:?}");
        assert_eq!(found[1]["depth"], depth, "{found:?}");
        assert_eq!(
            detections(&found[0]),
            ["Test.InTheFile.UNOFFICIAL"],
            "{found:?}"
        );
    }
}

#[test]
fn a_little_endian_page_whose_one_byte_form_a_limit_refuses_names_the_limit() {
    let (directory, compiled) = pattern_databases(
        "web-pages-wide-refused",
        FOUND_WHILE_MATCHED,
        &[signature("Test.View", 3, "*", b"alpha in a page")],
    );
    let page = "<html><body>Alpha in a page</body></html>";
    let wide: Vec<u8> = page.encode_utf16().flat_map(u16::to_le_bytes).collect();
    let no_level_below = ["--limits.depth=0"];
    let refused = native_result(&directory, &compiled.image, &no_level_below, &wide);
    assert_eq!(refused.detections, Vec::<String>::new());
    assert_eq!(refused.verdict, "incomplete");
    assert_eq!(not_scanned_limits(&refused), ["depth"]);
}

#[test]
fn a_little_endian_page_is_trusted_and_never_detected_by_the_hash_of_its_one_byte_form() {
    const PAGE: &str = "<html><body>Alpha in a page</body></html>";
    let listing = format!(
        "{}:{}:Test.OneByteForm:73\n",
        lowercase_hex(&Sha256::digest(PAGE)),
        PAGE.len()
    );
    let wide: Vec<u8> = PAGE.encode_utf16().flat_map(u16::to_le_bytes).collect();
    let archive = zip_archive(&[Member::deflated("page.html", &wide)]);
    let detected = |test: &str, listed_in: &str| {
        let (directory, compiled) = databases(
            test,
            FOUND_WHILE_MATCHED,
            &[
                (
                    "local.ndb",
                    signature("Test.View", 3, "*", b"alpha in a page"),
                ),
                (listed_in, listing.clone()),
            ],
        );
        [&wide, &archive]
            .map(|file| native_result(&directory, &compiled.image, &[], file))
            .map(|result| result.detections)
    };

    let trusted = detected("web-pages-wide-trusted", "local.sfp");
    assert_eq!(trusted, [Vec::<String>::new(), Vec::new()]);
    let listed = detected("web-pages-wide-listed", "local.hsb");
    assert_eq!(
        listed,
        [unofficial(&["Test.View"]), unofficial(&["Test.View"])]
    );
}

fn padded_page(length: usize) -> Vec<u8> {
    let mut page = b"<html>alpha <b>beta</b> ".to_vec();
    while page.len() < length {
        page.extend_from_slice(b"pad ");
    }
    page.truncate(length);
    page
}

fn padded_page_signatures() -> [String; 2] {
    [
        signature("Test.WithoutComments", 3, "*", b"alpha <b>beta"),
        signature("Test.WithoutTags", 3, "*", b"alpha beta"),
    ]
}

fn names_detected(result: &Value) -> Vec<String> {
    let mut names: Vec<String> = result["detections"]
        .as_array()
        .unwrap()
        .iter()
        .map(|detection| detection["name"].as_str().unwrap().to_owned())
        .collect();
    names.sort();
    names
}

fn assert_a_script_shares_the_room_of_the_decoders_around_it(
    directory: &Path,
    image: &Path,
    requirement: &str,
) {
    let input = directory.join("page");
    let page_with = |script: String| format!("<html><b>gamma</b> <script>{script}</script></html>");
    let small = page_with("a;".repeat(512 * 1024));
    let mut declarations = String::new();
    for number in 0..1_200_000 {
        write!(declarations, "var v{number}=1;").unwrap();
    }
    let large = page_with(declarations);
    let left_out =
        json!([{"kind": "not-scanned", "limit": "script", "setting": "memory.picture-or-script"}]);
    for (page, model, setting, verdict, findings) in [
        (&small, 256 << 20, "160MiB", "clean", json!([])),
        (&large, 64 << 20, "200MiB", "clean", json!([])),
        (&large, 256 << 20, "200MiB", "incomplete", left_out),
    ] {
        let archive = Archive::new(
            &[Folder::of(Method::PpmdOfOrder {
                order: 32,
                memory: model,
            })],
            vec![Entry::file("page.html", page.as_bytes(), 0)],
        );
        write_file(&input, &seven_zip_archive(&archive).unwrap().bytes).unwrap();
        let result = native_scan_within_memory(
            MOST_KIBIBYTES,
            image,
            &[
                "--memory.matching-state=1MiB",
                &format!("--memory.picture-or-script={setting}"),
            ],
            &input,
        )
        .unwrap();
        assert_eq!(
            (
                &result["verdict"],
                result.get("findings").unwrap_or(&json!([]))
            ),
            (&json!(verdict), &findings),
            "{requirement}: {setting} beside a model of {model} bytes: {result}"
        );
    }
}

#[test]
fn a_page_of_any_size_the_file_size_admits_is_matched_through_every_view() {
    const REQUIREMENT: &str =
        "A Page Of Any Size limits.file-size Admits Is Matched Through Every View";
    let (directory, compiled) = pattern_databases(
        "web-pages-any-size",
        &format!("{TYPED_FROM_FIRST_BYTES}{SEVEN_ZIP_TYPED_FROM_FIRST_BYTES}"),
        &[
            padded_page_signatures().concat(),
            signature("Test.ScriptsAsText", 7, "*", b"n000=\"ab\""),
        ],
    );
    let page_ending = |length: usize, ending: &[u8]| {
        let mut page = b"<html>".to_vec();
        page.extend(b"<p>row</p> ".repeat(length / 11));
        page.truncate(length - ending.len());
        page.extend_from_slice(ending);
        page
    };
    for (length, settings) in [
        (LARGEST_FILE, ["--matching.every-match=true"].as_slice()),
        (
            LARGEST_FILE + 1,
            &["--matching.every-match=true", "--limits.file-size=101MiB"],
        ),
    ] {
        for (ending, verdict, names) in [
            (
                b"> alpha <b>beta</b> <script>var One = 'ab';</script></html>".as_slice(),
                "detected",
                [
                    "Test.ScriptsAsText",
                    "Test.WithoutComments",
                    "Test.WithoutTags",
                ]
                .as_slice(),
            ),
            (
                b"> alpha <b>gamma</b> <script>var One = 'cd';</script></html>",
                "clean",
                &[],
            ),
        ] {
            let input = directory.join("page");
            write_file(&input, &page_ending(length, ending)).unwrap();
            let result =
                native_scan_within_memory(MOST_KIBIBYTES, &compiled.image, settings, &input)
                    .unwrap();
            assert_eq!(result["verdict"], verdict, "{REQUIREMENT}: {result}");
            assert_eq!(
                names_detected(&result),
                unofficial(names),
                "{REQUIREMENT}: {result}"
            );
        }
    }

    let script = format!(
        "<b>gamma</b> <script>{}</script></html>",
        "a;".repeat(64 * 1024)
    );
    let input = directory.join("page");
    write_file(&input, &page_ending(LARGEST_FILE, script.as_bytes())).unwrap();
    let result = native_scan_within_memory(
        MOST_KIBIBYTES,
        &compiled.image,
        &["--memory.picture-or-script=64KiB"],
        &input,
    )
    .unwrap();
    assert_eq!(result["verdict"], "incomplete", "{REQUIREMENT}: {result}");
    assert_eq!(
        result["findings"],
        json!([{"kind": "not-scanned", "limit": "script", "setting": "memory.picture-or-script"}]),
        "{REQUIREMENT}: {result}"
    );
    assert_a_script_shares_the_room_of_the_decoders_around_it(
        &directory,
        &compiled.image,
        REQUIREMENT,
    );
}

#[test]
fn the_comparison_report_does_not_match_a_page_larger_than_40_mebibytes() {
    const REQUIREMENT: &str = "The Comparison Report Does Not Match A Page Larger Than 40 MiB";
    let (directory, compiled) = pattern_databases(
        "web-pages-largest",
        TYPED_FROM_FIRST_BYTES,
        &[
            padded_page_signatures().concat(),
            signature("Test.Any", 0, "*", b"<html>alpha"),
        ],
    );

    let beyond = top_level(
        &directory,
        &compiled.image,
        EVERY_MATCH,
        &padded_page(LARGEST_PAGE_NORMALISED + 1),
    );

    assert_eq!(beyond["type"], "CL_TYPE_HTML", "{REQUIREMENT}");
    assert!(detections(&beyond).is_empty(), "{REQUIREMENT}");
    assert_eq!(
        beyond["limits"],
        json!(["normalised-page-size"]),
        "{REQUIREMENT}"
    );
}

#[test]
fn the_comparison_report_does_not_match_a_page_larger_than_8_mebibytes_through_its_page_without_tags()
 {
    const REQUIREMENT: &str = "The Comparison Report Does Not Match A Page Larger Than 8 MiB Through Its Page Without Tags";
    let (directory, compiled) = pattern_databases(
        "web-pages-without-tags-largest",
        TYPED_FROM_FIRST_BYTES,
        &padded_page_signatures(),
    );

    let largest = top_level(
        &directory,
        &compiled.image,
        EVERY_MATCH,
        &padded_page(LARGEST_PAGE_WITHOUT_TAGS),
    );
    let beyond = top_level(
        &directory,
        &compiled.image,
        EVERY_MATCH,
        &padded_page(LARGEST_PAGE_WITHOUT_TAGS + 1),
    );

    assert_eq!(
        sorted_detections(&largest),
        unofficial(&["Test.WithoutComments", "Test.WithoutTags"]),
        "{REQUIREMENT}"
    );
    assert_eq!(
        detections(&beyond),
        ["Test.WithoutComments.UNOFFICIAL"],
        "{REQUIREMENT}"
    );
    assert_eq!(largest["limits"], json!([]), "{REQUIREMENT}");
    assert_eq!(
        beyond["limits"],
        json!(["page-without-tags-size"]),
        "{REQUIREMENT}"
    );
}

#[test]
fn text_found_to_be_a_web_page_is_matched_through_its_views() {
    const REQUIREMENT: &str = "Text Found To Be A Web Page Is Matched Through Its Views";
    let (directory, compiled) = pattern_databases(
        "web-pages-found-in-text",
        FOUND_WHILE_MATCHED,
        &[
            signature("Test.OwnBytes", 0, "*", b"Plain WORDS"),
            signature("Test.WithoutComments", 3, "*", b"<html>alpha <b>beta</b>"),
            signature("Test.WithoutTags", 3, "*", b" alpha beta "),
        ],
    );
    let mut text = b"Plain WORDS ".repeat(100);
    text.extend_from_slice(b"<html>Alpha  <b>Beta</b></html>\n");

    let scanned = top_level(&directory, &compiled.image, EVERY_MATCH, &text);

    assert_eq!(scanned["type"], "CL_TYPE_HTML", "{REQUIREMENT}");
    assert_eq!(
        sorted_detections(&scanned),
        unofficial(&["Test.OwnBytes", "Test.WithoutComments", "Test.WithoutTags"]),
        "{REQUIREMENT}"
    );
}

#[test]
fn without_every_match_a_detection_in_the_page_without_comments_ends_the_pages_matching() {
    const REQUIREMENT: &str =
        "Without Every Match, A Detection In The Page Without Comments Ends The Page's Matching";
    let (directory, compiled) = pattern_databases(
        "web-pages-first-match",
        TYPED_FROM_FIRST_BYTES,
        &[
            signature("Test.WithoutComments", 3, "*", b"<b>beta</b>gamma"),
            signature("Test.WithoutTags", 3, "*", b" beta gamma "),
        ],
    );

    let scanned = top_level(&directory, &compiled.image, FIRST_MATCH, PAGE);

    assert_eq!(
        detections(&scanned),
        ["Test.WithoutComments.UNOFFICIAL"],
        "{REQUIREMENT}"
    );
}

const PAGE_WITH_A_SCRIPT: &[u8] =
    b"<html><script>var Payload = unescape('%41%42');</script></html>";

fn script_signatures() -> [String; 4] {
    [
        signature("Test.ScriptsAsAPage", 3, "*", b"var n000=\"ab\""),
        signature("Test.ScriptsAsText", 7, "*", b"var n000=\"ab\""),
        signature(
            "Test.ScriptsAny",
            0,
            "0",
            b"<script>var n000=\"ab\";</script>",
        ),
        signature("Test.TextOnThePage", 7, "*", b"varpayload"),
    ]
}

#[test]
fn a_web_pages_scripts_are_matched_as_a_page_and_then_as_text() {
    const REQUIREMENT: &str = "A Web Page's Scripts Are Matched As A Page And Then As Text";
    let (directory, compiled) = pattern_databases(
        "web-pages-scripts-matched",
        TYPED_FROM_FIRST_BYTES,
        &script_signatures(),
    );
    let mut largest = PAGE_WITH_A_SCRIPT.to_vec();
    largest.extend(std::iter::repeat_n(b' ', LARGEST_PAGE_WITHOUT_TAGS));

    let scanned = top_level(&directory, &compiled.image, EVERY_MATCH, PAGE_WITH_A_SCRIPT);
    let beyond = top_level(&directory, &compiled.image, EVERY_MATCH, &largest);

    let expected = unofficial(&[
        "Test.ScriptsAsAPage",
        "Test.ScriptsAsText",
        "Test.ScriptsAny",
    ]);
    for page in [&scanned, &beyond] {
        let mut found = sorted_detections(page);
        found.dedup();
        assert_eq!(found, expected, "{REQUIREMENT}");
    }
}

#[test]
fn a_pages_scripts_are_written_as_the_supported_format_normalises_them() {
    const REQUIREMENT: &str =
        "A Page's Scripts Are Written As The Supported Format Normalises Them";
    let page: &[u8] = b"<html><SCRIPT Language=\"VBScript\">\n\
var Total = 0; //count\n\
function Add(Value) { Total = Total + Value; }\n\
/* note */ Add('A\\x41' + \"b\");\n\
</SCRIPT><p>Text</p><script>eval(\"var e = 2;\");x.Y = unescape(\"%41\");</script></html>";
    let scripts: &[u8] =
        b"<script>var n000=0;function n001(n002){n000=n000+n002;}add(\"aab\");</script>\n\
<script>var n000=2;x.y=\"a\";</script>";
    let listed = format!(
        "{}:{}:Test.Scripts\n",
        lowercase_hex(&Sha256::digest(scripts)),
        scripts.len()
    );
    let (directory, compiled) = databases(
        "web-pages-scripts-written",
        TYPED_FROM_FIRST_BYTES,
        &[("local.hsb", listed)],
    );

    let scanned = top_level(&directory, &compiled.image, EVERY_MATCH, page);

    let mut found = sorted_detections(&scanned);
    found.dedup();
    assert_eq!(found, unofficial(&["Test.Scripts"]), "{REQUIREMENT}");
}

#[test]
fn decoding_adds_at_most_the_decoded_script_limit_to_a_pages_script() {
    const REQUIREMENT: &str = "Decoding Adds At Most The Decoded-Script Limit To A Page's Script";
    let (directory, compiled) = pattern_databases(
        "web-pages-decoded-script-limit",
        TYPED_FROM_FIRST_BYTES,
        &[
            signature("Test.FirstDecoded", 3, "*", b"<script>x=1;"),
            signature("Test.SecondDecoded", 3, "*", b"<script>x=1;y=2;"),
        ],
    );
    let page: &[u8] = b"<html><script>eval(\"x=1;y=2;\");</script></html>";
    let scanned_with = |limit: Option<&str>| {
        let mut options = vec!["--every-match"];
        if let Some(limit) = limit {
            options.extend(["--max-decoded-script-size", limit]);
        }
        let mut found = sorted_detections(&top_level(&directory, &compiled.image, &options, page));
        found.dedup();
        found
    };

    let both = unofficial(&["Test.FirstDecoded", "Test.SecondDecoded"]);
    assert_eq!(scanned_with(None), both, "{REQUIREMENT}");
    assert_eq!(
        scanned_with(Some("4")),
        unofficial(&["Test.FirstDecoded"]),
        "{REQUIREMENT}"
    );
    assert_eq!(scanned_with(Some("0")), both, "{REQUIREMENT}");
}

const NATIVE_EVERY_MATCH: &[&str] = &["--matching.every-match=true"];
const TYPED_WITH_MAIL: &str = "0:0:3c68746d6c3e:HTML data:CL_TYPE_ANY:CL_TYPE_HTML\n\
0:0:46726f6d20:MBox:CL_TYPE_ANY:CL_TYPE_MAIL\n";
const PAGE_WITH_DATA_URIS: &[u8] = b"<html><IMG SRC=\"data:Text/Plain;base64,SGVsbG8gZGF0YQ==\">\
<a href=data:,Hello%20World%4%zz&amp;x>l</a> visible</html>";

struct NativeResult {
    verdict: Value,
    detections: Vec<String>,
    not_scanned: Vec<Value>,
}

fn native_result(
    directory: &Path,
    image: &Path,
    options: &[&str],
    contents: &[u8],
) -> NativeResult {
    let input = directory.join("native-input");
    write_file(&input, contents).unwrap();
    let output = Command::new(&release_binaries().unwrap().debar)
        .env_clear()
        .arg("scan")
        .arg("--image")
        .arg(image)
        .args(options)
        .arg(&input)
        .output()
        .unwrap();
    let record: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert!(
        record.get("error").is_none(),
        "the scan failed: {}",
        record["error"]
    );
    let mut detections: Vec<String> = record["detections"]
        .as_array()
        .unwrap()
        .iter()
        .map(|detection| detection["name"].as_str().unwrap().to_owned())
        .collect();
    detections.sort();
    detections.dedup();
    let not_scanned = record["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|finding| finding["kind"] == "not-scanned")
        .cloned()
        .collect();
    NativeResult {
        verdict: record["verdict"].clone(),
        detections,
        not_scanned,
    }
}

fn data_uris_are_matched_after_the_pages_views(requirement: &str) {
    let (directory, compiled) = pattern_databases(
        "web-pages-data-uris-after-a-view",
        TYPED_WITH_MAIL,
        &[
            signature("Test.InTheView", 3, "*", b"visible"),
            signature("Test.DecodedData", 0, "*", b"Hello data"),
        ],
    );
    let first = native_result(
        &directory,
        &compiled.image,
        FIRST_MATCH,
        PAGE_WITH_DATA_URIS,
    );
    assert_eq!(
        first.detections,
        unofficial(&["Test.InTheView"]),
        "{requirement}"
    );

    let (directory, compiled) = pattern_databases(
        "web-pages-data-uris-after-the-scripts",
        TYPED_WITH_MAIL,
        &[
            signature("Test.InTheScripts", 3, "*", b"var n000=1;"),
            signature("Test.DecodedData", 0, "*", b"Hello data"),
        ],
    );
    let page_with_a_script = b"<html><IMG SRC=\"data:Text/Plain;base64,SGVsbG8gZGF0YQ==\">\
<script>var only = 1;</script></html>";
    let every = native_result(
        &directory,
        &compiled.image,
        NATIVE_EVERY_MATCH,
        page_with_a_script,
    );
    assert_eq!(
        every.detections,
        unofficial(&["Test.DecodedData", "Test.InTheScripts"]),
        "{requirement}"
    );
    let first = native_result(&directory, &compiled.image, FIRST_MATCH, page_with_a_script);
    assert_eq!(
        first.detections,
        unofficial(&["Test.InTheScripts"]),
        "{requirement}"
    );
}

#[test]
fn a_data_uri_in_a_web_page_is_matched_as_an_object_of_its_own() {
    const REQUIREMENT: &str = "A Data URI In A Web Page Is Matched As An Object Of Its Own";
    let (directory, compiled) = pattern_databases(
        "web-pages-data-uris",
        TYPED_WITH_MAIL,
        &[
            signature(
                "Test.MessageStart",
                4,
                "0",
                b"From html-normalise\nContent-type: text/plain;base64\n\
Content-transfer-encoding: base64\n\nSGVsbG8gZGF0YQ==",
            ),
            signature("Test.DecodedData", 0, "*", b"Hello data"),
            signature(
                "Test.EscapesDecoded",
                0,
                "*",
                b"From html-normalise\nContent-type: \n\nHello World@zzx",
            ),
            signature("Test.ReferenceInTheData", 0, "*", b"World@zz&"),
        ],
    );

    let every = native_result(
        &directory,
        &compiled.image,
        NATIVE_EVERY_MATCH,
        PAGE_WITH_DATA_URIS,
    );

    assert_eq!(every.verdict, "detected", "{REQUIREMENT}");
    assert_eq!(
        every.detections,
        unofficial(&[
            "Test.MessageStart",
            "Test.DecodedData",
            "Test.EscapesDecoded"
        ]),
        "{REQUIREMENT}"
    );
    assert!(every.not_scanned.is_empty(), "{REQUIREMENT}");

    data_uris_are_matched_after_the_pages_views(REQUIREMENT);
}

const TYPED_AS_PAGES_MAIL_AND_ZIP: &str = "1:*:3c68746d6c3e:HTML data:CL_TYPE_ANY:CL_TYPE_HTML\n\
0:0:46726f6d3a20:Mail:CL_TYPE_ANY:CL_TYPE_MAIL\n\
0:0:46726f6d20:MBox:CL_TYPE_ANY:CL_TYPE_MAIL\n\
0:0:504b0304:ZIP:CL_TYPE_ANY:CL_TYPE_ZIP\n";

fn data_uri(media_type: &str, contents: &[u8]) -> String {
    format!(
        "data:{media_type};base64,{}",
        Base64::encode_string(contents)
    )
}

fn page_of(data_uris: &[String]) -> Vec<u8> {
    let mut page = String::from("<html>");
    for uri in data_uris {
        write!(page, "<img src=\"{uri}\">").unwrap();
    }
    page.push_str("</html>");
    page.into_bytes()
}

fn container_signatures_on(page: &[u8], other_files: &[&str]) -> String {
    let length = page.len();
    let mut lines = String::new();
    for (name, container) in [
        ("Page", "CL_TYPE_HTML"),
        ("WidePage", "CL_TYPE_HTML_UTF16"),
        ("Mail", "CL_TYPE_MAIL"),
        ("Zip", "CL_TYPE_ZIP"),
        ("Any", "*"),
    ] {
        writeln!(
            lines,
            "Test.{name}:{container}:{length}:^evil_1\\.zip$:7:7:0:0:77:*"
        )
        .unwrap();
    }
    for line in other_files {
        lines.push_str(line);
        lines.push('\n');
    }
    lines
}

fn found_by_container_signatures(case: &str, lines: &str, input: &[u8]) -> Vec<String> {
    let (directory, compiled) = databases(
        &format!("web-pages-container-signatures-{case}"),
        TYPED_AS_PAGES_MAIL_AND_ZIP,
        &[("own.cdb", lines.to_owned())],
    );
    native_result(&directory, &compiled.image, NATIVE_EVERY_MATCH, input).detections
}

fn mail_with(content_type: &str, name: &str, contents: &[u8]) -> Vec<u8> {
    format!(
        "From: a@b.c\nContent-Type: multipart/mixed; boundary=xx\n\n--xx\n\
Content-Type: {content_type}; name={name}\nContent-Transfer-Encoding: base64\n\n{}\n--xx--\n",
        Base64::encode_string(contents)
    )
    .into_bytes()
}

fn in_little_endian_utf_16(page: &[u8]) -> Vec<u8> {
    [0xFF, 0xFE]
        .into_iter()
        .chain(page.iter().flat_map(|byte| [*byte, 0]))
        .collect()
}

fn names_in_a_page_in_utf_16(requirement: &str, page: &[u8]) {
    let wide = in_little_endian_utf_16(page);
    assert_eq!(
        found_by_container_signatures("wide", &container_signatures_on(&wide, &[]), &wide),
        unofficial(&["Test.Any", "Test.WidePage"]),
        "{requirement}: a page in UTF-16"
    );
    assert_eq!(
        found_by_container_signatures(
            "wide-alone",
            "Test.WidePageAlone:CL_TYPE_HTML_UTF16:*:^evil_1\\.zip$:7:7:0:0:77:*\n",
            &wide
        ),
        unofficial(&["Test.WidePageAlone"]),
        "{requirement}: a page in UTF-16, with signatures for no other container"
    );
}

#[test]
fn a_container_signature_for_web_pages_is_tested_on_the_files_in_a_pages_data_uris() {
    const REQUIREMENT: &str =
        "A Container Signature For Web Pages Is Tested On The Files In A Page's Data URIs";
    let evil = data_uri("application/zip;name=evil-1.zip", b"ABCDEFG");
    let page = page_of(std::slice::from_ref(&evil));
    let found =
        |case: &str, lines: &str, input: &[u8]| found_by_container_signatures(case, lines, input);
    assert_eq!(
        found("page", &container_signatures_on(&page, &[]), &page),
        unofficial(&["Test.Any", "Test.Page"]),
        "{REQUIREMENT}"
    );

    let several = page_of(&[
        data_uri("application/octet-stream", b"ABC"),
        evil,
        data_uri("text/plain", b"hello"),
    ]);
    assert_eq!(
        found(
            "several",
            &container_signatures_on(
                &several,
                &[
                    "Test.Unnamed:CL_TYPE_HTML:*:^attachment$:3:3:0:0:*:*",
                    "Test.Text:CL_TYPE_HTML:*:^textportion$:5:5:0:0:*:*",
                    "Test.LaterPosition:CL_TYPE_HTML:*:*:*:*:*:1:*:*",
                    "Test.Encrypted:CL_TYPE_HTML:*:*:*:*:1:*:*:*",
                ],
            ),
            &several,
        ),
        unofficial(&["Test.Any", "Test.Page", "Test.Text", "Test.Unnamed"]),
        "{REQUIREMENT}: several URIs"
    );

    let written_as_it_is = page_of(&["data:application/zip;name=evil-1.zip,ABCDEFG".to_owned()]);
    assert_eq!(
        found(
            "written-as-it-is",
            &container_signatures_on(&written_as_it_is, &[]),
            &written_as_it_is
        ),
        Vec::<String>::new(),
        "{REQUIREMENT}: data without an encoding"
    );

    names_in_a_page_in_utf_16(REQUIREMENT, &page);

    let around_a_page = page_of(&[data_uri("text/html;name=in.html", &page)]);
    assert_eq!(
        found(
            "page-in-a-page",
            &container_signatures_on(&page, &[]),
            &around_a_page
        ),
        unofficial(&["Test.Any", "Test.Page"]),
        "{REQUIREMENT}: a page in a page"
    );

    let mail = mail_with("text/html", "p.html", &page);
    let on_the_mail = [
        format!(
            "Test.PageInMail:CL_TYPE_MAIL:{}:^mixedtextportion$:*:*:*:*:*:*",
            mail.len()
        ),
        "Test.EvilInMail:CL_TYPE_MAIL:*:evil:*:*:*:*:*:*".to_owned(),
    ];
    assert_eq!(
        found(
            "page-in-mail",
            &container_signatures_on(&page, &on_the_mail.each_ref().map(String::as_str)),
            &mail
        ),
        unofficial(&["Test.Any", "Test.Page", "Test.PageInMail"]),
        "{REQUIREMENT}: a page in mail"
    );

    let attached = mail_with("application/zip", "evil-1.zip", b"ABCDEFG");
    assert_eq!(
        found("mail", &container_signatures_on(&attached, &[]), &attached),
        unofficial(&["Test.Any", "Test.Mail"]),
        "{REQUIREMENT}: a file attached to mail"
    );

    let archive = zip_archive(&[Member::stored("in.txt", b"words in an archive")]);
    let with_an_archive = page_of(&[data_uri("application/zip;name=z.zip", &archive)]);
    assert_eq!(
        found(
            "archive",
            &format!(
                "Test.Archive:CL_TYPE_HTML:{}:^z\\.zip$:*:*:*:*:*:*\n\
Test.EntryOfThePage:CL_TYPE_HTML:*:^in\\.txt$:*:*:*:*:*:*\n\
Test.EntryOfTheArchive:CL_TYPE_ZIP:{}:^in\\.txt$:*:*:*:*:*:*\n",
                with_an_archive.len(),
                archive.len()
            ),
            &with_an_archive
        ),
        unofficial(&["Test.Archive", "Test.EntryOfTheArchive"]),
        "{REQUIREMENT}: an archive in a page"
    );
}

const PAGE_WITH_STYLE_IMAGES: &[u8] =
    b"<html><style>p{background:url(data:image/png;base64,c3R5bGUgaW1hZ2Ugb25l)} \
q{background:url \n ( \" data:image/gif ; base64 ,  c3R5bGUgaW1hZ2UgdHdv \" )} \
r{background:url(data:;base64,c3R5bGUgaW1h</style><style>Z2UgdGhyZWU=)} \
s{background:url(DATA:;base64,c3R5bGUgaW1hZ2Ugbm90IGRlY29kZWQ=)} \
t{background:url(data:;BASE64,c3R5bGUgaW1hZ2Ugbm90IGRlY29kZWQ=)} \
u{background:url(data:;base64,c3R5bGUg aW1hZ2Ugbm90IGRlY29kZWQ=)} \
v{background:url(data:;base64,c3R5bGUgaW1hZ2UgdW5wYWRkZWQ)}</style>visible</html>";

#[test]
fn an_image_in_a_web_pages_style_is_matched_as_an_object_of_its_own() {
    const REQUIREMENT: &str = "An Image In A Web Page's Style Is Matched As An Object Of Its Own";
    let (directory, compiled) = pattern_databases(
        "web-pages-style-images",
        &format!("{TYPED_FROM_FIRST_BYTES}{MAIL_TYPED_FROM_FIRST_BYTES}"),
        &[
            signature("Test.StyleImageOne", 0, "*", b"style image one"),
            signature("Test.StyleImageTwo", 0, "*", b"style image two"),
            signature("Test.StyleImageThree", 0, "*", b"style image three"),
            signature("Test.NotDecoded", 0, "*", b"style image not decoded"),
            signature("Test.Unpadded", 0, "*", b"style image unpadded"),
            signature("Test.InTheView", 3, "*", b"visible"),
        ],
    );

    let every = native_result(
        &directory,
        &compiled.image,
        NATIVE_EVERY_MATCH,
        PAGE_WITH_STYLE_IMAGES,
    );
    assert_eq!(
        every.detections,
        unofficial(&[
            "Test.InTheView",
            "Test.StyleImageOne",
            "Test.StyleImageThree",
            "Test.StyleImageTwo"
        ]),
        "{REQUIREMENT}"
    );
    assert_eq!(
        not_scanned_whats(&every.not_scanned),
        vec![Value::from("web-page-style-after-undecodable-data")],
        "{REQUIREMENT}"
    );

    let first = native_result(
        &directory,
        &compiled.image,
        FIRST_MATCH,
        b"<html><style>p{background:url(data:image/png;base64,c3R5bGUgaW1hZ2Ugb25l)}</style>visible</html>",
    );
    assert_eq!(
        first.detections,
        unofficial(&["Test.StyleImageOne"]),
        "{REQUIREMENT}"
    );

    let clean = native_result(
        &directory,
        &compiled.image,
        NATIVE_EVERY_MATCH,
        b"<html><style>p{background:url(data:image/png;base64,QUJD)}</style>clean</html>",
    );
    assert_eq!(
        (clean.verdict, clean.not_scanned.len()),
        (Value::from("clean"), 0),
        "{REQUIREMENT}"
    );

    style_text_is_read_and_searched_as_the_supported_format_does(
        &directory,
        &compiled.image,
        REQUIREMENT,
    );
    style_images_beyond_reach_are_named(&directory, &compiled.image, REQUIREMENT);
    a_page_only_debar_finds_is_read_past_its_style_end(&directory, &compiled.image, REQUIREMENT);
}

fn a_page_only_debar_finds_is_read_past_its_style_end(
    directory: &Path,
    image: &Path,
    requirement: &str,
) {
    const MAIL_HEADERS: &str = "From a@b.example Thu Jan  1 00:00:00 2026\nSubject: one\n\
Content-Type: multipart/html; boundary=b\n\n--b\n\
Content-Type: text/html\nContent-Transfer-Encoding: quoted-printable\n\n";
    const PAGE_BEGINS: &str = "<html>first";
    let head = [
        PAGE_BEGINS,
        "<style>a{b:url(data:;base64,c3R5bGUgaW1hZ2Ugb25l)}",
    ]
    .concat();
    let page = [
        page_stopped_at_its_style_end(head.as_bytes()),
        b" <i>visible</i>".to_vec(),
    ]
    .concat();
    let rest = String::from_utf8(page[PAGE_BEGINS.len()..].to_vec()).unwrap();
    let message = format!("{MAIL_HEADERS}{PAGE_BEGINS}=\n{rest}\n");

    let scanned = native_result(directory, image, NATIVE_EVERY_MATCH, message.as_bytes());

    assert_eq!(
        (scanned.detections, not_scanned_whats(&scanned.not_scanned)),
        (
            unofficial(&["Test.InTheView", "Test.StyleImageOne"]),
            Vec::new()
        ),
        "{requirement}: a page only Debar finds"
    );
}

fn style_text_is_read_and_searched_as_the_supported_format_does(
    directory: &Path,
    image: &Path,
    requirement: &str,
) {
    let style_images =
        |page: &[u8]| native_result(directory, image, NATIVE_EVERY_MATCH, page).detections;
    let after_line_breaks = b"<html>\r\n<head>\r\n<title>t</title>\r\n\
<style>p{b:url(data:;base64,c3R5bGUgaW1hZ2Ugb25l)}</style>x";
    assert_eq!(
        style_images(after_line_breaks),
        unofficial(&["Test.StyleImageOne"]),
        "{requirement}: carriage returns before the style"
    );
    assert_eq!(
        style_images(
            b"<html><style>a{b:url(data:;base64,c3R5bGUgaW1h</style>\r<style>Z2UgdGhyZWU=)}</style>x"
        ),
        Vec::<String>::new(),
        "{requirement}: a carriage return after the style's end"
    );
    assert_eq!(
        style_images(
            "<html><style>p{b:url\u{600}\n(data:;base64,c3R5bGUgaW1hZ2Ugb25l)} \
q{b:url(data:;\n\u{301}base64,c3R5bGUgaW1hZ2UgdHdv)}</style>x"
                .as_bytes()
        ),
        unofficial(&["Test.StyleImageOne", "Test.StyleImageTwo"]),
        "{requirement}: a line feed is a space"
    );
    assert_eq!(
        (
            style_images(&page_with_a_line_feed_then_a_mark(true)),
            style_images(&page_with_a_line_feed_then_a_mark(false))
        ),
        (Vec::<String>::new(), unofficial(&["Test.StyleImageTwo"])),
        "{requirement}: a line feed leading a piece is kept as it is"
    );
    let undecodable_then_an_image = native_result(
        directory,
        image,
        NATIVE_EVERY_MATCH,
        b"<html><style>p{b:url(data:;base64,QR==)} \
q{b:url(data:;base64,c3R5bGUgaW1hZ2Ugb25l)}</style>x",
    );
    assert_eq!(
        (
            undecodable_then_an_image.detections,
            not_scanned_whats(&undecodable_then_an_image.not_scanned)
        ),
        (
            Vec::<String>::new(),
            vec![Value::from("web-page-style-after-undecodable-data")]
        ),
        "{requirement}: data that does not decode ends the search"
    );
    let undecodable_alone = native_result(
        directory,
        image,
        NATIVE_EVERY_MATCH,
        b"<html><style>p{b:url(data:;base64,QR==)}</style>x",
    );
    assert_eq!(
        (
            undecodable_alone.verdict,
            undecodable_alone.not_scanned.len()
        ),
        (Value::from("clean"), 0),
        "{requirement}: no data after the data that does not decode"
    );
    assert_eq!(
        style_images(
            b"<html><style>p{b:url(data:;base64,)} \
q{b:url(data:;base64,c3R5bGUgaW1hZ2Ugb25l)}</style>x"
        ),
        unofficial(&["Test.StyleImageOne"]),
        "{requirement}: empty data does not end the search"
    );
}

fn style_images_beyond_reach_are_named(directory: &Path, image: &Path, requirement: &str) {
    let two_images = b"<html><style>p{b:url(data:;base64,c3R5bGUgaW1hZ2Ugb25l)} \
q{b:url(data:;base64,c3R5bGUgaW1hZ2UgdHdv)}</style>x";
    let beyond_the_files_limit = native_result(
        directory,
        image,
        &["--matching.every-match=true", "--limits.objects=2"],
        two_images,
    );
    assert_eq!(
        (
            beyond_the_files_limit.detections,
            beyond_the_files_limit
                .not_scanned
                .first()
                .map(|finding| finding["limit"].clone()),
        ),
        (
            unofficial(&["Test.StyleImageOne"]),
            Some(Value::from("objects"))
        ),
        "{requirement}: the page and its first image are admitted, the second is not"
    );
    let within_the_files_limit = native_result(
        directory,
        image,
        &["--matching.every-match=true", "--limits.objects=3"],
        two_images,
    );
    assert_eq!(
        within_the_files_limit.detections,
        unofficial(&["Test.StyleImageOne", "Test.StyleImageTwo"]),
        "{requirement}: room for both images"
    );

    let stopped = native_result(
        directory,
        image,
        NATIVE_EVERY_MATCH,
        &page_stopped_at_its_style_end(b"<html><style>a{b:url(data:;base64,c3R5bGUgaW1hZ2Ugb25l)}"),
    );
    assert_eq!(
        (
            stopped.verdict,
            stopped.detections,
            not_scanned_whats(&stopped.not_scanned)
        ),
        (
            Value::from("incomplete"),
            Vec::<String>::new(),
            vec![Value::from("web-page-cut-short-at-a-style-end")]
        ),
        "{requirement}: normalising stopped at the style's end"
    );
    let stopped_without_data = native_result(
        directory,
        image,
        NATIVE_EVERY_MATCH,
        &page_stopped_at_its_style_end(b"<html><style>a{b:c}"),
    );
    assert_eq!(
        (
            stopped_without_data.verdict,
            not_scanned_whats(&stopped_without_data.not_scanned)
        ),
        (
            Value::from("incomplete"),
            vec![Value::from("web-page-cut-short-at-a-style-end")]
        ),
        "{requirement}: normalising stopped at the end of a style without data"
    );
}

fn not_scanned_whats(not_scanned: &[Value]) -> Vec<Value> {
    not_scanned
        .iter()
        .map(|finding| finding["what"].clone())
        .collect()
}

fn page_with_a_line_feed_then_a_mark(line_feed_leads_a_piece: bool) -> Vec<u8> {
    const PIECE: usize = 8191;
    let head = b"<html><style>a{c:".as_slice();
    let (first_piece_end, second_piece_start) = if line_feed_leads_a_piece {
        (b"} q{b:url(data:;".as_slice(), "\n\u{301}".as_bytes())
    } else {
        (b"} q{b:url(data:;\n".as_slice(), "\u{301}".as_bytes())
    };
    let filler = vec![b'c'; PIECE - head.len() - first_piece_end.len()];
    [
        head,
        &filler,
        first_piece_end,
        second_piece_start,
        b"base64,c3R5bGUgaW1hZ2UgdHdv)}</style>x",
    ]
    .concat()
}

fn page_stopped_at_its_style_end(head: &[u8]) -> Vec<u8> {
    const PIECE: usize = 8191;
    let end = b"</style>".as_slice();
    let filler = vec![b'c'; PIECE - head.len() - end.len()];
    [head, &filler, end, b" after"].concat()
}

const INSTRUCTIONS_A_UNIT_STANDS_FOR: u64 = 35;
const MOST_TIMES_WHAT_IS_CHARGED: u64 = 2;
const SMALL_CLEAN_PAGE: &str = "<html>a";
const PACKED_FUNCTIONS: usize = 400;
const ORDINARY_CODE_BYTES: usize = 2 * 1024 * 1024;

fn work_units_to_scan(image: &Path, input: &Path) -> u64 {
    let measured = run(Command::new(&release_binaries().unwrap().debar)
        .arg("measure-scan")
        .arg("--image")
        .arg(image)
        .arg(input))
    .unwrap();
    let measured: Value = serde_json::from_slice(&measured).unwrap();
    measured["work_units"].as_u64().unwrap()
}

fn ordinary_page() -> String {
    let mut rows = String::new();
    for row in 0..1_000 {
        writeln!(
            rows,
            "<tr class=\"row\"><td><a href=\"/item/{row}\">Item {row}</a></td>\
             <td>A few words that say what the item is &amp; does.</td></tr>"
        )
        .unwrap();
    }
    let mut script = String::new();
    for item in 0..200 {
        writeln!(
            script,
            "function show{item}(event) {{ var row = event.target; \
             if (row.id == \"item{item}\") {{ row.className = 'open'; }} }}"
        )
        .unwrap();
    }
    format!("<html><head><title>Items</title><script>{script}</script></head><table>{rows}</table>")
}

#[test]
fn making_a_web_pages_views_never_costs_more_than_twice_what_it_is_charged() {
    const REQUIREMENT: &str =
        "Making A Web Page's Views Never Costs More Than Twice What It Is Charged";
    let (directory, compiled) = pattern_databases(
        "web-pages-work",
        TYPED_FROM_FIRST_BYTES,
        &[signature("Test.Absent", 0, "*", b"debar measurement")],
    );
    let input = directory.join("page");
    let spent_and_charged = |page: &[u8]| {
        write_file(&input, page).unwrap();
        let spent =
            instructions_to_measure_scan(&compiled.image, std::slice::from_ref(&input), &directory)
                .unwrap();
        (spent, work_units_to_scan(&compiled.image, &input))
    };
    let (small_spent, small_charged) = spent_and_charged(SMALL_CLEAN_PAGE.as_bytes());
    let beyond_a_small_page = |page: &[u8]| {
        let (spent, charged) = spent_and_charged(page);
        (
            spent.saturating_sub(small_spent),
            charged.saturating_sub(small_charged) * INSTRUCTIONS_A_UNIT_STANDS_FOR,
        )
    };

    let mut measured = String::new();
    let mut undercharged = Vec::new();
    let hostile_pages =
        HOSTILE_PAGES.map(|hostile| (hostile.name.to_owned(), hostile.page().into_bytes()));
    let wide_pages = WIDE_PAGES.map(|wide| {
        let page = format!("\u{feff}{}", ordinary_page());
        (wide.encoding.to_owned(), (wide.written)(&page))
    });
    for (name, page) in hostile_pages.into_iter().chain(wide_pages) {
        let (spent, charged) = beyond_a_small_page(&page);
        writeln!(
            measured,
            "{name}: {spent} instructions, charged as {charged}, {} hundredths",
            spent * 100 / charged.max(1)
        )
        .unwrap();
        if spent > charged * MOST_TIMES_WHAT_IS_CHARGED {
            undercharged.push(name);
        }
    }
    let (spent, charged) = beyond_a_small_page(ordinary_page().as_bytes());
    writeln!(
        measured,
        "an ordinary page: {spent} instructions, charged as {charged}"
    )
    .unwrap();
    assert_eq!(
        undercharged,
        Vec::<String>::new(),
        "{REQUIREMENT}:\n{measured}"
    );
    assert!(
        charged <= spent * MOST_TIMES_WHAT_IS_CHARGED,
        "{REQUIREMENT}: an ordinary page is overcharged:\n{measured}"
    );

    let [without, with] = [0, PACKED_FUNCTIONS].map(|functions| {
        let page = ordinary_code_among_packed_functions(ORDINARY_CODE_BYTES, functions);
        write_file(&input, page.as_bytes()).unwrap();
        work_units_to_scan(&compiled.image, &input)
    });
    assert!(
        with <= without * 2,
        "{REQUIREMENT}: {with} units with {PACKED_FUNCTIONS} packed functions, {without} without"
    );
}

const LONG_SCRIPTS_REQUIREMENT: &str =
    "Scripts That Take Longer Than The Scan Work Limit Hide Nothing Else";

fn padding(name: &str, bytes: usize) -> String {
    let page = HOSTILE_PAGES
        .iter()
        .find(|hostile| hostile.name == name)
        .unwrap()
        .page_of(bytes);
    page.strip_prefix("<html>").unwrap().to_owned()
}

#[test]
fn scripts_that_take_longer_than_the_scan_work_limit_hide_nothing_else() {
    const FAR_APART: usize = 9_000;
    let (directory, compiled) = pattern_databases(
        "web-pages-stopped",
        TYPED_WITH_MAIL,
        &[
            signature("Test.InThePage", 3, "*", b"debar page<b>"),
            signature("Test.InAScript", 0, "*", b"debar_folded"),
            signature("Test.InADataFile", 0, "*", b"debar data file"),
        ],
    );
    let scanned = |page: &str| {
        native_result(
            &directory,
            &compiled.image,
            &["--limits.scan-work=1s", "--matching.every-match=true"],
            page.as_bytes(),
        )
    };
    let data_file = data_file_of(b"debar data file");
    let held = [
        ("Test.InThePage.UNOFFICIAL", "DEBAR PAGE<b> ".to_owned()),
        (
            "Test.InAScript.UNOFFICIAL",
            "<script>x=\"debar_\"+\"folded\"</script>".to_owned(),
        ),
        ("Test.InADataFile.UNOFFICIAL", data_file),
    ];
    let apart = "word ".repeat(FAR_APART / 5);
    for (name, bytes) in [
        ("packed scripts", 256 * 1024),
        ("scripts packed with fractions", 24 * 1024),
        ("scripts packed with fractions", 512 * 1024),
        ("packed functions never called", 512 * 1024),
    ] {
        let long = padding(name, bytes);
        let alone = scanned(&format!("<html>{long}"));
        assert_eq!(
            alone.verdict, "incomplete",
            "{LONG_SCRIPTS_REQUIREMENT}: {name}"
        );
        assert_eq!(
            alone.not_scanned,
            [json!({"kind": "not-scanned", "limit": "scan-work", "setting": "limits.scan-work"})],
            "{LONG_SCRIPTS_REQUIREMENT}: {name}"
        );
        for (detected, content) in &held {
            for page in [
                format!("<html>{content}{long}"),
                format!("<html>{long}{content}"),
                format!("<html>{long}{content}{long}"),
                format!("<html>{long}{apart}{content}{apart}{long}"),
            ] {
                let result = scanned(&page);
                assert_eq!(
                    result.detections,
                    [*detected],
                    "{LONG_SCRIPTS_REQUIREMENT}: {name}, {bytes} bytes"
                );
                assert_eq!(
                    not_scanned_limits(&result),
                    ["scan-work"],
                    "{LONG_SCRIPTS_REQUIREMENT}: {name}, {bytes} bytes"
                );
            }
        }
    }
}

#[test]
fn scripts_that_take_long_to_unpack_are_matched_whatever_the_data_files_before_them_take() {
    const FAR_APART: usize = 9_000;
    const MOST_FILES: usize = 60;
    let (directory, compiled) = pattern_databases(
        "web-pages-costly-data-files",
        TYPED_WITH_MAIL,
        &[
            signature("Test.InAScript", 0, "*", b"debar_folded"),
            signature("Test.InTheStoppedScript", 0, "*", b"debar_after"),
        ],
    );
    let long = padding("scripts packed with fractions", 24 * 1024);
    let long_file = data_file_typed("text/html", format!("<html>{long}").as_bytes());
    let long_files_within = data_file_typed(
        "text/html",
        format!("<html>{}", long_file.repeat(2)).as_bytes(),
    );
    let file = data_file_of(&[b'a'; 4 * 1024]);
    let apart = "word ".repeat(FAR_APART / 5);
    let stopped = long.replacen("</script>", "x=\"debar_\"+\"after\"</script>", 1);
    for (name, files, options, limits) in [
        (
            "costly files",
            long_file.repeat(3),
            vec![],
            vec!["scan-work"],
        ),
        (
            "costly files in a file",
            long_files_within,
            vec![],
            vec!["scan-work"],
        ),
        (
            "many small files",
            "<a href=\"data:,x\">".repeat(MOST_FILES * 2),
            vec![format!("--limits.objects={MOST_FILES}")],
            vec!["objects", "scan-work"],
        ),
        (
            "files of the whole scan size",
            file.repeat(MOST_FILES),
            vec!["--limits.scan-size=800KiB".to_owned()],
            vec!["scan-size", "scan-work"],
        ),
    ] {
        let page =
            format!("<html><script>x=\"debar_\"+\"folded\"</script>{apart}{files}{apart}{stopped}");
        for every_match in [true, false] {
            let every_match_option = format!("--matching.every-match={every_match}");
            let mut arguments = vec!["--limits.scan-work=1s", every_match_option.as_str()];
            arguments.extend(options.iter().map(String::as_str));
            let result = native_result(&directory, &compiled.image, &arguments, page.as_bytes());
            assert_eq!(
                result.verdict, "detected",
                "{LONG_SCRIPTS_REQUIREMENT}: {name}"
            );
            if every_match {
                assert_eq!(
                    result.detections,
                    [
                        "Test.InAScript.UNOFFICIAL",
                        "Test.InTheStoppedScript.UNOFFICIAL"
                    ],
                    "{LONG_SCRIPTS_REQUIREMENT}: {name}"
                );
                let mut named = not_scanned_limits(&result);
                named.sort_unstable();
                named.dedup();
                assert_eq!(named, limits, "{LONG_SCRIPTS_REQUIREMENT}: {name}");
            }
        }
    }
}

#[test]
fn scripts_are_matched_whole_where_what_they_unpack_to_is_shorter_than_they_stood() {
    const SHRINKING: usize = 8;
    let (directory, compiled) = pattern_databases(
        "web-pages-scripts-that-shrink",
        TYPED_WITH_MAIL,
        &[signature("Test.InAScript", 0, "*", b"debar_folded")],
    );
    let words_never_used = "w".repeat(100_000);
    let comment = "c".repeat(100_000);
    let long = padding("scripts packed with fractions", 24 * 1024);
    for (name, shrinking) in [
        (
            "words never used",
            format!("eval(function(p,a,c,k){{}}('b',10,1,'{words_never_used}',0,0));"),
        ),
        (
            "a comment that is unpacked",
            format!(";eval('/*{comment}*/b');"),
        ),
    ] {
        let page = format!(
            "<html><script>{}</script>{long}<script>x=\"debar_\"+\"folded\"</script>",
            shrinking.repeat(SHRINKING)
        );
        for scan_work in ["500ms", "1s", "2s", "3s"] {
            let result = native_result(
                &directory,
                &compiled.image,
                &[&format!("--limits.scan-work={scan_work}")],
                page.as_bytes(),
            );
            assert_eq!(
                result.detections,
                ["Test.InAScript.UNOFFICIAL"],
                "{LONG_SCRIPTS_REQUIREMENT}: {name} within {scan_work}"
            );
        }
    }
}

#[test]
fn scripts_are_matched_whole_where_unpacking_leaves_a_function_open_among_the_pages_own() {
    const DECLARED: usize = 10_000;
    const TURNS: usize = 5_000;
    let (directory, compiled) = pattern_databases(
        "web-pages-functions-taking-turns",
        TYPED_WITH_MAIL,
        &[signature("Test.InAScript", 0, "*", b"debar_folded")],
    );
    let declared: Vec<String> = (0..DECLARED).map(|at| format!("v{at}")).collect();
    let page = format!(
        "<html><script>x=\"debar_\"+\"folded\"</script><script>eval('function f({}){{');{}</script>",
        declared.join(","),
        "eval(';function(){};;');function(){};;".repeat(TURNS)
    );
    for scan_work in ["500ms", "1s", "2s", "3s", "4s", "6s"] {
        let result = native_result(
            &directory,
            &compiled.image,
            &[&format!("--limits.scan-work={scan_work}")],
            page.as_bytes(),
        );
        assert_eq!(
            result.detections,
            ["Test.InAScript.UNOFFICIAL"],
            "{LONG_SCRIPTS_REQUIREMENT}: within {scan_work}"
        );
    }
}

#[test]
fn a_script_cut_by_the_decoded_script_limit_is_named_where_scripts_take_long_to_unpack() {
    let (directory, compiled) = pattern_databases(
        "web-pages-long-and-cut",
        TYPED_FROM_FIRST_BYTES,
        &[signature("Test.Anything", 0, "*", b"debar_folded")],
    );
    let cut = format!("<script>eval('{}')</script>", "a;".repeat(768 * 1024));
    for (unpacked, scripts, scan_time, named) in [
        (
            "in a pass of their own",
            4,
            "20s",
            vec!["decoded-script-size"],
        ),
        (
            "no further than in the first pass",
            8,
            "5s",
            vec!["decoded-script-size", "scan-work"],
        ),
    ] {
        let result = native_result(
            &directory,
            &compiled.image,
            &[
                "--limits.decoded-script-size=1MiB",
                &format!("--limits.scan-work={scan_time}"),
            ],
            format!("<html>{}", cut.repeat(scripts)).as_bytes(),
        );
        assert_eq!(
            not_scanned_limits(&result),
            named,
            "{LONG_SCRIPTS_REQUIREMENT}: {unpacked}"
        );
    }
}

fn data_file_of(contents: &[u8]) -> String {
    data_file_typed("text/plain", contents)
}

fn data_file_typed(media_type: &str, contents: &[u8]) -> String {
    format!(
        "<a href=\"data:{media_type};base64,{}\">",
        Base64::encode_string(contents)
    )
}

fn not_scanned_limits(result: &NativeResult) -> Vec<&str> {
    let mut limits: Vec<&str> = result
        .not_scanned
        .iter()
        .filter_map(|finding| finding["limit"].as_str())
        .collect();
    limits.dedup();
    limits
}

#[test]
fn what_was_detected_before_scripts_that_take_long_to_match_is_kept() {
    const ALIKE: usize = 400;
    let mut signatures = vec![
        signature("Test.InThePage", 3, "*", b"debar page<b>"),
        signature("Test.FirstScript", 0, "*", b"debar_first"),
        signature("Test.LastScript", 0, "*", b"debar_last"),
    ];
    for apart in 1..=ALIKE {
        signatures.push(format!(
            "Test.Alike{apart}:0:*:{}{}{}\n",
            lowercase_hex(b"zzzzzzzzzzzzzzzz"),
            "??".repeat(apart),
            lowercase_hex(b"!")
        ));
    }
    let (directory, compiled) = pattern_databases(
        "web-pages-long-to-match",
        TYPED_FROM_FIRST_BYTES,
        &signatures,
    );
    let joined_only_once_written = format!("{}\"\"", "\"z\"+".repeat(16 * 1024));
    let page = format!(
        "<html>DEBAR PAGE<b><script>x=\"debar_\"+\"first\"</script>{}\
         <script>{joined_only_once_written}</script><script>x=\"debar_\"+\"last\"</script>",
        padding("scripts packed with fractions", 256 * 1024)
    );
    let result = native_result(
        &directory,
        &compiled.image,
        &["--limits.scan-work=1s", "--matching.every-match=true"],
        page.as_bytes(),
    );
    assert_eq!(
        result.detections,
        ["Test.FirstScript.UNOFFICIAL", "Test.InThePage.UNOFFICIAL",],
        "{LONG_SCRIPTS_REQUIREMENT}"
    );
    assert_eq!(
        not_scanned_limits(&result),
        ["scan-work"],
        "{LONG_SCRIPTS_REQUIREMENT}"
    );
}
