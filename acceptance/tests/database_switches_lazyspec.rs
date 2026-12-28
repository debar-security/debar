#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic
)]

#[path = "builders/alz_archive.rs"]
#[allow(dead_code)]
mod alz_archive;
#[path = "builders/arj_archive.rs"]
#[allow(dead_code)]
mod arj_archive;
#[path = "builders/autoit_script.rs"]
#[allow(dead_code)]
mod autoit_script;
#[path = "builders/cpio_archive.rs"]
#[allow(dead_code)]
mod cpio_archive;
#[path = "builders/egg_archive.rs"]
#[allow(dead_code)]
mod egg_archive;
#[path = "builders/lha_archive.rs"]
#[allow(dead_code)]
mod lha_archive;
#[path = "builders/rar_archive.rs"]
#[allow(dead_code)]
mod rar_archive;
#[path = "builders/signature_program_text.rs"]
#[allow(dead_code)]
mod signature_program_text;

use std::fmt::Write as _;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use flate2::Compression;
use flate2::write::GzEncoder;
use serde_json::{Value, json};

use acceptance::apple_disk_image::{
    DiskImage, Holding, Partition, SECTOR, adc_run, apple_disk_image,
};
use acceptance::binhex::BinHexFile;
use acceptance::bzip2_files::bzip2_file;
use acceptance::cabinet::{self, cabinet};
use acceptance::hangul3_document::{self, Hangul3Document, picture};
use acceptance::install_shield::{EncodedFile, encoded_package};
use acceptance::ole2_document::{Node, ole2_document};
use acceptance::seven_zip_archive::{self, seven_zip_archive};
use acceptance::symbian::OldSymbianPackage;
use acceptance::szdd_file::{NO_LETTER, compressed};
use acceptance::tar_archive::{self, tar_archive};
use acceptance::tnef_file::{data, title, tnef_file};
use acceptance::xz_files::{Check, xz_file};
use acceptance::zip_archive::{self, zip_archive};

use acceptance::partition_tables::{
    AppleRange, GuidDisk, apple_disk, boot_record, disk_holding, slot,
};
use acceptance::{
    ScratchDirectory, comparison_report_objects, compile, detections, lowercase_hex, native_scan,
    release_binaries, scratch_directory, write_file,
};

const PAGES_ALONE: &str = "0:0:3c68746d6c3e:HTML data:CL_TYPE_ANY:CL_TYPE_HTML\n";
const EVERY_MATCH: [&str; 1] = ["--every-match"];

const DEFAULT_TYPES: &str = "";

struct Databases {
    types: &'static str,
    directory: ScratchDirectory,
    signatures: Vec<(&'static str, String)>,
}

impl Databases {
    fn holding(test: &str, signatures: Vec<(&'static str, String)>) -> Self {
        Self {
            types: PAGES_ALONE,
            directory: scratch_directory(test).unwrap(),
            signatures,
        }
    }

    fn recognising_every_type(test: &str, signatures: Vec<(&'static str, String)>) -> Self {
        Self {
            types: DEFAULT_TYPES,
            ..Self::holding(test, signatures)
        }
    }

    fn image(&self, case: &str, switches: &[(&str, &str)]) -> PathBuf {
        let databases = self.folder(case, switches);
        compile(&databases, &self.directory, &format!("{case}-image"))
            .unwrap()
            .image
    }

    fn native(&self, image: &Path, contents: &[u8]) -> Value {
        self.native_within(image, &[], contents)
    }

    fn native_within(&self, image: &Path, limits: &[&str], contents: &[u8]) -> Value {
        let input = self.directory.join("input");
        write_file(&input, contents).unwrap();
        let settings = [&["--matching.every-match=true"], limits].concat();
        native_scan(image, &settings, &input).unwrap()
    }

    fn folder(&self, case: &str, switches: &[(&str, &str)]) -> PathBuf {
        let databases = self.directory.join(case);
        std::fs::create_dir(&databases).unwrap();
        if !self.types.is_empty() {
            write_file(&databases.join("types.ftm"), self.types.as_bytes()).unwrap();
        }
        for (name, contents) in &self.signatures {
            write_file(&databases.join(name), contents.as_bytes()).unwrap();
        }
        for (name, line) in switches {
            write_file(&databases.join(name), format!("{line}\n").as_bytes()).unwrap();
        }
        databases
    }

    fn detected(&self, case: &str, switches: &[(&str, &str)], contents: &[u8]) -> Vec<String> {
        let databases = self.folder(case, switches);
        let compiled = compile(&databases, &self.directory, &format!("{case}-image")).unwrap();
        self.detected_with(&compiled.image, contents)
    }

    fn detected_with(&self, image: &Path, contents: &[u8]) -> Vec<String> {
        let input = self.directory.join("input");
        write_file(&input, contents).unwrap();
        let report =
            comparison_report_objects(image, &EVERY_MATCH, &input, &self.directory).unwrap();
        let mut names: Vec<String> = report
            .iter()
            .flat_map(detections)
            .map(|name| name.replace(".UNOFFICIAL", ""))
            .collect();
        names.sort();
        names.dedup();
        names
    }
}

fn body(name: &str, target: u8, bytes: &[u8]) -> String {
    format!("{name}:{target}:*:{}\n", lowercase_hex(bytes))
}

fn expression(name: &str, condition: &str, regular: &str) -> String {
    format!(
        "{name};Engine:81-255,Target:0;0&{condition};{};{regular}\n",
        lowercase_hex(b"MARK")
    )
}

#[test]
fn a_switch_line_that_has_a_pages_own_bytes_matched_has_them_matched_beside_its_views() {
    const REQUIREMENT: &str =
        "A Switch Line That Has A Page's Own Bytes Matched Has Them Matched Beside Its Views";
    let databases = Databases::holding(
        "switched-own-bytes",
        vec![(
            "own.ndb",
            [
                body("Any.Own", 0, b"OWN<!--bytes-->"),
                body("Page.Own", 3, b"OWN<!--bytes-->"),
                body("Page.View", 3, b"own</p>"),
            ]
            .concat(),
        )],
    );
    let page = b"<html><P>OWN<!--bytes--></P></html>";

    assert_eq!(
        databases.detected("on", &[], page),
        ["Page.View"],
        "{REQUIREMENT}"
    );
    assert_eq!(
        databases.detected("off", &[("own.cfg", "DOCUMENT:0x7EF")], page),
        ["Any.Own", "Page.Own", "Page.View"],
        "{REQUIREMENT}"
    );
}

#[test]
fn a_switch_line_against_decoding_named_references_leaves_them_as_they_are_written() {
    const REQUIREMENT: &str =
        "A Switch Line Against Decoding Named References Leaves Them As They Are Written";
    let databases = Databases::holding(
        "switched-references",
        vec![(
            "own.ndb",
            [
                body("Named.Decoded", 3, b"caf\xe9 "),
                body("Named.Written", 3, b"caf&eacute; caf&eacute; "),
                body("InATag.Written", 3, b"href=\"a&amp;b\""),
                body("Letter.Decoded", 3, b"letter a."),
                body("Wide.Whole", 3, b"wide &#x0141;."),
                body("Wide.LowestByte", 3, b"wide a."),
                body("High.LowestByte", 3, b"high \xe9."),
            ]
            .concat(),
        )],
    );
    let page =
        b"<html>Caf&Eacute; caf&eacute; <a href=\"a&amp;b\">letter &#65;. wide &#x141;. high &#233;.";

    assert_eq!(
        databases.detected("on", &[], page),
        [
            "High.LowestByte",
            "Letter.Decoded",
            "Named.Decoded",
            "Wide.Whole"
        ],
        "{REQUIREMENT}"
    );
    assert_eq!(
        databases.detected("off", &[("own.cfg", "PHISHING:0x1")], page),
        [
            "High.LowestByte",
            "InATag.Written",
            "Letter.Decoded",
            "Named.Written",
            "Wide.LowestByte"
        ],
        "{REQUIREMENT}"
    );
}

#[test]
fn a_switch_line_against_decoding_named_references_has_a_wide_page_but_a_little_endian_one_read_as_no_page()
 {
    const REQUIREMENT: &str = "A Switch Line Against Decoding Named References Has A Wide Page But A Little-Endian One Read As No Page";
    let databases = Databases::recognising_every_type(
        "switched-wide-pages",
        vec![(
            "own.ndb",
            [
                body("Own.Bytes", 0, b"\0\0\xfe\xff\0\0\0<"),
                body("Page.View", 3, b"<b>shown"),
                body("Text.View", 7, b"two words"),
            ]
            .concat(),
        )],
    );
    let on = databases.image("on", &[]);
    let off = databases.image("off", &[("own.cfg", "PHISHING:0x1")]);
    let page = "\u{feff}<html><B>SHOWN</B> TWO   WORDS";
    let pairs = |unit: fn(u16) -> [u8; 2]| page.encode_utf16().flat_map(unit).collect::<Vec<u8>>();
    let fours = |unit: fn(u32) -> [u8; 4]| {
        page.chars()
            .flat_map(|character| unit(u32::from(character)))
            .collect::<Vec<u8>>()
    };
    for (encoding, contents, switched_off) in [
        ("little-endian UTF-16", pairs(u16::to_le_bytes), "Page.View"),
        ("big-endian UTF-16", pairs(u16::to_be_bytes), "Text.View"),
        ("little-endian UTF-32", fours(u32::to_le_bytes), "Text.View"),
        ("big-endian UTF-32", fours(u32::to_be_bytes), "Own.Bytes"),
    ] {
        assert_eq!(
            databases.detected_with(&on, &contents),
            ["Page.View"],
            "{REQUIREMENT}: {encoding}"
        );
        assert_eq!(
            databases.detected_with(&off, &contents),
            [switched_off],
            "{REQUIREMENT}: {encoding}"
        );
    }
}

#[test]
fn a_switch_line_against_named_references_holds_for_the_links_in_mail() {
    let databases = Databases::recognising_every_type(
        "switched-references-in-links",
        vec![("own.pdb", "H:bank.example.com\n".to_owned())],
    );
    let message = b"From: a@b.test\nSubject: s\nMIME-Version: 1.0\nContent-Type: text/html\n\n\
<html><a href=\"http://www.bank.example&period;com/\">www.bank.example.com</a></html>\n";
    let found = |case, switches: &[(&str, &str)]| {
        let image = databases.image(case, switches);
        databases.detected_with(&image, message)
    };

    assert_eq!(found("on", &[]), Vec::<String>::new());
    assert_eq!(
        found("off", &[("own.cfg", "PHISHING:0x1")]),
        ["Heuristics.Phishing.Email.SpoofedDomain"]
    );
}

#[test]
fn a_switch_line_against_the_options_of_regular_expressions_has_them_matched_without_their_options()
{
    const REQUIREMENT: &str = "A Switch Line Against The Options Of Regular Expressions Has Them Matched Without Their Options";
    let lines = [
        expression("Flag.i", "1", "0/WORD one/i"),
        expression("Flag.s", "1", "0/one.word/s"),
        expression("Flag.m", "1", "0/^word two$/m"),
        expression("Flag.x", "1", "0/wo rd/x"),
        expression("Flag.U", "1", "0/^MARK .*(?=word)word one$/Ums"),
        expression("Flag.A", "(1=0)", "0/word/A"),
        expression("Flag.g", "(1=2)", "0/word/g"),
        expression("Flag.r", "1", "2:0/word/r"),
        expression("Flag.e", "(1=0)", "0,7:0/word/e"),
    ];
    let databases = Databases::holding("switched-options", vec![("own.ldb", lines.concat())]);
    let text = b"MARK word one\nword two\n";

    assert_eq!(
        databases.detected("on", &[], text),
        [
            "Flag.A", "Flag.U", "Flag.e", "Flag.g", "Flag.i", "Flag.m", "Flag.r", "Flag.s",
            "Flag.x"
        ],
        "{REQUIREMENT}"
    );
    assert_eq!(
        databases.detected("off", &[("own.cfg", "PCRE:0x5")], text),
        ["Flag.e", "Flag.g", "Flag.r"],
        "{REQUIREMENT}"
    );

    let needing_its_flag = Databases::holding(
        "needing-its-flag",
        vec![("own.ldb", expression("Flag.x", "1", "0/word # one (/x"))],
    );
    let compiled = |case: &str, switches: &[(&str, &str)]| {
        let folder = needing_its_flag.folder(case, switches);
        compile(
            &folder,
            &needing_its_flag.directory,
            &format!("{case}-image"),
        )
        .map(|_| ())
        .map_err(|failure| failure.0)
    };
    assert_eq!(compiled("on", &[]), Ok(()), "{REQUIREMENT}");
    let refused = compiled("off", &[("own.cfg", "PCRE:0x5")]).unwrap_err();
    assert!(
        refused.contains("regular expression"),
        "{REQUIREMENT}: {refused}"
    );
}

#[test]
fn a_switch_line_against_repeated_matches_has_a_regular_expression_count_one_at_most() {
    const REQUIREMENT: &str =
        "A Switch Line Against Repeated Matches Has A Regular Expression Count One At Most";
    let databases = Databases::holding(
        "switched-repeats",
        vec![(
            "own.ldb",
            [
                expression("Three.Times", "(1=3)", "0/word/g"),
                expression("Once", "(1=1)", "0/word/g"),
            ]
            .concat(),
        )],
    );
    let text = b"MARK word word word";

    assert_eq!(
        databases.detected("on", &[], text),
        ["Three.Times"],
        "{REQUIREMENT}"
    );
    assert_eq!(
        databases.detected("off", &[("own.cfg", "PCRE:0x3")], text),
        ["Once"],
        "{REQUIREMENT}"
    );
}

#[test]
fn a_switch_holds_for_every_database_in_the_folder_whichever_file_is_read_first() {
    const REQUIREMENT: &str =
        "A Switch Holds For Every Database In The Folder, Whichever File Is Read First";
    let once = |name: &str| expression(name, "(1=1)", "0/word/g");
    let databases = Databases::holding(
        "switches-in-any-order",
        vec![
            ("a.ldb", once("Before")),
            ("z.ldb", once("After")),
            ("a.ndb", body("Page.Own", 3, b"MARK<!--")),
        ],
    );
    let page = b"<html>MARK<!-- --> word word";

    assert_eq!(
        databases.detected("on", &[], page),
        Vec::<String>::new(),
        "{REQUIREMENT}"
    );
    assert_eq!(
        databases.detected("off", &[("m.cfg", "PCRE:0x3\nDOCUMENT:0x7EF")], page),
        ["After", "Before", "Page.Own"],
        "{REQUIREMENT}"
    );
    assert_eq!(
        databases.detected(
            "set-twice",
            &[("m.cfg", "PCRE:0x3"), ("n.cfg", "PCRE:0x7")],
            b"MARK word word"
        ),
        Vec::<String>::new(),
        "{REQUIREMENT}: the last line holds"
    );
    assert_eq!(
        databases.detected(
            "set-back",
            &[("m.cfg", "PCRE:0x7"), ("n.cfg", "PCRE:0x3")],
            b"MARK word word"
        ),
        ["After", "Before"],
        "{REQUIREMENT}: the last line holds"
    );

    let addresses = Databases::recognising_every_type(
        "links-switched-in-any-order",
        vec![
            ("m.ndb", body("Address", 0, b"www.bank.example.org")),
            ("m.pdb", "H:bank.example.com\n".to_owned()),
        ],
    );
    let message = b"From: a@b.test\nSubject: s\nMIME-Version: 1.0\nContent-Type: text/html\n\n\
<html><a href=\"http://www.bank.example.org/\">www.bank.example.com</a></html>\n";
    let spoofed = "Heuristics.Phishing.Email.SpoofedDomain";
    for (case, switches, found) in [
        ("links-on", &[][..], &["Address", spoofed][..]),
        (
            "links-off-first",
            &[("a.cfg", "PHISHING:0x2")],
            &["Address"],
        ),
        ("links-off-last", &[("z.cfg", "PHISHING:0x2")], &["Address"]),
        (
            "links-off-then-on-first",
            &[("a.cfg", "PHISHING:0x2"), ("b.cfg", "PHISHING:0x3")],
            &["Address", spoofed],
        ),
        (
            "links-off-and-on-around-them",
            &[("a.cfg", "PHISHING:0x2"), ("z.cfg", "PHISHING:0x3")],
            &["Address"],
        ),
    ] {
        assert_eq!(
            addresses.detected(case, switches, message),
            found,
            "{REQUIREMENT}: {case}"
        );
    }
}

fn compiled_skipping_the_unsupported(databases: &Path, image: &Path) -> Output {
    Command::new(&release_binaries().unwrap().compiler)
        .arg("--skip-unsupported-signatures")
        .arg("--databases")
        .arg(databases)
        .arg("--image")
        .arg(image)
        .arg("--account")
        .arg(image.with_extension("json"))
        .output()
        .unwrap()
}

#[test]
fn a_switch_line_that_turns_on_a_check_debar_does_not_make_is_not_supported() {
    const REQUIREMENT: &str =
        "A Switch Line That Turns On A Check Debar Does Not Make Is Not Supported";
    let databases = Databases::holding(
        "switching-on-what-debar-lacks",
        vec![(
            "own.ldb",
            expression("Once", "(1=1)", "0/word/g") + &expression("Twice", "(1=2)", "0/word/g"),
        )],
    );
    for (case, line) in [("swizzor", "PE:0xfffff"), ("mydoom", "OTHER:0x7fff")] {
        let folder = databases.folder(case, &[("own.cfg", &format!("{line}\nPCRE:0x3"))]);

        let refused = compile(&folder, &databases.directory, &format!("{case}-refused"))
            .err()
            .unwrap()
            .0;
        assert!(
            refused.contains("own.cfg"),
            "{REQUIREMENT}: {case}: {refused}"
        );

        let image = databases.directory.join(format!("{case}.image"));
        let skipped = compiled_skipping_the_unsupported(&folder, &image);
        assert!(
            skipped.status.success(),
            "{REQUIREMENT}: {case}: {skipped:?}"
        );
        assert!(
            String::from_utf8_lossy(&skipped.stderr).contains("own.cfg"),
            "{REQUIREMENT}: {case}: {skipped:?}"
        );
        assert_eq!(
            databases.detected_with(&image, b"MARK word word"),
            ["Once"],
            "{REQUIREMENT}: {case}: the other switches hold"
        );
    }
    let restating_the_defaults = databases.folder(
        "defaults",
        &[(
            "own.cfg",
            "PE:0xfff7f\nOTHER:0x7fbf\nSTATS:0x3\nBYTECODE:0xf",
        )],
    );
    assert!(
        compile(
            &restating_the_defaults,
            &databases.directory,
            "defaults-image"
        )
        .is_ok(),
        "{REQUIREMENT}: switches that turn on nothing a signature can see"
    );
}

const MARK: &[u8] = b"MEMBERMARK in a member";

fn gzipped(contents: &[u8]) -> Vec<u8> {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::best());
    encoder.write_all(contents).unwrap();
    encoder.finish().unwrap()
}

fn pdf_with_a_stream(dictionary: &str, stored: &[u8]) -> Vec<u8> {
    [
        format!(
            "%PDF-1.4\n1 0 obj\n<</Type/EmbeddedFile/Length {}{dictionary}>>\nstream\n",
            stored.len()
        )
        .as_bytes(),
        stored,
        b"\nendstream\nendobj\ntrailer\n<</Size 2>>\n%%EOF\n",
    ]
    .concat()
}

fn lzw_in_hexadecimal(contents: &[u8]) -> Vec<u8> {
    const CLEAR: u16 = 256;
    const END: u16 = 257;
    let codes = std::iter::once(CLEAR)
        .chain(contents.iter().map(|byte| u16::from(*byte)))
        .chain([END]);
    let mut bits = String::new();
    for code in codes {
        write!(bits, "{code:09b}").unwrap();
    }
    let mut hexadecimal = String::new();
    for chunk in bits.as_bytes().chunks(8) {
        let byte = format!("{:0<8}", std::str::from_utf8(chunk).unwrap());
        write!(hexadecimal, "{:02x}", u8::from_str_radix(&byte, 2).unwrap()).unwrap();
    }
    hexadecimal.push('>');
    hexadecimal.into_bytes()
}

fn finding(what: &str, switch: &str) -> Value {
    json!({
        "kind": "not-scanned",
        "what": what,
        "cause": "database-switch",
        "switch": switch
    })
}

fn after_other_bytes(archive: &[u8]) -> Vec<u8> {
    [&[0x90; 600][..], archive].concat()
}

struct Unopened {
    file: Vec<u8>,
    line: &'static str,
    what: &'static str,
    switch: &'static str,
}

fn unopened(
    file: Vec<u8>,
    line: &'static str,
    what: &'static str,
    switch: &'static str,
) -> Unopened {
    Unopened {
        file,
        line,
        what,
        switch,
    }
}

fn zip_archive_whose_member_only_its_directory_tells_of() -> Vec<u8> {
    let mut archive = zip_archive(&[zip_archive::Member::stored("a", MARK)]);
    let directory_at = archive
        .windows(4)
        .position(|bytes| bytes == b"PK\x01\x02")
        .unwrap();
    for version_and_flags_at in [4, directory_at + 6] {
        archive.splice(
            version_and_flags_at..version_and_flags_at + 4,
            [0xff, 0xff, 0x00, 0x80],
        );
    }
    archive
}

fn archives_found_alone_and_after_other_bytes() -> Vec<Unopened> {
    let zip = zip_archive(&[zip_archive::Member::stored("a", MARK)]);
    let seven_zip = seven_zip_archive(&seven_zip_archive::Archive::new(
        &[seven_zip_archive::Folder::of(
            seven_zip_archive::Method::Copy,
        )],
        vec![seven_zip_archive::Entry::file("a", MARK, 0)],
    ))
    .unwrap()
    .bytes;
    let cab = cabinet(&[cabinet::Folder::of(
        cabinet::Compression::Stored,
        vec![cabinet::File::new("a", MARK)],
    )])
    .unwrap();
    let rar = |format| rar_archive::rar_archive(format, &[rar_archive::Entry::file("a", MARK)]);
    let mut files = vec![unopened(
        after_other_bytes(&zip_archive_whose_member_only_its_directory_tells_of()),
        "ARCHIVE:0x3ffffffd",
        "zip-archive",
        "archive-zip",
    )];
    for (archive, line, what, switch) in [
        (zip, "ARCHIVE:0x3ffffffd", "zip-archive", "archive-zip"),
        (
            seven_zip,
            "ARCHIVE:0x3ffeffff",
            "7z-archive",
            "archive-seven-zip",
        ),
        (cab, "ARCHIVE:0x3fffffdf", "cab-archive", "archive-cab"),
        (
            rar(rar_archive::Format::Rar4),
            "ARCHIVE:0x3ffffffe",
            "rar-archive",
            "archive-rar",
        ),
        (
            rar(rar_archive::Format::Rar5),
            "ARCHIVE:0x3ffffffe",
            "rar-archive",
            "archive-rar",
        ),
        (
            arj_archive::arj_archive(&[arj_archive::Entry::stored("a", MARK)]),
            "ARCHIVE:0x3fffefff",
            "arj-archive",
            "archive-arj",
        ),
    ] {
        files.push(unopened(after_other_bytes(&archive), line, what, switch));
        files.push(unopened(archive, line, what, switch));
    }
    files
}

fn disk_image_of(contents: &[u8]) -> Vec<u8> {
    let mut sector = contents.to_vec();
    sector.resize(SECTOR, 0);
    let partition = Partition::named("a")
        .followed_by(Holding::Adc, 1, adc_run(&sector))
        .terminated();
    apple_disk_image(&DiskImage::of(vec![partition])).bytes
}

fn compiled_autoit_script(version: autoit_script::Version) -> Vec<u8> {
    let script = autoit_script::Member::stored(autoit_script::PLAIN_SCRIPT, MARK);
    autoit_script::autoit_archive(version, &[script]).bytes
}

fn archives_found_alone() -> Vec<Unopened> {
    vec![
        unopened(
            lha_archive::lha_archive(&[lha_archive::Entry::stored("a", MARK)]),
            "ARCHIVE:0x2fffffff",
            "lha-archive",
            "archive-lha",
        ),
        unopened(
            egg_archive::egg_archive(&[egg_archive::Entry::stored("a", MARK)]),
            "ARCHIVE:0x3bffffff",
            "egg-archive",
            "archive-egg",
        ),
        unopened(
            alz_archive::alz_archive(&[alz_archive::Entry::stored("a", MARK)]),
            "ARCHIVE:0x1fffffff",
            "alz-archive",
            "archive-alz",
        ),
    ]
}

fn images_documents_and_mail_parts() -> [Unopened; 3] {
    [
        unopened(
            disk_image_of(MARK),
            "ARCHIVE:0x3ffbffff",
            "dmg-image",
            "archive-dmg",
        ),
        unopened(
            Hangul3Document::compressed(hangul3_document::body(&[], &[picture(MARK)])).file(),
            "DOCUMENT:0x5ff",
            "hwp-document",
            "document-hwp",
        ),
        unopened(
            tnef_file(&[title(b"a"), data(MARK)]),
            "MAIL:0x1",
            "tnef-file",
            "mail-tnef",
        ),
    ]
}

fn binhex_files_and_symbian_packages() -> Vec<Unopened> {
    vec![
        unopened(
            BinHexFile::holding(MARK, b"").bytes(),
            "ARCHIVE:0x3ffffdff",
            "binhex-file",
            "archive-binhex",
        ),
        unopened(
            OldSymbianPackage::holding(&[MARK]).bytes(),
            "ARCHIVE:0x3ffffbff",
            "sis-file",
            "archive-sis",
        ),
    ]
}

fn files_a_switch_leaves_unopened() -> Vec<Unopened> {
    let mail = [
        b"From: a@b.test\nSubject: s\nMIME-Version: 1.0\nContent-Type: application/x\n".as_slice(),
        b"Content-Transfer-Encoding: quoted-printable\n\n",
        MARK,
        b"\n",
    ]
    .concat();
    let mut files = vec![
        unopened(
            gzipped(MARK),
            "ARCHIVE:0x3ffffffb",
            "gzip-file",
            "archive-gzip",
        ),
        unopened(
            bzip2_file(MARK),
            "ARCHIVE:0x3ffffff7",
            "bzip2-file",
            "archive-bzip2",
        ),
        unopened(
            xz_file(MARK, Check::Crc32),
            "ARCHIVE:0x3fdfffff",
            "xz-file",
            "archive-xz",
        ),
        unopened(
            tar_archive(&[tar_archive::Entry::file("a", MARK)]),
            "ARCHIVE:0x3ffffeff",
            "tar-archive",
            "archive-tar",
        ),
        unopened(
            ole2_document(&[Node::stream("Contents", MARK)]),
            "ARCHIVE:0x3fffff7f",
            "ole2-document",
            "archive-ole2",
        ),
        unopened(
            pdf_with_a_stream("", MARK),
            "DOCUMENT:0x7fb",
            "pdf-document",
            "document-pdf",
        ),
        unopened(
            pdf_with_a_stream(
                "/Filter[/ASCIIHexDecode/LZWDecode]",
                &lzw_in_hexadecimal(MARK),
            ),
            "OTHER:0x7bbf",
            "pdf-lzw-streams",
            "other-lzw",
        ),
        unopened(
            compressed(NO_LETTER, MARK),
            "ARCHIVE:0x3fffffef",
            "szdd-file",
            "archive-szdd",
        ),
        unopened(
            encoded_package(&[EncodedFile::holding("a.exe", MARK)]),
            "ARCHIVE:0x3fff7fff",
            "installshield-installer",
            "archive-installshield",
        ),
        unopened(mail, "MAIL:0x2", "mail-message", "mail-mbox"),
    ];
    for variant in cpio_archive::Variant::ALL {
        if variant != cpio_archive::Variant::OldBinaryBigEndian {
            files.push(unopened(
                cpio_archive::cpio_archive(
                    variant,
                    &[
                        cpio_archive::Entry::file("a", MARK),
                        cpio_archive::Entry::trailer(),
                    ],
                ),
                "ARCHIVE:0x3fffbfff",
                "cpio-archive",
                "archive-cpio",
            ));
        }
    }
    files.extend(binhex_files_and_symbian_packages());
    files.extend(archives_found_alone());
    files.extend(autoit_script::Version::ALL.map(|version| {
        unopened(
            compiled_autoit_script(version),
            "ARCHIVE:0x3fffdfff",
            "autoit-script",
            "archive-autoit",
        )
    }));
    files.extend(images_documents_and_mail_parts());
    files.extend(archives_found_alone_and_after_other_bytes());
    files
}

#[test]
fn a_filter_given_by_reference_is_left_encoded_where_lzw_is_switched_off() {
    let stored = lzw_in_hexadecimal(MARK);
    let document = [
        format!(
            "%PDF-1.4\n1 0 obj\n<</Type/EmbeddedFile/Length {}/Filter 2 0 R>>\nstream\n",
            stored.len()
        )
        .as_bytes(),
        &stored,
        b"\nendstream\nendobj\n2 0 obj\n[/ASCIIHexDecode/LZWDecode]\nendobj\n",
        b"trailer\n<</Size 3>>\n%%EOF\n",
    ]
    .concat();
    let databases = Databases::recognising_every_type(
        "switched-off-lzw-by-reference",
        vec![(
            "own.ndb",
            format!("In.Member:0:0:{}\n", lowercase_hex(MARK)),
        )],
    );
    let decoded = databases.native(&databases.image("on", &[]), &document);
    assert_eq!(decoded["verdict"], "detected", "{decoded}");
    let switched_off = databases.image("off", &[("own.cfg", "OTHER:0x7bbf")]);
    let left = databases.native(&switched_off, &document);
    assert_eq!(left["verdict"], "incomplete", "{left}");
    assert_eq!(
        left["findings"],
        json!([finding("pdf-lzw-streams", "other-lzw")]),
        "{left}"
    );
}

#[test]
fn a_pdf_stream_left_encoded_where_the_reference_does_not_read_it_is_never_clean() {
    let stored = String::from_utf8(lzw_in_hexadecimal(MARK)).unwrap();
    let length = stored.len();
    let keys = format!("/Type/EmbeddedFile/Filter[/ASCIIHexDecode/LZWDecode]/Length {length}>>");
    let data = format!("stream\n{stored}\nendstream");
    let seen_by_the_format_alone = [
        format!("%PDF-1.4\n1 0 obj\n<</A(>>stream\n){keys}\n{data}\nendobj\n%%EOF\n"),
        format!("%PDF-1.4\n1 0 obj\n<</A(endobj){keys}\n{data}\nendobj\n%%EOF\n"),
        format!("%PDF-1.4\n2 0 obj\n<<>>\n1 0 obj\n<<{keys}\n{data}\n"),
    ];
    let held = format!(
        "%PDF-1.4\n5 0 obj\n<</Type/EmbeddedFile/Filter 9 0 R/Length {length}>>\n{data}\nendobj\n%%EOF\n"
    );
    let in_a_document_held_as_stored = format!(
        "%PDF-1.4\n1 0 obj\n<</Length {}>>\nstream\n{held}\nendstream\nendobj\n\
         9 0 obj\n[/ASCIIHexDecode/LZWDecode]\nendobj\n\
         2 0 obj\n<</Type/ObjStm/N 0/First 0/Length 0>>\nstream\n\nendstream\nendobj\n%%EOF\n",
        held.len()
    );
    let databases = Databases::recognising_every_type(
        "switched-off-lzw-read-by-the-format",
        vec![(
            "own.ndb",
            format!("In.Member:0:0:{}\n", lowercase_hex(MARK)),
        )],
    );
    let every_one = databases.image("on", &[]);
    let switched_off = databases.image("off", &[("own.cfg", "OTHER:0x7bbf")]);
    let named = finding("pdf-lzw-streams", "other-lzw");
    for document in &seen_by_the_format_alone {
        let decoded = databases.native(&every_one, document.as_bytes());
        assert_eq!(decoded["verdict"], "detected", "{document}: {decoded}");
        let left = databases.native(&switched_off, document.as_bytes());
        assert_eq!(left["verdict"], "incomplete", "{document}: {left}");
        assert_eq!(left["findings"], json!([named]), "{document}: {left}");
    }
    let left = databases.native(&switched_off, in_a_document_held_as_stored.as_bytes());
    assert_eq!(left["verdict"], "incomplete", "{left}");
    assert!(
        left["findings"]
            .as_array()
            .is_some_and(|findings| findings.contains(&named)),
        "{left}"
    );
}

#[test]
fn content_a_switch_line_leaves_unopened_is_named_with_the_switch_as_the_cause() {
    const REQUIREMENT: &str =
        "Content A Switch Line Leaves Unopened Is Named With The Switch As The Cause";
    let databases = Databases::recognising_every_type(
        "switched-off-content",
        vec![(
            "own.ndb",
            format!("In.Member:0:0:{}\n", lowercase_hex(MARK)),
        )],
    );
    let every_one = databases.image("on", &[]);
    let mut images = std::collections::BTreeMap::new();
    for (at, file) in files_a_switch_leaves_unopened().iter().enumerate() {
        let named = format!("{REQUIREMENT}: {at} {}", file.what);
        assert_eq!(
            databases.detected_with(&every_one, &file.file),
            ["In.Member"],
            "{named}"
        );
        let count = images.len();
        let image = images
            .entry(file.line)
            .or_insert_with(|| databases.image(&format!("off-{count}"), &[("own.cfg", file.line)]));

        assert_eq!(
            databases.detected_with(image, &file.file),
            Vec::<String>::new(),
            "{named}"
        );
        let result = databases.native(image, &file.file);
        assert_eq!(result["verdict"], "incomplete", "{named}: {result}");
        assert_eq!(
            result["findings"],
            json!([finding(file.what, file.switch)]),
            "{named}"
        );
        let held = gzipped(&file.file);
        if file.switch != "archive-gzip" {
            assert_eq!(
                databases.native(image, &held)["findings"],
                json!([finding(file.what, file.switch)]),
                "{named}: held in another file"
            );
        }
    }

    let native = databases.native(
        &databases.image("off-autoit", &[("own.cfg", "ARCHIVE:0x3fffdfff")]),
        &after_other_bytes(&compiled_autoit_script(autoit_script::Version::Ea05)),
    );
    assert_eq!(
        native["findings"],
        json!([finding("autoit-script", "archive-autoit")]),
        "{REQUIREMENT}: a compiled script after other bytes"
    );

    let text_read_as_mail = [
        &b"plain lines ahead of the message\n".repeat(80)[..],
        b"From: a@b.test\nTo: c@d.test\nSubject: PLAIN   WORDS\nMIME-Version: 1.0\n\nbody\n",
    ]
    .concat();
    let as_text = Databases::recognising_every_type(
        "switched-off-mail",
        vec![("own.ndb", body("As.Text", 7, b"plain words"))],
    );
    assert_eq!(
        as_text.detected("off", &[("own.cfg", "MAIL:0x2")], &text_read_as_mail),
        ["As.Text"],
        "{REQUIREMENT}: text is matched as text"
    );

    let by_its_header = |body: &str| format!("X-Id: 1\nFROM: a\nTO: b\n\n{body}");
    let mail_off = databases.image("mail-off", &[("own.cfg", "MAIL:0x2")]);
    let encoded = by_its_header("begin 644 a\n#86)C\n`\nend\n");
    assert_eq!(
        databases.native(&every_one, encoded.as_bytes())["findings"],
        json!([]),
        "{REQUIREMENT}: a message only its header shows"
    );
    assert_eq!(
        databases.native(&mail_off, encoded.as_bytes())["findings"],
        json!([finding("mail-message", "mail-mbox")]),
        "{REQUIREMENT}: a message only its header shows"
    );
    assert_eq!(
        databases.native(&mail_off, by_its_header("words\n").as_bytes())["findings"],
        json!([]),
        "{REQUIREMENT}: a text no part would be taken from"
    );

    let never_opened = databases.image("cryptff-off", &[("own.cfg", "OTHER:0x7faf")]);
    let cryptff = [&b"\xb6\xb9\xac\xae\xfe\xff\xff\xff"[..], &[0; 40]].concat();
    assert_eq!(
        databases.native(&never_opened, &cryptff)["findings"],
        databases.native(&every_one, &cryptff)["findings"],
        "{REQUIREMENT}: content Debar never opens"
    );
    assert_eq!(
        databases.native(&never_opened, &cryptff)["findings"][0]["cause"],
        "not-built",
        "{REQUIREMENT}: content Debar never opens"
    );
}

fn disks_a_switch_leaves_unopened() -> Vec<Unopened> {
    let body = [MARK, &[0; 512][MARK.len()..]].concat();
    let record = boot_record(b"", &[slot(0x83, 8, 2)]);
    let apple = |block_size| {
        let range = AppleRange {
            name: b"one",
            holds: b"Apple_HFS",
            first: 8,
            blocks: 2,
        };
        apple_disk(block_size, 24, &[range], &[(8, &body)])
    };
    let mut files = vec![unopened(
        disk_holding(24, &[(0, &record), (8, &body)]),
        "ARCHIVE:0xFF7FFFFF:0:255",
        "mbr-partition-table",
        "archive-mbr",
    )];
    for block_size in [512, 2048] {
        files.push(unopened(
            apple(block_size),
            "ARCHIVE:0xFDFFFFFF:0:255",
            "apple-partition-map",
            "archive-apm",
        ));
    }
    for sector_size in [512, 4096] {
        let mut without_a_boot_record = GuidDisk::of(sector_size, 80, &[(40, 41)]);
        without_a_boot_record.boot_record = vec![0; 512];
        for disk in [
            GuidDisk::of(sector_size, 80, &[(40, 41)]),
            without_a_boot_record,
        ] {
            files.push(unopened(
                disk.written(&[(40, &body)]),
                "ARCHIVE:0xFEFFFFFF:0:255",
                "gpt-partition-table",
                "archive-gpt",
            ));
        }
    }
    files
}

#[test]
fn a_disk_a_switch_line_leaves_unopened_is_named_whatever_else_it_starts_as() {
    const REQUIREMENT: &str =
        "Content A Switch Line Leaves Unopened Is Named With The Switch As The Cause";
    let databases = Databases::recognising_every_type(
        "switched-off-disks",
        vec![(
            "own.ndb",
            format!("In.Member:0:0:{}\n", lowercase_hex(MARK)),
        )],
    );
    let every_one = databases.image("on", &[]);
    for (at, disk) in disks_a_switch_leaves_unopened().iter().enumerate() {
        let named = format!("{REQUIREMENT}: {at} {}", disk.what);
        assert_eq!(
            databases.native(&every_one, &disk.file)["verdict"],
            "detected",
            "{named}"
        );
        let image = databases.image(&format!("off-{at}"), &[("own.cfg", disk.line)]);
        let result = databases.native(&image, &disk.file);
        assert_eq!(result["verdict"], "incomplete", "{named}: {result}");
        assert_eq!(
            result["findings"],
            json!([finding(disk.what, disk.switch)]),
            "{named}"
        );
    }
}

#[test]
fn a_partition_only_a_table_left_unopened_lists_is_not_scanned_through_another_table() {
    const REQUIREMENT: &str =
        "Content A Switch Line Leaves Unopened Is Named With The Switch As The Cause";
    let databases = Databases::recognising_every_type(
        "switched-off-beside-another-table",
        vec![(
            "own.ndb",
            format!("In.Member:0:0:{}\n", lowercase_hex(MARK)),
        )],
    );
    let mut disk = GuidDisk::of(512, 80, &[(36, 37)]);
    disk.boot_record = boot_record(b"", &[slot(0xee, 1, 33), slot(0x83, 41, 2)]);
    let disk = disk.written(&[(36, b"plain"), (40, b"bytes in no partition"), (41, MARK)]);
    let on = databases.native(&databases.image("on", &[]), &disk);
    assert_eq!(on["verdict"], "detected", "{REQUIREMENT}: {on}");
    let without_boot_records = databases.image("off", &[("own.cfg", "ARCHIVE:0xFF7FFFFF:0:255")]);
    let off = databases.native(&without_boot_records, &disk);
    assert_eq!(off["verdict"], "incomplete", "{REQUIREMENT}: {off}");
    assert!(
        off["findings"]
            .as_array()
            .unwrap()
            .contains(&finding("mbr-partition-table", "archive-mbr")),
        "{REQUIREMENT}: {off}"
    );
}

#[test]
fn a_member_that_cannot_be_opened_behind_other_bytes_is_named_with_zip_switched_off() {
    const REQUIREMENT: &str =
        "Content A Switch Line Leaves Unopened Is Named With The Switch As The Cause";
    const FLAGS_AT: usize = 6;
    const SIZES: std::ops::Range<usize> = 18..26;
    let databases = Databases::recognising_every_type(
        "switched-off-refused-zip",
        vec![(
            "own.ndb",
            format!("In.Member:0:0:{}\n", lowercase_hex(MARK)),
        )],
    );
    let image = databases.image("off", &[("own.cfg", "ARCHIVE:0x3ffffffd")]);
    let record = zip_archive::Member::stored("a", MARK).local_record();
    let mut masked = record.clone();
    masked[FLAGS_AT..FLAGS_AT + 2].copy_from_slice(&[1, 0x20]);
    let mut streamed = record.clone();
    streamed[FLAGS_AT] = 8;
    streamed[SIZES].fill(0);

    for (shape, member) in [
        ("a masked header", &masked[..]),
        ("data cut short", &record[..record.len() - 8]),
        ("sizes after the data", &streamed[..]),
    ] {
        let result = databases.native(&image, &after_other_bytes(member));

        assert_eq!(result["verdict"], "incomplete", "{REQUIREMENT}: {shape}");
        assert_eq!(
            result["findings"],
            json!([finding("zip-archive", "archive-zip")]),
            "{REQUIREMENT}: {shape}"
        );
    }
}

#[test]
fn a_zip_mark_with_no_header_after_it_names_nothing_with_zip_switched_off() {
    const REQUIREMENT: &str =
        "Content A Switch Line Leaves Unopened Is Named With The Switch As The Cause";
    let databases = Databases::recognising_every_type(
        "switched-off-zip-mark",
        vec![(
            "own.ndb",
            format!("In.Member:0:0:{}\n", lowercase_hex(MARK)),
        )],
    );
    let image = databases.image("off", &[("own.cfg", "ARCHIVE:0x3ffffffd")]);

    for mark in [
        &b"PK\x03\x04 is what a ZIP starts with, and more words follow it here"[..],
        b"PK\x03\x04",
    ] {
        let result = databases.native(&image, &after_other_bytes(mark));

        assert_eq!(result["verdict"], "clean", "{REQUIREMENT}: {result}");
    }
}

#[test]
fn a_view_a_switch_line_leaves_out_is_named_with_the_switch_as_the_cause() {
    const REQUIREMENT: &str =
        "A View A Switch Line Leaves Out Is Named With The Switch As The Cause";
    let databases = Databases::holding(
        "switched-off-views",
        vec![(
            "own.ndb",
            [
                body("Text.View", 7, b"two words"),
                body("Text.Own", 0, b"TWO   WORDS"),
                body("Page.Script", 3, b"call(\"ab\")"),
                body("Page.View", 3, b"shown</p>"),
                body("Data.File", 0, b"FILEMARK"),
            ]
            .concat(),
        )],
    );
    let text = b"some text of TWO   WORDS here";
    let page = b"<html><P>SHOWN</P><script> call ( \"a\" + \"b\" ) ; </script>";
    let without_scripts = b"<html><P>SHOWN</P>";
    let on = databases.image("on", &[]);
    assert_eq!(
        databases.detected_with(&on, text),
        ["Text.Own", "Text.View"],
        "{REQUIREMENT}"
    );
    assert_eq!(
        databases.detected_with(&on, page),
        ["Page.Script", "Page.View"],
        "{REQUIREMENT}"
    );

    let texts_off = databases.image("texts-off", &[("own.cfg", "DOCUMENT:0x7f7")]);
    assert_eq!(
        databases.detected_with(&texts_off, text),
        ["Text.Own"],
        "{REQUIREMENT}"
    );
    let result = databases.native(&texts_off, b"some other text");
    assert_eq!(result["verdict"], "incomplete", "{REQUIREMENT}");
    assert_eq!(
        result["findings"],
        json!([finding("normalised-text", "document-script")]),
        "{REQUIREMENT}"
    );

    let scripts_off = databases.image("scripts-off", &[("own.cfg", "DOCUMENT:0x7df")]);
    assert_eq!(
        databases.detected_with(&scripts_off, page),
        ["Page.View"],
        "{REQUIREMENT}"
    );
    assert_eq!(
        databases.native(&scripts_off, page)["findings"],
        json!([finding(
            "web-page-scripts",
            "document-javascript-normalisation"
        )]),
        "{REQUIREMENT}"
    );
    let holding_a_file = b"<html><script> call ( \"a\" + \"b\" ) ; </script>\
<img src=\"data:text/plain,FILEMARK\">";
    assert_eq!(
        databases.detected_with(&scripts_off, holding_a_file),
        ["Data.File"],
        "{REQUIREMENT}: what follows the scripts is still scanned"
    );
    let long_to_unpack = format!(
        "<html><P>SHOWN</P><script> call ( \"a\" + \"b\" ) ; </script>{}",
        format!("<script>eval('{}')</script>", "a;".repeat(768 * 1024)).repeat(4)
    );
    let within = ["--limits.scan-work=20s"];
    let in_a_pass_of_their_own = databases.native_within(&on, &within, long_to_unpack.as_bytes());
    assert_eq!(
        in_a_pass_of_their_own["detections"]
            .as_array()
            .unwrap()
            .len(),
        2,
        "{REQUIREMENT}: scripts that take long to unpack: {in_a_pass_of_their_own}"
    );
    let left_out = databases.native_within(&scripts_off, &within, long_to_unpack.as_bytes());
    assert_eq!(
        left_out["detections"].as_array().unwrap().len(),
        1,
        "{REQUIREMENT}: scripts that take long to unpack: {left_out}"
    );
    assert_eq!(
        left_out["findings"],
        json!([finding(
            "web-page-scripts",
            "document-javascript-normalisation"
        )]),
        "{REQUIREMENT}: scripts that take long to unpack"
    );
    assert_eq!(
        databases.native(&scripts_off, without_scripts)["findings"],
        json!([]),
        "{REQUIREMENT}: a page with no script"
    );
}

#[test]
fn with_web_pages_switched_off_a_page_is_matched_as_its_own_bytes() {
    const REQUIREMENT: &str = "With Web Pages Switched Off A Page Is Matched As Its Own Bytes";
    let databases = Databases::recognising_every_type(
        "switched-off-pages",
        vec![(
            "own.ndb",
            [
                body("Any.Own", 0, b"OWN<!--bytes-->"),
                body("Page.Own", 3, b"OWN<!--bytes-->"),
                body("Page.View", 3, b"own</p>"),
                body("Text.View", 7, b"own<!--bytes-->"),
            ]
            .concat(),
        )],
    );
    let page = b"<html><P>OWN<!--bytes--></P></html>";
    let found_in_text = [&b"plain words on a line\n".repeat(80)[..], page].concat();
    let off = databases.image("off", &[("own.cfg", "DOCUMENT:0x7FE")]);

    assert_eq!(
        databases.detected_with(&off, page),
        ["Any.Own", "Page.Own"],
        "{REQUIREMENT}"
    );
    assert_eq!(
        databases.detected_with(&off, &found_in_text),
        ["Any.Own", "Text.View"],
        "{REQUIREMENT}: text found to hold a page"
    );
    for contents in [&page[..], &found_in_text] {
        assert_eq!(
            databases.native(&off, contents)["findings"],
            json!([finding("web-page", "document-html")]),
            "{REQUIREMENT}"
        );
    }
    let clean_words = databases.native(&off, b"<html><p>nothing here</p></html>");
    assert_eq!(clean_words["verdict"], "incomplete", "{REQUIREMENT}");
}

#[test]
fn the_signatures_a_switch_line_keeps_from_detecting_are_counted_in_every_result() {
    const REQUIREMENT: &str =
        "The Signatures A Switch Line Keeps From Detecting Are Counted In Every Result";
    let databases = Databases::recognising_every_type(
        "switched-off-signatures",
        vec![
            ("own.ndb", body("Plain", 0, b"PLAINMARK")),
            (
                "own.ldb",
                [
                    expression("Tests.AnExpression", "1", "0/word/"),
                    expression("Tests.ItsAbsence", "(1=0)", "0/word/"),
                    "Tests.AnIcon;Engine:81-255,Target:1,IconGroup1:G1;0;4d5a\n".to_owned(),
                    "Tests.Neither;Engine:81-255,Target:0;0;4e4549544845524d41524b\n".to_owned(),
                ]
                .concat(),
            ),
        ],
    );
    let text = b"MARK word";
    let on = databases.image("on", &[]);
    assert_eq!(
        databases.detected_with(&on, text),
        ["Tests.AnExpression"],
        "{REQUIREMENT}"
    );
    assert_eq!(
        databases.native(&on, text).get("signatures_left_out"),
        None,
        "{REQUIREMENT}"
    );

    let off = databases.image("off", &[("own.cfg", "PCRE:0x6")]);
    assert_eq!(
        databases.detected_with(&off, text),
        ["Tests.ItsAbsence"],
        "{REQUIREMENT}"
    );
    for (image, lines) in [
        (off, 2),
        (
            databases.image("icons-off", &[("own.cfg", "PE:0xBFF7F")]),
            1,
        ),
    ] {
        for contents in [&b"nothing"[..], b"PLAINMARK"] {
            let left_out = databases.native(&image, contents)["signatures_left_out"].clone();
            assert_eq!(left_out["files"], 1, "{REQUIREMENT}: {left_out}");
            assert_eq!(left_out["lines"], lines, "{REQUIREMENT}: {left_out}");
            assert_eq!(left_out["first"][0]["file"], "own.ldb", "{REQUIREMENT}");
            assert_eq!(
                left_out["first"][0]["cause"], "database-switch",
                "{REQUIREMENT}"
            );
        }
    }

    let program = signature_program_text::using_a_call_not_built_yet(
        "Tests.AProgram;Engine:81-255,Target:0;0;4e4549544845524d41524b",
    );
    for (test, file, contents, line) in [
        (
            "addresses",
            "own.pdb",
            "H:bank.example.com\n",
            "PHISHING:0x2",
        ),
        ("certificates", "own.crb", CERTIFICATE_RULE, "PE:0xDFF7F"),
        (
            "imports",
            "own.imp",
            "44d88612fea8a8f36de82e1278abb02f:*:Own.Imports\n",
            "PE:0x7FF7F",
        ),
        ("programs", "own.cbc", &program, "BYTECODE:0x0"),
        (
            "sections",
            "own.mdb",
            "68:44d88612fea8a8f36de82e1278abb02f:Own.Section\n",
            "PE:0xFFF6F",
        ),
    ] {
        let databases = Databases::recognising_every_type(
            &format!("switched-off-{test}"),
            vec![
                ("own.ndb", body("Plain", 0, b"PLAINMARK")),
                (file, contents.to_owned()),
            ],
        );
        for (case, switches) in [("first", "daily.cfg"), ("last", "z.cfg")] {
            let image = databases.image(case, &[(switches, line)]);
            let left_out = databases.native(&image, b"nothing")["signatures_left_out"].clone();
            assert_eq!(
                left_out["first"][0]["file"], file,
                "{REQUIREMENT}: {switches}: {left_out}"
            );
            assert_eq!(
                left_out["first"][0]["cause"], "database-switch",
                "{REQUIREMENT}: {switches}"
            );
        }
    }
}

const CERTIFICATE_RULE: &str =
    "Own.Rule;0;1111111111111111111111111111111111111111;;C1;010001;1;1;1;;own\n";

#[test]
fn with_the_check_of_a_pdfs_names_switched_off_it_is_not_made() {
    const REQUIREMENT: &str = "With The Check Of A PDF's Names Switched Off It Is Not Made";
    let databases = Databases::recognising_every_type(
        "switched-off-names",
        vec![("own.ndb", body("Plain", 0, b"PLAINMARK"))],
    );
    let pdf = pdf_with_a_stream("/#46ilter/#46lateDecode", b"x");

    assert_eq!(
        databases.detected("on", &[], &pdf),
        ["Heuristics.PDF.ObfuscatedNameObject"],
        "{REQUIREMENT}"
    );
    let off = databases.image("off", &[("own.cfg", "OTHER:0x7ebf")]);
    let result = databases.native(&off, &pdf);
    assert_eq!(result["detections"], json!([]), "{REQUIREMENT}");
    assert!(
        !result.to_string().contains("database-switch"),
        "{REQUIREMENT}: {result}"
    );
}

#[test]
fn a_compile_says_which_switches_change_what_debar_finds_one_line_each() {
    const REQUIREMENT: &str =
        "A Compile Says Which Switches Change What Debar Finds, One Line Each";
    let databases = Databases::holding(
        "switches-named",
        vec![("own.ndb", body("Plain", 0, b"PLAINMARK"))],
    );
    let folder = databases.folder(
        "off",
        &[
            ("daily.cfg", "DOCUMENT:0x0:1:51\nMAIL:0x0\nPCRE:0x1"),
            (
                "own.cfg",
                "#ARCHIVE:0x0\nMAIL:0x3\nARCHIVE:0x3ffffffd\nARCHIVE:0x3ff7fffe\nDOCUMENT:0x7ef\n\
                 OTHER:0x7bbf\nPHISHING:0x1\nBYTECODE:0x0",
            ),
        ],
    );
    let image = databases.directory.join("off.image");
    let compiled = compiled_skipping_the_unsupported(&folder, &image);
    let said: Vec<String> = String::from_utf8_lossy(&compiled.stderr)
        .lines()
        .filter(|line| line.contains(".cfg"))
        .map(str::to_owned)
        .collect();

    assert_eq!(
        said,
        [
            "debar-compiler: own.cfg line 4 turns off archive-rar, so Debar scans less",
            "debar-compiler: own.cfg line 5 turns off document-html-skip-raw, so Debar matches differently",
            "debar-compiler: own.cfg line 6 turns off other-lzw, so Debar scans less",
            "debar-compiler: own.cfg line 7 turns off phishing-entity-conversion, so Debar matches differently",
            "debar-compiler: own.cfg line 8 turns off program-interpreter, so Debar scans less",
            "debar-compiler: daily.cfg line 3 turns off regular-expression-options, so Debar matches differently",
            "debar-compiler: daily.cfg line 3 turns off regular-expression-global, so Debar matches differently",
        ],
        "{REQUIREMENT}"
    );
    let running_compiled = databases.folder("compiled-programs", &[("own.cfg", "BYTECODE:0x2")]);
    let quiet = compiled_skipping_the_unsupported(
        &running_compiled,
        &databases.directory.join("compiled-programs.image"),
    );
    assert!(
        !String::from_utf8_lossy(&quiet.stderr).contains(".cfg"),
        "{REQUIREMENT}: signature programs still run: {quiet:?}"
    );
    let row = |switch: &str, debar: &str, file: &str, line: u64| json!({"switch": switch, "debar": debar, "file": file, "member": null, "line": line});
    let account: Value =
        serde_json::from_slice(&std::fs::read(image.with_extension("json")).unwrap()).unwrap();
    assert_eq!(
        account["switched_off"],
        json!([
            row("archive-rar", "scans-less", "own.cfg", 4),
            row(
                "document-html-skip-raw",
                "matches-differently",
                "own.cfg",
                5
            ),
            row("other-lzw", "scans-less", "own.cfg", 6),
            row(
                "phishing-entity-conversion",
                "matches-differently",
                "own.cfg",
                7
            ),
            row("program-interpreter", "scans-less", "own.cfg", 8),
            row(
                "regular-expression-options",
                "matches-differently",
                "daily.cfg",
                3
            ),
            row(
                "regular-expression-global",
                "matches-differently",
                "daily.cfg",
                3
            ),
        ]),
        "{REQUIREMENT}"
    );
}
