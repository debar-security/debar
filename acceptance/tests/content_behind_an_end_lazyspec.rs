#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic
)]

#[path = "samples/mod.rs"]
#[allow(dead_code)]
mod samples;

use std::io::Write as _;
use std::path::PathBuf;

use acceptance::native_scan::{NativeScan, native_scan};
use acceptance::tar_archive::{Entry, tar_archive};
use acceptance::zip_archive::{Member, zip_archive};
use acceptance::{
    ScratchDirectory, compile, lowercase_hex, members_of_pinned_databases, pinned_databases,
    scratch_directory, write_file,
};
use flate2::Compression;
use flate2::write::{GzEncoder, ZlibEncoder};
use samples::lha::planted_lha_archives;
use samples::{Marks, text_starting_with};

const MARK: &[u8] = b"WORDSONLYTHEHIDDENPARTHOLDS";
const DETECTED: &str = "Test.Behind.UNOFFICIAL";
const QUIET: Marks = [
    b"FIRSTMARK",
    b"SECONDMARK",
    b"THIRDMARK",
    b"FOURTHMARK",
    b"FIFTHMARK",
];
const FILE_TYPES: &str = "daily.ftm";
const FORMATS_THAT_TELL_THEIR_END: [&str; 10] = [
    "zip",
    "rar",
    "seven_zip",
    "arj",
    "lha",
    "egg",
    "alz",
    "autoit",
    "ole2",
    "hangul",
];
const PAGE: &[u8] = b"<HTML><HEAD><TITLE>Read me</TITLE></HEAD><BODY>Notes</BODY></HTML>\n";
const PDF: &[u8] = b"%PDF-1.4\n1 0 obj\n<<>>\nendobj\ntrailer\n<<>>\nstartxref\n0\n%%EOF\n";
const RTF: &[u8] = b"{\\rtf1 plain {\\b words} \\} here}";

struct Bench {
    directory: ScratchDirectory,
    image: PathBuf,
}

impl Bench {
    fn new(name: &str) -> Self {
        let directory = scratch_directory(name).unwrap();
        let databases = directory.join("databases");
        std::fs::create_dir(&databases).unwrap();
        let file_types = members_of_pinned_databases(&pinned_databases().unwrap())
            .unwrap()
            .into_iter()
            .find(|member| member.member == FILE_TYPES)
            .unwrap();
        write_file(&databases.join(FILE_TYPES), &file_types.contents).unwrap();
        let signature = format!("Test.Behind:0:*:{}\n", lowercase_hex(MARK));
        write_file(&databases.join("local.ndb"), signature.as_bytes()).unwrap();
        let image = compile(&databases, &directory, "marks").unwrap().image;
        Self { directory, image }
    }

    fn scan(&self, file: &[u8], settings: &[&str]) -> NativeScan {
        native_scan(&self.directory, &self.image, file, settings).unwrap()
    }
}

fn gzip(contents: &[u8]) -> Vec<u8> {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::best());
    encoder.write_all(contents).unwrap();
    encoder.finish().unwrap()
}

fn hidden() -> Vec<u8> {
    gzip(&text_starting_with(MARK, 400))
}

fn flash_files() -> [(&'static str, Vec<u8>); 2] {
    let body = [&[0x08, 0x00, 0x00, 0x0c, 0x01, 0x00][..], &[0u8; 40]].concat();
    let length = u32::try_from(body.len() + 8).unwrap().to_le_bytes();
    let mut packed = ZlibEncoder::new(Vec::new(), Compression::best());
    packed.write_all(&body).unwrap();
    [
        ("plain flash", [b"FWS\x08", &length[..], &body].concat()),
        (
            "packed flash",
            [b"CWS\x08", &length[..], &packed.finish().unwrap()].concat(),
        ),
    ]
}

fn files_that_tell_their_end() -> Vec<(String, Vec<u8>)> {
    let planted = samples::FORMATS
        .iter()
        .filter(|format| FORMATS_THAT_TELL_THEIR_END.contains(&format.name))
        .flat_map(|format| (format.samples)(&QUIET))
        .map(|planted| (planted.name, planted.file));
    let written = [("pdf", PDF.to_vec()), ("rtf", RTF.to_vec())]
        .into_iter()
        .chain(flash_files())
        .map(|(name, file)| (name.to_owned(), file));
    planted.chain(written).collect()
}

#[test]
fn what_stands_directly_behind_the_end_of_an_archive_or_a_document_is_scanned() {
    let requirement = "What Stands Directly Behind The End Of An Archive Or A Document Is Scanned";
    let bench = Bench::new("content-behind-an-end");
    let hidden = hidden();
    for (name, file) in files_that_tell_their_end() {
        let alone = bench.scan(&file, &[]);
        assert_eq!(alone.verdict, "clean", "{requirement}: {name} alone");
        for between in [&b""[..], &[0; 700], b"\r\n", b" \r\n\0\0\n"] {
            let found = bench.scan(&[&file, between, &hidden].concat(), &[]);
            assert_eq!(found.detections, [DETECTED], "{requirement}: {name}");
            let words = bench.scan(&[&file, between, &b"plain words"[..]].concat(), &[]);
            assert_eq!(words, alone, "{requirement}: words behind {name}");
        }
        let unknown = bench.scan(&[&file, &b"\x91\x92\x93"[..], &hidden].concat(), &[]);
        assert_eq!(unknown, alone, "{requirement}: unknown bytes behind {name}");
        let left_out = bench.scan(
            &[&file[..], &hidden].concat(),
            &["--limits.extra-content-objects=0"],
        );
        assert_eq!(left_out.verdict, "incomplete", "{requirement}: {name}");
        assert!(
            left_out.named.contains(&"extra-content-objects".to_owned()),
            "{requirement}: {name}: {:?}",
            left_out.named
        );
    }
    a_whole_archive_in_a_comment_is_scanned(&bench, requirement);
    a_chain_is_followed_to_the_depth_allowed(&bench, requirement);
}

fn a_whole_archive_in_a_comment_is_scanned(bench: &Bench, requirement: &str) {
    let mut archive = zip_archive(&[Member::deflated("one", b"plain words")]);
    let hidden = hidden();
    let length_at = archive.len() - 2;
    archive[length_at..].copy_from_slice(&u16::try_from(hidden.len()).unwrap().to_le_bytes());
    let archive = [archive, hidden].concat();
    let found = bench.scan(&archive, &[]);
    assert_eq!(found.detections, [DETECTED], "{requirement}: a comment");
}

fn a_chain_is_followed_to_the_depth_allowed(bench: &Bench, requirement: &str) {
    let chain = [
        zip_archive(&[Member::deflated("one", b"plain words")]),
        PDF.to_vec(),
        RTF.to_vec(),
        hidden(),
    ]
    .concat();
    let found = bench.scan(&chain, &[]);
    assert_eq!(found.detections, [DETECTED], "{requirement}: a chain");
    let cut = bench.scan(&chain, &["--limits.depth=2"]);
    assert_eq!(cut.verdict, "incomplete", "{requirement}: a chain cut");
}

#[test]
fn an_lha_or_tar_archive_or_a_dmg_image_that_starts_as_another_format_is_scanned_as_what_it_is() {
    let requirement = "An LHA Or Tar Archive Or A DMG Image That Starts As Another Format Is Scanned As What It Is";
    let bench = Bench::new("content-under-another-start");
    let program = [&b"MZ\x90\0\x03\0\0\0\x04\0\0\0\xff\xff\0\0"[..], &[0; 600]].concat();
    for (name, first) in [("a page", PAGE), ("a program", &program)] {
        let archive = samples::lha::stored_archive(&[("a.htm", first), ("b.gz", &hidden())]);
        let found = bench.scan(&archive, &[]);
        assert_eq!(found.detections, [DETECTED], "{requirement}: LHA, {name}");
    }
    for start in ["%PDF-1.4", "{\\rtf1 a}", "MZ"] {
        let archive = tar_archive(&[Entry::file(start, PAGE), Entry::file("b.gz", &hidden())]);
        let found = bench.scan(&archive, &[]);
        assert_eq!(found.detections, [DETECTED], "{requirement}: tar, {start}");
    }
    for method in ["-pm1-", "-pm2-"] {
        let archive = samples::lha::archive_packed_by(method, &hidden());
        let found = bench.scan(&archive, &[]);
        assert_eq!(found.detections, [DETECTED], "{requirement}: LHA, {method}");
        assert!(found.named.is_empty(), "{requirement}: {:?}", found.named);
    }
    let quiet = planted_lha_archives(&QUIET, 1, &[4]).file;
    assert_eq!(bench.scan(&quiet, &[]).verdict, "clean", "{requirement}");
    a_disk_image_behind_an_archive_is_scanned(&bench, requirement);
}

fn a_disk_image_behind_an_archive_is_scanned(bench: &Bench, requirement: &str) {
    let marks: Marks = [MARK, b"b", b"c", b"d", b"e"];
    let image = samples::apple_disk_image::planted_disk_image(&marks).file;
    let alone = bench.scan(&image, &[]);
    assert_eq!(alone.detections, [DETECTED], "{requirement}: DMG alone");
    let archive = zip_archive(&[Member::deflated("one", b"plain words")]);
    let found = bench.scan(&[archive, image].concat(), &[]);
    assert_eq!(found.detections, [DETECTED], "{requirement}: DMG behind");
}
