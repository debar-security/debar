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
use acceptance::windows_executable::{WindowsExecutable, WindowsSection};
use acceptance::zip_archive::{Member, zip_archive};
use acceptance::{
    ScratchDirectory, compile, lowercase_hex, members_of_pinned_databases, pinned_databases,
    scratch_directory, write_file,
};
use flate2::Compression;
use flate2::write::{GzEncoder, ZlibEncoder};
use lzma_rust2::{LzmaOptions, LzmaWriter};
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
const FORMATS_THAT_TELL_THEIR_END: [&str; 11] = [
    "zip",
    "rar",
    "seven_zip",
    "arj",
    "lha",
    "egg",
    "alz",
    "autoit",
    "nullsoft_installer",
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

fn lzma_flash_file(body: &[u8]) -> Vec<u8> {
    let mut options = LzmaOptions::with_preset(6);
    options.dict_size = 1 << 16;
    let mut writer = LzmaWriter::new_no_header(Vec::new(), &options, true).unwrap();
    let properties = writer.props();
    writer.write_all(body).unwrap();
    let data = writer.finish().unwrap();
    [
        b"ZWS\x0d",
        &u32::try_from(body.len() + 8).unwrap().to_le_bytes()[..],
        &u32::try_from(data.len()).unwrap().to_le_bytes(),
        &[properties],
        &options.dict_size.to_le_bytes(),
        &data,
    ]
    .concat()
}

fn flash_files() -> [(&'static str, Vec<u8>); 3] {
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
        ("lzma flash", lzma_flash_file(&body)),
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
    what_a_comment_reads_as_hides_nothing_behind_it(&bench, requirement);
    an_archive_found_behind_an_end_ends_too(&bench, requirement);
    white_space_before_an_archive_hides_nothing(&bench, requirement);
    a_disc_behind_white_space_and_zeros_is_opened(&bench, requirement);
    each_format_behind_an_end_is_opened_as_a_whole_file(&bench, requirement);
    an_archive_taken_for_a_part_of_the_one_before_is_named(&bench, requirement);
    an_archive_that_itself_starts_with_white_space_is_found(&bench, requirement);
    a_chain_is_followed_to_the_depth_allowed(&bench, requirement);
    a_program_behind_an_end_is_searched_as_one_that_is_a_file(&bench, requirement);
    an_installer_behind_an_end_is_followed_to_its_own_end(&bench, requirement);
    a_file_that_only_ends_spends_no_work_beyond_its_own(&bench, requirement);
}

fn program() -> Vec<u8> {
    WindowsExecutable {
        entry_point_address: 0x1000,
        section_alignment: 0x1000,
        file_alignment: 0x200,
        headers_size: 0x200,
        sections: vec![WindowsSection {
            virtual_address: 0x1000,
            virtual_size: 0x200,
            raw_pointer: 0x200,
            raw_size: 0x200,
        }],
        length: 0x400,
    }
    .bytes()
}

fn a_program_behind_an_end_is_searched_as_one_that_is_a_file(bench: &Bench, requirement: &str) {
    let marks: Marks = [MARK, b"b", b"c", b"d", b"e"];
    let firsts = files_that_tell_their_end();
    let of_several_ways_to_be_searched: Vec<_> = ["zip", "7z", "ole2", "rtf"]
        .iter()
        .filter_map(|start| firsts.iter().find(|(name, _)| name.starts_with(start)))
        .collect();
    assert_eq!(of_several_ways_to_be_searched.len(), 4, "{requirement}");
    for wanted in [
        "nullsoft_installer",
        "zip",
        "rar",
        "seven_zip",
        "cabinet",
        "arj",
        "egg",
        "autoit",
        "iso_9660",
    ] {
        let format = samples::FORMATS
            .iter()
            .find(|format| format.name == wanted)
            .unwrap();
        let held = (format.samples)(&marks).remove(0).file;
        let with_data = [program(), held].concat();
        assert_eq!(
            bench.scan(&with_data, &[]).detections,
            [DETECTED],
            "{requirement}: {wanted} in a program"
        );
        let behind = if wanted == "nullsoft_installer" {
            firsts.iter().collect()
        } else {
            of_several_ways_to_be_searched.clone()
        };
        for (name, first) in behind {
            for between in [&b""[..], &[0; 700]] {
                let found = bench.scan(&[first, between, &with_data].concat(), &[]);
                assert_eq!(
                    found.detections,
                    [DETECTED],
                    "{requirement}: {wanted} in a program behind {name}: {:?}",
                    found.named
                );
            }
        }
    }
}

fn an_installer_behind_an_end_is_followed_to_its_own_end(bench: &Bench, requirement: &str) {
    let quiet = files_that_tell_their_end()
        .into_iter()
        .find(|(name, _)| name.starts_with("nsis"))
        .unwrap()
        .1;
    let of_nsis = samples::FORMATS
        .iter()
        .find(|format| format.name == "nullsoft_installer")
        .unwrap();
    let marks: Marks = [MARK, b"b", b"c", b"d", b"e"];
    let last = (of_nsis.samples)(&marks).remove(0).file;
    for between in [&b""[..], &[0; 700], b"\r\n", b"\0\0\n\0"] {
        let archive = [RTF, between, &quiet, between, &hidden()].concat();
        let installer = [RTF, between, &quiet, between, &last].concat();
        for file in [archive, installer] {
            assert_eq!(
                bench.scan(&file, &[]).detections,
                [DETECTED],
                "{requirement}: behind an installer behind {between:?}"
            );
        }
    }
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

fn what_a_comment_reads_as_hides_nothing_behind_it(bench: &Bench, requirement: &str) {
    for comment in [&b"words"[..], b"MZ words", PAGE, b"{\\rtf1 x}words"] {
        let mut archive = zip_archive(&[Member::deflated("one", b"plain words")]);
        let length_at = archive.len() - 2;
        archive[length_at..].copy_from_slice(&u16::try_from(comment.len()).unwrap().to_le_bytes());
        let found = bench.scan(&[&archive, comment, &hidden()].concat(), &[]);
        assert_eq!(
            found.detections,
            [DETECTED],
            "{requirement}: behind the comment {comment:?}"
        );
    }
}

fn an_archive_found_behind_an_end_ends_too(bench: &Bench, requirement: &str) {
    let of_a_7z_archive = files_that_tell_their_end()
        .into_iter()
        .find(|(name, _)| name.starts_with("7z"))
        .unwrap()
        .1;
    let of_a_zip_archive = zip_archive(&[
        Member::stored("folder/", b""),
        Member::deflated("one", b"plain words"),
        Member::deflated("none", b""),
        Member::deflated("two", b"more plain words"),
    ]);
    for (name, first) in files_that_tell_their_end() {
        for between in [&b""[..], &[0; 700], b"\n"] {
            for archive in [&of_a_7z_archive, &of_a_zip_archive] {
                assert_eq!(
                    bench
                        .scan(&[&first, between, archive].concat(), &[])
                        .verdict,
                    "clean",
                    "{requirement}: an archive behind {name}"
                );
            }
            let file = [&first, between, &of_a_7z_archive, between, &hidden()].concat();
            assert_eq!(
                bench.scan(&file, &[]).detections,
                [DETECTED],
                "{requirement}: behind an archive behind {name}"
            );
        }
    }
}

fn white_space_before_an_archive_hides_nothing(bench: &Bench, requirement: &str) {
    let of_a_page = samples::lha::stored_archive(&[("a.htm", PAGE), ("b.gz", &hidden())]);
    let named_as_a_page = tar_archive(&[
        Entry::file("<html><head><body>", PAGE),
        Entry::file("b.gz", &hidden()),
    ]);
    for between in [&b"\n"[..], b"\r\n", b" \x0c\t", b"\n\0\0 "] {
        for archive in [&of_a_page, &named_as_a_page] {
            let found = bench.scan(&[RTF, between, archive].concat(), &[]);
            assert_eq!(
                found.detections,
                [DETECTED],
                "{requirement}: behind {between:?}"
            );
        }
    }
}

fn a_file_that_only_ends_spends_no_work_beyond_its_own(bench: &Bench, requirement: &str) {
    let archive = zip_archive(&[Member::deflated("one", b"plain words")]);
    for file in [&archive[..], PDF, RTF, PAGE, b"plain words"] {
        let found = bench.scan(file, &["--limits.extra-content-work=0ms"]);
        assert_eq!(found.verdict, "clean", "{requirement}: {:?}", found.named);
        assert_eq!(found.named, [""; 0], "{requirement}");
    }
    let followed = [PDF, &hidden()].concat();
    let found = bench.scan(&followed, &["--limits.extra-content-work=0ms"]);
    assert_eq!(found.named, ["extra-content-work"], "{requirement}");
}

fn a_disc_behind_white_space_and_zeros_is_opened(bench: &Bench, requirement: &str) {
    let marks: Marks = [MARK, b"b", b"c", b"d", b"e"];
    let discs = samples::FORMATS
        .iter()
        .filter(|format| ["iso_9660", "udf"].contains(&format.name))
        .flat_map(|format| (format.samples)(&marks));
    let mut seen = 0;
    for disc in discs {
        for between in [&b""[..], b"\r\n", b" \r\n\t \0\0\n \r\n\t \0\0\n"] {
            let found = bench.scan(&[RTF, between, &disc.file].concat(), &[]);
            assert_eq!(found.detections, [DETECTED], "{requirement}: {}", disc.name);
        }
        seen += 1;
    }
    assert!(seen >= 2, "{requirement}: discs");
}

fn each_format_behind_an_end_is_opened_as_a_whole_file(bench: &Bench, requirement: &str) {
    let of = |name: &str| {
        files_that_tell_their_end()
            .into_iter()
            .find(|(of, _)| of.starts_with(name))
            .unwrap()
            .1
    };
    let script = of("autoit");
    let scripts = [RTF, &script, &script, &hidden()].concat();
    let found = bench.scan(&scripts, &[]);
    assert_eq!(found.detections, [DETECTED], "{requirement}: scripts");
    let marks: Marks = [MARK, b"b", b"c", b"d", b"e"];
    let of_autoit = samples::FORMATS
        .iter()
        .find(|format| format.name == "autoit")
        .unwrap();
    for planted in (of_autoit.samples)(&marks) {
        let found = bench.scan(&[RTF, &script, &planted.file].concat(), &[]);
        assert_eq!(
            found.detections,
            [DETECTED],
            "{requirement}: a script behind a script"
        );
    }
    let mut cut_short = of("7z");
    cut_short.truncate(cut_short.len() - 8);
    let found = bench.scan(&[RTF, &cut_short].concat(), &[]);
    assert_eq!(found.verdict, "incomplete", "{requirement}: a 7z cut short");
}

fn an_archive_taken_for_a_part_of_the_one_before_is_named(bench: &Bench, requirement: &str) {
    let of = |name: &str| {
        let format = samples::FORMATS
            .iter()
            .find(|format| format.name == name)
            .unwrap();
        (format.samples)(&QUIET).remove(0).file
    };
    for (before, between, behind) in [
        ("arj", &[0; 300][..], "arj"),
        ("arj", b"\r\n", "arj"),
        ("alz", b"", "egg"),
        ("alz", &[0; 300], "egg"),
        ("egg", b"", "alz"),
        ("egg", &[0; 300], "alz"),
    ] {
        let found = bench.scan(&[&of(before), between, &of(behind)].concat(), &[]);
        assert_eq!(
            (found.verdict.as_str(), found.named),
            ("incomplete", vec!["damaged-structure".to_owned()]),
            "{requirement}: {behind} behind {before}"
        );
    }
}

fn an_archive_that_itself_starts_with_white_space_is_found(bench: &Bench, requirement: &str) {
    let hidden = hidden();
    let of_a_header_as_long_as_a_space_says =
        samples::lha::stored_archive(&[("setup.exe", &hidden)]);
    assert_eq!(
        of_a_header_as_long_as_a_space_says[0], b' ',
        "{requirement}"
    );
    let named = |name: &str| tar_archive(&[Entry::file(name, &hidden)]);
    for archive in [
        of_a_header_as_long_as_a_space_says,
        named(" tool"),
        named("\ttool"),
        named(&format!("{}tool", " ".repeat(90))),
    ] {
        for between in [
            &b""[..],
            b"\n",
            b"\r\n",
            b" ",
            b"\n\0\0",
            b"\0\0",
            &[b' '; 300],
        ] {
            for first in [RTF, PDF] {
                let found = bench.scan(&[first, between, &archive].concat(), &[]);
                assert_eq!(
                    found.detections,
                    [DETECTED],
                    "{requirement}: {:?} behind {between:?}",
                    &archive[..12]
                );
            }
        }
    }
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
        assert_eq!(found.named, [""; 0], "{requirement}: LHA, {method}");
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
