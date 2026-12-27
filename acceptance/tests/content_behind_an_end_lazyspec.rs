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

use std::collections::BTreeSet;
use std::io::Write as _;
use std::path::PathBuf;

use acceptance::active_mime_file::active_mime_file;
use acceptance::encoded_script::{Piece, encoded_script_of};
use acceptance::native_scan::{NativeScan, native_scan};
use acceptance::tar_archive::{Entry, tar_archive};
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
const FORMATS_THAT_TELL_THEIR_END: [&str; 12] = [
    "encoded_scripts",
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
const NOT_LOOKED_FOR_BEHIND_A_PICTURE: [&str; 20] = [
    "autoit-ea06",
    "binhex",
    "encoded_scripts",
    "hangul",
    "hangul-3",
    "help-file",
    "hwpml-behind-a-byte-order-mark",
    "installshield-cabinet-FilesInRecords-InChunks",
    "nsis",
    "nsis-solid-bzip2",
    "nsis-solid-lzma",
    "ole2 with a VBA project read through its cache",
    "ole2 with a Word 6 document of macros",
    "ole2-under-the-default-password",
    "solid-egg",
    "symbian-Later-Compressed",
    "symbian-of-fields-Compressed",
    "szdd",
    "word-2003-xml",
    "xdp",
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
    let of_two_byte_characters = encoded_script_of(&[
        Piece::Encoded(b"MsgBox \""),
        Piece::Kept {
            bytes: b"\x93\xfa\x96\x7b",
            counted: 2,
        },
        Piece::Encoded(b"\""),
    ]);
    let written = [
        ("pdf", PDF.to_vec()),
        ("rtf", RTF.to_vec()),
        (
            "encoded_scripts of two-byte characters",
            of_two_byte_characters,
        ),
    ]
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
        let named = samples::named_in_a_sample_alone(&name);
        assert_eq!(alone.named, named, "{requirement}: {name} alone");
        assert!(alone.detections.is_empty(), "{requirement}: {name} alone");
        for between in [&b""[..], &[0; 700], b"\r\n", b" \r\n\0\0\n"] {
            let found = bench.scan(&[&file, between, &hidden].concat(), &[]);
            assert_eq!(found.detections, [DETECTED], "{requirement}: {name}");
            let macros = active_mime_file(&hidden).unwrap();
            let found = bench.scan(&[&file, between, &macros].concat(), &[]);
            assert_eq!(
                found.detections,
                [DETECTED],
                "{requirement}: macros behind {name}"
            );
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
    a_disc_behind_white_space_and_zeros_is_never_clean(&bench, requirement);
    an_installer_in_a_program_behind_an_end_is_named(&bench, requirement);
    an_installer_the_search_around_answers_for_is_named_where_it_left_it(&bench, requirement);
    each_format_behind_an_end_is_opened_as_a_whole_file(&bench, requirement);
    an_archive_taken_for_a_part_of_the_one_before_is_named(&bench, requirement);
    an_archive_that_itself_starts_with_white_space_is_found(&bench, requirement);
    a_chain_is_followed_to_the_depth_allowed(&bench, requirement);
    a_file_that_only_ends_spends_no_work_beyond_its_own(&bench, requirement);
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
                let found = bench.scan(&[&first, between, archive].concat(), &[]);
                assert_eq!(
                    found.named,
                    samples::named_in_a_sample_alone(&name),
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

fn an_installer_in_a_program_behind_an_end_is_named(bench: &Bench, requirement: &str) {
    let program = [&b"MZ"[..], &[0; 2_000]].concat();
    let installers: Vec<_> = samples::FORMATS
        .iter()
        .filter(|format| format.name == "nullsoft_installer")
        .flat_map(|format| (format.samples)(&QUIET))
        .collect();
    assert!(!installers.is_empty(), "{requirement}: installers");
    for (name, first) in files_that_tell_their_end() {
        let where_the_search_starts_it: &[&str] = if name.starts_with("encoded_scripts") {
            &["damaged-structure"]
        } else {
            &[]
        };
        for between in [&b""[..], &[0; 700]] {
            let plain = bench.scan(&[&first[..], between, &program].concat(), &[]);
            let alone = samples::named_in_a_sample_alone(&name);
            assert_eq!(plain.named, alone, "{requirement}: behind {name}");
            for installer in &installers {
                let setup = [&program[..], &installer.file].concat();
                let found = bench.scan(&[&first[..], between, &setup].concat(), &[]);
                assert_eq!(
                    found.verdict, "incomplete",
                    "{requirement}: {} in a program behind {name}",
                    installer.name
                );
                assert_eq!(
                    found
                        .named
                        .iter()
                        .map(String::as_str)
                        .collect::<BTreeSet<_>>(),
                    alone
                        .iter()
                        .copied()
                        .chain(["nsis-installer"])
                        .chain(where_the_search_starts_it.iter().copied())
                        .collect::<BTreeSet<_>>(),
                    "{requirement}: {} in a program behind {name}",
                    installer.name
                );
            }
        }
    }
}

fn an_installer_the_search_around_answers_for_is_named_where_it_left_it(
    bench: &Bench,
    requirement: &str,
) {
    let program = [&b"MZ"[..], &[0; 2_000]].concat();
    let quiet = files_that_tell_their_end()
        .into_iter()
        .find(|(name, _)| name.starts_with("nsis"))
        .unwrap()
        .1;
    let setup = [&program[..], &quiet].concat();
    for between in [&b""[..], &[0; 700], b"\r\n"] {
        let chain = [&setup[..], between, &setup, between, &setup].concat();
        let found = bench.scan(&chain, &[]);
        assert_eq!(found.verdict, "clean", "{requirement}: {:?}", found.named);
        assert!(
            found.named.is_empty(),
            "{requirement}: setup programs in a row: {:?}",
            found.named
        );
    }
    let as_many_as_are_recorded = setup.repeat(10);
    let found = bench.scan(&as_many_as_are_recorded, &[]);
    assert_eq!(found.verdict, "clean", "{requirement}: {:?}", found.named);
    let one_more = [as_many_as_are_recorded, setup].concat();
    let found = bench.scan(&one_more, &[]);
    for named in ["nsis-installer", "object-found-past-the-recorded-count"] {
        assert!(
            found.named.contains(&named.to_owned()),
            "{requirement}: the last of eleven setup programs: {:?}",
            found.named
        );
    }
}

fn a_disc_behind_white_space_and_zeros_is_never_clean(bench: &Bench, requirement: &str) {
    let discs = samples::FORMATS
        .iter()
        .filter(|format| ["iso_9660", "udf"].contains(&format.name))
        .flat_map(|format| (format.samples)(&QUIET));
    let mut seen = 0;
    for disc in discs {
        for between in [&b""[..], b"\r\n", b" \r\n\t \0\0\n \r\n\t \0\0\n"] {
            let found = bench.scan(&[RTF, between, &disc.file].concat(), &[]);
            assert_eq!(found.verdict, "incomplete", "{requirement}: {}", disc.name);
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

#[test]
fn an_archive_behind_a_file_typed_as_never_scanned_is_looked_for_as_behind_a_picture() {
    let requirement =
        "An Archive Behind A File Typed As Never Scanned Is Looked For As Behind A Picture";
    let bench = Bench::new("content-behind-a-file-never-scanned");
    let marks: Marks = [MARK, b"b", b"c", b"d", b"e"];
    let picture = b"GIF89a\x01\0\x01\0\0\0\0,\0\0\0\0\x01\0\x01\0\0\x02\x02\x44\x01\0;";
    let never_scanned = [&b"ID3\x03"[..], b"OggS", b".RMF", b"SQLite format 3\0"]
        .map(|first| [first, &[1; 100]].concat());
    let mut not_looked_for = BTreeSet::new();
    let formats = samples::FORMATS;
    for (format, holding) in formats.iter().flat_map(|of| [(of, marks), (of, QUIET)]) {
        for planted in (format.samples)(&holding) {
            let name = &planted.name;
            let expected = bench.scan(&[&picture[..], &planted.file].concat(), &[]);
            for first in &never_scanned {
                let file = [first, &planted.file[..]].concat();
                assert_eq!(bench.scan(&file, &[]), expected, "{requirement}: {name}");
                let archive = zip_archive(&[Member::deflated("one", &file)]);
                let inside = bench.scan(&archive, &[]);
                assert_eq!(inside, expected, "{requirement}: {name} in an archive");
            }
            if holding == marks && expected.verdict == "clean" {
                not_looked_for.insert(planted.name);
            }
        }
    }
    assert_eq!(
        not_looked_for,
        NOT_LOOKED_FOR_BEHIND_A_PICTURE.map(str::to_owned).into(),
        "{requirement}"
    );
}
