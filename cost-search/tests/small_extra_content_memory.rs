#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used)]

#[path = "../../acceptance/tests/builders/rar5_compression.rs"]
#[allow(
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    reason = "a builder the tests share"
)]
mod rar5_compression;
#[path = "scans_within_limits/scanned_seeds.rs"]
#[allow(dead_code)]
mod scanned_seeds;

use std::collections::BTreeMap;
use std::path::Path;

use acceptance::bzip2_files::bzip2_file;
use acceptance::cabinet::{Compression, File, Folder as CabinetFolder, cabinet};
use acceptance::seven_zip_archive::{
    Archive, Entry, Folder as SevenZipFolder, Method, seven_zip_archive,
};
use acceptance::xml_document::base64_lines;
use acceptance::xz_files::{Check, xz_file};
use acceptance::zip_archive::{Member, zip_archive};
use cost_search::rar_archive;
use debar_image::Image;
use debar_scan::{ExtraContentLimits, Limit, Limits};

use crate::rar5_compression::{Block, compressed_blocks, literals};
use crate::scanned_seeds::{Scanned, image, padded_tar_archive_of, seeds, uuencoded};

const FORMATS_WHOSE_SEEDS_HOLD_NO_EXTRA_CONTENT: [&str; 20] = [
    "7z",
    "bzip2",
    "cabinet",
    "cpio",
    "executable",
    "flash",
    "gzip",
    "mach_o_universal",
    "ooxml",
    "own_signatures",
    "packed_executable",
    "pictures",
    "plain_text",
    "rar",
    "rtf",
    "script",
    "tar",
    "xar",
    "xz",
    "zip",
];
const STEPS_OF_A_FILE: u64 = 12;
const BYTES_CONTENT_IS_KEPT_IN: u64 = 128 * 1024;
const LARGEST_DISTANCE_WHERE_RESULTS_DIFFER: u64 = 64;
const LINES_LONGER_THAN_BYTES_ARE_KEPT_IN: usize = 9_000;
const BYTES_OF_A_YENC_LINE: usize = 128;
const YENC_SHIFT: u8 = 42;
const YENC_ESCAPED_SHIFT: u8 = 64;
const DOCUMENT: &[u8] = b"{\\rtf1\\ansi hello}";
const TEXT: &[u8] = b"PLAINTEXTBODY of a text, a = sign and more\n";
const HEADERS: &str =
    "From: a@example.org\nTo: b@example.org\nSubject: a file\nMIME-Version: 1.0\n";
const SEVERAL_PARTS: &str = "Content-Type: multipart/mixed; boundary=\"part\"\n\n";
const A_TEXT: &str = "--part\nContent-Type: text/plain\n\nhello\n\n";
const THE_END: &str = "--part--\n";

fn yenc(bytes: &[u8]) -> Vec<u8> {
    let mut encoded = format!("=ybegin line=128 size={} name=a.bin\n", bytes.len()).into_bytes();
    for line in bytes.chunks(BYTES_OF_A_YENC_LINE) {
        for byte in line {
            match byte.wrapping_add(YENC_SHIFT) {
                special @ (0 | b'\n' | b'\r' | b'=') => {
                    encoded.extend([b'=', special.wrapping_add(YENC_ESCAPED_SHIFT)]);
                }
                shifted => encoded.push(shifted),
            }
        }
        encoded.push(b'\n');
    }
    encoded.extend(format!("=yend size={}\n", bytes.len()).into_bytes());
    encoded
}

fn quoted_printable(text: &[u8]) -> Vec<u8> {
    text.iter()
        .flat_map(|byte| match byte {
            b'=' => b"=3D".to_vec(),
            other => vec![*other],
        })
        .collect()
}

fn quoted(text: &[u8]) -> Vec<u8> {
    text.split_inclusive(|byte| *byte == b'\n')
        .flat_map(|line| [b"> ", line].concat())
        .collect()
}

fn mail_with_a_part(encoding: &str, body: &[u8]) -> Vec<u8> {
    let before = format!(
        "{HEADERS}{SEVERAL_PARTS}{A_TEXT}--part\nContent-Type: application/octet-stream\n{encoding}\n"
    );
    [before.as_bytes(), body, b"\n", THE_END.as_bytes()].concat()
}

fn mail_with_a_text(encoding: &str, body: &[u8]) -> Vec<u8> {
    [HEADERS.as_bytes(), encoding.as_bytes(), b"\n", body].concat()
}

fn mails_carrying(name: &str, carried: &[u8]) -> Vec<(String, Vec<u8>)> {
    let base64 = base64_lines(carried).into_bytes();
    let in_quoted_printable = quoted_printable(carried);
    let uuencoded = uuencoded(carried).into_bytes();
    let yenc = yenc(carried);
    let stated = |encoding: &str| format!("Content-Transfer-Encoding: {encoding}\n");
    vec![
        ("plain part", mail_with_a_part("", carried)),
        ("base64 part", mail_with_a_part(&stated("base64"), &base64)),
        (
            "quoted-printable part",
            mail_with_a_part(&stated("quoted-printable"), &in_quoted_printable),
        ),
        (
            "uuencoded part",
            mail_with_a_part(&stated("x-uuencode"), &uuencoded),
        ),
        ("yEnc part", mail_with_a_part(&stated("x-yenc"), &yenc)),
        ("plain text", mail_with_a_text("", carried)),
        ("base64 text", mail_with_a_text(&stated("base64"), &base64)),
        (
            "quoted-printable text",
            mail_with_a_text(&stated("quoted-printable"), &in_quoted_printable),
        ),
        ("uuencoded text", mail_with_a_text("", &uuencoded)),
        ("yEnc text", mail_with_a_text("", &yenc)),
        ("quoted lines", mail_with_a_text("", &quoted(&base64))),
        (
            "block after the last part",
            [mail_with_a_part("", TEXT).as_slice(), b"\n", &base64].concat(),
        ),
    ]
    .into_iter()
    .map(|(encoded_as, mail)| (format!("a mail with {name} as a {encoded_as}"), mail))
    .collect()
}

fn in_a_zip(files: &[&[u8]]) -> Vec<u8> {
    let members: Vec<Member> = files
        .iter()
        .map(|contents| Member::deflated("inside.bin", contents))
        .collect();
    zip_archive(&members)
}

fn in_a_seven_zip(contents: &[u8]) -> Vec<u8> {
    let folder = SevenZipFolder::of(Method::Lzma2);
    let entries = vec![Entry::file("inside.bin", contents, 0)];
    seven_zip_archive(&Archive::new(&[folder], entries))
        .unwrap()
        .bytes
}

fn in_a_cabinet(contents: &[u8]) -> Vec<u8> {
    let files = vec![File::new("inside.bin", contents)];
    cabinet(&[CabinetFolder::of(Compression::Mszip, files)]).unwrap()
}

type Container = fn(&[u8]) -> Vec<u8>;

fn containers() -> [(&'static str, Container); 7] {
    [
        ("bzip2", bzip2_file),
        ("xz", |contents| xz_file(contents, Check::Crc32)),
        ("7z", in_a_seven_zip),
        ("a cabinet", in_a_cabinet),
        ("a zip", |contents| in_a_zip(&[contents])),
        ("a tar", padded_tar_archive_of),
        ("a base64 part of a mail", |contents| {
            mail_with_a_part(
                "Content-Transfer-Encoding: base64\n",
                base64_lines(contents).as_bytes(),
            )
        }),
    ]
}

fn behind_a_document(content: &[u8]) -> Vec<u8> {
    [DOCUMENT, content].concat()
}

fn within(most_bytes_held: u64) -> Limits {
    let limits = Limits::default();
    Limits {
        extra_content: ExtraContentLimits {
            most_bytes_held,
            ..limits.extra_content
        },
        ..limits
    }
}

fn sorted(objects: &[String]) -> Vec<&String> {
    let mut objects: Vec<_> = objects.iter().collect();
    objects.sort();
    objects
}

fn hold_the_same(one: &Scanned, other: &Scanned) -> bool {
    sorted(&one.objects.extra) == sorted(&other.objects.extra)
        && one.report.reported.len() == other.report.reported.len()
        && one.report.not_scanned.len() == other.report.not_scanned.len()
        && one.limits_named() == other.limits_named()
}

fn signatures_found(scanned: &Scanned) -> Vec<String> {
    let mut names: Vec<String> = scanned
        .report
        .reported
        .iter()
        .map(|detection| detection.name.to_string())
        .collect();
    names.sort();
    names
}

fn each_in(names: &[String], others: &[String]) -> bool {
    names.iter().all(|name| others.contains(name))
}

struct AtEveryValue<'i> {
    image: &'i Image<'i>,
    name: &'i str,
    file: &'i [u8],
    whole: Scanned,
    without_any: Scanned,
}

impl<'i> AtEveryValue<'i> {
    fn of(image: &'i Image<'i>, name: &'i str, file: &'i [u8]) -> Self {
        Self {
            image,
            name,
            file,
            whole: Scanned::within(image, file, &Limits::default()),
            without_any: Scanned::within(image, file, &within(0)),
        }
    }

    fn first_values(&self) -> Vec<u64> {
        let held = self.whole.report.most_extra_bytes_held;
        let steps = (0..=STEPS_OF_A_FILE).map(|step| held.saturating_mul(step) / STEPS_OF_A_FILE);
        let around_what_is_kept = (1..=held / BYTES_CONTENT_IS_KEPT_IN).flat_map(|kept| {
            let bytes = kept.saturating_mul(BYTES_CONTENT_IS_KEPT_IN);
            [bytes.saturating_sub(1), bytes]
        });
        steps.chain(around_what_is_kept).collect()
    }

    fn checked_at(&self, bytes: u64) -> Scanned {
        let scanned = Scanned::within(self.image, self.file, &within(bytes));
        let at = format!("{} at {bytes}: {:?}", self.name, scanned.report.limits);
        let holds_all = hold_the_same(&scanned, &self.whole);
        assert!(scanned.names(Limit::ExtraSize) || holds_all, "{at}");
        assert_eq!(
            scanned.objects.required, self.whole.objects.required,
            "{at}"
        );
        let found = signatures_found(&scanned);
        assert!(
            each_in(&signatures_found(&self.without_any), &found)
                && each_in(&found, &signatures_found(&self.whole)),
            "{at}: {found:?}"
        );
        assert!(
            !scanned.names(Limit::RegeneratedReadingMemory),
            "a limit with room left is named, {at}"
        );
        assert!(
            holds_all || !scanned.keeps_the_file_for_the_next_scan(),
            "{at}"
        );
        scanned
    }

    fn holds_or_names_what_it_leaves_out(&self) -> bool {
        let mut results: BTreeMap<u64, Scanned> = self
            .first_values()
            .into_iter()
            .map(|bytes| (bytes, self.checked_at(bytes)))
            .collect();
        loop {
            let between: Vec<u64> = results
                .iter()
                .zip(results.iter().skip(1))
                .filter(|((_, before), (_, after))| !hold_the_same(before, after))
                .filter_map(|((low, _), (high, _))| {
                    let apart = high.saturating_sub(*low);
                    (apart > LARGEST_DISTANCE_WHERE_RESULTS_DIFFER)
                        .then(|| low.saturating_add(apart / 2))
                })
                .collect();
            if between.is_empty() {
                break;
            }
            for bytes in between {
                results.insert(bytes, self.checked_at(bytes));
            }
        }
        results
            .values()
            .any(|scanned| scanned.names(Limit::ExtraSize))
    }
}

fn hold_or_name_what_they_leave_out(files: &[(String, Vec<u8>)]) -> usize {
    let image = image();
    let image = Image::open(&image).unwrap();
    files
        .iter()
        .filter(|(name, file)| {
            AtEveryValue::of(&image, name, file).holds_or_names_what_it_leaves_out()
        })
        .count()
}

fn texts() -> Vec<(&'static str, Vec<u8>)> {
    vec![
        ("a text", TEXT.repeat(5)),
        ("an archive", in_a_zip(&[TEXT])),
        (
            "a long text",
            TEXT.repeat(LINES_LONGER_THAN_BYTES_ARE_KEPT_IN),
        ),
    ]
}

#[test]
fn mails_behind_a_document_leave_nothing_out_in_silence_however_little_memory_extra_content_has() {
    for (name, carried) in texts() {
        let mails: Vec<_> = mails_carrying(name, &carried)
            .into_iter()
            .map(|(name, mail)| (name, behind_a_document(&mail)))
            .collect();
        assert_eq!(hold_or_name_what_they_leave_out(&mails), mails.len());
    }
}

#[test]
fn containers_behind_a_document_leave_nothing_out_in_silence_however_little_memory_extra_content_has()
 {
    let mail = mail_with_a_text("", &quoted(TEXT));
    let mut files = Vec::new();
    for (name, container) in containers() {
        for (carried, contents) in texts() {
            files.push((
                format!("{carried} in {name}"),
                behind_a_document(&container(&contents)),
            ));
        }
        for (around, outer) in containers() {
            files.push((
                format!("a mail in {name} in {around}"),
                behind_a_document(&outer(&container(&mail))),
            ));
        }
    }
    assert!(hold_or_name_what_they_leave_out(&files) > files.len() / 2);
}

#[test]
fn seeds_leave_nothing_out_in_silence_however_little_memory_extra_content_has() {
    let files: Vec<_> = seeds()
        .into_iter()
        .flat_map(|(name, seed)| {
            [
                (
                    format!("{name} behind a document"),
                    behind_a_document(&seed),
                ),
                (
                    format!("{name} in a zip behind a document"),
                    behind_a_document(&in_a_zip(&[&seed, TEXT])),
                ),
                (name, seed),
            ]
        })
        .collect();
    assert!(hold_or_name_what_they_leave_out(&files) > files.len() / 2);
}

#[test]
fn a_file_with_no_extra_content_never_names_its_memory_however_little_it_has() {
    let image = image();
    let image = Image::open(&image).unwrap();
    for format in FORMATS_WHOSE_SEEDS_HOLD_NO_EXTRA_CONTENT {
        let seeds: Vec<_> = seeds()
            .into_iter()
            .filter(|(path, _)| Path::new(path).starts_with(format))
            .collect();
        assert!(!seeds.is_empty(), "{format}");
        for (name, file) in seeds {
            let at_every_value = AtEveryValue::of(&image, &name, &file);
            assert!(
                !at_every_value.holds_or_names_what_it_leaves_out(),
                "{name}"
            );
        }
    }
}

#[test]
fn an_archives_comment_that_fails_its_check_never_names_the_memory_it_was_not_kept_for() {
    let image = image();
    let image = Image::open(&image).unwrap();
    let comment = TEXT.repeat(LINES_LONGER_THAN_BYTES_ARE_KEPT_IN);
    let archive = rar_archive::Archive::new(
        rar_archive::Format::Rar5,
        &[rar_archive::Entry::file("a.txt", TEXT)],
    )
    .with_comment_header(
        rar_archive::Entry::named(b"CMT", TEXT)
            .declaring(u64::try_from(comment.len()).unwrap())
            .packed_as(compressed_blocks(&[Block::of(literals(&comment))])),
    )
    .bytes();
    let at_every_value = AtEveryValue::of(&image, "an archive with a comment", &archive);
    assert!(at_every_value.whole.names(Limit::DamagedStructure));
    assert!(!at_every_value.holds_or_names_what_it_leaves_out());
}

#[test]
fn a_mails_text_longer_than_the_memory_extra_content_has_is_scanned_where_it_lies() {
    let image = image();
    let image = Image::open(&image).unwrap();
    let text = TEXT.repeat(LINES_LONGER_THAN_BYTES_ARE_KEPT_IN);
    let file = behind_a_document(&mail_with_a_text("", &text));
    let whole = Scanned::within(&image, &file, &Limits::default());
    let less_than_the_text = u64::try_from(text.len()).unwrap() / 2;
    let scanned = Scanned::within(&image, &file, &within(less_than_the_text));
    assert!(
        whole.limits_named().is_empty(),
        "{:?}",
        whole.limits_named()
    );
    assert!(
        hold_the_same(&scanned, &whole),
        "{:?}",
        scanned.objects.extra
    );
    assert!(scanned.report.most_extra_bytes_held <= less_than_the_text);
}
