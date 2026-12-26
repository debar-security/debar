#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

#[path = "../../../acceptance/src/apple_disk_image.rs"]
#[allow(dead_code)]
mod apple_disk_image;
#[path = "../../../acceptance/tests/builders/lha_archive.rs"]
#[allow(dead_code, clippy::panic)]
mod lha_archive;
#[path = "../../../acceptance/src/tar_archive.rs"]
#[allow(dead_code)]
mod tar_archive;
#[path = "../../../acceptance/src/zip_archive.rs"]
#[allow(dead_code)]
mod zip_archive;

use std::io::Write as _;

use apple_disk_image::{DiskImage, Holding, Partition, SECTOR, apple_disk_image};
use debar_image::{
    ByteSet, EngineFeature, FoundBy, Image, ImageBuilder, KindDescription, MagicTable, ObjectKind,
    OwnBytes, RecognitionRank, SignatureGroup, TypingRules,
};
use debar_scan::{
    DeepestLevel, ExtraContentLimits, FinishedObject, FormatModules, Limit, Limits, ObjectObserver,
    ScanSettings, scan_with_modules,
};
use flate2::Compression;
use flate2::write::ZlibEncoder;
use lha_archive::Entry as LhaEntry;
use tar_archive::{Entry, tar_archive};
use zip_archive::{Member, zip_archive};

const ANY: SignatureGroup = SignatureGroup(0);
const UNBOUNDED: u64 = 1_000;
const START_OF_A_DISK_IMAGE: &[u8] = &[0xda; 16];
const STARTS: [(&[u8], ObjectKind); 5] = [
    (START_OF_A_DISK_IMAGE, ObjectKind::AppleDiskImage),
    (b"PK\x03\x04", ObjectKind::Zip),
    (b"%PDF-", ObjectKind::Pdf),
    (b"Received: ", ObjectKind::Mail),
    (b"7z\xbc\xaf\x27\x1c", ObjectKind::SevenZip),
];
const EMPTY_7Z_ARCHIVE: [u8; 32] = [
    b'7', b'z', 0xbc, 0xaf, 0x27, 0x1c, 0, 4, 0x8d, 0x9b, 0xd5, 0x0f, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
];

#[derive(Default)]
struct Finished {
    by_the_reference: u64,
    by_debar_alone: u64,
    deepest: u32,
}

impl ObjectObserver for Finished {
    fn object_finished(&mut self, object: &FinishedObject<'_>) {
        self.deepest = self.deepest.max(object.depth);
        match object.found_by {
            FoundBy::TheReference => self.by_the_reference += 1,
            FoundBy::DebarAlone => self.by_debar_alone += 1,
        }
    }
}

fn image() -> Vec<u8> {
    let mut builder = ImageBuilder::new();
    builder.set_engine_features(&EngineFeature::ALL);
    builder.set_typing(TypingRules {
        prefix_length: 1024,
        recognition_group: None,
        entries_beyond_the_reference: 0,
        recognition_beyond_the_reference: None,
        text_bytes: ByteSet::of((0x20..=0x7e).chain(*b"\t\n\r")),
        wide_text_retry: None,
        most_found_at_offsets: 10,
    });
    for (start, kind) in STARTS {
        builder.add_type_magic(MagicTable::Files, 0, start, kind);
    }
    for kind in ObjectKind::ALL {
        builder.describe_object_kind(
            kind,
            KindDescription {
                format_name: format!("{kind:?}"),
                groups: vec![ANY],
                recognition: RecognitionRank::default(),
                own_bytes: OwnBytes::Matched {
                    as_kind: None,
                    recognising_types: false,
                },
                matched_again_as: None,
                found_in_full_scan_retypes: Vec::new(),
                found_at_an_offset: None,
                executable: false,
            },
        );
    }
    builder.finish().unwrap()
}

fn archive_of(members: usize) -> Vec<u8> {
    let members: Vec<_> = (0..members)
        .map(|number| Member::stored(&format!("{number}"), format!("words {number}").as_bytes()))
        .collect();
    zip_archive(&members)
}

fn with_an_archive_in_its_comment(mut archive: Vec<u8>, comment: &[u8]) -> Vec<u8> {
    let length_at = archive.len() - 2;
    archive[length_at..].copy_from_slice(&u16::try_from(comment.len()).unwrap().to_le_bytes());
    [archive.as_slice(), comment].concat()
}

fn lha_archive_starting_with(first: &[u8]) -> Vec<u8> {
    let others = (0..5).map(|number| {
        LhaEntry::stored(&format!("{number}"), format!("words {number}").as_bytes()).bytes()
    });
    std::iter::once(LhaEntry::stored("a.htm", first).bytes())
        .chain(others)
        .chain([vec![0]])
        .flatten()
        .collect()
}

fn zlib(contents: &[u8]) -> Vec<u8> {
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(contents).unwrap();
    encoder.finish().unwrap()
}

fn disk_image() -> Vec<u8> {
    let partitions = (0..5)
        .map(|number| {
            Partition::named(&format!("{number}"))
                .followed_by(Holding::Zlib, 1, zlib(&[b'a' + number; SECTOR]))
                .terminated()
        })
        .collect();
    let mut image = DiskImage::of(partitions);
    image.before_the_first_run = START_OF_A_DISK_IMAGE.to_vec();
    apple_disk_image(&image).bytes
}

fn mail(entity: &str) -> Vec<u8> {
    format!(
        "Received: by a.b\nMIME-Version: 1.0\n\
         Content-Type: multipart/mixed; boundary=b\n\n--b\n{entity}\n--b--\n"
    )
    .into_bytes()
}

fn files_that_hold_what_only_debar_opens() -> Vec<(&'static str, Vec<u8>)> {
    let of_each = |one: fn(usize) -> String| (0..5).map(one).collect::<String>();
    let blocks_in_base64 = of_each(|number| {
        format!(
            "begin-base64 644 a{number}\nd29yZHMgb2YgYmxvY2sg{number}{number}{number}{number}\n====\n\n"
        )
    });
    let blocks_in_yenc = of_each(|number| {
        format!("=ybegin line=128 size=9 name=a{number}\nabcdefgh{number}\n=yend size=9\n\n")
    });
    let forwarded = of_each(|number| {
        format!(
            "Content-Type: message/rfc822\n\n\
             From: a\nSubject: number {number}\n\nwords {number}\n--b\n"
        )
    });
    let returned = of_each(|number| {
        format!("Content-Type: message/delivery-status\n\nStatus: 5.0.{number}\n--b\n")
    });
    let entries: Vec<_> = ["%PDF-1.4", "b", "c", "d", "e", "f"]
        .map(|name| Entry::file(name, format!("words of {name}").as_bytes()))
        .into();
    vec![
        (
            "behind the end of a ZIP archive",
            [archive_of(1), tar_archive(&entries)].concat(),
        ),
        (
            "behind the end of a 7z archive",
            [EMPTY_7Z_ARCHIVE.to_vec(), archive_of(5)].concat(),
        ),
        (
            "in the comment of a ZIP archive",
            with_an_archive_in_its_comment(archive_of(1), &tar_archive(&entries)),
        ),
        (
            "behind a chain of ends",
            [
                EMPTY_7Z_ARCHIVE.to_vec(),
                archive_of(1),
                archive_of(2),
                tar_archive(&entries),
            ]
            .concat(),
        ),
        (
            "in a tar archive under another start",
            tar_archive(&entries),
        ),
        (
            "in an LHA archive under another start",
            lha_archive_starting_with(b"<html><body>words</body></html>"),
        ),
        (
            "in a DMG image behind a ZIP archive",
            [archive_of(1), disk_image()].concat(),
        ),
        (
            "in Base64 in the text of a mail",
            mail(&format!("Content-Type: text/plain\n\n{blocks_in_base64}")),
        ),
        (
            "in yEnc in the text of a mail",
            mail(&format!("Content-Type: text/plain\n\n{blocks_in_yenc}")),
        ),
        ("forwarded in a mail", mail(&forwarded)),
        ("returned in a mail", mail(&returned)),
    ]
}

fn finished_within(file: &[u8], limits: &Limits) -> (Finished, Vec<Limit>) {
    let image = image();
    let image = Image::open(&image).unwrap();
    let mut finished = Finished::default();
    let settings = ScanSettings {
        limits: *limits,
        ..ScanSettings::default()
    };
    let report = scan_with_modules(
        &image,
        &file,
        &settings,
        FormatModules::built_in(),
        &mut finished,
    );
    let named = report.limits.iter().map(|event| event.limit).collect();
    (finished, named)
}

fn limits_of(objects: u64, extra_objects: u64) -> Limits {
    Limits {
        most_files: Some(objects),
        extra_content: ExtraContentLimits {
            most_files: extra_objects,
            ..ExtraContentLimits::default()
        },
        ..Limits::default()
    }
}

#[test]
fn every_object_counts_against_the_limit_of_its_own_content_however_it_was_found() {
    for (way, file) in files_that_hold_what_only_debar_opens() {
        let (all, _) = finished_within(&file, &limits_of(UNBOUNDED, UNBOUNDED));
        assert!(all.by_debar_alone > 3, "{way}: {}", all.by_debar_alone);
        for objects in [1, 2, UNBOUNDED] {
            for extra_objects in [0, 1, 2, 3] {
                let (finished, named) = finished_within(&file, &limits_of(objects, extra_objects));
                let case = format!("{way}: {objects} and {extra_objects}");
                assert!(finished.by_the_reference <= objects, "{case}");
                assert!(finished.by_debar_alone <= extra_objects, "{case}");
                if objects == UNBOUNDED {
                    assert!(named.contains(&Limit::ExtraFiles), "{case}: {named:?}");
                } else {
                    assert!(!named.is_empty(), "{case}");
                }
            }
        }
    }
}

#[test]
fn no_object_lies_deeper_than_allowed_however_it_was_found() {
    for (way, file) in files_that_hold_what_only_debar_opens() {
        for level in [0, 1, 2] {
            let limits = Limits {
                deepest_level: DeepestLevel::new(level).unwrap(),
                ..Limits::default()
            };
            let (finished, _) = finished_within(&file, &limits);
            assert!(finished.deepest <= level, "{way}: {level}");
        }
    }
}
