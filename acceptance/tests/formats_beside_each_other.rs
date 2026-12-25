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
use std::path::{Path, PathBuf};

use acceptance::zip_archive::{Member, zip_archive};
use acceptance::{
    compile, lowercase_hex, members_of_pinned_databases, pinned_databases, scratch_directory,
    workspace_root, write_file,
};
use debar::{EffectiveSettings, FileResult, GivenSettings, Image, Scanner};
use samples::{EVERY_FORMAT, FORMATS, Format, Marks, Planted};

const MARKS_OF_THE_FIRST: Marks = [
    b"FIRSTMARK",
    b"SECONDMARK",
    b"THIRDMARK",
    b"FOURTHMARK",
    b"FIFTHMARK",
];
const MARKS_OF_THE_SECOND: Marks = [
    b"UNOSIGNAL",
    b"ZWEISIGNAL",
    b"TROISIGNAL",
    b"QUATSIGNAL",
    b"CINQSIGNAL",
];
const BYTES_BETWEEN: [u8; 777] = [0x5a; 777];
const FILE_TYPES: &str = "daily.ftm";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Unread {
    TheFirst,
    TheSecond,
}

#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Silent {
    first: &'static str,
    second: &'static str,
    unread: Unread,
    placed: &'static str,
}

fn scanner(directory: &Path) -> (Image, Scanner) {
    let databases = directory.join("databases");
    std::fs::create_dir(&databases).unwrap();
    let file_types = members_of_pinned_databases(&pinned_databases().unwrap())
        .unwrap()
        .into_iter()
        .find(|member| member.member == FILE_TYPES)
        .unwrap();
    write_file(&databases.join(FILE_TYPES), &file_types.contents).unwrap();
    let signature = |of: &str, (number, mark): (usize, &&[u8])| {
        format!("Test.{of}.{number}:0:*:{}\n", lowercase_hex(mark))
    };
    let signatures: String = MARKS_OF_THE_FIRST
        .iter()
        .enumerate()
        .map(|mark| signature("First", mark))
        .chain(
            MARKS_OF_THE_SECOND
                .iter()
                .enumerate()
                .map(|mark| signature("Second", mark)),
        )
        .collect();
    write_file(&databases.join("local.ndb"), signatures.as_bytes()).unwrap();
    let compiled = compile(&databases, directory, "marks").unwrap();
    let settings = EffectiveSettings::from_given(&GivenSettings {
        settings_file: None,
        environment: Vec::new(),
        command_line: vec![
            ("matching.every-match".to_owned(), "true".to_owned()),
            ("image.check-interval".to_owned(), "unbounded".to_owned()),
        ],
    })
    .unwrap();
    let image = Image::open(&compiled.image, &settings).unwrap();
    let scanner = Scanner::new(&image, settings).unwrap();
    (image, scanner)
}

fn silently_unread(scanner: &Scanner, file: &[u8], first: usize, second: usize) -> Vec<Unread> {
    let (result, _) = scanner
        .per_scan_settings(&[])
        .unwrap()
        .scan_stream(&mut &file[..], PathBuf::from("beside"));
    match &result {
        FileResult::Scanned { not_scanned, .. } if not_scanned.is_empty() => {}
        FileResult::Scanned { .. } | FileResult::Failed { .. } => return Vec::new(),
        FileResult::Skipped { .. } => panic!("a stream is never skipped"),
    }
    let found = |of: &str| {
        result
            .detections()
            .iter()
            .filter(|name| name.contains(of))
            .count()
    };
    [
        (Unread::TheFirst, found("Test.First."), first),
        (Unread::TheSecond, found("Test.Second."), second),
    ]
    .into_iter()
    .filter(|(_, found, planted)| found < planted)
    .map(|(unread, ..)| unread)
    .collect()
}

fn over_the_start(first: &[u8], second: &[u8]) -> Vec<u8> {
    let left = first.get(second.len()..).unwrap_or_default();
    [second, left].concat()
}

fn placings(
    first: (&Format, &Planted),
    second: &Planted,
) -> Vec<(&'static str, Vec<u8>, [usize; 2])> {
    let (format, first) = first;
    let behind = [&first.file[..], &second.file].concat();
    let both = [first.markers, second.markers];
    let only_the_second = [0, second.markers];
    let mut placings = vec![
        (
            "behind, both in a ZIP",
            zip_archive(&[Member::stored("both", &behind)]),
            both,
        ),
        ("behind", behind, both),
        (
            "behind other bytes",
            [&first.file[..], &BYTES_BETWEEN, &second.file].concat(),
            both,
        ),
        (
            "over the start",
            over_the_start(&first.file, &second.file),
            only_the_second,
        ),
    ];
    if let Some(holding) = format.holding {
        placings.push(("inside", holding(&second.file), only_the_second));
    }
    placings
}

fn known_limit(silent: &Silent) -> Option<&'static str> {
    let format = |name: &str| FORMATS.into_iter().find(|format| format.name == name);
    let (first, second) = (format(silent.first)?, format(silent.second)?);
    match (silent.unread, silent.placed) {
        (_, "inside") => None,
        (Unread::TheFirst, _) => first.beside_others.unread_before_other_bytes,
        (Unread::TheSecond, "over the start") => second.beside_others.unread_before_other_bytes,
        (Unread::TheSecond, _) if first.beside_others.names_what_follows => None,
        (Unread::TheSecond, _) => second
            .beside_others
            .unread_behind
            .iter()
            .find(|(behind, _)| [EVERY_FORMAT, first.name].contains(behind))
            .map(|(_, page)| *page),
    }
}

fn each_silent_loss() -> BTreeSet<Silent> {
    let directory = scratch_directory("formats-beside-each-other").unwrap();
    let (_image, scanner) = scanner(&directory);
    let planted_with = |marks: &Marks| {
        FORMATS
            .into_iter()
            .flat_map(|format| {
                (format.samples)(marks)
                    .into_iter()
                    .map(move |one| (format, one))
            })
            .collect::<Vec<_>>()
    };
    let (firsts, seconds) = (
        planted_with(&MARKS_OF_THE_FIRST),
        planted_with(&MARKS_OF_THE_SECOND),
    );
    let mut silent = BTreeSet::new();
    for (format, first) in &firsts {
        assert_eq!(
            silently_unread(&scanner, &first.file, first.markers, 0),
            [],
            "{}",
            first.name
        );
        for (other, second) in &seconds {
            for (placed, file, [of_the_first, of_the_second]) in placings((format, first), second) {
                for unread in silently_unread(&scanner, &file, of_the_first, of_the_second) {
                    silent.insert(Silent {
                        first: format.name,
                        second: other.name,
                        unread,
                        placed,
                    });
                }
            }
        }
    }
    silent
}

#[test]
fn a_format_beside_another_is_read_or_named_but_for_the_known_limits() {
    let silent = each_silent_loss();
    let new: Vec<&Silent> = silent
        .iter()
        .filter(|silent| known_limit(silent).is_none())
        .collect();
    assert!(new.is_empty(), "clean with a part unread: {new:#?}");

    let behind = |silent: &&Silent| {
        silent.unread == Unread::TheSecond && !["inside", "over the start"].contains(&silent.placed)
    };
    for format in FORMATS {
        let limits = &format.beside_others;
        assert_eq!(
            limits.names_what_follows,
            !silent
                .iter()
                .filter(behind)
                .any(|silent| silent.first == format.name),
            "{}: names_what_follows",
            format.name
        );
        for (first, page) in limits.unread_behind {
            assert!(
                silent.iter().filter(behind).any(|silent| {
                    silent.second == format.name && [EVERY_FORMAT, silent.first].contains(first)
                }),
                "{} is read or named behind {first}: take the limit of {page} off",
                format.name
            );
        }
        assert_eq!(
            limits.unread_before_other_bytes.is_some(),
            silent
                .iter()
                .any(|silent| silent.unread == Unread::TheFirst && silent.first == format.name),
            "{}: unread_before_other_bytes",
            format.name
        );
    }
}

#[test]
fn each_known_limit_has_its_page() {
    for format in FORMATS {
        let limits = &format.beside_others;
        for page in limits
            .unread_behind
            .iter()
            .map(|(_, page)| page)
            .chain(&limits.unread_before_other_bytes)
        {
            assert!(
                workspace_root().join(page).is_file(),
                "{}: {page}",
                format.name
            );
        }
    }
}
