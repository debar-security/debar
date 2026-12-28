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
use samples::{
    FORMATS, Format, Marks, Pair, Planted, WhatFollows, named_in_a_sample_alone, text_starting_with,
};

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
const THE_FIRST: &str = "Test.First";
const THE_SECOND: &str = "Test.Second";
const FEWEST_MARKS_AT_THE_START_OF_A_PART: usize = 4;

struct Sample {
    format: &'static Format,
    planted: Planted,
    found_alone: BTreeSet<String>,
    named_alone: Vec<String>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SecondStands {
    DirectlyBehind,
    BehindOtherBytes,
    WhereTheFirstWas,
}

struct Placed {
    how: &'static str,
    file: Vec<u8>,
    second_stands: SecondStands,
    first_is_whole: bool,
    bytes_follow_the_second: bool,
}

#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Lost {
    how: &'static str,
    first: String,
    second: String,
    unread: &'static str,
}

struct Seen {
    detections: BTreeSet<String>,
    named: Vec<String>,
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
        format!("{of}.{number}:0:0:{}\n", lowercase_hex(mark))
    };
    let signatures: String = MARKS_OF_THE_FIRST
        .iter()
        .enumerate()
        .map(|mark| signature(THE_FIRST, mark))
        .chain(
            MARKS_OF_THE_SECOND
                .iter()
                .enumerate()
                .map(|mark| signature(THE_SECOND, mark)),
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

fn seen_in(scanner: &Scanner, file: &[u8]) -> Seen {
    let (result, _) = scanner
        .per_scan_settings(&[])
        .unwrap()
        .scan_stream(&mut &file[..], PathBuf::from("beside"));
    let FileResult::Scanned { not_scanned, .. } = &result else {
        panic!("not scanned to its end: {result:?}");
    };
    Seen {
        detections: result
            .detections()
            .iter()
            .map(|&name| name.to_owned())
            .collect(),
        named: not_scanned.iter().map(|left| format!("{left:?}")).collect(),
    }
}

fn samples_carrying(marks: &Marks, scanner: &Scanner) -> Vec<Sample> {
    FORMATS
        .iter()
        .flat_map(|format| {
            let samples = (format.samples)(marks);
            assert!(!samples.is_empty(), "{} has no sample", format.name);
            samples.into_iter().map(|planted| {
                let seen = seen_in(scanner, &planted.file);
                let expected = named_in_a_sample_alone(&planted.name);
                assert!(
                    seen.named.len() == expected.len()
                        && seen
                            .named
                            .iter()
                            .zip(expected)
                            .all(|(named, expected)| named.contains(expected)),
                    "{} names something else alone: {:?}",
                    planted.name,
                    seen.named
                );
                let found = seen.detections.len();
                assert!(
                    found >= FEWEST_MARKS_AT_THE_START_OF_A_PART,
                    "{}: {found} marks found at the start of a part",
                    planted.name
                );
                Sample {
                    format,
                    planted,
                    found_alone: seen.detections,
                    named_alone: if format.names_what_it_holds {
                        Vec::new()
                    } else {
                        seen.named
                    },
                }
            })
        })
        .collect()
}

fn placings(first: &Sample, second: &Sample) -> [Placed; 5] {
    let format = first.format;
    let (first, second) = (&first.planted.file[..], &second.planted.file[..]);
    let behind = [first, second].concat();
    let placed_behind = |how, file| Placed {
        how,
        file,
        second_stands: SecondStands::DirectlyBehind,
        first_is_whole: true,
        bytes_follow_the_second: false,
    };
    let left_of_the_first = first.get(second.len()..).unwrap_or_default();
    [
        placed_behind(
            "behind, both in a ZIP",
            zip_archive(&[Member::stored("both", &behind)]),
        ),
        placed_behind("behind", behind),
        Placed {
            second_stands: SecondStands::BehindOtherBytes,
            ..placed_behind(
                "behind other bytes",
                [first, &BYTES_BETWEEN, second].concat(),
            )
        },
        Placed {
            how: "over the start",
            file: [second, left_of_the_first].concat(),
            second_stands: SecondStands::WhereTheFirstWas,
            first_is_whole: false,
            bytes_follow_the_second: !left_of_the_first.is_empty(),
        },
        Placed {
            how: "inside",
            file: (format.holding)(second),
            second_stands: SecondStands::WhereTheFirstWas,
            first_is_whole: false,
            bytes_follow_the_second: !format.names_what_it_holds
                && !second.len().is_multiple_of(format.holds_multiples_of),
        },
    ]
}

fn page_where_unread_behind(
    first: &Format,
    second: &Format,
    stands: SecondStands,
) -> Option<&'static str> {
    let is_read_where_it_starts =
        first.beside_others.what_follows == WhatFollows::ReadWhereItStarts;
    if stands == SecondStands::DirectlyBehind && is_read_where_it_starts {
        return None;
    }
    stated_pair(first, second).map_or_else(
        || unread_behind_by_the_rule(first, second, stands),
        |pair| pair.unread,
    )
}

fn unread_behind_by_the_rule(
    first: &Format,
    second: &Format,
    stands: SecondStands,
) -> Option<&'static str> {
    if stands == SecondStands::WhereTheFirstWas {
        return None;
    }
    let is_unread = match first.beside_others.what_follows {
        WhatFollows::Unread => true,
        WhatFollows::ReadWhereItStarts => stands == SecondStands::BehindOtherBytes,
        WhatFollows::ReadOrNamed => false,
    };
    second
        .beside_others
        .unread_behind_another
        .filter(|_| is_unread)
}

fn stated_pair(first: &Format, second: &Format) -> Option<&'static Pair> {
    let mut stated = FORMATS
        .iter()
        .flat_map(|format| format.beside_others.pairs)
        .filter(|pair| pair.first == first.name && pair.second == second.name);
    let pair = stated.next();
    assert!(stated.next().is_none(), "{pair:?} is stated twice");
    pair
}

fn known_losses(placed: &Placed, first: &Format, second: &Format) -> [bool; 2] {
    let (before, after) = (&first.beside_others, &second.beside_others);
    let the_first = placed.first_is_whole
        && before.read_only_at_the_end.is_some()
        && after.read_only_at_the_end.is_none();
    let the_second = (placed.second_stands != SecondStands::WhereTheFirstWas
        && page_where_unread_behind(first, second, placed.second_stands).is_some())
        || (placed.bytes_follow_the_second && after.read_only_at_the_end.is_some());
    [the_first, the_second]
}

#[test]
fn a_format_beside_another_is_read_or_named_but_for_exactly_the_known_limits() {
    let directory = scratch_directory("formats-beside-each-other").unwrap();
    let (_image, scanner) = scanner(&directory);
    let firsts = samples_carrying(&MARKS_OF_THE_FIRST, &scanner);
    let seconds = samples_carrying(&MARKS_OF_THE_SECOND, &scanner);
    let (mut lost, mut known) = (BTreeSet::new(), BTreeSet::new());
    for first in &firsts {
        for second in &seconds {
            for placed in placings(first, second) {
                let seen = seen_in(&scanner, &placed.file);
                let names_nothing_more = seen.named.iter().all(|named| {
                    first.named_alone.contains(named) || second.named_alone.contains(named)
                });
                let silent = |sample: &Sample| {
                    names_nothing_more && !sample.found_alone.is_subset(&seen.detections)
                };
                let losses = [placed.first_is_whole && silent(first), silent(second)];
                let known_ones = known_losses(&placed, first.format, second.format);
                for (list, each) in [(&mut lost, losses), (&mut known, known_ones)] {
                    for (is_lost, unread) in each.into_iter().zip(["the first", "the second"]) {
                        if is_lost {
                            list.insert(Lost {
                                how: placed.how,
                                first: first.planted.name.clone(),
                                second: second.planted.name.clone(),
                                unread,
                            });
                        }
                    }
                }
            }
        }
    }
    let new: Vec<&Lost> = lost.difference(&known).collect();
    let no_more: Vec<&Lost> = known.difference(&lost).collect();
    assert!(
        new.is_empty(),
        "clean with a part unread, {} in all: {new:#?}",
        new.len()
    );
    assert!(
        no_more.is_empty(),
        "read or named, so its limit must go, {} in all: {no_more:#?}",
        no_more.len()
    );
}

#[test]
fn a_format_hands_on_what_it_holds_and_names_only_what_it_always_names() {
    let directory = scratch_directory("formats-holding-a-text").unwrap();
    let (_image, scanner) = scanner(&directory);
    for format in FORMATS {
        let seen = seen_in(
            &scanner,
            &(format.holding)(&text_starting_with(MARKS_OF_THE_SECOND[0], 300)),
        );
        let named = named_in_a_sample_alone(format.name);
        assert_eq!(
            seen.named.len(),
            named.len(),
            "{}: {:?}",
            format.name,
            seen.named
        );
        assert_eq!(seen.detections.len(), 1, "{}", format.name);
    }
}

#[test]
fn each_pair_is_stated_by_one_of_its_two_formats_and_differs_from_the_rule() {
    let named = |name: &str| FORMATS.iter().find(|format| format.name == name).unwrap();
    for format in FORMATS {
        for pair in format.beside_others.pairs {
            assert!([pair.first, pair.second].contains(&format.name), "{pair:?}");
            let by_the_rule = unread_behind_by_the_rule(
                named(pair.first),
                named(pair.second),
                SecondStands::BehindOtherBytes,
            );
            assert_ne!(by_the_rule.is_some(), pair.unread.is_some(), "{pair:?}");
        }
    }
}

#[test]
fn each_known_limit_has_its_page() {
    for format in FORMATS {
        let limits = &format.beside_others;
        for page in limits
            .pairs
            .iter()
            .filter_map(|pair| pair.unread)
            .chain(limits.unread_behind_another)
            .chain(limits.read_only_at_the_end)
        {
            assert!(
                workspace_root().join(page).is_file(),
                "{}: {page}",
                format.name
            );
        }
    }
}

#[test]
fn each_file_of_samples_is_put_beside_the_others() {
    let listed: BTreeSet<String> = FORMATS
        .iter()
        .map(|format| format.name.to_owned())
        .collect();
    assert_eq!(listed.len(), FORMATS.len(), "a name stands twice");
    let samples = workspace_root().join("acceptance/tests/samples");
    for file in std::fs::read_dir(samples).unwrap() {
        let path = file.unwrap().path();
        let name = path.file_stem().unwrap().to_str().unwrap();
        assert!(
            name == "mod" || listed.contains(name),
            "{name} is not in FORMATS"
        );
    }
}
