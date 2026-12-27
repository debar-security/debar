#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

#[path = "../../../acceptance/src/bzip2_files.rs"]
#[allow(dead_code)]
mod bzip2_files;
#[path = "../../../acceptance/src/hostile_nullsoft_installers.rs"]
#[allow(dead_code)]
mod hostile_nullsoft_installers;
#[path = "../../../acceptance/src/nullsoft_installers.rs"]
#[allow(dead_code)]
mod nullsoft_installers;
#[path = "../../../acceptance/src/prefix_code_lengths.rs"]
#[allow(dead_code)]
mod prefix_code_lengths;
#[path = "modules/walked_between_parts.rs"]
#[allow(dead_code)]
mod walked_between_parts;

use debar_formats::{ContentBeingScanned, Limit, NULLSOFT_INSTALLERS};
use debar_image::ObjectKind;
use hostile_nullsoft_installers::hostile_installers;
use nullsoft_installers::{Method, installer, solid_installer};
use walked_between_parts::{
    Module, PartSeen, Walked, measured_alone, walked_with_its_accounts_within, walked_within,
};

const NSIS: Module = (&NULLSOFT_INSTALLERS, ObjectKind::NullsoftInstaller, None);
const HELD_BY_AN_INSTALLER: usize = 8 * 1024;
const HEADER: &[u8] = b"a header block of an installer";
const LAST: &[u8] = b"the last file of an installer";
const METHODS: [(&str, Method); 7] = [
    ("deflate", Method::Deflate),
    (
        "deflate stored by lengths",
        Method::DeflateStoredByLengthsAlone,
    ),
    (
        "deflate stored with complements",
        Method::DeflateStoredWithComplements,
    ),
    ("bzip2", Method::Bzip2),
    ("LZMA", Method::USUAL_LZMA),
    (
        "LZMA behind a byte",
        Method::LzmaBehindAFilterByte { is_filtered: false },
    ),
    (
        "filtered LZMA",
        Method::LzmaBehindAFilterByte { is_filtered: true },
    ),
];

fn text(length: usize) -> Vec<u8> {
    (0u32..)
        .flat_map(|line| {
            format!("line {line} of {}\n", line.wrapping_mul(2_654_435_761)).into_bytes()
        })
        .take(length)
        .collect()
}

fn installers_of(files: usize, length: usize) -> Vec<(String, Vec<u8>)> {
    let contents: Vec<Vec<u8>> = (0..files)
        .map(|number| [format!("file {number} ").as_bytes(), &text(length)].concat())
        .collect();
    let all: Vec<&[u8]> = std::iter::once(HEADER)
        .chain(contents.iter().map(Vec::as_slice))
        .chain([LAST])
        .collect();
    METHODS
        .into_iter()
        .flat_map(|(name, method)| {
            [
                (format!("solid in {name}"), solid_installer(&all, method)),
                (format!("block by block in {name}"), installer(&all, method)),
            ]
        })
        .map(|(name, made)| (format!("{name}, {files} files of {length}"), made.unwrap()))
        .collect()
}

fn every_file_once(walked: &Walked) -> Vec<PartSeen> {
    let mut parts = walked.parts.clone();
    parts.sort_unstable();
    parts.dedup();
    parts
}

fn names_what_it_left_out(walked: &Walked) -> bool {
    [Limit::RegeneratedReadingMemory, Limit::ExtraSize]
        .iter()
        .any(|limit| walked.limits.contains(limit))
}

#[test]
fn an_installer_holds_nothing_between_its_files_that_no_bound_counts() {
    let _alone = measured_alone();
    for (files, length) in [(3, 100), (3, 40_000), (2, 1_500_000), (300, 10)] {
        for (name, file) in installers_of(files, length) {
            for being_scanned in [ContentBeingScanned::Required, ContentBeingScanned::Extra] {
                let walked =
                    walked_with_its_accounts_within(NSIS, file.clone(), None, being_scanned);

                walked.holds_uncharged_at_most(HELD_BY_AN_INSTALLER, &name);
                assert!(walked.holds(LAST), "{name}: {:?}", walked.limits);
                assert!(!names_what_it_left_out(&walked), "{name}");
            }
        }
    }
}

#[test]
fn a_hostile_installer_holds_nothing_between_its_files_that_no_bound_counts() {
    let _alone = measured_alone();
    for hostile in hostile_installers(50_000).unwrap() {
        let installer = hostile.bytes[hostile.bytes_ahead..].to_vec();

        let walked = walked_within(NSIS, installer, None);

        walked.holds_uncharged_at_most(HELD_BY_AN_INSTALLER, hostile.named);
    }
}

#[test]
fn files_an_installer_leaves_out_for_want_of_memory_are_named_and_the_others_handed_on() {
    let _alone = measured_alone();
    for (files, length) in [(3, 100), (3, 40_000), (2, 1_500_000)] {
        for (name, file) in installers_of(files, length) {
            let whole = every_file_once(&walked_within(NSIS, file.clone(), None));
            let mut some_file_was_left_out = false;
            let mut most = 0u64;
            loop {
                let walked = walked_within(NSIS, file.clone(), Some(most));

                let walked_files = every_file_once(&walked);
                assert!(
                    names_what_it_left_out(&walked) || walked_files == whole,
                    "{name} within {most}: {:?}",
                    walked.limits
                );
                walked.holds_uncharged_at_most(HELD_BY_AN_INSTALLER, &name);
                some_file_was_left_out |= walked_files != whole;
                if !names_what_it_left_out(&walked) {
                    break;
                }
                most += 1 + most / 8;
            }
            assert!(
                some_file_was_left_out || name.starts_with("block by block"),
                "{name}"
            );
        }
    }
}
