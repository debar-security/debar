#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

#[path = "../../../acceptance/tests/builders/default_password_document.rs"]
#[allow(dead_code)]
mod default_password_document;
#[path = "modules/walked_between_parts.rs"]
#[allow(dead_code)]
mod walked_between_parts;

use debar_formats::{ContentBeingScanned, Limit, OLE2_DOCUMENTS};
use debar_image::ObjectKind;
use default_password_document::{Information, Layout, document, package, package_stating};
use walked_between_parts::{
    Module, PartSeen, Walked, measured_alone, walked_with_its_accounts_within, walked_within,
};

const OLE2: Module = (&OLE2_DOCUMENTS, ObjectKind::Ole2, None);
const INFORMATION: &str = "EncryptionInfo";
const PACKAGE: &str = "EncryptedPackage";
const HELD_BY_A_PROTECTED_DOCUMENT: usize = 12 * 1024;
const LARGER_THAN_A_SMALL_STREAM: usize = 5_000;

fn text(name: usize, length: usize) -> Vec<u8> {
    (0u32..)
        .flat_map(|line| format!("{name} line {line}\n").into_bytes())
        .take(length)
        .collect()
}

fn information_salted_with(salt: u8) -> Vec<u8> {
    let salted = Information {
        salt: [salt; 16],
        ..Information::default()
    };
    salted.bytes()
}

fn documents_holding(packages: usize, length: usize) -> Vec<(String, Vec<u8>)> {
    let contents: Vec<Vec<u8>> = (0..packages).map(|name| text(name, length)).collect();
    let stated: Vec<Vec<u8>> = contents
        .iter()
        .flat_map(|plain| [package(plain), package_stating(100, plain)])
        .collect();
    let information = Information::default().bytes();
    let salted: Vec<Vec<u8>> = (1..=7).map(information_salted_with).collect();
    let packages: Vec<(&str, &[u8])> = stated
        .iter()
        .map(|package| (PACKAGE, package.as_slice()))
        .collect();
    let one_key = [
        vec![(INFORMATION, information.as_slice())],
        packages.clone(),
    ]
    .concat();
    let many_keys: Vec<(&str, &[u8])> = salted
        .iter()
        .map(|salted| (INFORMATION, salted.as_slice()))
        .chain(one_key.iter().copied())
        .collect();
    let read_two_ways = Layout {
        stated_cutoff: 1_000_000,
        ..Layout::default()
    };
    [
        ("one key", document(&one_key)),
        ("eight keys", document(&many_keys)),
        ("another cutoff", read_two_ways.document(&one_key)),
        (
            "eight keys and another cutoff",
            read_two_ways.document(&many_keys),
        ),
    ]
    .map(|(name, bytes)| {
        let packages = contents.len();
        (format!("{name}, {packages} packages of {length}"), bytes)
    })
    .into()
}

fn each_part_once(walked: &Walked) -> Vec<PartSeen> {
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
fn a_protected_document_holds_nothing_between_its_packages_that_no_bound_counts() {
    let _alone = measured_alone();
    let documents = [(200, LARGER_THAN_A_SMALL_STREAM), (1, 400_000), (1, 300)]
        .map(|(packages, length)| (length, documents_holding(packages, length)));
    for (length, documents) in documents {
        for (name, file) in documents {
            for being_scanned in [ContentBeingScanned::Required, ContentBeingScanned::Extra] {
                let walked =
                    walked_with_its_accounts_within(OLE2, file.clone(), None, being_scanned);

                walked.holds_uncharged_at_most(HELD_BY_A_PROTECTED_DOCUMENT, &name);
                assert!(
                    walked.holds(&text(0, length)),
                    "{name}: {:?}",
                    walked.limits
                );
            }
        }
    }
}

#[test]
fn a_package_left_out_for_want_of_memory_is_named_and_the_others_are_handed_on() {
    let _alone = measured_alone();
    for (packages, length) in [(1, 300), (1, LARGER_THAN_A_SMALL_STREAM)] {
        for (name, file) in documents_holding(packages, length) {
            let whole = each_part_once(&walked_within(OLE2, file.clone(), None));
            let mut some_part_was_left_out = false;
            for most in (0..12 * 1024).step_by(64) {
                let walked = walked_within(OLE2, file.clone(), Some(most));

                let parts = each_part_once(&walked);
                assert!(
                    names_what_it_left_out(&walked) || parts == whole,
                    "{name} within {most}: {:?}",
                    walked.limits
                );
                some_part_was_left_out |= parts != whole;
            }
            let walked = walked_within(OLE2, file, Some(1 << 20));
            assert!(some_part_was_left_out, "{name}");
            assert_eq!(each_part_once(&walked), whole, "{name}");
            assert!(walked.limits.is_empty(), "{name}: {:?}", walked.limits);
        }
    }
}
