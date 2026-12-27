#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

#[path = "../../../acceptance/src/bzip2_files.rs"]
#[allow(dead_code)]
mod bzip2_files;
#[path = "../../../acceptance/src/nullsoft_installers.rs"]
#[allow(dead_code)]
mod nullsoft_installers;
#[path = "modules/one_format_scans.rs"]
#[allow(dead_code)]
mod one_format_scans;
#[path = "../../../acceptance/src/prefix_code_lengths.rs"]
#[allow(dead_code)]
mod prefix_code_lengths;

use debar_formats::NULLSOFT_INSTALLERS;
use debar_scan::Limits;
use nullsoft_installers::{MARK, Method, installer, solid_installer};
use one_format_scans::{OneFormat, Scanned};

const INSTALLERS: OneFormat = OneFormat {
    modules: &[&NULLSOFT_INSTALLERS],
    for_any_kind: &[],
    typed_by: (4, MARK),
};
const DAMAGED: &str = "DamagedStructure";
const FILES: [&[u8]; 5] = [
    b"a header block of an installer",
    b"the first file of an installer",
    b"the second file of an installer",
    b"the third file of an installer",
    b"the fourth file of an installer",
];
const METHODS: [Method; 4] = [
    Method::Deflate,
    Method::DeflateStoredWithComplements,
    Method::Bzip2,
    Method::USUAL_LZMA,
];

fn scanned(installer: &[u8], limits: &Limits) -> Scanned {
    INSTALLERS.scanned_within(installer, limits)
}

#[test]
fn a_limit_that_ends_the_walk_of_a_sound_installer_is_named_and_no_damage_is() {
    let every_object = u64::try_from(2 * FILES.len()).unwrap();
    let mut wrong = Vec::new();
    for method in METHODS {
        for (named, bytes) in [
            ("in one stream", solid_installer(&FILES, method).unwrap()),
            ("block by block", installer(&FILES, method).unwrap()),
        ] {
            assert!(scanned(&bytes, &Limits::default()).is_silent());
            for most_files in 1..every_object {
                let limits = Limits {
                    most_files: Some(most_files),
                    ..Limits::default()
                };
                let seen = scanned(&bytes, &limits).named();
                let every_file_is_scanned = seen.is_empty();
                let names_the_limit = seen.contains(&"MostFiles".to_owned());
                if seen.contains(&DAMAGED.to_owned()) || !(every_file_is_scanned || names_the_limit)
                {
                    wrong.push(format!(
                        "{method:?} {named}, {most_files} objects: {seen:?}"
                    ));
                }
            }
        }
    }
    assert_eq!(wrong, Vec::<String>::new());
}

#[test]
fn damage_in_front_of_where_a_limit_ends_the_walk_is_named_beside_it() {
    let limits = Limits {
        most_files: Some(3),
        ..Limits::default()
    };
    let whole = solid_installer(&FILES, Method::DeflateStoredWithComplements).unwrap();
    let mut cut_short = whole;
    let without_its_last_file = cut_short.len() - 40;
    cut_short.truncate(without_its_last_file);
    let seen = scanned(&cut_short, &limits).named();
    assert!(seen.contains(&DAMAGED.to_owned()), "{seen:?}");
    assert!(seen.contains(&"MostFiles".to_owned()), "{seen:?}");
}
