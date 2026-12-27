#![forbid(unsafe_code)]

use std::path::Path;

use debar_formats::{BUILT_IN_MODULES, FORMATS, Format, FormatModule};
use debar_image::ObjectKind;
use debar_platform::filesystem::read_file;

fn claimed_by(modules: &[&dyn FormatModule]) -> Vec<ObjectKind> {
    let mut claimed: Vec<ObjectKind> = modules
        .iter()
        .flat_map(|module| module.kinds().iter().copied())
        .collect();
    claimed.sort_unstable();
    claimed.dedup();
    claimed
}

const OPENED_FORMATS_WITHOUT_SAMPLES: &[&str] = &[
    "gzip",
    "bzip2",
    "xz",
    "any_partition",
    "hfs_plus",
    "partition_tables",
    "mach_o_universal",
    "ole2_behind_its_size",
    "pdf",
    "flash",
    "rtf",
    "riff",
    "active_mime",
    "html",
    "mail",
    "plain_text",
    "windows_executables",
];

#[test]
fn no_two_formats_hold_the_same_kind() {
    let mut held: Vec<ObjectKind> = FORMATS
        .iter()
        .flat_map(|format| [format.kinds, format.found_inside].concat())
        .collect();
    held.sort_unstable();

    let twice: Vec<&[ObjectKind]> = held.windows(2).filter(|pair| pair[0] == pair[1]).collect();

    assert_eq!(twice, Vec::<&[ObjectKind]>::new());
}

#[test]
fn an_opened_format_holds_exactly_the_kinds_its_modules_open() {
    for format in FORMATS.iter().filter(|format| !format.opened_by.is_empty()) {
        let mut kinds = format.kinds.to_vec();
        kinds.sort_unstable();

        assert_eq!(kinds, claimed_by(format.opened_by));
    }
}

#[test]
fn no_module_opens_a_kind_of_a_format_not_opened_or_one_only_found_inside() {
    let claimed = claimed_by(BUILT_IN_MODULES);
    let left = |format: &Format| {
        if format.opened_by.is_empty() {
            [format.kinds, format.found_inside].concat()
        } else {
            format.found_inside.to_vec()
        }
    };
    for kind in FORMATS.iter().flat_map(left) {
        assert!(!claimed.contains(&kind), "{kind:?}");
    }
}

#[test]
fn each_format_has_the_name_of_its_file_and_no_two_share_one() {
    let mut names: Vec<&str> = FORMATS.iter().map(|format| format.name).collect();
    names.sort_unstable();
    names.dedup();

    assert_eq!(names.len(), FORMATS.len());
    for name in names {
        let source = Path::new(env!("CARGO_MANIFEST_DIR")).join(format!("src/{name}.rs"));
        assert!(read_file(&source).is_ok(), "{name}");
    }
}

#[test]
fn each_format_debar_opens_has_samples_to_put_beside_the_others_or_is_known_to_lack_them() {
    let samples = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../acceptance/tests/samples");
    let without_samples: Vec<&str> = FORMATS
        .iter()
        .filter(|format| !format.opened_by.is_empty())
        .map(|format| format.name)
        .filter(|name| !samples.join(format!("{name}.rs")).is_file())
        .collect();
    assert_eq!(without_samples, OPENED_FORMATS_WITHOUT_SAMPLES);
}
