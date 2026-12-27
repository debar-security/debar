#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::panic)]

use acceptance::produced_bytes::{NONE_HELD, UNBOUNDED, first_difference, seen_by_signatures};
use acceptance::{compile, scratch_directory, write_file};

const FILE_TYPES: &str = "1:0:cafebabe0000000?:Universal Binary:CL_TYPE_ANY:CL_TYPE_MACHO_UNIBIN\n";
const NO_MATCH: &str = "Test.Absent:0:*:6e6f2066696c6520686f6c647320746869732074657874\n";
const FIRST_SLICE_AT: u32 = 28;
const END_OF_AN_ARCHIVE_DAMAGED: &[u8] =
    b"\0\xff\xfePK\x05\x06\xff\xff\x07\0\0\xff\xff%\x01\0\xfe\xf5\xff\xff\xff\xff\xff\xff]\xed\xed\xff";
const END_OF_AN_ARCHIVE_THAT_STARTS_OUTSIDE: &[u8] =
    b"\0\xff\xfePK\x05\xfePK\x05\x06\0\0\xfe\x05\x06\0\0\xfe\x08\0\0\0\x08\0\0\0\x01\0";

fn universal_binary_of_one_slice(slice: &[u8]) -> Vec<u8> {
    let words = [
        0xcafe_babe,
        1,
        0,
        0,
        FIRST_SLICE_AT,
        u32::try_from(slice.len()).unwrap(),
        0,
    ];
    let header: Vec<u8> = words
        .iter()
        .flat_map(|word: &u32| word.to_be_bytes())
        .collect();
    [header.as_slice(), slice].concat()
}

#[test]
fn what_a_slice_searched_is_known_when_no_produced_bytes_are_held() {
    let directory = scratch_directory("slices-with-no-bytes-held").unwrap();
    let databases = directory.join("databases");
    std::fs::create_dir(&databases).unwrap();
    write_file(&databases.join("types.ftm"), FILE_TYPES.as_bytes()).unwrap();
    write_file(&databases.join("local.ndb"), NO_MATCH.as_bytes()).unwrap();
    let compiled = compile(&databases, &directory, "loose").unwrap();

    for (name, slice, limits_named) in [
        ("damaged", END_OF_AN_ARCHIVE_DAMAGED, 1),
        ("starts-outside", END_OF_AN_ARCHIVE_THAT_STARTS_OUTSIDE, 0),
    ] {
        let input = directory.join(name);
        write_file(&input, &universal_binary_of_one_slice(slice)).unwrap();

        let unbounded = seen_by_signatures(&compiled.image, &input, UNBOUNDED).unwrap();
        let none_held = seen_by_signatures(&compiled.image, &input, NONE_HELD).unwrap();

        let named = unbounded
            .iter()
            .filter(|line| line["sight"] == "limit")
            .count();
        assert_eq!(named, limits_named, "{name}: {unbounded:?}");
        if let Some(difference) = first_difference(&unbounded, &none_held) {
            panic!("{name}: {difference}");
        }
    }
}
