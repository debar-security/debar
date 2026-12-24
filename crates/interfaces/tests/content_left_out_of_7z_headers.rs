#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

#[path = "modules/scans_by_one_module.rs"]
#[allow(dead_code)]
mod scans_by_one_module;
#[path = "../../../acceptance/src/seven_zip_archive.rs"]
#[allow(dead_code)]
mod seven_zip_archive;

use debar_formats::{Limit, SEVEN_ZIP_ARCHIVES};
use debar_scan::ScanTime;
use scans_by_one_module::scanned_by;
use seven_zip_archive::{
    Archive, BesideThePackedHeader, Entry, Folder, Method, crc32, seven_zip_archive, start_header,
};

const NOT_HANDED_ON: &str = "Content(\"content-found-and-not-handed-on\")";
const DAMAGED: &str = "DamagedStructure";
const CONTENTS: &[u8] = b"the contents of the one file this archive lists";
const HIDDEN: &[u8] = b"content that is no part of the file list";
const START_HEADER_BYTES: usize = 32;
const CHECK: u8 = 0x0a;
const COMMENT: u8 = 0x16;
const DUMMY: u8 = 0x19;
const NEVER_ASSIGNED: u8 = 0x42;
const EMPTY_STREAM: u8 = 0x0e;
const ANTI_ITEMS: u8 = 0x10;
const CREATED: u8 = 0x12;
const ACCESSED: u8 = 0x13;
const MODIFIED: u8 = 0x14;
const ATTRIBUTES: u8 = 0x15;
const START_POSITIONS: u8 = 0x18;
const COPY: &[u8] = &[1, 1, 0];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Place {
    AmongTheArchivesProperties,
    BeforeThePackSizes,
    AfterThePackSizes,
    BeforeTheFolders,
    BeforeTheUnpackSizes,
    AfterTheUnpackSizes,
    BeforeTheFileSizes,
    AfterTheFileSizes,
    AmongTheFiles,
    AfterTheEnd,
}

const PLACES_OF_PROPERTIES: [Place; 9] = [
    Place::AmongTheArchivesProperties,
    Place::BeforeThePackSizes,
    Place::AfterThePackSizes,
    Place::BeforeTheFolders,
    Place::BeforeTheUnpackSizes,
    Place::AfterTheUnpackSizes,
    Place::BeforeTheFileSizes,
    Place::AfterTheFileSizes,
    Place::AmongTheFiles,
];

fn byte(length: usize) -> u8 {
    let byte = u8::try_from(length).unwrap();
    assert!(byte < 0x80);
    byte
}

fn property(id: u8, data: &[u8]) -> Vec<u8> {
    [&[id, byte(data.len())], data].concat()
}

fn header_of(folder: &[u8], place: Place, addition: &[u8]) -> Vec<u8> {
    let at = |asked: Place| if asked == place { addition } else { b"" };
    let length = byte(CONTENTS.len());
    let mut header = vec![1];
    if place == Place::AmongTheArchivesProperties {
        header.push(2);
        header.extend_from_slice(addition);
        header.push(0);
    }
    let name = [0, b'a', 0, 0, 0];
    let checked_by_its_folder =
        place == Place::AfterTheUnpackSizes && addition.first() == Some(&CHECK);
    let files_check = if checked_by_its_folder {
        Vec::new()
    } else {
        [&[CHECK, 1][..], &crc32(CONTENTS).to_le_bytes()].concat()
    };
    for part in [
        &[4, 6, 0, 1][..],
        at(Place::BeforeThePackSizes),
        &[9, length],
        at(Place::AfterThePackSizes),
        &[0, 7],
        at(Place::BeforeTheFolders),
        &[0x0b, 1, 0],
        folder,
        at(Place::BeforeTheUnpackSizes),
        &[0x0c, length],
        at(Place::AfterTheUnpackSizes),
        &[0, 8],
        at(Place::BeforeTheFileSizes),
        &files_check,
        at(Place::AfterTheFileSizes),
        &[0, 0, 5, 1],
        &property(0x11, &name),
        at(Place::AmongTheFiles),
        &[0, 0],
        at(Place::AfterTheEnd),
    ] {
        header.extend_from_slice(part);
    }
    header
}

fn archives_with(header: &[u8]) -> [Vec<u8>; 2] {
    let archive = Archive::new(
        &[Folder::of(Method::Copy)],
        vec![Entry::file("a", CONTENTS, 0)],
    )
    .with_the_header(header.to_vec());
    let packed = archive.clone().with_an_encoded_header(Method::Lzma);
    [archive, packed].map(|archive| seven_zip_archive(&archive).unwrap().bytes)
}

fn named_in(archive: &[u8]) -> Vec<String> {
    let report = scanned_by(&SEVEN_ZIP_ARCHIVES, archive, None);
    let limits = report
        .limits
        .iter()
        .map(|event| format!("{:?}", event.limit));
    report
        .not_scanned
        .iter()
        .map(|left| format!("{:?}", left.what))
        .chain(limits)
        .collect()
}

fn assert_named(header: &[u8], said: &str) {
    for archive in archives_with(header) {
        assert_eq!(named_in(&archive), [NOT_HANDED_ON], "{said}");
    }
}

fn assert_nothing_is_named(header: &[u8], said: &str) {
    for archive in archives_with(header) {
        assert_eq!(named_in(&archive), Vec::<String>::new(), "{said}");
    }
}

#[test]
fn a_property_debar_does_not_know_is_named_wherever_the_header_holds_it() {
    for place in PLACES_OF_PROPERTIES {
        assert_nothing_is_named(&header_of(COPY, place, b""), "nothing added");
        for id in [COMMENT, NEVER_ASSIGNED, DUMMY] {
            let header = header_of(COPY, place, &property(id, HIDDEN));
            assert_named(&header, &format!("{place:?} {id:#x}"));
        }
        let ids_alone = b"content".map(|id| property(id, b"")).concat();
        assert_named(&header_of(COPY, place, &ids_alone), &format!("{place:?}"));
    }
}

#[test]
fn padding_of_one_repeated_byte_is_not_content_and_padding_spelling_it_out_is() {
    let padding = [0, 1, 7, 100].map(|length| property(DUMMY, &vec![0; length]));
    let spelling: Vec<u8> = HIDDEN
        .iter()
        .flat_map(|byte| property(DUMMY, &[*byte]))
        .collect();
    for place in PLACES_OF_PROPERTIES {
        let header = header_of(COPY, place, &padding.concat());
        assert_nothing_is_named(&header, &format!("{place:?}"));
        assert_named(&header_of(COPY, place, &spelling), &format!("{place:?}"));
    }
    let after = header_of(COPY, Place::AfterTheEnd, &[0; 100]);
    assert_nothing_is_named(&after, "zeros after the end");
}

#[test]
fn bytes_after_the_end_of_the_header_are_named() {
    for hidden in [HIDDEN, b"ab"] {
        assert_named(&header_of(COPY, Place::AfterTheEnd, hidden), "after");
    }
}

#[test]
fn bytes_after_the_end_of_the_header_that_unpacks_another_are_named() {
    let archive = Archive::new(
        &[Folder::of(Method::Copy)],
        vec![Entry::file("a", CONTENTS, 0)],
    )
    .with_an_encoded_header(Method::Lzma);
    let written = seven_zip_archive(&archive).unwrap();
    let data = &written.bytes[START_HEADER_BYTES..written.header.start];
    let header = &written.bytes[written.header.clone()];
    let offset = u64::try_from(data.len()).unwrap();
    for (added, expected) in [
        (HIDDEN, vec![NOT_HANDED_ON]),
        (&[0; 40], vec![]),
        (b"", vec![]),
    ] {
        let header = [header, added].concat();
        let archive = [&start_header(offset, &header), data, &header].concat();
        assert_eq!(named_in(&archive), expected, "{added:?}");
    }
    let beside = BesideThePackedHeader::AnotherStream(HIDDEN.to_vec());
    let archive = archive.with_an_encoded_header_beside(Method::Lzma, beside);
    let archive = seven_zip_archive(&archive).unwrap().bytes;
    assert_eq!(named_in(&archive), [NOT_HANDED_ON]);
}

#[test]
fn what_every_7_zip_version_writes_of_a_file_is_its_list() {
    let time = [&[1, 0][..], &[7; 8]].concat();
    let no_time = [0, 0, 0];
    let attributes = [1, 0, 0x20, 0x80, 0xa4, 0x81];
    let all = [
        property(DUMMY, &[0; 3]),
        property(CREATED, &time),
        property(ACCESSED, &time),
        property(MODIFIED, &time),
        property(START_POSITIONS, &time),
        property(ATTRIBUTES, &attributes),
        property(DUMMY, &[0; 5]),
    ]
    .concat();
    assert_nothing_is_named(&header_of(COPY, Place::AmongTheFiles, &all), "all");
    for id in [CREATED, ACCESSED, MODIFIED, START_POSITIONS, ATTRIBUTES] {
        let header = header_of(COPY, Place::AmongTheFiles, &property(id, &no_time));
        assert_nothing_is_named(&header, &format!("{id:#x}, no file's"));
    }
    let anti_item = [property(EMPTY_STREAM, &[0]), property(ANTI_ITEMS, &[])].concat();
    let header = header_of(COPY, Place::AmongTheFiles, &anti_item);
    assert_nothing_is_named(&header, "no anti-item");
}

#[test]
fn a_value_the_list_gives_twice_or_beyond_its_files_is_named() {
    let time = [&[1, 0][..], &[7; 8]].concat();
    let attributes = [1, 0, 0x20, 0x80, 0xa4, 0x81];
    for (id, value) in [
        (CREATED, &time[..]),
        (ACCESSED, &time),
        (MODIFIED, &time),
        (START_POSITIONS, &time),
        (ATTRIBUTES, &attributes),
        (ANTI_ITEMS, b""),
    ] {
        let twice = property(id, value).repeat(2);
        assert_named(
            &header_of(COPY, Place::AmongTheFiles, &twice),
            &format!("{id:#x} twice"),
        );
    }
    for id in [CREATED, ACCESSED, START_POSITIONS, ANTI_ITEMS] {
        let value = if id == ANTI_ITEMS { &[][..] } else { &time };
        for longer in [&[value, HIDDEN].concat()[..], HIDDEN] {
            assert_named(
                &header_of(COPY, Place::AmongTheFiles, &property(id, longer)),
                &format!("{id:#x} beyond its files"),
            );
        }
    }
    let check = [&[CHECK, 1][..], &crc32(CONTENTS).to_le_bytes()].concat();
    for place in [
        Place::AfterThePackSizes,
        Place::AfterTheUnpackSizes,
        Place::AfterTheFileSizes,
    ] {
        let once = header_of(COPY, place, &check);
        if place != Place::AfterTheFileSizes {
            assert_nothing_is_named(&once, &format!("checks {place:?}"));
        }
        let twice = header_of(COPY, place, &check.repeat(2));
        assert_named(&twice, &format!("checks again {place:?}"));
    }
    let counts = [0x0d, 1].repeat(2);
    let header = header_of(COPY, Place::BeforeTheFileSizes, &counts);
    assert_named(&header, "counts of streams twice");
}

#[test]
fn a_coder_that_holds_more_than_its_method_takes_is_named() {
    let with_properties = [&[1, 0x21, 0, byte(HIDDEN.len())][..], HIDDEN].concat();
    let more = header_of(&with_properties, Place::AfterTheEnd, b"");
    assert_named(&more, "properties of a stored folder");
    let instead = [&[1, 0x81, 0, 0x21, 0, byte(HIDDEN.len())][..], HIDDEN].concat();
    let header = header_of(&instead, Place::AfterTheEnd, b"");
    assert_named(&header, "another description of the coder");
}

#[test]
fn a_stream_the_header_counts_and_no_file_takes_is_named() {
    let written = |counts: u8, sizes: &[u8]| {
        let counted = [&[0x0d, counts, 9][..], sizes].concat();
        let mut header = header_of(COPY, Place::BeforeTheFileSizes, &counted);
        let checks = [&[CHECK, 1][..], &crc32(CONTENTS).to_le_bytes()].concat();
        let at = header
            .windows(checks.len())
            .position(|bytes| bytes == checks)
            .unwrap();
        let more = usize::from(counts - 1);
        header.splice(
            at + checks.len()..at + checks.len(),
            HIDDEN[..more * 4].iter().copied(),
        );
        header
    };
    assert_nothing_is_named(&header_of(COPY, Place::AfterTheEnd, b""), "one stream");
    let length = byte(CONTENTS.len());
    assert_named(&written(3, &[length, 0]), "two more streams of no bytes");
}

const LZMA2_CODER: &[u8] = &[0x21, 0x21, 1, 16];
const ENCRYPTED: &[u8] = &[0x24, 6, 0xf1, 7, 1, 1, 0x13];
const BZIP2_CODER: &[u8] = &[3, 4, 2, 2];
const DEFLATE_CODER: &[u8] = &[3, 4, 1, 8];
const DELTA_FILTER: &[u8] = &[0x21, 3, 1, 1];
const UNKNOWN_CODER: &[u8] = &[4, 4, 0xf7, 0x11, 1];
const BOUND_IN_A_CHAIN: [[u8; 2]; 2] = [[1, 0], [2, 1]];

struct FolderOfNothing<'c> {
    coders: &'c [&'c [u8]],
    unpack_sizes: &'c [u8],
    packed: &'c [u8],
}

fn an_empty_file_beside(folders: &[FolderOfNothing<'_>]) -> Vec<u8> {
    let data: Vec<u8> = folders
        .iter()
        .flat_map(|folder| folder.packed.to_vec())
        .collect();
    let mut header = vec![1, 4, 6, 0, byte(folders.len()), 9];
    header.extend(folders.iter().map(|folder| byte(folder.packed.len())));
    header.extend_from_slice(&[0, 7, 0x0b, byte(folders.len()), 0]);
    for folder in folders {
        header.push(byte(folder.coders.len()));
        header.extend(folder.coders.concat());
        header.extend(BOUND_IN_A_CHAIN[..folder.coders.len() - 1].concat());
    }
    header.push(0x0c);
    header.extend(
        folders
            .iter()
            .flat_map(|folder| folder.unpack_sizes.to_vec()),
    );
    header.extend_from_slice(&[0, 8, 0x0d]);
    header.extend(vec![0; folders.len()]);
    header.extend_from_slice(&[0, 0, 5, 1]);
    header.extend(property(EMPTY_STREAM, &[0x80]));
    header.extend(property(0x0f, &[0x80]));
    header.extend(property(0x11, &[0, b'a', 0, 0, 0]));
    header.extend_from_slice(&[0, 0]);
    let offset = u64::try_from(data.len()).unwrap();
    [&start_header(offset, &header), &data[..], &header].concat()
}

#[test]
fn an_empty_stream_debar_does_not_decode_is_no_loss_and_anything_more_is_named() {
    const BYTES: &[u8] = b"0123456789abcdefghijklmnopqrstuvwxyz";
    for (coders, unpack_sizes, takes) in [
        (&[ENCRYPTED, LZMA2_CODER][..], &[1, 0][..], 16),
        (&[ENCRYPTED, BZIP2_CODER], &[14, 0], 16),
        (&[ENCRYPTED, LZMA2_CODER, DELTA_FILTER], &[1, 0, 0], 16),
        (&[ENCRYPTED], &[0], 0),
        (&[BZIP2_CODER], &[0], 14),
        (&[DEFLATE_CODER], &[0], 5),
        (&[LZMA2_CODER, DELTA_FILTER], &[0, 0], 1),
    ] {
        let named_with = |unpack_sizes, length: usize, folders| {
            let folder = || FolderOfNothing {
                coders,
                unpack_sizes,
                packed: &BYTES[..length],
            };
            let folders: Vec<_> = std::iter::repeat_with(folder).take(folders).collect();
            named_in(&an_empty_file_beside(&folders))
        };
        assert_eq!(
            named_with(unpack_sizes, takes, 1),
            Vec::<String>::new(),
            "{coders:?}"
        );
        assert_eq!(
            named_with(unpack_sizes, takes + 1, 1),
            [NOT_HANDED_ON],
            "{coders:?}"
        );
        assert_eq!(
            named_with(unpack_sizes, takes, 3),
            Vec::<String>::new(),
            "{coders:?}, a folder for each of three files"
        );
        let declaring_more: Vec<u8> = unpack_sizes.iter().map(|_| 99).collect();
        assert_eq!(
            named_with(&declaring_more, takes, 1),
            [NOT_HANDED_ON],
            "{coders:?}"
        );
    }
    let unknown = FolderOfNothing {
        coders: &[UNKNOWN_CODER],
        unpack_sizes: &[0],
        packed: b"",
    };
    assert_eq!(named_in(&an_empty_file_beside(&[unknown])), [NOT_HANDED_ON]);
}

fn an_empty_file_beside_a_folder(
    packed_lengths: &[u8],
    folder: &[&[u8]],
    unpack_sizes: &[u8],
    streams_of_folders: &[u8],
) -> Vec<u8> {
    const PACKED: &[u8] = b"0123456789abcdefghijklmnopqrstuvwxyz";
    let packed: usize = packed_lengths.iter().copied().map(usize::from).sum();
    let mut header = vec![1, 4];
    if !packed_lengths.is_empty() {
        header.extend_from_slice(&[6, 0, byte(packed_lengths.len()), 9]);
        header.extend_from_slice(packed_lengths);
        header.push(0);
    }
    header.extend_from_slice(&[7, 0x0b, 1, 0]);
    header.extend(folder.concat());
    header.push(0x0c);
    header.extend_from_slice(unpack_sizes);
    header.push(0);
    header.extend_from_slice(streams_of_folders);
    header.extend_from_slice(&[0, 5, 1]);
    header.extend(property(EMPTY_STREAM, &[0x80]));
    header.extend(property(0x0f, &[0x80]));
    header.extend(property(0x11, &[0, b'a', 0, 0, 0]));
    header.extend_from_slice(&[0, 0]);
    let start = start_header(u64::try_from(packed).unwrap(), &header);
    [&start, &PACKED[..packed], &header].concat()
}

const NO_STREAM_OF_THE_FOLDER: &[u8] = &[8, 0x0d, 0, 0];
const COPY_CODER: &[u8] = &[1, 0];
const X86_FILTER: &[u8] = &[4, 3, 3, 1, 3];
const FOUR_STREAMS_CODER: &[u8] = &[0x14, 3, 3, 1, 0x1b, 4, 1];

#[test]
fn a_folder_of_nothing_whose_streams_do_not_join_up_is_named() {
    let two = |bound: &'static [u8]| vec![&[2][..], COPY_CODER, COPY_CODER, bound];
    let three = |bound: &'static [u8]| vec![&[3][..], COPY_CODER, COPY_CODER, COPY_CODER, bound];
    let whole =
        an_empty_file_beside_a_folder(&[0], &two(&[1, 0]), &[0, 0], NO_STREAM_OF_THE_FOLDER);
    assert_eq!(named_in(&whole), Vec::<String>::new());
    for (said, packed_lengths, folder, unpack_sizes) in [
        (
            "streams there are none of",
            &[0][..],
            two(&[0x7f, 0x7e]),
            &[0, 0][..],
        ),
        ("a coder nothing leads to", &[0], two(&[1, 1]), &[0, 0]),
        (
            "a stream bound twice",
            &[0],
            three(&[1, 0, 1, 1]),
            &[0, 0, 0],
        ),
        (
            "a coder bound twice",
            &[0],
            three(&[1, 0, 2, 0]),
            &[0, 0, 0],
        ),
        (
            "a packed stream the header does not list",
            &[],
            two(&[1, 0]),
            &[0, 0],
        ),
        (
            "coders of no packed stream",
            &[],
            vec![&[2], COPY_CODER, &[0x11, 0, 0, 1], &[0, 1]],
            &[0, 0],
        ),
        (
            "a coder that unpacks to two streams and one that unpacks to none",
            &[0],
            vec![&[2], &[0x11, 0, 1, 2], &[0x11, 0, 1, 0], &[1, 0]],
            &[0, 0],
        ),
        (
            "one of four streams bound twice",
            &[0, 5, 0, 0],
            vec![
                &[3],
                FOUR_STREAMS_CODER,
                COPY_CODER,
                COPY_CODER,
                &[0, 1, 0, 2],
                &[1, 3, 4, 5],
            ],
            &[0, 0, 0],
        ),
        (
            "one stream of four packed four times",
            &[0, 0, 0, 0],
            vec![&[1], FOUR_STREAMS_CODER, &[0, 0, 0, 0]],
            &[0],
        ),
    ] {
        let archive = an_empty_file_beside_a_folder(
            packed_lengths,
            &folder,
            unpack_sizes,
            NO_STREAM_OF_THE_FOLDER,
        );
        assert_eq!(named_in(&archive), [NOT_HANDED_ON], "{said}");
    }
}

#[test]
fn only_what_a_method_writes_for_nothing_is_taken_for_nothing() {
    let encrypted_in_four_streams = [
        &[5][..],
        ENCRYPTED,
        ENCRYPTED,
        ENCRYPTED,
        ENCRYPTED,
        FOUR_STREAMS_CODER,
        &[4, 0, 5, 1, 6, 2, 7, 3],
        &[0, 1, 2, 3],
    ];
    let whole = an_empty_file_beside_a_folder(
        &[0, 0, 0, 16],
        &encrypted_in_four_streams,
        &[0, 0, 0, 5, 0],
        NO_STREAM_OF_THE_FOLDER,
    );
    assert_eq!(named_in(&whole), Vec::<String>::new());
    for (said, packed_lengths, folder, unpack_sizes) in [
        (
            "bytes in the first of four streams",
            &[16, 0, 0, 0][..],
            encrypted_in_four_streams.to_vec(),
            &[0, 0, 0, 5, 0][..],
        ),
        (
            "bytes in the third of four streams",
            &[0, 0, 16, 16],
            encrypted_in_four_streams.to_vec(),
            &[0, 0, 0, 5, 0],
        ),
        (
            "a method of nothing unpacking what another takes",
            &[1],
            vec![&[2], LZMA2_CODER, BZIP2_CODER, &[1, 0]],
            &[14, 0],
        ),
        (
            "four streams unpacking what another method takes",
            &[0, 0, 0, 5],
            vec![
                &[2],
                FOUR_STREAMS_CODER,
                BZIP2_CODER,
                &[4, 0],
                &[0, 1, 2, 3],
            ],
            &[14, 0],
        ),
        (
            "the method of four streams given two",
            &[0, 0],
            vec![&[1], &[0x14, 3, 3, 1, 0x1b, 2, 1], &[0, 1]],
            &[0],
        ),
    ] {
        let archive = an_empty_file_beside_a_folder(
            packed_lengths,
            &folder,
            unpack_sizes,
            NO_STREAM_OF_THE_FOLDER,
        );
        assert_eq!(named_in(&archive), [NOT_HANDED_ON], "{said}");
    }
}

#[test]
fn many_folders_of_nothing_in_long_chains_stop_at_the_scan_time_limit() {
    const FOLDERS: usize = 2_000;
    const TWO_THOUSAND: [u8; 2] = [0x87, 0xd0];
    const CODERS: u8 = 32;
    let each_folder = |bytes: &[u8]| bytes.repeat(FOLDERS);
    let bound: Vec<u8> = (1..CODERS).flat_map(|coder| [coder, coder - 1]).collect();
    let folder = [&[CODERS], &COPY_CODER.repeat(CODERS.into())[..], &bound].concat();
    let header = [
        &[1, 4, 6, 0][..],
        &TWO_THOUSAND,
        &[9],
        &each_folder(&[0]),
        &[0, 7, 0x0b],
        &TWO_THOUSAND,
        &[0],
        &each_folder(&folder),
        &[0x0c],
        &each_folder(&[0].repeat(CODERS.into())),
        &[0, 8, 0x0d],
        &each_folder(&[0]),
        &[0, 0, 5, 1],
        &property(EMPTY_STREAM, &[0x80]),
        &property(0x0f, &[0x80]),
        &property(0x11, &[0, b'a', 0, 0, 0]),
        &[0, 0],
    ]
    .concat();
    let archive = [start_header(0, &header), header].concat();
    let stopped_within = |milliseconds| {
        let longest_scan = Some(ScanTime::from_milliseconds(milliseconds));
        let report = scanned_by(&SEVEN_ZIP_ARCHIVES, &archive, longest_scan);
        report
            .limits
            .iter()
            .any(|event| event.limit == Limit::ScanTime)
    };
    assert!(stopped_within(20));
    assert!(!stopped_within(200));
}

#[test]
fn a_folder_no_file_leads_to_is_named_though_no_list_says_what_streams_it_holds() {
    let folder = [&[1][..], COPY_CODER];
    for (said, streams_of_folders) in [("no list", &[][..]), ("a list of none", &[8, 0])] {
        for unpack_size in [0, 99] {
            let archive =
                an_empty_file_beside_a_folder(&[0], &folder, &[unpack_size], streams_of_folders);
            assert_eq!(named_in(&archive), [NOT_HANDED_ON], "{said}, {unpack_size}");
        }
    }
    let after = an_empty_file_beside_a_folder(&[0], &folder, &[99], &[]);
    let header = &after[START_HEADER_BYTES..];
    let (before, sections) = header.split_at(2);
    let list_first = [before, &[8, 0x0d, 0], sections].concat();
    let archive = [&start_header(0, &list_first), &list_first[..]].concat();
    assert_eq!(
        named_in(&archive),
        [NOT_HANDED_ON],
        "a list before the folders"
    );
}

#[test]
fn a_section_given_again_is_named_however_little_it_lists() {
    let once = header_of(COPY, Place::AfterTheEnd, b"");
    let (before, sections) = once.split_at(2);
    for (said, section) in [
        ("the packed streams", &[6, 5, 0, 9, 0][..]),
        ("the folders", &[7, 0x0b, 0, 0, 0x0c, 0]),
        ("the files' streams", &[8, 0]),
    ] {
        assert_named(&[before, section, sections].concat(), said);
    }
}

#[test]
fn a_packed_stream_no_folder_has_is_named_with_its_check_and_without() {
    let once = header_of(COPY, Place::AfterTheEnd, b"");
    let after_the_pack_sizes = &once[7..];
    let of_the_folder = [&[CHECK, 1][..], &crc32(CONTENTS).to_le_bytes()].concat();
    let one_pack = [1, 4, 6, 0, 1, 9, byte(CONTENTS.len())];
    let checked = [&one_pack, &of_the_folder[..], after_the_pack_sizes].concat();
    assert_nothing_is_named(&checked, "a check of the folder's packed stream");
    for size in [0, 5] {
        let two_packs = [1, 4, 6, 0, 2, 9, byte(CONTENTS.len()), size];
        let unchecked = [&two_packs[..], after_the_pack_sizes].concat();
        let checked = [
            &two_packs,
            &of_the_folder[..],
            b"kept",
            after_the_pack_sizes,
        ]
        .concat();
        for header in [unchecked, checked] {
            let [_, packed] = archives_with(&header);
            assert_eq!(named_in(&packed), [NOT_HANDED_ON], "{size} bytes");
        }
    }
}

#[test]
fn packed_streams_given_again_or_reaching_past_every_offset_are_damage() {
    let once = header_of(COPY, Place::AfterTheEnd, b"");
    let length = byte(CONTENTS.len());
    let again = [&once[..2], &[6, 0, 1, 9, length, 0], &once[2..]].concat();
    let wraps_to_nothing = (u64::MAX - u64::from(length) + 1).to_le_bytes();
    let past_every_offset = [
        &[1, 4, 6, 0, 2, 9, length, 0xff][..],
        &wraps_to_nothing,
        &once[7..],
    ]
    .concat();
    for header in [again, past_every_offset] {
        for archive in archives_with(&header) {
            assert_eq!(named_in(&archive), [DAMAGED]);
        }
    }
}

#[test]
fn a_size_one_folder_of_several_contradicts_is_named() {
    let length = byte(CONTENTS.len());
    for (before_the_filter, named) in [(0, vec![]), (5, vec![NOT_HANDED_ON.to_owned()])] {
        let header = [
            &[1, 4, 6, 0, 2, 9, length, 0, 0, 7, 0x0b, 2, 0][..],
            COPY,
            &[2],
            COPY_CODER,
            X86_FILTER,
            &[1, 0, 0x0c, length, before_the_filter, 0, 0, 8, 0, 0, 5, 2],
            &property(0x11, &[0, b'a', 0, 0, 0, b'b', 0, 0, 0]),
            &[0, 0],
        ]
        .concat();
        for archive in archives_with(&header) {
            assert_eq!(named_in(&archive), named, "{before_the_filter}");
        }
    }
}

#[test]
fn a_size_before_a_branch_filter_that_is_not_the_folders_is_named() {
    let filtered = [&[2][..], COPY_CODER, X86_FILTER, &[1, 0]].concat();
    let length = byte(CONTENTS.len());
    let sizes_of_one = [0x0c, length, 0, 8];
    for (first, named) in [(length, false), (length - 1, true), (0x7f, true)] {
        let header = header_of(&filtered, Place::AfterTheEnd, b"");
        let at = header
            .windows(sizes_of_one.len())
            .position(|bytes| bytes == sizes_of_one)
            .unwrap();
        let header = [&header[..=at], &[first], &header[at + 1..]].concat();
        if named {
            assert_named(&header, "a size the folder contradicts");
        } else {
            assert_nothing_is_named(&header, "a size of the folder's");
        }
    }
}

#[test]
fn an_archives_property_said_to_be_longer_than_the_header_is_named() {
    let too_long = [DUMMY, 0x7f];
    let header = header_of(COPY, Place::AmongTheArchivesProperties, &too_long);
    assert_named(&header, "a property longer than the header");
}

#[test]
fn only_the_flags_of_listed_files_say_whose_attributes_follow() {
    let of_one_file = [0, 0xff, 0, 1, 2, 3, 4];
    let header = header_of(
        COPY,
        Place::AmongTheFiles,
        &property(ATTRIBUTES, &of_one_file),
    );
    assert_nothing_is_named(&header, "flags beyond the files");
}

#[test]
fn a_packed_header_of_several_streams_is_named() {
    let header = header_of(COPY, Place::AfterTheEnd, b"");
    let data = [CONTENTS, &header].concat();
    let length = byte(header.len());
    for (streams, named) in [(1, vec![]), (2, vec![NOT_HANDED_ON.to_owned()])] {
        let first_of_two: &[u8] = if streams == 2 { &[9, length - 1] } else { &[] };
        let packed = [
            &[
                0x17,
                6,
                byte(CONTENTS.len()),
                1,
                9,
                length,
                0,
                7,
                0x0b,
                1,
                0,
            ],
            COPY,
            &[0x0c, length, 0, 8, 0x0d, streams],
            first_of_two,
            &[0, 0],
        ]
        .concat();
        let offset = u64::try_from(data.len()).unwrap();
        let archive = [&start_header(offset, &packed), &data[..], &packed].concat();
        assert_eq!(named_in(&archive), named, "{streams} streams");
    }
}
