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

use debar_formats::SEVEN_ZIP_ARCHIVES;
use debar_scan::{NotScannedRecords, ScanReport};
use scans_by_one_module::{scanned_by, scanned_keeping};
use seven_zip_archive::{
    Archive, BesideThePackedHeader, Branches, Entry, Folder, Method, MoreInFourStreams,
    PPMD_MEMORY, crc32, seven_zip_archive, start_header,
};

const BYTES_IN_USE: &str = "Content(\"bytes-in-use\")";
const NOT_HANDED_ON: &str = "Content(\"content-found-and-not-handed-on\")";
const DAMAGED: &str = "DamagedStructure";
const START_HEADER_BYTES: usize = 32;
const NEXT_HEADER_FIELDS_AT: usize = 12;
const NEXT_HEADER_LENGTH_AT: usize = 20;
const START_HEADER_CHECK_AT: usize = 8;
const ROMVAULT_RECORD: &[u8; 32] =
    b"RomVault7Z01\x07\x22\x5d\x8e\0\0\0\0\0\0\0\0\x20\0\0\0\0\0\0\0";

fn text(length: usize) -> Vec<u8> {
    (0u32..)
        .flat_map(|line| format!("line {line} of a file\n").into_bytes())
        .take(length)
        .collect()
}

fn named(report: &ScanReport) -> Vec<String> {
    report
        .not_scanned
        .iter()
        .map(|left| format!("{:?}", left.what))
        .chain(
            report
                .limits
                .iter()
                .map(|event| format!("{:?}", event.limit)),
        )
        .collect()
}

fn named_in(archive: &[u8]) -> Vec<String> {
    named(&scanned_by(&SEVEN_ZIP_ARCHIVES, archive, None))
}

fn two_files(method: Method) -> Archive {
    let folder = Folder::of(method);
    Archive::new(
        &[folder, folder],
        vec![
            Entry::file("first", &text(900), 0),
            Entry::file("second", &text(700), 0),
        ],
    )
}

fn bytes_of(archive: &Archive) -> Vec<u8> {
    seven_zip_archive(archive).unwrap().bytes
}

#[test]
fn a_file_a_folder_holds_and_the_archive_does_not_list_is_named() {
    for method in [Method::Copy, Method::Lzma, Method::Lzma2] {
        let listed = two_files(method).with_an_encoded_header(Method::Lzma);
        assert_eq!(named_in(&bytes_of(&listed)), Vec::<String>::new());
        for (holding, archive) in [
            (
                "the last of a solid run",
                two_files(method).with_unlisted_bytes_after(0, &text(800)),
            ),
            (
                "a folder of its own",
                two_files(method).with_unlisted_bytes_after(1, &text(800)),
            ),
            (
                "a folder said to hold no file",
                two_files(method)
                    .with_unlisted_bytes_after(1, &text(800))
                    .counting_streams_for_folder(1, 0),
            ),
        ] {
            assert_eq!(
                named_in(&bytes_of(&archive)),
                [NOT_HANDED_ON],
                "{method:?}: {holding}"
            );
        }
    }
}

#[test]
fn packed_bytes_no_file_was_decoded_from_are_named() {
    let extra = text(300);
    for method in [Method::Lzma, Method::LzmaEndingInAMarker, Method::Lzma2] {
        for archive in [
            two_files(method).with_bytes_after_the_packed_data_of(1, b"ab"),
            two_files(method).with_bytes_after_the_packed_data_of(0, &extra),
            two_files(method).with_bytes_before_the_packed_data(&extra),
            two_files(method)
                .with_bytes_before_the_packed_data(&extra)
                .with_an_encoded_header(Method::Lzma),
        ] {
            assert_eq!(named_in(&bytes_of(&archive)), [BYTES_IN_USE], "{method:?}");
        }
    }
}

fn resealed(archive: &mut [u8]) {
    let check = crc32(&archive[NEXT_HEADER_FIELDS_AT..START_HEADER_BYTES]);
    archive[START_HEADER_CHECK_AT..NEXT_HEADER_FIELDS_AT].copy_from_slice(&check.to_le_bytes());
}

#[test]
fn an_archive_that_says_it_holds_nothing_and_holds_bytes_is_named() {
    let empty = start_header(0, b"");
    assert_eq!(named_in(&empty), Vec::<String>::new());
    let mut failing_its_check = empty.clone();
    failing_its_check[START_HEADER_CHECK_AT] ^= 1;
    assert_eq!(named_in(&failing_its_check), [DAMAGED]);

    let whole = bytes_of(&two_files(Method::Lzma2));
    let mut without_a_header_length = whole.clone();
    without_a_header_length[NEXT_HEADER_LENGTH_AT..NEXT_HEADER_LENGTH_AT + 8].fill(0);
    let mut sealed = without_a_header_length.clone();
    resealed(&mut sealed);
    let said_to_be_empty = [empty, whole[START_HEADER_BYTES..].to_vec()].concat();
    for archive in [without_a_header_length, sealed, said_to_be_empty] {
        assert_eq!(named_in(&archive), [DAMAGED]);
        let report = scanned_keeping(
            NotScannedRecords::Dropped,
            &SEVEN_ZIP_ARCHIVES,
            &archive,
            None,
        );
        assert_eq!(named(&report), Vec::<String>::new());
    }
}

#[test]
fn an_archive_whose_packed_data_lies_past_its_header_is_named() {
    let written = seven_zip_archive(&two_files(Method::Lzma2)).unwrap();
    let data = &written.bytes[START_HEADER_BYTES..written.header.start];
    let header = &written.bytes[written.header.clone()];
    let offset = u8::try_from(header.len()).unwrap();
    assert!(offset < 0x80);
    let mut header_first = header.to_vec();
    assert_eq!(header_first[..4], [1, 4, 6, 0]);
    header_first[3] = offset;
    let archive = [start_header(0, &header_first), header_first, data.to_vec()].concat();
    assert_eq!(named_in(&archive), [DAMAGED]);
}

#[test]
fn the_record_romvault_writes_before_the_header_is_not_content() {
    for archive in [
        two_files(Method::Lzma2),
        two_files(Method::Lzma2).with_an_encoded_header(Method::Lzma),
    ] {
        let written = seven_zip_archive(&archive).unwrap();
        let data = &written.bytes[START_HEADER_BYTES..written.header.start];
        let header = &written.bytes[written.header.clone()];
        for (record, expected) in [
            (ROMVAULT_RECORD.to_vec(), vec![]),
            (text(ROMVAULT_RECORD.len()), vec![BYTES_IN_USE]),
        ] {
            let after_the_data = [data, &record].concat();
            let length = u64::try_from(after_the_data.len()).unwrap();
            let archive = [&start_header(length, header), &after_the_data, header].concat();
            assert_eq!(named_in(&archive), expected);
        }
    }
}

#[test]
fn an_archive_scanned_though_its_start_header_fails_its_check_is_still_accounted_for() {
    let archive = two_files(Method::Lzma).with_unlisted_bytes_after(1, &text(800));
    let mut archive = bytes_of(&archive);
    archive[START_HEADER_CHECK_AT] ^= 1;
    assert_eq!(named_in(&archive), [NOT_HANDED_ON]);
}

#[test]
fn a_header_larger_than_the_room_for_the_account_takes_none_of_it() {
    const UNKNOWN_PROPERTY: u8 = 0x19;
    const NUMBER_OF_EIGHT_BYTES: u8 = 0xff;
    const PACK_SIZES: u8 = 0x09;
    const PROPERTY_BYTES: usize = 100_000;
    let archive = two_files(Method::Lzma).with_an_encoded_header(Method::Lzma);
    let written = seven_zip_archive(&archive).unwrap();
    let data = &written.bytes[START_HEADER_BYTES..written.header.start];
    let header = &written.bytes[written.header.clone()];
    let (before, after) = header.split_at(4);
    assert_eq!(after[0], PACK_SIZES);
    let length = u64::try_from(PROPERTY_BYTES).unwrap().to_le_bytes();
    let header = [
        before,
        &[UNKNOWN_PROPERTY, NUMBER_OF_EIGHT_BYTES],
        &length,
        &vec![0; PROPERTY_BYTES],
        after,
    ]
    .concat();
    let offset = u64::try_from(data.len()).unwrap();
    let archive = [&start_header(offset, &header), data, &header].concat();
    assert_eq!(named_in(&archive), Vec::<String>::new());
}

#[test]
fn one_byte_of_a_folder_no_file_lists_is_named() {
    for method in [Method::Lzma, Method::LzmaEndingInAMarker, Method::Lzma2] {
        for folder in [0, 1] {
            let archive = two_files(method).with_unlisted_bytes_after(folder, b"x");
            assert_eq!(
                named_in(&bytes_of(&archive)),
                [NOT_HANDED_ON],
                "{method:?} {folder}"
            );
        }
    }
}

#[test]
fn what_an_encoded_header_calls_its_own_and_does_not_decode_from_is_named() {
    let another = bytes_of(&two_files(Method::Lzma));
    for method in [Method::Lzma, Method::LzmaEndingInAMarker, Method::Lzma2] {
        for (beside, named) in [
            (
                BesideThePackedHeader::AnotherStream(another.clone()),
                NOT_HANDED_ON,
            ),
            (
                BesideThePackedHeader::MoreOfItsStream(another.clone()),
                BYTES_IN_USE,
            ),
        ] {
            let archive = two_files(Method::Lzma).with_an_encoded_header_beside(method, beside);
            assert_eq!(named_in(&bytes_of(&archive)), [named], "{method:?}");
        }
        let whole = two_files(Method::Lzma).with_an_encoded_header(method);
        assert_eq!(named_in(&bytes_of(&whole)), Vec::<String>::new());
    }
}

#[test]
fn end_markers_of_streams_that_hold_nothing_are_no_loss() {
    let marked = Method::LzmaEndingInAMarker;
    let folder = Folder::with_branches(marked, Branches::X86InFourStreams);
    for contents in [
        text(900),
        b"x".to_vec(),
        [text(900), vec![0xe8; 40]].concat(),
    ] {
        let archive = Archive::new(&[folder], vec![Entry::file("file", &contents, 0)]);
        assert_eq!(named_in(&bytes_of(&archive)), Vec::<String>::new());
    }
    let empty = Archive::new(&[Folder::of(marked)], vec![Entry::file("file", b"", 0)]);
    assert_eq!(named_in(&bytes_of(&empty)), Vec::<String>::new());
    let of_no_file = Archive::new(&[Folder::of(marked)], vec![Entry::empty_file("file")]);
    assert_eq!(named_in(&bytes_of(&of_no_file)), Vec::<String>::new());
    let holding_more = of_no_file.with_bytes_after_the_packed_data_of(0, &text(300));
    assert_eq!(named_in(&bytes_of(&holding_more)), [BYTES_IN_USE]);
}

#[test]
fn junk_as_short_as_an_end_marker_after_a_folders_data_is_named() {
    let junk = b"0123456789abcdefghijk";
    for method in [Method::Lzma, Method::LzmaEndingInAMarker] {
        for length in 2..=junk.len() {
            let archive = two_files(method).with_bytes_after_the_packed_data_of(1, &junk[..length]);
            assert_eq!(
                named_in(&bytes_of(&archive)),
                [BYTES_IN_USE],
                "{method:?} {length}"
            );
        }
    }
}

const JUNK: &[u8] = b"0123456789abcdefghijklmnopqrstuv";

fn of_four_streams(method: Method, more: Option<MoreInFourStreams>) -> Folder {
    let branches = more.map_or(
        Branches::X86InFourStreams,
        Branches::X86InFourStreamsHoldingMore,
    );
    Folder::with_branches(method, branches)
}

fn in_calls_or_jumps() -> [MoreInFourStreams; 2] {
    [
        MoreInFourStreams::Calls(JUNK),
        MoreInFourStreams::Jumps(JUNK),
    ]
}

const DECODED: [Method; 5] = [
    Method::Copy,
    Method::Lzma,
    Method::LzmaEndingInAMarker,
    Method::Lzma2,
    Method::Ppmd {
        memory: PPMD_MEMORY,
    },
];

#[test]
fn a_folder_that_declares_no_bytes_and_whose_decoder_ends_early_is_named() {
    for method in DECODED {
        let whole = Archive::new(
            &[of_four_streams(method, None)],
            vec![Entry::empty_file("empty")],
        );
        assert_eq!(
            named_in(&bytes_of(&whole)),
            Vec::<String>::new(),
            "{method:?}"
        );
        for more in in_calls_or_jumps() {
            let folder = of_four_streams(method, Some(more));
            for (folders, entry) in [
                (vec![folder], Entry::empty_file("empty")),
                (vec![folder], Entry::file("empty", b"", 0)),
                (
                    vec![Folder::of(Method::Lzma), folder],
                    Entry::file("first", &text(900), 0),
                ),
            ] {
                let archive = Archive::new(&folders, vec![entry]);
                assert_eq!(
                    named_in(&bytes_of(&archive)),
                    [NOT_HANDED_ON],
                    "{method:?} {more:?}"
                );
            }
        }
    }
}

#[test]
fn a_packed_header_whose_decoder_ends_early_is_named_and_a_whole_one_is_not() {
    let calls = "\u{e8}\u{1}\u{2}\u{e9}\u{3}\u{4}".repeat(40);
    let archive = Archive::new(
        &[Folder::of(Method::Lzma)],
        vec![Entry::file(&calls, &text(900), 0)],
    );
    for method in DECODED {
        let whole = archive
            .clone()
            .with_an_encoded_header_in(of_four_streams(method, None));
        assert_eq!(
            named_in(&bytes_of(&whole)),
            Vec::<String>::new(),
            "{method:?}"
        );
        for more in in_calls_or_jumps() {
            let ending_early = archive
                .clone()
                .with_an_encoded_header_in(of_four_streams(method, Some(more)));
            assert_eq!(
                named_in(&bytes_of(&ending_early)),
                [NOT_HANDED_ON],
                "{method:?} {more:?}"
            );
        }
    }
}
