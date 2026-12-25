#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

#[path = "modules/scans_by_one_module.rs"]
#[allow(dead_code)]
mod scans_by_one_module;
#[path = "../../../acceptance/src/zip_archive.rs"]
#[allow(dead_code)]
mod zip_archive;

use debar_formats::ZIP_ARCHIVES;
use debar_scan::{NotScannedRecords, ScanReport};
use scans_by_one_module::{scanned_by, scanned_keeping};
use zip_archive::{Member, deflate, end_record, zip_archive};

const BYTES_IN_USE: &str = "Content(\"bytes-in-use\")";
const DAMAGED: &str = "DamagedStructure";
const LOCAL_HEADER: &[u8] = b"PK\x03\x04";
const CENTRAL_RECORD: &[u8] = b"PK\x01\x02";
const METHOD: usize = 8;
const COMPRESSED_SIZE: usize = 18;
const REAL_SIZE: usize = 22;
const FIELDS_LIE_LATER_IN_A_CENTRAL_RECORD_BY: usize = 2;
const STREAMED: u16 = 0x0008;

fn text(length: usize) -> Vec<u8> {
    (0u32..)
        .flat_map(|line| format!("line {line} of a member\n").into_bytes())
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
    named(&scanned_by(&ZIP_ARCHIVES, archive, None))
}

fn two_members() -> [Member; 2] {
    [
        Member::deflated("first", &text(900)),
        Member::deflated("second", &text(700)),
    ]
}

fn places_of(mark: &[u8], archive: &[u8]) -> Vec<usize> {
    archive
        .windows(mark.len())
        .enumerate()
        .filter(|(_, window)| *window == mark)
        .map(|(at, _)| at)
        .collect()
}

#[derive(Clone, Copy)]
enum HeaderOfTheSecond {
    Local,
    Central,
}

fn changed(
    archive: &[u8],
    header: HeaderOfTheSecond,
    field: usize,
    change: impl Fn(u16) -> u16,
) -> Vec<u8> {
    let at = match header {
        HeaderOfTheSecond::Local => places_of(LOCAL_HEADER, archive)[1] + field,
        HeaderOfTheSecond::Central => {
            places_of(CENTRAL_RECORD, archive)[1] + FIELDS_LIE_LATER_IN_A_CENTRAL_RECORD_BY + field
        }
    };
    let mut changed = archive.to_vec();
    let value = u16::from_le_bytes([changed[at], changed[at + 1]]);
    changed[at..at + 2].copy_from_slice(&change(value).to_le_bytes());
    changed
}

#[test]
fn an_intact_archive_names_nothing_whatever_its_members_hold() {
    let data = |text: &[u8], signed: bool, wide: bool| {
        let packed = deflate(text);
        let mut data = packed.clone();
        if signed {
            data.extend_from_slice(b"PK\x07\x08");
        }
        data.extend_from_slice(&[1, 2, 3, 4]);
        for size in [packed.len(), text.len()] {
            let size = u64::try_from(size).unwrap().to_le_bytes();
            data.extend_from_slice(if wide { &size } else { &size[..4] });
        }
        (packed.len(), data)
    };
    for contents in [&text(700)[..], b""] {
        for signed in [true, false] {
            for wide in [false, true] {
                let (packed, data) = data(contents, signed, wide);
                let member = Member::coded("streamed", 8, STREAMED, &data, contents);
                let whole = zip_archive(&[member.clone(), Member::stored("last", &text(300))]);
                let central = places_of(CENTRAL_RECORD, &whole)[0] + 20;
                let mut archive = whole;
                archive[central..central + 4]
                    .copy_from_slice(&u32::try_from(packed).unwrap().to_le_bytes());
                archive[COMPRESSED_SIZE..REAL_SIZE + 4].fill(0);
                assert_eq!(
                    named_in(&archive),
                    Vec::<String>::new(),
                    "{} bytes, signed {signed}, wide {wide}",
                    contents.len()
                );
            }
        }
    }
    let version_of_the_next = [10, 0, 0, 0];
    let as_long_as_that_version_says = Member::stored("ten bytes", &text(10)[..10]);
    let mut followed = zip_archive(&[
        as_long_as_that_version_says,
        Member::stored("a", &text(300)),
        Member::stored("b", &text(300)),
    ]);
    for header in places_of(LOCAL_HEADER, &followed) {
        followed[header + 4..header + 8].copy_from_slice(&version_of_the_next);
    }
    assert_eq!(named_in(&followed), Vec::<String>::new());
    let empty = Member::deflated("folder/", b"");
    let mixed = [
        empty,
        Member::stored("empty", b""),
        Member::stored("a", &text(5)),
        Member::deflated("b", &text(5)),
    ];
    assert_eq!(named_in(&zip_archive(&mixed)), Vec::<String>::new());
}

type ChangedField = (&'static str, HeaderOfTheSecond, usize, fn(u16) -> u16);

#[test]
fn headers_that_disagree_about_a_member_are_named() {
    use HeaderOfTheSecond::{Central, Local};
    let archive = zip_archive(&two_members());
    let changes: [ChangedField; 8] = [
        ("half its data", Local, COMPRESSED_SIZE, |size| size / 2),
        ("no data", Local, COMPRESSED_SIZE, |_| 0),
        ("more data", Local, COMPRESSED_SIZE, |size| size + 2),
        ("another size", Local, REAL_SIZE, |size| size - 1),
        ("stored", Local, METHOD, |_| 0),
        ("half its data", Central, COMPRESSED_SIZE, |size| size / 2),
        ("another size", Central, REAL_SIZE, |size| size - 1),
        ("stored", Central, METHOD, |_| 0),
    ];
    for (change, header, field, to) in changes {
        let named = named_in(&changed(&archive, header, field, to));
        assert!(named.contains(&DAMAGED.to_owned()), "{change}: {named:?}");
    }
    let another_name = places_of(b"second", &archive)[1];
    let mut renamed = archive;
    renamed[another_name] = b'S';
    assert_eq!(named_in(&renamed), [DAMAGED], "another name");
}

#[test]
fn bytes_of_an_archive_no_member_was_read_from_are_named() {
    let [first, second] = two_members();
    let hidden = deflate(&text(400));
    let packed = deflate(&text(900));
    let with_more = |more: &[u8]| {
        let data = [&packed[..], more].concat();
        zip_archive(&[
            Member::coded("first", 8, 0, &data, &text(900)),
            second.clone(),
        ])
    };
    assert_eq!(named_in(&with_more(&hidden)), [BYTES_IN_USE]);
    assert_eq!(named_in(&with_more(&[0; 40])), Vec::<String>::new());

    let archive = zip_archive(&[first.clone(), second.clone()]);
    let second_at = places_of(LOCAL_HEADER, &archive)[1];
    let between = |more: &[u8]| {
        let central = [
            first.central_record(0),
            second.central_record(u32::try_from(second_at + more.len()).unwrap()),
        ]
        .concat();
        let members = [&archive[..second_at], more, &second.local_record()].concat();
        let central_at = u32::try_from(members.len()).unwrap();
        [
            members,
            central.clone(),
            end_record(2, &central, central_at),
        ]
        .concat()
    };
    assert_eq!(named_in(&between(&hidden)), [BYTES_IN_USE]);
    assert_eq!(named_in(&between(&[0; 40])), Vec::<String>::new());
    let size = u32::try_from(hidden.len()).unwrap().to_le_bytes();
    for record_holding_it in [
        [&b"PK\x06\x08"[..], &size, &hidden].concat(),
        [&b"PK\x05\x05"[..], &size[..2], &hidden].concat(),
        [
            &b"PK\x06\x06"[..],
            &u64::try_from(hidden.len() + 44).unwrap().to_le_bytes(),
            &[0; 44],
            &hidden,
        ]
        .concat(),
    ] {
        assert_eq!(named_in(&between(&record_holding_it)), [BYTES_IN_USE]);
    }

    let listing_no_member = [
        &b"PK\x01\x02"[..],
        &[0; 24],
        &size[..2],
        &[0; 12],
        &[7, 0, 0, 0],
        &hidden,
    ]
    .concat();
    assert_eq!(named_in(&between(&listing_no_member)), [BYTES_IN_USE]);
    let of_an_earlier_directory = first.central_record(0);
    assert_eq!(
        named_in(&between(&of_an_earlier_directory)),
        Vec::<String>::new()
    );

    let mut unmarked = zip_archive(&[first.clone(), second.clone()]);
    unmarked[second_at + 3] = 5;
    assert_eq!(named_in(&unmarked), [DAMAGED]);
    let unlisted = [&archive[..second_at], &unmarked[second_at..]].concat();
    let listing_the_first = first.central_record(0);
    let central_at = u32::try_from(places_of(CENTRAL_RECORD, &unlisted)[0]).unwrap();
    let unlisted = [
        &unlisted[..usize::try_from(central_at).unwrap()],
        &listing_the_first,
        &end_record(1, &listing_the_first, central_at),
    ]
    .concat();
    assert_eq!(named_in(&unlisted), [BYTES_IN_USE]);
}

#[test]
fn the_block_an_android_package_is_signed_in_is_no_member() {
    let archive = zip_archive(&two_members());
    let central = places_of(CENTRAL_RECORD, &archive)[0];
    let content = text(200);
    let size = u64::try_from(content.len() + 24).unwrap().to_le_bytes();
    let block = |magic: &[u8]| [&size[..], &content, &size, magic].concat();
    let signed = |block: &[u8]| {
        let mut signed = [&archive[..central], block, &archive[central..]].concat();
        let central_offset_at = signed.len() - 6;
        signed[central_offset_at..central_offset_at + 4]
            .copy_from_slice(&u32::try_from(central + block.len()).unwrap().to_le_bytes());
        signed
    };
    assert_eq!(
        named_in(&signed(&block(b"APK Sig Block 42"))),
        Vec::<String>::new()
    );
    assert_eq!(
        named_in(&signed(&block(b"APK Sig Block 41"))),
        [BYTES_IN_USE]
    );
}

#[test]
fn nothing_is_accounted_for_where_a_report_does_not_say_what_was_left_out() {
    let hidden = [deflate(&text(900)), deflate(&text(400))].concat();
    let archive = zip_archive(&[Member::coded("first", 8, 0, &hidden, &text(900))]);
    let report = scanned_keeping(NotScannedRecords::Dropped, &ZIP_ARCHIVES, &archive, None);
    assert_eq!(named(&report), Vec::<String>::new());
}
