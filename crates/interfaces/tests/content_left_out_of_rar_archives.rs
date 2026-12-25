#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic
)]

#[path = "../../../acceptance/tests/builders/rar14_archive.rs"]
#[allow(dead_code)]
mod rar14_archive;
#[path = "../../../acceptance/tests/builders/rar15_compression.rs"]
#[allow(dead_code)]
mod rar15_compression;
#[path = "../../../acceptance/tests/builders/rar20_compression.rs"]
#[allow(dead_code)]
mod rar20_compression;
#[path = "../../../acceptance/tests/builders/rar3_compression.rs"]
mod rar3_compression;
#[path = "../../../acceptance/tests/builders/rar3_ppmd_encoding.rs"]
mod rar3_ppmd_encoding;
#[path = "../../../acceptance/tests/builders/rar5_compression.rs"]
mod rar5_compression;
#[path = "../../../acceptance/tests/builders/rar_archive.rs"]
#[allow(dead_code)]
mod rar_archive;
#[path = "../../../acceptance/tests/builders/rar_of_each_version.rs"]
#[allow(dead_code)]
mod rar_of_each_version;
#[path = "modules/scans_by_one_module.rs"]
#[allow(dead_code)]
mod scans_by_one_module;

use debar_formats::RAR_ARCHIVES;
use debar_scan::{NotScannedRecords, ScanReport};
use flate2::Crc;
use rar_archive::{Archive, Checksum, Entry, EntryKind, Format, Host, rar_archive, vint};
use rar_of_each_version::PackedBy;
use rar5_compression::{Block, Token, compressed, compressed_blocks};
use rar14_archive::{Archive14, Entry14};
use scans_by_one_module::{scanned_by, scanned_keeping};

const BYTES_IN_USE: &str = "Content(\"bytes-in-use\")";
const NOT_HANDED_ON: &str = "Content(\"content-found-and-not-handed-on\")";
const DAMAGED: &str = "DamagedStructure";
const MISSING_VOLUME: &str = "MissingVolume";
const RAR4_FILE_COMMENT: u8 = 0x08;
const RAR4_SALT: u8 = 0x04;
const RAR4_MORE_TIMES: u8 = 0x10;
const BLAKE2SP_OF_THE_SECOND_FILE: [u8; 32] = [
    0x36, 0x6a, 0xb4, 0xd5, 0x08, 0x19, 0xb5, 0x74, 0xf1, 0xf2, 0x48, 0x19, 0xe9, 0xf2, 0x8a, 0x7a,
    0xdd, 0x2b, 0xf6, 0x3f, 0x52, 0x47, 0x88, 0x0a, 0xc5, 0x28, 0xb3, 0x00, 0x36, 0x69, 0x8c, 0x25,
];

fn text(name: u32, length: usize) -> Vec<u8> {
    (0u32..)
        .flat_map(|line| format!("line {line} of file {name}\n").into_bytes())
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
    named(&scanned_by(&RAR_ARCHIVES, archive, None))
}

fn two_files(packed_by: PackedBy) -> Archive {
    packed_by.archive(&[&text(0, 900), &text(1, 700)])
}

#[test]
fn a_file_said_to_be_shorter_than_what_it_holds_is_named() {
    for packed_by in PackedBy::ALL {
        for at in [0, 1] {
            let mut archive = two_files(packed_by);
            assert_eq!(named_in(&archive.bytes()), Vec::<String>::new());
            archive.entries[at].declared_size = Some(100);
            let left_by_its_check = named_in(&archive.bytes());
            if !packed_by.is_stored() {
                assert_eq!(left_by_its_check, [DAMAGED], "{packed_by:?} {at}");
            }
            for kept in [100, 0] {
                let entry = &mut archive.entries[at];
                let packed = entry.packed.take().unwrap_or_else(|| entry.data.clone());
                entry.packed = Some(packed);
                entry.data.truncate(kept);
                entry.declared_size = None;
                let named = named_in(&archive.bytes());
                let next_decodes_otherwise = packed_by == PackedBy::Rar15Solid && at == 0;
                assert!(
                    named == [BYTES_IN_USE]
                        || named == [NOT_HANDED_ON]
                        || (next_decodes_otherwise && named == [DAMAGED]),
                    "{packed_by:?} {at} {kept}: {named:?}"
                );
            }
        }
    }
}

#[test]
fn data_on_a_directory_or_a_block_no_file_is_read_from_is_named() {
    for packed_by in PackedBy::ALL {
        let mut directory = two_files(packed_by);
        directory.entries[1].kind = EntryKind::Directory;
        assert_eq!(
            named_in(&directory.bytes()),
            [BYTES_IN_USE],
            "{packed_by:?}"
        );
    }
    for format in Format::ALL {
        for service in ["QO", "RR"] {
            let archive = rar_archive(
                format,
                &[
                    Entry::file("a", &text(0, 900)),
                    Entry::service(service, &text(1, 700)),
                ],
            );
            assert_eq!(named_in(&archive), [BYTES_IN_USE], "{format:?} {service}");
        }
    }
    let directory = Archive14::new(&[
        Entry14::stored("a", &text(0, 900)),
        Entry14 {
            contents: text(1, 700),
            ..Entry14::directory("d")
        },
    ])
    .behind(b"");
    assert_eq!(named_in(&directory.bytes()), [BYTES_IN_USE]);
}

#[test]
fn a_links_data_is_named_unless_it_is_a_stored_path() {
    let path = b"../a folder/with a name.txt".to_vec();
    let longest_name: Vec<u8> = (b'a'..=b'z').cycle().take(255).collect();
    let longest_path = [longest_name.as_slice(), b"/"].concat().repeat(16)[..4095].to_vec();
    for (target, named) in [
        (path.clone(), false),
        (longest_name.clone(), false),
        (longest_path.clone(), false),
        ([longest_name.as_slice(), b"n"].concat(), true),
        ([longest_path.as_slice(), b"/"].concat(), true),
        ([path.as_slice(), b"\nand another line"].concat(), true),
        ([path.as_slice(), b"\0"].concat(), true),
    ] {
        let expected: &[&str] = if named { &[BYTES_IN_USE] } else { &[] };
        let link = Entry::file("link", &target).symbolic_link();
        let archive = rar_archive(Format::Rar4, &[Entry::file("a", &text(0, 900)), link]);
        assert_eq!(named_in(&archive), expected, "{}", target.len());
    }
    for packed_by in PackedBy::ALL {
        let mut link = packed_by.archive(&[&text(0, 900), &path]);
        link.entries[1].kind = EntryKind::SymbolicLink;
        link.entries[1].host = Host::Unix;
        let expected: &[&str] = if packed_by == PackedBy::Rar4Stored {
            &[]
        } else {
            &[BYTES_IN_USE]
        };
        assert_eq!(named_in(&link.bytes()), expected, "{packed_by:?}");
    }
}

#[test]
fn packed_bytes_after_what_a_file_decodes_are_named() {
    for packed_by in PackedBy::ALL {
        let mut archive = two_files(packed_by);
        let entry = &mut archive.entries[1];
        let mut packed = entry.packed.take().unwrap_or_else(|| entry.data.clone());
        packed.extend(text(2, 300));
        entry.packed = Some(packed);
        entry.compressed = !packed_by.is_stored();
        let expected = if packed_by.format() == Format::Rar5 && !packed_by.is_stored() {
            DAMAGED
        } else {
            BYTES_IN_USE
        };
        assert_eq!(named_in(&archive.bytes()), [expected], "{packed_by:?}");
    }
}

fn crc32(bytes: &[u8]) -> [u8; 4] {
    let mut crc = Crc::new();
    crc.update(bytes);
    crc.sum().to_le_bytes()
}

fn copy_of_a_header(back: usize, header: &[u8]) -> Vec<u8> {
    copy_of_a_header_holding_more(back, header, b"")
}

fn copy_of_a_header_holding_more(back: usize, header: &[u8], more: &[u8]) -> Vec<u8> {
    let mut fields = vint(0);
    fields.extend(vint(u64::try_from(back).unwrap()));
    fields.extend(vint(u64::try_from(header.len()).unwrap()));
    fields.extend(header);
    fields.extend(more);
    let mut sized = vint(u64::try_from(fields.len()).unwrap());
    sized.extend(fields);
    [crc32(&sized).as_slice(), &sized].concat()
}

#[test]
fn copies_of_headers_are_the_archives_own_only_when_the_archive_holds_the_same_bytes() {
    let files = [
        Entry::file("a", &text(0, 900)),
        Entry::file("b", &text(1, 70_000)),
    ];
    let plain = Archive::new(Format::Rar5, &files).without_an_end();
    let bytes = plain.bytes();
    let copies_at = bytes.len();
    let headers: Vec<(usize, Vec<u8>)> = plain
        .entry_offsets()
        .into_iter()
        .map(|at| (copies_at - at, bytes[at..at + 20].to_vec()))
        .collect();
    let with_copies = |copies: &[u8]| {
        let mut entries = files.to_vec();
        entries.push(Entry::service("QO", copies));
        named_in(&rar_archive(Format::Rar5, &entries))
    };
    let true_copies: Vec<u8> = headers
        .iter()
        .flat_map(|(back, header)| copy_of_a_header(*back, header))
        .collect();
    assert_eq!(with_copies(&true_copies), Vec::<String>::new());

    let long_named = Entry::file(&"n".repeat(6_000), &text(0, 900));
    let of_a_long_header = |changed_at: Option<usize>, more: &[u8]| {
        let plain = Archive::new(Format::Rar5, std::slice::from_ref(&long_named)).without_an_end();
        let bytes = plain.bytes();
        let at = plain.entry_offsets()[0];
        let mut header = bytes[at..bytes.len() - 900].to_vec();
        if let Some(changed_at) = changed_at {
            header[changed_at] ^= 1;
        }
        let mut copy = copy_of_a_header(bytes.len() - at, &header);
        if !more.is_empty() {
            copy = copy_of_a_header_holding_more(bytes.len() - at, &header, more);
        }
        named_in(&rar_archive(
            Format::Rar5,
            &[long_named.clone(), Entry::service("QO", &copy)],
        ))
    };
    assert_eq!(of_a_long_header(None, b""), Vec::<String>::new());
    assert_eq!(of_a_long_header(Some(5_000), b""), [BYTES_IN_USE]);
    assert_eq!(of_a_long_header(None, b"more than it"), [BYTES_IN_USE]);

    let (back, header) = &headers[1];
    let mut changed = header.clone();
    changed[12] ^= 1;
    for lie in [
        copy_of_a_header(*back, &changed),
        copy_of_a_header(back + 1, header),
        copy_of_a_header(copies_at + 1, header),
        copy_of_a_header(*back, header)[..15].to_vec(),
    ] {
        assert_eq!(
            with_copies(&[true_copies.clone(), lie].concat()),
            [BYTES_IN_USE]
        );
    }
}

#[test]
fn a_recovery_record_is_the_archives_own_only_when_it_is_made_as_one() {
    const RECOVERY_SECTORS: usize = 2;
    const PROTECTED_SECTORS: usize = 5;
    let piece = |length: usize, declared: usize| {
        let mut piece = b"{RB}\x01\x02\x03\x04\x05\x06\x07\x08".to_vec();
        piece.extend(u32::try_from(declared).unwrap().to_le_bytes());
        piece.extend(text(3, length - piece.len()));
        piece
    };
    let recovering = |data: &[u8]| {
        named_in(&rar_archive(
            Format::Rar5,
            &[Entry::file("a", &text(0, 900)), Entry::service("RR", data)],
        ))
    };
    let whole = [piece(700, 700), piece(700, 700)].concat();
    assert_eq!(recovering(&whole), Vec::<String>::new());
    for other in [
        [whole.as_slice(), b"more"].concat(),
        piece(700, 600),
        piece(700, 800),
        piece(700, 0),
        text(3, 700),
    ] {
        assert_eq!(recovering(&other), [BYTES_IN_USE]);
    }

    let record_of = |length: usize| {
        let mut entry = Entry::service("RR", &text(3, length));
        entry.name.extend(b"Protect+");
        entry
            .name
            .extend(u32::try_from(RECOVERY_SECTORS).unwrap().to_le_bytes());
        entry
            .name
            .extend(u32::try_from(PROTECTED_SECTORS).unwrap().to_le_bytes());
        let mut archive = rar_archive(Format::Rar4, &[Entry::file("a", &text(0, 900)), entry]);
        let name_length_at = archive.windows(8).position(|w| w == b"Protect+").unwrap() - 2 - 6;
        archive[name_length_at] = 2;
        let block_at = name_length_at - 26;
        let block_end = block_at + usize::from(archive[block_at + 5]);
        let check = crc32(&archive[block_at + 2..block_end]);
        archive[block_at..block_at + 2].copy_from_slice(&check[..2]);
        named_in(&archive)
    };
    let length = RECOVERY_SECTORS * 512 + PROTECTED_SECTORS * 2;
    assert_eq!(record_of(length), Vec::<String>::new());
    assert_eq!(record_of(length + 1), [BYTES_IN_USE]);

    let old_block_of = |length: usize| {
        const RECOVERY_BLOCK: u8 = 0x78;
        let mut header = vec![RECOVERY_BLOCK, 0, 0x80, 26, 0];
        header.extend(u32::try_from(length).unwrap().to_le_bytes());
        header.push(20);
        header.extend(u16::try_from(RECOVERY_SECTORS).unwrap().to_le_bytes());
        header.extend(u32::try_from(PROTECTED_SECTORS).unwrap().to_le_bytes());
        header.extend(b"Protect!");
        let archive = Archive::new(Format::Rar4, &[Entry::file("a", &text(0, 900))]);
        let block = [&crc32(&header)[..2], &header, &text(3, length)].concat();
        named_in(&[archive.without_an_end().bytes(), block].concat())
    };
    assert_eq!(old_block_of(length), Vec::<String>::new());
    assert_eq!(old_block_of(length + 1), [BYTES_IN_USE]);
}

struct HeldInAHeader<'h> {
    flags: [u8; 2],
    before_the_comment: &'h [u8],
    comment: &'h [u8],
}

fn with_a_comment_in_its_header(entry: &Entry, held: &HeldInAHeader<'_>) -> Vec<u8> {
    let mut entry = entry.clone();
    let name_length = entry.name.len();
    entry.name.extend(held.before_the_comment);
    entry.name.extend(held.comment);
    let archive = Archive::new(Format::Rar4, &[entry]);
    let at = archive.entry_offsets()[0];
    let mut bytes = archive.bytes();
    let size = usize::from(u16::from_le_bytes([bytes[at + 5], bytes[at + 6]]));
    bytes[at + 26..at + 28].copy_from_slice(&u16::try_from(name_length).unwrap().to_le_bytes());
    bytes[at + 3] |= held.flags[0];
    bytes[at + 4] |= held.flags[1];
    let covered = if held.flags[0] & RAR4_FILE_COMMENT == 0 {
        size
    } else {
        size - held.comment.len()
    };
    let check = crc32(&bytes[at + 2..at + covered]);
    bytes[at..at + 2].copy_from_slice(&check[..2]);
    bytes
}

fn comment_block(comment: &[u8]) -> Vec<u8> {
    let length = u16::try_from(comment.len()).unwrap();
    let mut header = vec![0x75, 0, 0];
    header.extend((13 + length).to_le_bytes());
    header.extend(length.to_le_bytes());
    header.extend([15, 0x30]);
    header.extend(&crc32(comment)[..2]);
    [&crc32(&header)[..2], &header, comment].concat()
}

#[test]
fn a_comment_in_a_files_own_header_is_found_past_its_salt_and_its_more_exact_times() {
    let every_time_to_a_hundred_nanoseconds: Vec<u8> = [
        0xbbb0u16.to_le_bytes().as_slice(),
        b"abc",
        b"timeabc",
        b"timeabc",
    ]
    .concat();
    let modified_alone = 0x8000u16.to_le_bytes();
    let modified_more_exactly = [0x9000u16.to_le_bytes().as_slice(), b"a"].concat();
    let entry = Entry::file("a", &text(0, 900));
    let comment = comment_block(&text(1, 300));
    let salted_and_timed = [b"saltsalt".as_slice(), &modified_more_exactly].concat();
    for (flags, before_the_comment) in [
        ([0, 0], b"".as_slice()),
        ([0, RAR4_SALT], b"saltsalt"),
        ([0, RAR4_MORE_TIMES], &every_time_to_a_hundred_nanoseconds),
        ([0, RAR4_MORE_TIMES], &modified_alone),
        ([0, RAR4_MORE_TIMES], &modified_more_exactly),
        ([0, RAR4_SALT | RAR4_MORE_TIMES], &salted_and_timed),
    ] {
        let held = |comment| HeldInAHeader {
            flags: [flags[0] | RAR4_FILE_COMMENT, flags[1]],
            before_the_comment,
            comment,
        };
        let archive = with_a_comment_in_its_header(&entry, &held(&comment));
        assert_eq!(named_in(&archive), Vec::<String>::new(), "{flags:?}");
        let more = [comment.as_slice(), b"left over"].concat();
        assert_eq!(
            named_in(&with_a_comment_in_its_header(&entry, &held(&more))),
            [BYTES_IN_USE],
            "{flags:?}"
        );
    }
}

#[test]
fn what_a_files_own_header_holds_as_a_comment_and_is_none_is_named() {
    let entry = Entry::file("a", &text(0, 900));
    let commented = |flagged| {
        named_in(&with_a_comment_in_its_header(
            &entry,
            &HeldInAHeader {
                flags: [if flagged { RAR4_FILE_COMMENT } else { 0 }, 0],
                before_the_comment: b"",
                comment: &text(1, 300),
            },
        ))
    };
    assert_eq!(commented(false), Vec::<String>::new());
    assert_eq!(commented(true), [BYTES_IN_USE]);
}

#[test]
fn a_solid_file_whose_stream_begins_elsewhere_is_named() {
    let first = text(0, 900);
    let second = first.clone();
    let matched = compressed_blocks(&[Block::of(vec![Token::Match {
        length: second.len(),
        distance: u64::try_from(first.len()).unwrap(),
    }])]);
    let entries = [
        Entry::file("a", &first).packed_as(compressed(&first)),
        Entry::file("b", &second).packed_as(matched).solid(),
    ];
    let whole = Archive::new(Format::Rar5, &entries);
    assert_eq!(named_in(&whole.bytes()), Vec::<String>::new());
    let alone = Archive::new(Format::Rar5, &entries[1..]);
    assert_eq!(named_in(&alone.bytes()), [DAMAGED]);
    assert_eq!(
        named_in(&alone.marked_as_a_volume().bytes()),
        [MISSING_VOLUME]
    );
}

#[test]
fn a_volume_whose_files_all_lie_in_it_whole_names_nothing_and_one_split_file_is_named() {
    for packed_by in PackedBy::ALL {
        let volume = two_files(packed_by).marked_as_a_volume();
        assert_eq!(named_in(&volume.bytes()), Vec::<String>::new());
        let mut split = volume.clone();
        split.entries[1] = split.entries[1].clone().continued_after();
        assert_eq!(named_in(&split.bytes()), [MISSING_VOLUME], "{packed_by:?}");
    }
}

#[test]
fn an_empty_file_in_a_solid_archive_names_nothing() {
    for packed_by in PackedBy::ALL {
        let mut archive = two_files(packed_by);
        let mut empty = Entry::file("empty", b"");
        if !packed_by.is_stored() {
            empty = empty.packed_as(Vec::new()).solid();
        }
        empty.rar4_version = archive.entries[0].rar4_version;
        archive.entries.push(empty);
        assert_eq!(
            named_in(&archive.bytes()),
            Vec::<String>::new(),
            "{packed_by:?}"
        );
    }
}

#[test]
fn a_comment_whose_text_ends_before_it_does_is_scanned_whole() {
    let after_a_zero = [text(1, 300), vec![0], text(2, 300)].concat();
    let outside_ascii = [text(1, 300), "é".as_bytes().to_vec(), text(2, 300)].concat();
    for packed_by in [PackedBy::Rar29, PackedBy::Rar5] {
        for comment in [&text(1, 65_536), &after_a_zero, &outside_ascii] {
            let archive = two_files(packed_by);
            let packed = match packed_by.format() {
                Format::Rar4 => rar3_compression::compressed(comment),
                Format::Rar5 => compressed(comment),
            };
            for archive in [
                archive.clone().with_comment(comment),
                archive.with_packed_comment(comment, packed),
            ] {
                assert_eq!(
                    named_in(&archive.bytes()),
                    Vec::<String>::new(),
                    "{packed_by:?} {}",
                    comment.len()
                );
            }
        }
    }
}

#[test]
fn a_file_declared_longer_than_it_is_is_named_and_not_in_a_comparison_report() {
    for packed_by in PackedBy::ALL {
        let mut archive = two_files(packed_by);
        archive.entries[1].declared_size = Some(1_000);
        let archive = archive.bytes();
        assert_eq!(named_in(&archive), [DAMAGED], "{packed_by:?}");
        let report = scanned_keeping(NotScannedRecords::Dropped, &RAR_ARCHIVES, &archive, None);
        let named_by_the_decoder = packed_by.format() == Format::Rar4 && !packed_by.is_stored();
        let expected: &[&str] = if named_by_the_decoder {
            &[DAMAGED]
        } else {
            &[]
        };
        assert_eq!(named(&report), expected, "{packed_by:?}");
    }
}

#[test]
fn the_few_bytes_an_encoder_leaves_after_a_ppmd_stream_name_nothing() {
    for (left, expected) in [(16, &[][..]), (17, &[BYTES_IN_USE][..])] {
        let mut archive = two_files(PackedBy::Rar29Ppmd);
        let packed = archive.entries[1].packed.as_mut().unwrap();
        packed.extend(text(2, left));
        assert_eq!(named_in(&archive.bytes()), expected, "{left}");
    }
}

fn rar5_block_holding(kind: u64, fields: &[u8], data: &[u8]) -> Vec<u8> {
    const HAS_DATA: u64 = 2;
    let mut header = vint(kind);
    header.extend(vint(HAS_DATA));
    header.extend(vint(u64::try_from(data.len()).unwrap()));
    header.extend(fields);
    let mut sized = vint(u64::try_from(header.len()).unwrap());
    sized.extend(header);
    [crc32(&sized).as_slice(), &sized, data].concat()
}

#[test]
fn data_on_the_first_or_last_block_is_named_and_what_follows_the_last_is_not() {
    const MAIN: u64 = 1;
    const END: u64 = 5;
    let data = text(1, 700);
    let file = Archive::new(Format::Rar5, &[Entry::file("a", &text(0, 900))]);
    let whole = file.bytes();
    let file_at = file.entry_offsets()[0];
    let main_at = 8;
    let with_data_on_its_main_block = [
        &whole[..main_at],
        &rar5_block_holding(MAIN, &vint(0), &data),
        &whole[file_at..],
    ]
    .concat();
    let with_data_on_its_end_block = [
        file.without_an_end().bytes(),
        rar5_block_holding(END, &vint(0), &data),
    ]
    .concat();
    for archive in [with_data_on_its_main_block, with_data_on_its_end_block] {
        assert_eq!(named_in(&archive), [BYTES_IN_USE]);
    }
    let followed = [whole.as_slice(), &whole[file_at..]].concat();
    assert_eq!(named_in(&followed), Vec::<String>::new());
}

#[test]
fn a_file_that_does_not_decode_to_the_check_its_header_lists_is_named_whichever_check_that_is() {
    for packed_by in [PackedBy::Rar5, PackedBy::Rar5Solid] {
        let mut wrong = BLAKE2SP_OF_THE_SECOND_FILE;
        wrong[31] ^= 1;
        for (digest, expected) in [(BLAKE2SP_OF_THE_SECOND_FILE, &[][..]), (wrong, &[DAMAGED])] {
            let mut archive = two_files(packed_by);
            archive.entries[1].checksum = Checksum::Blake2sp(digest);
            assert_eq!(named_in(&archive.bytes()), expected, "{packed_by:?}");
            let archive = archive.bytes();
            let report = scanned_keeping(NotScannedRecords::Dropped, &RAR_ARCHIVES, &archive, None);
            assert_eq!(named(&report), Vec::<String>::new());
        }
    }
    let contents = text(1, 700);
    let packed = rar15_compression::Writer::new().entry(&rar15_compression::literals(&contents));
    let entry = Entry14::stored("a", &contents).packed_as(packed);
    for (entry, expected) in [
        (entry.clone(), &[][..]),
        (entry.with_checksum(0x1234), &[DAMAGED]),
    ] {
        let archive = Archive14::new(&[entry]).behind(b"").bytes();
        assert_eq!(named_in(&archive), expected);
    }
}

#[test]
fn a_damaged_file_of_a_volume_names_a_missing_volume_only_when_its_stream_may_begin_in_one() {
    for packed_by in PackedBy::ALL {
        if packed_by.is_stored() {
            continue;
        }
        for damaged in [0, 1] {
            let mut volume = two_files(packed_by).marked_as_a_volume();
            let entry = &mut volume.entries[damaged];
            entry.data[5] ^= 1;
            let the_first_of_a_stream_that_says_nothing_of_it =
                packed_by == PackedBy::Rar15Solid && damaged == 0;
            let expected = if the_first_of_a_stream_that_says_nothing_of_it {
                MISSING_VOLUME
            } else {
                DAMAGED
            };
            assert_eq!(
                named_in(&volume.bytes()),
                [expected],
                "{packed_by:?} {damaged}"
            );
        }
    }
    for packed_by in [
        PackedBy::Rar5Solid,
        PackedBy::Rar29Solid,
        PackedBy::Rar20Solid,
    ] {
        let mut volume = two_files(packed_by).marked_as_a_volume();
        volume.entries.remove(0);
        let volume = volume.bytes();
        assert_eq!(named_in(&volume), [MISSING_VOLUME], "{packed_by:?}");
        let said_nothing =
            scanned_keeping(NotScannedRecords::Dropped, &RAR_ARCHIVES, &volume, None);
        assert!(
            !named(&said_nothing).contains(&MISSING_VOLUME.to_owned()),
            "{packed_by:?}"
        );

        let mut volume = two_files(packed_by).marked_as_a_volume();
        volume.entries[0] = volume.entries[0].clone().continued_from_before();
        volume.entries[1].data[5] ^= 1;
        assert_eq!(
            named_in(&volume.bytes()),
            [MISSING_VOLUME],
            "{packed_by:?}, its first file begun in an earlier volume"
        );
    }
}

#[test]
fn an_encrypted_comment_after_a_file_is_named() {
    for format in Format::ALL {
        let comment = Entry::service("CMT", &text(1, 304)).encrypted();
        let archive = rar_archive(format, &[Entry::file("a", &text(0, 900)), comment]);
        assert_eq!(named_in(&archive), ["EncryptedExtraContent"], "{format:?}");
    }
}
