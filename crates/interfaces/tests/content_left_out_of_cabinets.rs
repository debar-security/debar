#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic
)]

#[path = "../../../acceptance/src/cabinet.rs"]
#[allow(dead_code)]
mod cabinet;
#[path = "../../../acceptance/src/lzx_compression.rs"]
#[allow(dead_code)]
mod lzx_compression;
#[path = "../../../acceptance/src/prefix_code_lengths.rs"]
#[allow(dead_code)]
mod prefix_code_lengths;
#[path = "../../../acceptance/src/quantum_compression.rs"]
#[allow(dead_code)]
mod quantum_compression;
#[path = "../../../acceptance/src/repeated_strings.rs"]
#[allow(dead_code)]
mod repeated_strings;
#[path = "modules/scans_by_one_module.rs"]
#[allow(dead_code)]
mod scans_by_one_module;

use cabinet::{Built, Compression, File, Folder, cabinet_listing};
use debar_formats::CABINET_ARCHIVES;
use debar_scan::{NotScannedRecords, ScanReport};
use lzx_compression::LzxBlocks;
use quantum_compression::QuantumMatches;
use scans_by_one_module::{scanned_by, scanned_keeping};

const BYTES_IN_USE: &str = "Content(\"bytes-in-use\")";
const NOT_HANDED_ON: &str = "Content(\"content-found-and-not-handed-on\")";
const DAMAGED: &str = "DamagedStructure";
const CABINET_LENGTH_AT: usize = 8;
const FILE_COUNT_AT: usize = 28;
const FOLDERS_AT: usize = 36;
const FOLDER_BYTES: usize = 8;
const FOLDER_OF_A_FILE_AT: usize = 8;
const PACKED_LENGTH_IN_A_BLOCK: usize = 4;
const DECODED_LENGTH_IN_A_BLOCK: usize = 6;
const BLOCK_HEADER_BYTES: usize = 8;

fn compressions() -> [Compression; 7] {
    [
        Compression::Stored,
        Compression::Mszip,
        Compression::lzx(15, LzxBlocks::Verbatim),
        Compression::lzx(21, LzxBlocks::Aligned),
        Compression::lzx(16, LzxBlocks::Uncompressed),
        Compression::quantum(10, QuantumMatches::WithinTheWindow),
        Compression::quantum(21, QuantumMatches::WithinTheWindow),
    ]
}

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
    named(&scanned_by(&CABINET_ARCHIVES, archive, None))
}

fn a_report_names_nothing_of(archive: &[u8]) {
    let report = scanned_keeping(NotScannedRecords::Dropped, &CABINET_ARCHIVES, archive, None);
    assert_eq!(named(&report), Vec::<String>::new());
}

fn folder(compression: Compression, lengths: &[usize]) -> Folder {
    let files = (0u32..)
        .zip(lengths)
        .map(|(name, length)| File::new(&format!("file{name}"), &text(name, *length)))
        .collect();
    Folder::of(compression, files)
}

fn u16_at(bytes: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([bytes[at], bytes[at + 1]])
}

fn put_u16(bytes: &mut [u8], at: usize, value: u16) {
    bytes[at..at + 2].copy_from_slice(&value.to_le_bytes());
}

fn put_u32(bytes: &mut [u8], at: usize, value: usize) {
    let value = u32::try_from(value).unwrap();
    bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
}

fn longer_by(cabinet: &mut Vec<u8>, bytes: &[u8]) {
    cabinet.extend(bytes);
    let length = cabinet.len();
    put_u32(cabinet, CABINET_LENGTH_AT, length);
}

#[test]
fn folder_data_no_file_covers_is_named_wherever_it_lies() {
    for compression in compressions() {
        let one = folder(compression, &[900, 40_000, 700]);
        let folders = [one, folder(compression, &[600])];
        let whole = cabinet_listing(&folders, &[(0, 0), (0, 1), (0, 2), (1, 0)]).unwrap();
        assert_eq!(named_in(&whole.bytes), Vec::<String>::new());
        a_report_names_nothing_of(&whole.bytes);
        for (listing, expected) in [
            ([(0, 1), (0, 2), (1, 0)], NOT_HANDED_ON),
            ([(0, 0), (0, 2), (1, 0)], NOT_HANDED_ON),
            ([(0, 0), (0, 1), (1, 0)], NOT_HANDED_ON),
            ([(0, 0), (0, 1), (0, 2)], BYTES_IN_USE),
        ] {
            let left_out = cabinet_listing(&folders, &listing).unwrap();
            assert_eq!(
                named_in(&left_out.bytes),
                [expected],
                "{compression:?} {listing:?}"
            );
            a_report_names_nothing_of(&left_out.bytes);
        }
        let mut shorter = whole.bytes.clone();
        put_u32(&mut shorter, whole.layout.file_entries_at[1], 39_000);
        assert_eq!(named_in(&shorter), [NOT_HANDED_ON], "{compression:?}");
        let mut in_another_order = whole.bytes;
        put_u16(&mut in_another_order, FILE_COUNT_AT, 3);
        assert_eq!(
            named_in(&in_another_order),
            [BYTES_IN_USE],
            "{compression:?}"
        );
        let reversed = cabinet_listing(&folders, &[(1, 0), (0, 2), (0, 1), (0, 0)]).unwrap();
        assert_eq!(named_in(&reversed.bytes), Vec::<String>::new());
    }
}

fn of_one_block(compression: Compression) -> (Built, usize) {
    let built = cabinet_listing(&[folder(compression, &[900])], &[(0, 0)]).unwrap();
    let block = built.layout.blocks_at[0][0];
    (built, block)
}

#[test]
fn data_in_a_block_after_what_its_file_decodes_from_is_named() {
    let cases = compressions()
        .into_iter()
        .flat_map(|compression| [(compression, text(4, 300)), (compression, b"xy".to_vec())]);
    for (compression, more) in cases {
        let (Built { mut bytes, .. }, block) = of_one_block(compression);
        let packed = u16_at(&bytes, block + PACKED_LENGTH_IN_A_BLOCK);
        put_u16(
            &mut bytes,
            block + PACKED_LENGTH_IN_A_BLOCK,
            packed + u16::try_from(more.len()).unwrap(),
        );
        longer_by(&mut bytes, &more);
        if compression == Compression::Stored {
            assert_eq!(named_in(&bytes), [DAMAGED]);
            let packed = u16_at(&bytes, block + PACKED_LENGTH_IN_A_BLOCK);
            put_u16(&mut bytes, block + DECODED_LENGTH_IN_A_BLOCK, packed);
            assert_eq!(named_in(&bytes), [NOT_HANDED_ON]);
        } else {
            assert_eq!(named_in(&bytes), [BYTES_IN_USE], "{compression:?}");
        }
        a_report_names_nothing_of(&bytes);
    }
}

#[test]
fn a_frame_that_decodes_to_more_than_its_block_declares_is_named() {
    let (Built { mut bytes, layout }, block) = of_one_block(Compression::Mszip);
    put_u16(&mut bytes, block + DECODED_LENGTH_IN_A_BLOCK, 500);
    put_u32(&mut bytes, layout.file_entries_at[0], 500);
    assert_eq!(named_in(&bytes), [NOT_HANDED_ON]);
    a_report_names_nothing_of(&bytes);
}

#[test]
fn bytes_passed_over_before_a_frames_mark_are_named() {
    let (Built { bytes, .. }, block) = of_one_block(Compression::Mszip);
    let hidden = text(4, 300);
    let data_at = block + BLOCK_HEADER_BYTES;
    let mut changed = [&bytes[..data_at], &hidden, &bytes[data_at..]].concat();
    let packed = u16_at(&changed, block + PACKED_LENGTH_IN_A_BLOCK);
    put_u16(
        &mut changed,
        block + PACKED_LENGTH_IN_A_BLOCK,
        packed + u16::try_from(hidden.len()).unwrap(),
    );
    longer_by(&mut changed, b"");
    assert_eq!(named_in(&changed), [DAMAGED]);
    a_report_names_nothing_of(&changed);
}

#[test]
fn bytes_of_a_cabinet_in_none_of_its_tables_or_folders_are_named_and_what_follows_it_is_scanned() {
    for compression in compressions() {
        let (Built { bytes, .. }, _) = of_one_block(compression);
        let mut inside = bytes.clone();
        longer_by(&mut inside, &text(4, 300));
        assert_eq!(named_in(&inside), [BYTES_IN_USE], "{compression:?}");
        for after in [text(4, 300), bytes.clone(), vec![0; 300]] {
            let followed = [bytes.as_slice(), &after].concat();
            assert_eq!(named_in(&followed), Vec::<String>::new(), "{compression:?}");
            a_report_names_nothing_of(&followed);
        }
    }
}

#[test]
fn empty_files_and_files_that_share_their_bytes_are_no_loss() {
    for compression in compressions() {
        let folders = [folder(compression, &[0, 900, 0])];
        let built = cabinet_listing(&folders, &[(0, 0), (0, 1), (0, 1), (0, 2)]).unwrap();
        assert_eq!(
            named_in(&built.bytes),
            Vec::<String>::new(),
            "{compression:?}"
        );
    }
}

fn put_after_the_tables(built: &Built, folders: usize, between: &[u8]) -> Vec<u8> {
    let data_at = built.layout.blocks_at[0][0];
    let mut bytes = [&built.bytes[..data_at], between, &built.bytes[data_at..]].concat();
    for folder in 0..folders {
        let at = FOLDERS_AT + folder * FOLDER_BYTES;
        let data_at = u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap());
        put_u32(
            &mut bytes,
            at,
            usize::try_from(data_at).unwrap() + between.len(),
        );
    }
    longer_by(&mut bytes, b"");
    bytes
}

#[test]
fn bytes_between_the_tables_and_the_first_folder_are_named_and_zeros_there_are_not() {
    for compression in compressions() {
        let (built, _) = of_one_block(compression);
        let padded = put_after_the_tables(&built, 1, &[0; 300]);
        assert_eq!(named_in(&padded), Vec::<String>::new(), "{compression:?}");
        let hiding = put_after_the_tables(&built, 1, &text(4, 300));
        assert_eq!(named_in(&hiding), [BYTES_IN_USE], "{compression:?}");
    }
}

#[test]
fn folders_whose_data_lies_in_another_order_than_they_are_listed_are_no_loss() {
    for compression in compressions() {
        let folders = [folder(compression, &[900]), folder(compression, &[600])];
        let built = cabinet_listing(&folders, &[(0, 0), (1, 0)]).unwrap();
        let mut bytes = built.bytes;
        let (first, second) = (FOLDERS_AT, FOLDERS_AT + FOLDER_BYTES);
        for byte in 0..FOLDER_BYTES {
            bytes.swap(first + byte, second + byte);
        }
        for (entry, folder) in built.layout.file_entries_at.iter().zip([1, 0]) {
            put_u16(&mut bytes, entry + FOLDER_OF_A_FILE_AT, folder);
        }
        assert_eq!(named_in(&bytes), Vec::<String>::new(), "{compression:?}");
    }
}

#[test]
fn files_listed_after_those_that_lie_behind_them_are_no_loss() {
    for compression in compressions() {
        let folders = [folder(compression, &[40_000, 40_000, 900])];
        let built = cabinet_listing(&folders, &[(0, 2), (0, 1), (0, 0)]).unwrap();
        assert_eq!(
            named_in(&built.bytes),
            Vec::<String>::new(),
            "{compression:?}"
        );
    }
}

#[test]
fn a_folder_no_file_lists_that_starts_past_the_cabinet_is_named() {
    for compression in compressions() {
        let folders = [folder(compression, &[900]), folder(compression, &[600])];
        let mut bytes = cabinet_listing(&folders, &[(0, 0)]).unwrap().bytes;
        let past_the_end = bytes.len() + 1;
        put_u32(&mut bytes, FOLDERS_AT + FOLDER_BYTES, past_the_end);
        assert!(
            named_in(&bytes).iter().any(|name| name == DAMAGED),
            "{compression:?}"
        );
    }
}
