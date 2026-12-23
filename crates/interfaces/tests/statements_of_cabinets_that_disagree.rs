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

use std::collections::BTreeSet;

use cabinet::{Built, Compression, File, Folder, cabinet_listing};
use debar_formats::CABINET_ARCHIVES;
use debar_scan::{NotScannedRecords, Verdict};
use lzx_compression::LzxBlocks;
use quantum_compression::QuantumMatches;
use scans_by_one_module::{EveryObject, scanned_before};

const CABINET_LENGTH_AT: usize = 8;
const FILES_AT: usize = 16;
const FOLDER_COUNT_AT: usize = 26;
const FILE_COUNT_AT: usize = 28;
const FLAGS_AT: usize = 30;
const HEADER_BYTES: usize = 36;
const FOLDER_BYTES: usize = 8;
const RESERVE_PRESENT: u16 = 4;

#[derive(Debug, Clone, Copy)]
struct Field {
    name: &'static str,
    at: usize,
    bytes: usize,
}

impl Field {
    fn of(self, cabinet: &[u8]) -> u32 {
        let mut value = [0; 4];
        value[..self.bytes].copy_from_slice(&cabinet[self.at..self.at + self.bytes]);
        u32::from_le_bytes(value)
    }

    fn put(self, cabinet: &mut [u8], value: u32) {
        cabinet[self.at..self.at + self.bytes].copy_from_slice(&value.to_le_bytes()[..self.bytes]);
    }

    fn other_values(self, cabinet: &[u8]) -> BTreeSet<u32> {
        let stated = self.of(cabinet);
        let largest = u32::MAX >> (32 - 8 * self.bytes);
        [
            0,
            stated / 2,
            stated.wrapping_sub(26),
            stated.wrapping_sub(1),
            stated + 1,
            stated + 26,
            largest,
        ]
        .into_iter()
        .map(|value| value & largest)
        .filter(|value| *value != stated)
        .collect()
    }
}

fn fields_of(built: &Built, folders: usize) -> Vec<Field> {
    let field = |name, at, bytes| Field { name, at, bytes };
    let mut fields = vec![
        field("the cabinet's length", CABINET_LENGTH_AT, 4),
        field("where its files are listed", FILES_AT, 4),
        field("how many folders it has", FOLDER_COUNT_AT, 2),
        field("how many files it has", FILE_COUNT_AT, 2),
    ];
    for folder in 0..folders {
        let at = HEADER_BYTES + folder * FOLDER_BYTES;
        fields.push(field("where a folder's blocks are", at, 4));
        fields.push(field("how many blocks a folder has", at + 4, 2));
    }
    for block in built.layout.blocks_at.iter().flatten() {
        fields.push(field("a block's packed length", block + 4, 2));
        fields.push(field("a block's decoded length", block + 6, 2));
    }
    for file in &built.layout.file_entries_at {
        fields.push(field("a file's length", *file, 4));
        fields.push(field("where a file starts", file + 4, 4));
        fields.push(field("a file's folder", file + 8, 2));
    }
    fields
}

fn contents(name: u32, length: usize) -> Vec<u8> {
    (0u32..)
        .flat_map(|line| format!("line {line:05} of file {name:03}\n").into_bytes())
        .take(length)
        .collect()
}

struct Scanned {
    objects: Vec<Vec<u8>>,
    is_named: bool,
}

fn scanned(cabinet: &[u8]) -> Scanned {
    let mut objects = EveryObject::default();
    let report = scanned_before(
        &mut objects,
        NotScannedRecords::Kept,
        &CABINET_ARCHIVES,
        cabinet,
        None,
    );
    objects.0.retain(|object| object != cabinet);
    Scanned {
        objects: objects.0,
        is_named: report.verdict != Verdict::NothingFound
            || !report.limits.is_empty()
            || !report.not_scanned.is_empty(),
    }
}

impl Scanned {
    fn lost_silently<'c>(&self, contents: &'c [Vec<u8>]) -> Option<&'c str> {
        if self.is_named {
            return None;
        }
        let scanned: BTreeSet<&[u8]> = self
            .objects
            .iter()
            .flat_map(|object| object.split(|byte| *byte == b'\n'))
            .collect();
        contents
            .iter()
            .flat_map(|contents| contents.split(|byte| *byte == b'\n'))
            .filter(|line| !line.is_empty() && !scanned.contains(line))
            .find(|line| {
                let (start, end) = line.split_at(line.len() / 2);
                !(self.holds(start) && self.holds(end))
            })
            .map(|line| std::str::from_utf8(line).unwrap())
    }

    fn holds(&self, piece: &[u8]) -> bool {
        self.objects
            .iter()
            .any(|object| object.windows(piece.len()).any(|bytes| bytes == piece))
    }
}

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

fn two_folders(compression: Compression) -> (Vec<Folder>, Vec<Vec<u8>>) {
    let of = |name, length| contents(name, length);
    let every = vec![of(1, 480), of(2, 33_600), of(3, 720)];
    let file = |at: usize| File::new(&format!("file{at}"), &every[at]);
    let folders = vec![
        Folder::of(compression, vec![file(0), file(1)]),
        Folder::of(compression, vec![file(2)]),
    ];
    (folders, every)
}

#[test]
fn a_cabinet_that_states_one_thing_twice_and_not_alike_never_loses_a_file_silently() {
    for compression in compressions() {
        let (folders, every) = two_folders(compression);
        let mut files_and_folders_unlisted = 0;
        for listing in [
            vec![(0, 0), (0, 1), (1, 0)],
            vec![(0, 0), (0, 1)],
            vec![(1, 0)],
        ] {
            let built = cabinet_listing(&folders, &listing).unwrap();
            let intact = scanned(&built.bytes);
            assert_eq!(
                intact.is_named,
                listing.len() < 3,
                "{compression:?} {listing:?}"
            );
            assert_eq!(intact.lost_silently(&every), None, "{compression:?}");
            files_and_folders_unlisted += usize::from(intact.is_named);
            for field in fields_of(&built, folders.len()) {
                for value in field.other_values(&built.bytes) {
                    let mut lying = built.bytes.clone();
                    field.put(&mut lying, value);
                    assert_eq!(
                        scanned(&lying).lost_silently(&every),
                        None,
                        "{compression:?} {listing:?} {} at {} {value}",
                        field.name,
                        field.at
                    );
                }
            }
        }
        assert_eq!(files_and_folders_unlisted, 2);
    }
}

#[test]
fn two_statements_of_a_cabinet_changed_at_once_never_lose_a_file_silently() {
    for compression in compressions() {
        let (folders, every) = two_folders(compression);
        let built = cabinet_listing(&folders, &[(0, 0), (0, 1), (1, 0)]).unwrap();
        let fields = fields_of(&built, folders.len());
        for (position, first) in fields.iter().enumerate() {
            for second in &fields[position + 1..] {
                for (one, other) in first
                    .other_values(&built.bytes)
                    .into_iter()
                    .flat_map(|one| {
                        second
                            .other_values(&built.bytes)
                            .into_iter()
                            .map(move |other| (one, other))
                    })
                {
                    let mut lying = built.bytes.clone();
                    first.put(&mut lying, one);
                    second.put(&mut lying, other);
                    assert_eq!(
                        scanned(&lying).lost_silently(&every),
                        None,
                        "{compression:?} {} at {} {one}, {} at {} {other}",
                        first.name,
                        first.at,
                        second.name,
                        second.at
                    );
                }
            }
        }
    }
}

#[test]
fn a_second_table_of_files_where_the_header_says_the_first_is_is_named() {
    for compression in compressions() {
        let (folders, _) = two_folders(compression);
        let built = cabinet_listing(&folders, &[(0, 0), (0, 1), (1, 0)]).unwrap();
        let folders_end = HEADER_BYTES + folders.len() * FOLDER_BYTES;
        let files = &built.bytes[folders_end..built.layout.blocks_at[0][0]];
        for listed_first in [false, true] {
            let reserve = [&[0; 8], files].concat();
            let mut bytes = [
                &built.bytes[..HEADER_BYTES],
                &u16::try_from(reserve.len()).unwrap().to_le_bytes(),
                &[0, 0],
                &reserve,
                &built.bytes[HEADER_BYTES..],
            ]
            .concat();
            let moved = u32::try_from(4 + reserve.len()).unwrap();
            let shift = |bytes: &mut [u8], field: Field| {
                let value = field.of(bytes) + moved;
                field.put(bytes, value);
            };
            let field = |at, bytes| Field {
                name: "",
                at,
                bytes,
            };
            field(FLAGS_AT, 2).put(&mut bytes, u32::from(RESERVE_PRESENT));
            shift(&mut bytes, field(CABINET_LENGTH_AT, 4));
            for folder in 0..folders.len() {
                let at = HEADER_BYTES + 4 + reserve.len() + folder * FOLDER_BYTES;
                shift(&mut bytes, field(at, 4));
            }
            let files_at = if listed_first {
                HEADER_BYTES + 4 + 8
            } else {
                folders_end + 4 + reserve.len()
            };
            field(FILES_AT, 4).put(&mut bytes, u32::try_from(files_at).unwrap());
            assert_eq!(scanned(&bytes).is_named, listed_first, "{compression:?}");
        }
    }
}
