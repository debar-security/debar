#![allow(clippy::arithmetic_side_effects, clippy::indexing_slicing)]

use crate::symbian::{
    CONTROLLER_CHECK_FIELD, DATA_FIELD, OldRecord, OldSymbianPackage, PACKED_FIELD, Packing,
    SymbianPackageOfFields, data_field, data_unit, field, package_with_contents, packed_field,
    zlib_stream,
};

const BYTES_FOR_ONE: usize = 256;
const BYTES_OF_A_FILE_RECORD: usize = 48;
const MOST_RECORDS: usize = 65_000;
const MOST_LANGUAGES: u16 = 99;
const NESTED_DEEP: usize = 24;

pub struct HostileFile {
    pub shape: &'static str,
    pub bytes: Vec<u8>,
}

fn unlike_anything(length: usize) -> Vec<u8> {
    let mut state = 7u32;
    (0..length)
        .map(|_| {
            state = state.wrapping_mul(1_103_515_245).wrapping_add(12_345);
            state.to_le_bytes()[2] | 1
        })
        .collect()
}

fn old(records: Vec<OldRecord>, packing: Packing, languages: u16) -> Vec<u8> {
    OldSymbianPackage {
        packing,
        languages,
        records,
        ..OldSymbianPackage::holding(&[])
    }
    .bytes()
}

fn records_of(count: usize, record: &OldRecord) -> Vec<OldRecord> {
    vec![record.clone(); count.min(MOST_RECORDS)]
}

#[must_use]
pub fn package_that_names_itself(records: usize) -> Vec<u8> {
    let empty = OldRecord::file(b"");
    let mut file = old(records_of(records, &empty), Packing::Stored, 1);
    file[..8].copy_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
    let length = u32::try_from(file.len()).unwrap_or(u32::MAX).to_le_bytes();
    let first = OldSymbianPackage::holding(&[]).records_at();
    for record in 0..records.min(MOST_RECORDS) {
        let at = first + record * BYTES_OF_A_FILE_RECORD;
        for (field, value) in [(28, length), (32, [0; 4]), (36, length)] {
            file[at + field..at + field + 4].copy_from_slice(&value);
        }
    }
    file
}

fn pointing_at_the_same_data(records: usize, contents: &[u8], packing: Packing) -> Vec<u8> {
    let mut file = old(records_of(records, &OldRecord::file(contents)), packing, 1);
    let package = OldSymbianPackage::holding(&[]);
    let records_at = package.records_at();
    let first_place = records_at + 32;
    let place: Vec<u8> = file
        .get(first_place..first_place + 4)
        .unwrap_or_default()
        .to_vec();
    for record in 1..records.min(MOST_RECORDS) {
        let at = first_place + record * BYTES_OF_A_FILE_RECORD;
        if let Some(held) = file.get_mut(at..at + 4) {
            held.copy_from_slice(&place);
        }
    }
    file
}

fn claiming_more_records(languages: u16) -> Vec<u8> {
    let mut file = old(Vec::new(), Packing::Stored, languages);
    if let Some(files) = file.get_mut(20..22) {
        files.copy_from_slice(&u16::MAX.to_le_bytes());
    }
    file
}

fn nested_old(depth: usize, length: usize) -> Vec<u8> {
    (0..depth).fold(unlike_anything(length), |inside, _| {
        old(vec![OldRecord::nested_package(&inside)], Packing::Stored, 1)
    })
}

fn old_shapes(length: usize) -> Vec<(&'static str, Vec<u8>)> {
    let tiny = length / BYTES_OF_A_FILE_RECORD;
    let run = vec![0; length * 8];
    let long_run_at_once = [zlib_stream(&run), vec![0; 6]].concat();
    vec![
        (
            "many tiny stored records",
            old(
                records_of(tiny, &OldRecord::file(b"tiny file")),
                Packing::Stored,
                1,
            ),
        ),
        (
            "many tiny packed records",
            old(
                records_of(tiny / 2, &OldRecord::file(b"tiny file")),
                Packing::Compressed,
                1,
            ),
        ),
        (
            "records pointing at the same stored data",
            pointing_at_the_same_data(tiny, &unlike_anything(2000), Packing::Stored),
        ),
        (
            "records pointing at the same deflate run",
            pointing_at_the_same_data(
                tiny / 16,
                run.get(..65_536).unwrap_or(&run),
                Packing::Compressed,
            ),
        ),
        (
            "one deflate run",
            old(vec![OldRecord::file(&run)], Packing::Compressed, 1),
        ),
        (
            "a stored deflate run",
            old(vec![OldRecord::file(&long_run_at_once)], Packing::Stored, 1),
        ),
        (
            "one long stored file",
            old(
                vec![OldRecord::file(&unlike_anything(length))],
                Packing::Stored,
                1,
            ),
        ),
    ]
}

fn old_record_shapes(length: usize) -> Vec<(&'static str, Vec<u8>)> {
    let tiny = length / BYTES_OF_A_FILE_RECORD;
    vec![
        (
            "many empty files",
            old(records_of(tiny, &OldRecord::file(b"")), Packing::Stored, 1),
        ),
        (
            "many ends of conditions",
            old(
                records_of(length / 4, &OldRecord::EndIf),
                Packing::Stored,
                1,
            ),
        ),
        (
            "many conditions",
            old(
                records_of(
                    length / 12,
                    &OldRecord::If {
                        condition: vec![1; 4],
                    },
                ),
                Packing::Stored,
                1,
            ),
        ),
        (
            "options of many names",
            old(
                vec![OldRecord::Options {
                    count: u32::try_from(length / 32).unwrap_or(u32::MAX),
                }],
                Packing::Stored,
                1,
            ),
        ),
        (
            "files for each of ninety nine languages",
            old(
                records_of(
                    length / 2048,
                    &OldRecord::FileForEachLanguage {
                        contents: vec![Vec::new(); usize::from(MOST_LANGUAGES)],
                    },
                ),
                Packing::Stored,
                MOST_LANGUAGES,
            ),
        ),
        (
            "more records claimed than are there",
            claiming_more_records(1),
        ),
        ("a package nested deep", nested_old(NESTED_DEEP, length)),
    ]
}

fn units_of(units: &[Vec<u8>]) -> Vec<u8> {
    package_with_contents(
        &[
            field(CONTROLLER_CHECK_FIELD, b"cc"),
            packed_field(b"controller", Packing::Stored),
            data_field(units),
        ]
        .concat(),
    )
}

fn many_files(count: usize, contents: &[u8], packing: Packing) -> Vec<u8> {
    let files = vec![packed_field(contents, packing); count];
    units_of(&[data_unit(&files)])
}

fn nested_of_fields(depth: usize, length: usize) -> Vec<u8> {
    (0..depth).fold(unlike_anything(length), |inside, _| {
        SymbianPackageOfFields {
            packing: Packing::Stored,
            ..SymbianPackageOfFields::holding(b"controller", &[&inside])
        }
        .bytes()
    })
}

fn field_shapes(length: usize) -> Vec<(&'static str, Vec<u8>)> {
    let run = vec![0; length * 8];
    let header_alone = field(PACKED_FIELD, &[0; 12]);
    vec![
        (
            "many tiny stored files of fields",
            many_files(length / 32, b"tiny file", Packing::Stored),
        ),
        (
            "many tiny packed files of fields",
            many_files(length / 48, b"tiny file", Packing::Compressed),
        ),
        (
            "many files of nothing",
            units_of(&[data_unit(&vec![header_alone; length / 24])]),
        ),
        (
            "many empty elements",
            units_of(&[data_unit(&vec![Vec::new(); length / 4])]),
        ),
        (
            "many empty data units",
            units_of(&vec![Vec::new(); length / 4]),
        ),
        (
            "many empty data fields",
            package_with_contents(&field(DATA_FIELD, b"").repeat(length / 8)),
        ),
        (
            "many data units of no files",
            units_of(&vec![data_unit(&[]); length / 20]),
        ),
        (
            "a deflate run of fields",
            SymbianPackageOfFields::holding(b"controller", &[&run]).bytes(),
        ),
        (
            "a length no package holds",
            [
                package_with_contents(b""),
                [u32::MAX.to_le_bytes(); 2].concat(),
                unlike_anything(length),
            ]
            .concat(),
        ),
        (
            "much behind the package",
            [package_with_contents(b""), unlike_anything(length)].concat(),
        ),
        (
            "packages of fields nested deep",
            nested_of_fields(NESTED_DEEP, length),
        ),
    ]
}

#[must_use]
pub fn hostile_files(count: usize) -> Vec<HostileFile> {
    let length = count * BYTES_FOR_ONE;
    old_shapes(length)
        .into_iter()
        .chain(old_record_shapes(length))
        .chain(field_shapes(length))
        .map(|(shape, bytes)| HostileFile { shape, bytes })
        .collect()
}
