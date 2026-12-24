#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

#[path = "../../../acceptance/tests/builders/alz_archive.rs"]
#[allow(dead_code)]
mod alz_archive;
#[path = "../../../acceptance/tests/builders/egg_archive.rs"]
#[allow(dead_code)]
mod egg_archive;
#[path = "modules/scans_by_one_module.rs"]
#[allow(dead_code)]
mod scans_by_one_module;

use std::io::Write as _;

use debar_formats::{ALZ_ARCHIVES, EGG_ARCHIVES, FormatModule};
use debar_scan::Verdict;
use scans_by_one_module::scanned_by;

const ZEROS: usize = 800_000;
const UNITS_FOR_THE_ZEROS_IN_DEFLATE: usize = ZEROS / 8;
const UNITS_FOR_THE_ZEROS_IN_BZIP2: usize = ZEROS / 2;
const UNITS_FOR_THE_ZEROS_IN_LZMA: usize = ZEROS * 5;
const UNITS_FOR_A_BYTE_THROUGH_LZMA: usize = 13;
const RUNS: usize = 500;
const UNITS_FOR_A_RUN_NOT_HANDED_ON: usize = 1_900;
const BYTES_SEARCHED_FOR_A_UNIT: usize = 3;
const UNITS_FOR_A_MARK_FOUND: usize = 80;
const MARKS: usize = 2_000;
const EGG_DEFLATE: u8 = 1;
const EGG_BZIP2: u8 = 2;
const EGG_LZMA: u8 = 4;
const ALZ_BZIP2: u8 = 1;
const ALZ_DEFLATE: u8 = 2;
const ZEROS_IN_BZIP2: [u8; 47] = [
    0x42, 0x5a, 0x68, 0x39, 0x31, 0x41, 0x59, 0x26, 0x53, 0x59, 0x2d, 0x1a, 0x41, 0xa6, 0x00, 0x06,
    0x20, 0xc8, 0x00, 0xc0, 0x00, 0x00, 0x02, 0x00, 0x08, 0x20, 0x00, 0x30, 0xcc, 0x05, 0x29, 0xa6,
    0x81, 0x0b, 0x61, 0x04, 0x2f, 0x17, 0x72, 0x45, 0x38, 0x50, 0x90, 0x2d, 0x1a, 0x41, 0xa6,
];
const ZEROS_IN_AN_EGG_LZMA_BLOCK: [u8; 198] = [
    0x04, 0x41, 0x05, 0x00, 0x5d, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x6f, 0xfd, 0xff, 0xff, 0xa3,
    0xb7, 0xff, 0x47, 0x3e, 0x48, 0x15, 0x72, 0x39, 0x61, 0x51, 0xb8, 0x92, 0x28, 0xe6, 0xa3, 0x86,
    0x07, 0xf9, 0xee, 0xe4, 0x1e, 0x82, 0xd3, 0x2f, 0xc5, 0x3a, 0x3c, 0x01, 0x4b, 0xb1, 0x7e, 0xc9,
    0x8a, 0x8a, 0x4d, 0x2f, 0xa3, 0x0d, 0xd9, 0x7f, 0xa6, 0xe3, 0x8c, 0x23, 0x11, 0x53, 0xe0, 0x59,
    0x18, 0xc5, 0x75, 0x8a, 0xe2, 0x77, 0xf8, 0xb6, 0x94, 0x7f, 0x0c, 0x6a, 0xc0, 0xde, 0x74, 0x49,
    0x64, 0xe2, 0xe9, 0x5c, 0x53, 0xb2, 0x04, 0xd8, 0xf7, 0x44, 0x0c, 0xab, 0x5f, 0x0d, 0x6d, 0x46,
    0xe9, 0xe5, 0xc3, 0x76, 0x88, 0xb7, 0x96, 0x57, 0xac, 0xb6, 0x4d, 0xe1, 0x69, 0x1d, 0x6f, 0xfb,
    0x4b, 0x88, 0x10, 0x6c, 0x42, 0xcb, 0x88, 0x3f, 0x5c, 0x00, 0x8f, 0xd0, 0x4e, 0xaf, 0x26, 0x28,
    0x94, 0x71, 0x1f, 0x3d, 0x8f, 0x24, 0xe1, 0x70, 0x9e, 0xa7, 0x23, 0x5f, 0xec, 0x28, 0xcb, 0x85,
    0xd1, 0x95, 0x98, 0x8a, 0x7e, 0x2a, 0x91, 0xf2, 0x27, 0x75, 0xf7, 0x19, 0xc0, 0x06, 0x98, 0x4d,
    0x98, 0xfd, 0xd8, 0xaf, 0xd5, 0x90, 0x0f, 0xc4, 0x25, 0x53, 0xf8, 0xf5, 0x91, 0x36, 0x31, 0x05,
    0xa5, 0xb0, 0xee, 0x6f, 0xc1, 0x70, 0x4d, 0x47, 0x0c, 0xd1, 0x90, 0x6a, 0x1c, 0x48, 0xe5, 0x6b,
    0xff, 0xff, 0xea, 0xff, 0x80, 0x00,
];

fn decoding_is_paid_for(by: &dyn FormatModule, archive: &[u8], units: usize, method: &str) {
    let report = scanned_by(by, archive, None);
    assert_eq!(report.verdict, Verdict::NotWhollyScanned, "{method}");
    assert!(
        report.work_spent >= u64::try_from(units).unwrap(),
        "{method}: {} units, not {units}",
        report.work_spent
    );
}

#[test]
fn an_egg_block_decoded_and_not_handed_on_is_paid_for_by_the_byte() {
    let checked_against = vec![1u8; ZEROS];
    let in_deflate = egg_archive::deflated(&vec![0u8; ZEROS]);
    for (method, packed, units, named) in [
        (
            EGG_DEFLATE,
            in_deflate,
            UNITS_FOR_THE_ZEROS_IN_DEFLATE,
            "deflate",
        ),
        (
            EGG_BZIP2,
            ZEROS_IN_BZIP2.to_vec(),
            UNITS_FOR_THE_ZEROS_IN_BZIP2,
            "bzip2",
        ),
        (
            EGG_LZMA,
            ZEROS_IN_AN_EGG_LZMA_BLOCK.to_vec(),
            UNITS_FOR_THE_ZEROS_IN_LZMA,
            "LZMA",
        ),
    ] {
        let block = egg_archive::Block::packed_as(method, &checked_against, packed);
        let halves = checked_against.split_at(ZEROS / 2);
        let archive = egg_archive::solid_egg_archive(&[("a", halves.0), ("b", halves.1)], &[block]);
        decoding_is_paid_for(&EGG_ARCHIVES, &archive, units, named);
    }
}

#[test]
fn an_alz_file_decoded_and_not_handed_on_is_paid_for_by_the_byte() {
    let checked_against = vec![1u8; ZEROS];
    let in_deflate = alz_archive::deflated(&vec![0u8; ZEROS]);
    let in_alz_blocks = alz_archive::blocks_as_alz_holds_them(&ZEROS_IN_BZIP2);
    for (method, packed, units, named) in [
        (
            ALZ_DEFLATE,
            in_deflate,
            UNITS_FOR_THE_ZEROS_IN_DEFLATE,
            "deflate",
        ),
        (
            ALZ_BZIP2,
            in_alz_blocks,
            UNITS_FOR_THE_ZEROS_IN_BZIP2,
            "bzip2",
        ),
    ] {
        let entry = alz_archive::Entry::packed_as("a", method, &checked_against, packed);
        let archive = [
            alz_archive::alz_archive(&[]),
            entry.bytes(),
            alz_archive::ending(),
        ]
        .concat();
        decoding_is_paid_for(&ALZ_ARCHIVES, &archive, units, named);
    }
}

fn incompressible(length: usize) -> Vec<u8> {
    let mut state = 0x2545_f491u32;
    (0..length)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            state.to_le_bytes()[1]
        })
        .collect()
}

#[test]
fn the_bytes_an_egg_block_puts_into_lzma_are_paid_for() {
    let contents = incompressible(100_000);
    let mut options = lzma_rust2::LzmaOptions::with_preset(1);
    options.dict_size = 1 << 16;
    let mut writer = lzma_rust2::LzmaWriter::new_no_header(Vec::new(), &options, false).unwrap();
    writer.write_all(&contents).unwrap();
    let packed = [
        [4, 0x41, 5, 0, options.get_props()].as_slice(),
        &options.dict_size.to_le_bytes(),
        &writer.finish().unwrap(),
    ]
    .concat();
    let block =
        egg_archive::Block::packed_as(EGG_LZMA, &contents, packed).with_the_check_of_other_bytes();
    let archive = egg_archive::solid_egg_archive(&[("a", &contents)], &[block]);
    let units = contents.len() * UNITS_FOR_A_BYTE_THROUGH_LZMA;
    decoding_is_paid_for(&EGG_ARCHIVES, &archive, units, "LZMA");
}

#[test]
fn the_runs_of_a_solid_egg_are_paid_for() {
    let block = egg_archive::Block::stored(b"").with_the_check_of_other_bytes();
    let entry = egg_archive::Entry::of("a", vec![block]);
    let runs = entry.bytes().repeat(RUNS);
    let archive = [egg_archive::head_of_a_solid_archive(&[]), runs].concat();
    let units = RUNS * UNITS_FOR_A_RUN_NOT_HANDED_ON;
    decoding_is_paid_for(&EGG_ARCHIVES, &archive, units, "runs");
}

fn what_no_record_reads_is_paid_for(
    by: &dyn FormatModule,
    archive: &[u8],
    mark: &[u8],
    named: &str,
) {
    let of_zeros = [archive, &vec![0; ZEROS]].concat();
    decoding_is_paid_for(by, &of_zeros, ZEROS / BYTES_SEARCHED_FOR_A_UNIT, named);
    let of_marks = [archive, &mark.repeat(MARKS)].concat();
    decoding_is_paid_for(by, &of_marks, MARKS * UNITS_FOR_A_MARK_FOUND, named);
}

#[test]
fn what_no_record_of_an_archive_reads_is_paid_for_by_the_byte_and_by_the_mark() {
    let without_its_block = egg_archive::Entry::of("a", Vec::new()).declaring(9);
    let an_egg = egg_archive::egg_archive(&[without_its_block]);
    what_no_record_reads_is_paid_for(&EGG_ARCHIVES, &an_egg, b"\x07\x33\x46\x07", "EGG");
    let without_its_bytes =
        alz_archive::Entry::packed_as("a", ALZ_DEFLATE, b"", Vec::new()).declaring(9);
    let an_alz = alz_archive::alz_archive(&[without_its_bytes]);
    what_no_record_reads_is_paid_for(&ALZ_ARCHIVES, &an_alz, b"BLZ\x01", "ALZ");
}
