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

use debar_formats::{ALZ_ARCHIVES, EGG_ARCHIVES, FormatModule};
use debar_scan::Verdict;
use scans_by_one_module::scanned_by;

const RECORDS: usize = 400;
const PADDING_FOR_A_RECORD: usize = 200;
const MOST_UNITS_FOR_A_BYTE: u64 = 6;
const MOST_WORK_FOR_FOUR_TIMES_THE_SIZE: u64 = 5;
const MAGIC_BYTES: usize = 4;
const SIZE_IN_FOUR_BYTES: u8 = 1;
const STARTS_A_LONG_STORED_DEFLATE_BLOCK: [u8; 5] = [0, 0, 0x40, 0xff, 0xbf];

fn padding(records: usize) -> Vec<u8> {
    vec![0; records * PADDING_FOR_A_RECORD]
}

fn work_is_in_step_with_size(
    by: &dyn FormatModule,
    how: &str,
    archive_of: &dyn Fn(usize) -> Vec<u8>,
) {
    for records in [RECORDS, RECORDS * 4] {
        let archive = archive_of(records);
        let report = scanned_by(by, &archive, None);
        assert_eq!(report.verdict, Verdict::NotWhollyScanned, "{how}");
        let bytes = u64::try_from(archive.len()).unwrap();
        assert!(
            report.work_spent <= bytes * MOST_UNITS_FOR_A_BYTE,
            "{how}: {} units for {bytes} bytes",
            report.work_spent
        );
    }
}

fn eggs_blocks_up_to_one_end(method: u8, data: &[u8], behind: &[u8], records: usize) -> Vec<u8> {
    let block = |claims: usize| {
        let claiming = egg_archive::Block::packed_as(method, b"", vec![0; claims]);
        let mut header = claiming.declaring(u32::try_from(claims).unwrap()).header();
        header.extend_from_slice(data);
        header
    };
    let step = block(0).len();
    let mut archive = egg_archive::head();
    let ends_at = archive.len() + records * step + padding(records).len();
    for _ in 0..records {
        let claims = ends_at - archive.len() - (step - data.len());
        archive.extend_from_slice(&block(claims));
    }
    [archive, padding(records), behind.to_vec()].concat()
}

#[test]
fn an_eggs_blocks_that_overlap_are_gone_through_in_step_with_its_size() {
    for (method, data, how) in [
        (egg_archive::STORED, [].as_slice(), "stored"),
        (
            egg_archive::DEFLATE,
            &STARTS_A_LONG_STORED_DEFLATE_BLOCK,
            "deflated",
        ),
    ] {
        for behind in [b"no record".as_slice(), b""] {
            work_is_in_step_with_size(&EGG_ARCHIVES, how, &|records| {
                eggs_blocks_up_to_one_end(method, data, behind, records)
            });
        }
        work_is_in_step_with_size(&EGG_ARCHIVES, how, &|records| {
            let mut archive = eggs_blocks_up_to_one_end(method, data, b"", records);
            archive.truncate(archive.len() - PADDING_FOR_A_RECORD);
            archive
        });
    }
}

fn eggs_records_up_to_one_end(before: &[u8], field: &[u8], records: usize) -> Vec<u8> {
    let of_a_long_size = |claims: usize| {
        let size = u32::try_from(claims).unwrap().to_le_bytes();
        [before, &field[..MAGIC_BYTES], &[SIZE_IN_FOUR_BYTES], &size].concat()
    };
    let step = of_a_long_size(0).len();
    let overlapping = (0..records)
        .rev()
        .map(|behind| of_a_long_size(behind * step));
    [egg_archive::head(), overlapping.flatten().collect()].concat()
}

#[test]
fn an_eggs_fields_and_comments_that_overlap_are_gone_through_in_step_with_its_size() {
    let head = egg_archive::head();
    let start_of_a_head = &head[..head.len() - egg_archive::END_MARK.len()];
    let of_a_file = egg_archive::Entry::of("a", Vec::new()).header();
    let start_of_a_file = &of_a_file[..of_a_file.len() - egg_archive::END_MARK.len()];
    let dummy = egg_archive::dummy_record();
    let comment = egg_archive::comment(b"");
    for (before, field, how) in [
        (start_of_a_head, &dummy, "an archive's field"),
        (start_of_a_head, &comment, "an archive's comment"),
        (&head, &comment, "a comment among files"),
        (start_of_a_file, &dummy, "a file's field"),
        (start_of_a_file, &comment, "a file's comment"),
    ] {
        let work_for = |records| {
            let archive = eggs_records_up_to_one_end(before, field, records);
            scanned_by(&EGG_ARCHIVES, &archive, None).work_spent
        };
        let [some, four_times_as_many] = [RECORDS * 4, RECORDS * 16].map(work_for);
        assert!(
            four_times_as_many <= some * MOST_WORK_FOR_FOUR_TIMES_THE_SIZE,
            "{how}: {some} units, and {four_times_as_many} for four times the size"
        );
    }
}

#[test]
fn an_alzs_names_that_overlap_are_gone_through_in_step_with_its_size() {
    let long_name = "a".repeat(60_000);
    let work_for = |records: usize| {
        let more_than_is_left = vec![0; records * 1_000 + long_name.len() * 2];
        let header = alz_archive::Entry::stored(&long_name, &more_than_is_left).header();
        let start_of_a_header = &header[..header.len() - long_name.len()];
        let archive = [
            alz_archive::head(),
            start_of_a_header.repeat(records),
            vec![0; long_name.len()],
        ]
        .concat();
        scanned_by(&ALZ_ARCHIVES, &archive, None).work_spent
    };
    let [some, four_times_as_many] = [RECORDS * 4, RECORDS * 16].map(work_for);
    assert!(
        four_times_as_many <= some * MOST_WORK_FOR_FOUR_TIMES_THE_SIZE,
        "{some} units, and {four_times_as_many} for four times the size"
    );
}

#[test]
fn an_alzs_files_that_overlap_are_gone_through_in_step_with_its_size() {
    for (method, data) in [
        (alz_archive::STORED, [].as_slice()),
        (alz_archive::DEFLATE, &STARTS_A_LONG_STORED_DEFLATE_BLOCK),
        (alz_archive::BZIP2, b"DLZ\x01"),
    ] {
        work_is_in_step_with_size(&ALZ_ARCHIVES, &format!("method {method}"), &|records| {
            let claims = vec![0; padding(records).len() * 2];
            let listed = u64::try_from(claims.len()).unwrap();
            let header = alz_archive::Entry::packed_as("a", method, b"", claims)
                .declaring(listed)
                .header();
            let members = [header.as_slice(), data].concat().repeat(records);
            [alz_archive::head(), members, padding(records)].concat()
        });
    }
}
