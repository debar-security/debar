#![allow(clippy::arithmetic_side_effects, clippy::as_conversions)]

use std::io::Cursor;
use std::ops::Range;

use super::held_decoder_planes::held_plane;
use super::planes_of_built_jpegs::jpegs;
use super::random_jpegs::{Dice, mutate, of_any_shape};
use super::written_jpegs::{
    BASELINE_FRAME, END_OF_IMAGE, FrameEntry, PICTURE_INFORMATION, PROGRESSIVE_FRAME,
    QUANTISATION_TABLES, START_OF_IMAGE, START_OF_SCAN, frame_header, huffman_table, scan_header,
    segment,
};
use super::{
    BLOCKS_SCANNED_IN_THE_TIME_OF_EVERY_SYMBOL_OF_ONE, DecoderState, MarksCounted, ScansFollowed,
    follow_the_scans, largest_frame_declared,
};
use crate::{NoFingerprint, PictureFormat, PictureWork, picture_fingerprint};

const SIDE: usize = 256;
const BLOCKS: u64 = (SIDE as u64 / 8) * (SIDE as u64 / 8);
const SCANS_WITHOUT_DATA: u64 = 98;
const BYTES_WITHOUT_A_SYMBOL_LEFT: [u8; 4] = [0; 4];
const SYMBOLS_OF_A_BLOCK: u64 = 63;
const FIRST_PLACE_IN_A_SCAN_OF_ONE_COMPONENT: usize = 7;
const LONGEST_RUN_OF_ENDED_BANDS: u8 = 0xe0;
const SCANS_AFTER_ANOTHER: usize = 20;
const SIXTEEN_ZEROS: u8 = 0xf0;
const SIXTEEN_ZEROS_IN_A_BLOCK: u64 = 4;
const PLACES_OF_A_BLOCK: u64 = 63;
const PLACES_PAID_AS_A_SYMBOL: u64 = 4;
const PLACES_PAID_AS_ONE_BLOCK: u64 = 24;
const TIMES_THE_WORK_READ_SINGLY: u64 = 2;
const READERS_OF_A_PICTURE_DECODED_WHOLE: u64 = 2;

#[derive(Clone, Copy)]
enum QuantisationAfterTheFirstScan {
    Absent,
    Present,
}

#[derive(Clone, Copy)]
enum Scans {
    First,
    Refining,
}

fn scans_without_data(
    after_the_first_scan: QuantisationAfterTheFirstScan,
    scans: Scans,
) -> Vec<u8> {
    let mut quantisation = vec![0];
    quantisation.extend([1; 64]);
    let mut out = START_OF_IMAGE.to_vec();
    segment(&mut out, QUANTISATION_TABLES, &quantisation);
    let entry = FrameEntry {
        id: 1,
        sampling: (1, 1),
        quantisation_table: 0,
    };
    frame_header(&mut out, PROGRESSIVE_FRAME, (SIDE, SIDE), &[entry]);
    let mut counts = [0; 16];
    counts[0] = 1;
    huffman_table(&mut out, 0x00, counts, &[0]);
    huffman_table(&mut out, 0x10, counts, &[0x01]);
    huffman_table(&mut out, 0x11, counts, &[0x00]);
    scan_header(&mut out, &[(1, 0)], (0, 0), (0, 0));
    out.extend(std::iter::repeat_n(
        0,
        usize::try_from(BLOCKS / 8).unwrap_or(0),
    ));
    if matches!(after_the_first_scan, QuantisationAfterTheFirstScan::Present) {
        segment(&mut out, QUANTISATION_TABLES, &quantisation);
    }
    if matches!(scans, Scans::Refining) {
        scan_header(&mut out, &[(1, 0)], (1, 63), (0, 1));
        out.extend(BYTES_WITHOUT_A_SYMBOL_LEFT);
    }
    for _ in 0..SCANS_WITHOUT_DATA {
        match scans {
            Scans::First => scan_header(&mut out, &[(1, 0)], (1, 63), (0, 0)),
            Scans::Refining => scan_header(&mut out, &[(1, 1)], (1, 63), (1, 0)),
        }
        out.extend(BYTES_WITHOUT_A_SYMBOL_LEFT);
    }
    out.extend(END_OF_IMAGE);
    out
}

fn paid_for(
    object: &[u8],
    mut pay: impl FnMut(PictureWork) -> Result<(), ()>,
) -> Result<u64, NoFingerprint<()>> {
    picture_fingerprint(
        PictureFormat::Jpeg,
        Cursor::new(object),
        object.len() as u64,
        None,
        &mut pay,
    )
}

fn blocks_attempted(object: &[u8]) -> u64 {
    let mut in_all = 0;
    let _ = paid_for(object, |work| {
        in_all += work.blocks_scanned;
        Ok(())
    });
    in_all
}

fn blocks_paid(object: &[u8]) -> (u64, u64) {
    let (mut in_all, mut for_symbols) = (0, 0);
    let fingerprint = paid_for(object, |work| {
        in_all += work.blocks_scanned;
        let only_blocks = PictureWork {
            blocks_scanned: work.blocks_scanned,
            ..PictureWork::NONE
        };
        if work == only_blocks {
            for_symbols += work.blocks_scanned;
        }
        Ok(())
    });
    assert!(fingerprint.is_ok(), "{fingerprint:?}");
    (in_all, for_symbols)
}

fn assert_refusing_midway_stops(object: &[u8], refused_past: u64) {
    let (mut in_all, mut refusals) = (0, 0);
    let fingerprint = paid_for(object, |work| {
        assert_eq!(refusals, 0, "asked again after a refusal");
        in_all += work.blocks_scanned;
        if in_all > refused_past {
            refusals += 1;
            return Err(());
        }
        Ok(())
    });
    assert_eq!(fingerprint, Err(NoFingerprint::Unpaid(())));
}

fn paid_for_symbols_read_singly(symbols: u64) -> u64 {
    TIMES_THE_WORK_READ_SINGLY * PLACES_PAID_AS_A_SYMBOL * symbols / PLACES_PAID_AS_ONE_BLOCK
}

#[test]
fn progressive_scans_without_data_are_paid_for_by_the_symbols_they_are_read_as() {
    let object = scans_without_data(QuantisationAfterTheFirstScan::Absent, Scans::First);
    let least = paid_for_symbols_read_singly(SCANS_WITHOUT_DATA * BLOCKS * SYMBOLS_OF_A_BLOCK);
    let (in_all, for_symbols) = blocks_paid(&object);
    assert!(for_symbols >= least, "{for_symbols} of {least}");
    assert_refusing_midway_stops(&object, in_all / 2);
}

#[test]
fn progressive_scans_without_data_read_by_the_held_decoder_are_paid_for_by_both_readings() {
    let object = scans_without_data(QuantisationAfterTheFirstScan::Present, Scans::First);
    let symbols = SCANS_WITHOUT_DATA * BLOCKS * SYMBOLS_OF_A_BLOCK;
    let least = READERS_OF_A_PICTURE_DECODED_WHOLE * paid_for_symbols_read_singly(symbols);
    let (in_all, for_symbols) = blocks_paid(&object);
    assert!(for_symbols >= least, "{for_symbols} of {least}");
    assert_refusing_midway_stops(&object, in_all / 2);
}

#[test]
fn refining_scans_without_data_are_paid_for_by_the_places_they_walk() {
    let object = scans_without_data(QuantisationAfterTheFirstScan::Absent, Scans::Refining);
    let of_a_block = TIMES_THE_WORK_READ_SINGLY * (PLACES_OF_A_BLOCK + PLACES_PAID_AS_A_SYMBOL);
    let least = SCANS_WITHOUT_DATA * BLOCKS * of_a_block / PLACES_PAID_AS_ONE_BLOCK;
    let (_, for_symbols) = blocks_paid(&object);
    assert!(for_symbols >= least, "{for_symbols} of {least}");
}

#[test]
fn an_ordinary_picture_is_paid_for_by_its_blocks_and_scans() {
    let baseline = jpegs::colour(256, 256, (2, 2));
    let progressive = baseline.clone().progressive(0);
    for (name, picture, most_in_ten) in [
        ("baseline", baseline.clone(), 2),
        ("baseline restarting", baseline.restarting_every(16), 2),
        ("progressive", progressive.clone(), 6),
        (
            "progressive restarting",
            progressive.clone().restarting_every(16),
            6,
        ),
    ] {
        let (in_all, for_symbols) = blocks_paid(&picture.encoded());
        assert!(
            for_symbols * 10 <= in_all * most_in_ten,
            "{name}: {for_symbols} of {in_all}"
        );
    }
}

fn left_to_the_held_decoder(progressive: &[u8]) -> Vec<u8> {
    let mut quantisation = Vec::new();
    segment(
        &mut quantisation,
        QUANTISATION_TABLES,
        &[[0].as_slice(), &[1; 64]].concat(),
    );
    let (before, after) = progressive.split_at(scans_of(progressive).get(1).copied().unwrap_or(0));
    [before, &quantisation, after].concat()
}

fn scans_of(object: &[u8]) -> Vec<usize> {
    object
        .windows(2)
        .enumerate()
        .filter(|(_, pair)| *pair == [0xff, START_OF_SCAN])
        .map(|(at, _)| at)
        .collect()
}

#[test]
fn an_ordinary_progressive_picture_read_by_the_held_decoder_is_paid_for_twice_over() {
    let by_rows = jpegs::colour(256, 256, (2, 2)).progressive(0).encoded();
    let (by_rows, held) = (
        blocks_paid(&by_rows).0,
        blocks_paid(&left_to_the_held_decoder(&by_rows)).0,
    );
    let twice = READERS_OF_A_PICTURE_DECODED_WHOLE * by_rows;
    assert!(held * 10 >= twice * 9, "{held} for {twice}");
    assert!(held * 10 <= twice * 11, "{held} for {twice}");
}

#[test]
fn a_picture_whose_scan_fails_is_neither_decoded_nor_paid_for_past_it() {
    let picture = left_to_the_held_decoder(&jpegs::grey(256, 256).progressive(0).encoded());
    let scans = scans_of(&picture);
    let (whole, _) = blocks_paid(&picture);
    for (position, scan) in scans.iter().enumerate().skip(1) {
        let mut failing = picture.clone();
        if let Some(first_place) = failing.get_mut(scan + FIRST_PLACE_IN_A_SCAN_OF_ONE_COMPONENT) {
            *first_place = 0;
        }
        let ends_there = scans.get(position + 1).copied().unwrap_or(failing.len());
        let cut = [failing.get(..ends_there).unwrap_or_default(), &END_OF_IMAGE].concat();
        let free = |_: PictureWork| Ok(());
        assert_eq!(paid_for(&failing, free), paid_for(&cut, free), "{position}");
        assert!(blocks_attempted(&failing) <= whole, "{position}");
    }
}

#[test]
fn a_baseline_scan_without_data_is_paid_for_by_the_symbols_it_is_read_as() {
    let mut out = START_OF_IMAGE.to_vec();
    segment(
        &mut out,
        QUANTISATION_TABLES,
        &[[0].as_slice(), &[1; 64]].concat(),
    );
    let entry = FrameEntry {
        id: 1,
        sampling: (1, 1),
        quantisation_table: 0,
    };
    frame_header(&mut out, BASELINE_FRAME, (SIDE, SIDE), &[entry]);
    let mut counts = [0; 16];
    counts[0] = 1;
    huffman_table(&mut out, 0x00, counts, &[0]);
    huffman_table(&mut out, 0x10, counts, &[0x01]);
    scan_header(&mut out, &[(1, 0)], (0, 63), (0, 0));
    out.extend(BYTES_WITHOUT_A_SYMBOL_LEFT);
    out.extend(END_OF_IMAGE);
    let least = paid_for_symbols_read_singly(BLOCKS * SYMBOLS_OF_A_BLOCK);
    let (_, for_symbols) = blocks_paid(&out);
    assert!(for_symbols >= least, "{for_symbols} of {least}");
}

#[test]
fn a_progressive_frame_in_a_tiff_is_paid_for_as_if_every_symbol_were_made_up() {
    let progressive = scans_without_data(QuantisationAfterTheFirstScan::Absent, Scans::First);
    let sequential = jpegs::frame_marked(&progressive, BASELINE_FRAME);
    let blocks_of = |object: &[u8]| {
        largest_frame_declared(object, &MarksCounted::of(object), u32::MAX)
            .map_or(0, |bound| bound.blocks_scanned)
    };
    let made_up = SCANS_WITHOUT_DATA * BLOCKS * BLOCKS_SCANNED_IN_THE_TIME_OF_EVERY_SYMBOL_OF_ONE;
    assert!(blocks_of(&progressive) >= blocks_of(&sequential) + made_up);
}

fn refining_scans_skipping_zeros(scans: u64) -> Vec<u8> {
    let quantisation = [[0].as_slice(), &[1; 64]].concat();
    let mut out = START_OF_IMAGE.to_vec();
    segment(&mut out, QUANTISATION_TABLES, &quantisation);
    let entry = FrameEntry {
        id: 1,
        sampling: (1, 1),
        quantisation_table: 0,
    };
    frame_header(&mut out, PROGRESSIVE_FRAME, (SIDE, SIDE), &[entry]);
    let mut counts = [0; 16];
    counts[0] = 1;
    huffman_table(&mut out, 0x00, counts, &[0]);
    huffman_table(&mut out, 0x10, counts, &[SIXTEEN_ZEROS]);
    let zeros = |bits: u64| vec![0; usize::try_from(bits / 8).unwrap_or(0)];
    scan_header(&mut out, &[(1, 0)], (0, 0), (0, 0));
    out.extend(zeros(BLOCKS));
    for _ in 0..scans {
        scan_header(&mut out, &[(1, 0)], (1, 63), (1, 0));
        out.extend(zeros(BLOCKS * SIXTEEN_ZEROS_IN_A_BLOCK));
    }
    out.extend(END_OF_IMAGE);
    out
}

#[test]
fn every_symbol_and_every_place_a_refining_scan_walks_is_paid_for_at_each_reading() {
    const SCANS: u64 = 20;
    let by_rows = refining_scans_skipping_zeros(SCANS);
    let of_a_block = PLACES_OF_A_BLOCK + SIXTEEN_ZEROS_IN_A_BLOCK * PLACES_PAID_AS_A_SYMBOL;
    let least = SCANS * BLOCKS * of_a_block / PLACES_PAID_AS_ONE_BLOCK;
    for (name, object, readers) in [
        ("by rows", by_rows.clone(), 1),
        (
            "whole",
            left_to_the_held_decoder(&by_rows),
            READERS_OF_A_PICTURE_DECODED_WHOLE,
        ),
    ] {
        let (_, for_symbols) = blocks_paid(&object);
        assert!(
            for_symbols >= readers * least,
            "{name}: {for_symbols} of {least}"
        );
    }
}

#[derive(Clone, Copy)]
struct ScanWithoutData {
    component: u8,
    table: u8,
}

fn progressive_colour_picture_of(scans: &[ScanWithoutData], marks: &[u8]) -> Vec<u8> {
    let mut out = START_OF_IMAGE.to_vec();
    out.extend(marks);
    segment(
        &mut out,
        QUANTISATION_TABLES,
        &[[0].as_slice(), &[1; 64]].concat(),
    );
    let entries = [(1, (2, 2)), (2, (2, 1)), (3, (2, 1))].map(|(id, sampling)| FrameEntry {
        id,
        sampling,
        quantisation_table: 0,
    });
    frame_header(&mut out, PROGRESSIVE_FRAME, (SIDE, SIDE), &entries);
    let mut counts = [0; 16];
    counts[0] = 1;
    huffman_table(&mut out, 0x10, counts, &[0x01]);
    huffman_table(&mut out, 0x11, counts, &[LONGEST_RUN_OF_ENDED_BANDS]);
    if marks.is_empty() {
        huffman_table(&mut out, 0x00, counts, &[0]);
    }
    scan_header(&mut out, &[(1, 0), (2, 0), (3, 0)], (0, 0), (0, 0));
    out.extend(BYTES_WITHOUT_A_SYMBOL_LEFT);
    for scan in scans {
        scan_header(&mut out, &[(scan.component, scan.table)], (1, 63), (0, 0));
        out.extend(BYTES_WITHOUT_A_SYMBOL_LEFT);
    }
    out.extend(END_OF_IMAGE);
    out
}

const LUMA_WITHOUT_DATA: [ScanWithoutData; SCANS_AFTER_ANOTHER] = [ScanWithoutData {
    component: 1,
    table: 0,
}; SCANS_AFTER_ANOTHER];

#[test]
fn scans_after_a_run_of_ended_bands_past_the_blocks_of_a_component_are_paid_for() {
    let the_run = ScanWithoutData {
        component: 2,
        table: 1,
    };
    let scans = [[the_run].as_slice(), &LUMA_WITHOUT_DATA].concat();
    let (_, for_symbols) = blocks_paid(&progressive_colour_picture_of(&scans, &[]));
    let symbols = SCANS_AFTER_ANOTHER as u64 * BLOCKS * SYMBOLS_OF_A_BLOCK;
    let least = READERS_OF_A_PICTURE_DECODED_WHOLE * paid_for_symbols_read_singly(symbols);
    assert!(for_symbols >= least, "{for_symbols} of {least}");
}

#[test]
fn a_picture_whose_tables_the_whole_decoder_fills_in_is_paid_for_as_if_every_symbol_were_made_up() {
    let mut motion_jpeg = Vec::new();
    segment(
        &mut motion_jpeg,
        PICTURE_INFORMATION,
        &[b"AVI1".as_slice(), &[0; 10]].concat(),
    );
    let picture = progressive_colour_picture_of(&LUMA_WITHOUT_DATA, &motion_jpeg);
    let least =
        SCANS_AFTER_ANOTHER as u64 * BLOCKS * BLOCKS_SCANNED_IN_THE_TIME_OF_EVERY_SYMBOL_OF_ONE;
    let (_, for_symbols) = blocks_paid(&picture);
    assert!(for_symbols >= least, "{for_symbols} of {least}");
}

fn rows_followed(object: &[u8]) -> Option<u64> {
    let (state, entropy_start) = DecoderState::through_the_first_scan_header(object).ok()?;
    let mut rows = 0;
    let followed = follow_the_scans(state, object, entropy_start, |_places| {
        rows += 1;
        Ok::<(), ()>(())
    });
    matches!(followed, Ok(ScansFollowed::AllThatAreDecoded)).then_some(rows)
}

fn coded_bytes_of_the_scan(object: &[u8], scan: usize) -> Range<usize> {
    let length = object.get(scan + 3).copied().map_or(0, usize::from);
    let coded = (scan + 2 + length).min(object.len());
    let rest = object.get(coded..).unwrap_or_default();
    let bytes = rest
        .windows(2)
        .position(|pair| matches!(pair, [0xff, 0x01..=0xcf | 0xd8..=0xfe]))
        .unwrap_or(rest.len());
    coded..coded + bytes
}

#[test]
fn every_scan_that_changes_what_the_held_decoder_gives_is_followed() {
    const SEEDS: u64 = 4_000;
    let mut scans_compared = 0_u32;
    for seed in 0..SEEDS {
        let mut picture = left_to_the_held_decoder(&of_any_shape(seed));
        if seed % 2 == 0 {
            mutate(&mut Dice::seeded(seed), &mut picture);
        }
        for scan in scans_of(&picture).into_iter().skip(1) {
            let before = [picture.get(..scan).unwrap_or_default(), &END_OF_IMAGE].concat();
            let (Some(rows), Some(rows_before)) = (rows_followed(&picture), rows_followed(&before))
            else {
                continue;
            };
            let mut of_other_values = picture.clone();
            let coded = coded_bytes_of_the_scan(&picture, scan);
            for byte in of_other_values.get_mut(coded).unwrap_or_default() {
                *byte = 0;
            }
            if held_plane(&picture) != held_plane(&of_other_values) {
                scans_compared += 1;
                assert!(rows > rows_before, "{seed}: {scan}");
            }
        }
    }
    println!("{scans_compared} scans compared");
    assert!(scans_compared >= 500, "{scans_compared}");
}
