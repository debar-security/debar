#![allow(clippy::arithmetic_side_effects, clippy::as_conversions)]

use std::io::Cursor;

use super::planes_of_built_jpegs::jpegs;
use super::written_jpegs::{
    BASELINE_FRAME, END_OF_IMAGE, FrameEntry, PROGRESSIVE_FRAME, QUANTISATION_TABLES,
    START_OF_IMAGE, START_OF_SCAN, frame_header, huffman_table, scan_header, segment,
};
use super::{
    BLOCKS_SCANNED_IN_THE_TIME_OF_EVERY_SYMBOL_OF_ONE, MarksCounted,
    PROGRESSIVE_BYTES_READ_IN_THE_TIME_OF_A_BLOCK, largest_frame_declared,
};
use crate::{NoFingerprint, PictureFormat, PictureWork, picture_fingerprint};

const SIDE: usize = 256;
const BLOCKS: u64 = (SIDE as u64 / 8) * (SIDE as u64 / 8);
const SCANS_WITHOUT_DATA: u64 = 98;
const BYTES_WITHOUT_A_SYMBOL_LEFT: [u8; 4] = [0; 4];
const SYMBOLS_OF_A_BLOCK: u64 = 63;
const FIRST_PLACE_IN_A_SCAN_OF_ONE_COMPONENT: usize = 7;
const PLACES_WALKED_PAID_AS_SYMBOLS: u64 = 16;
const SYMBOLS_PAID_AS_ONE_BLOCK: u64 = 3;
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

#[test]
fn progressive_scans_without_data_are_paid_for_by_the_symbols_they_are_read_as() {
    let object = scans_without_data(QuantisationAfterTheFirstScan::Absent, Scans::First);
    let least = SCANS_WITHOUT_DATA * BLOCKS * SYMBOLS_OF_A_BLOCK / SYMBOLS_PAID_AS_ONE_BLOCK;
    let (in_all, for_symbols) = blocks_paid(&object);
    assert!(for_symbols >= least, "{for_symbols} of {least}");
    assert_refusing_midway_stops(&object, in_all / 2);
}

#[test]
fn progressive_scans_without_data_read_by_the_held_decoder_are_paid_for_by_both_readings() {
    let object = scans_without_data(QuantisationAfterTheFirstScan::Present, Scans::First);
    let symbols = SCANS_WITHOUT_DATA * BLOCKS * SYMBOLS_OF_A_BLOCK;
    let least = READERS_OF_A_PICTURE_DECODED_WHOLE * symbols / SYMBOLS_PAID_AS_ONE_BLOCK;
    let (in_all, for_symbols) = blocks_paid(&object);
    assert!(for_symbols >= least, "{for_symbols} of {least}");
    assert_refusing_midway_stops(&object, in_all / 2);
}

#[test]
fn refining_scans_without_data_are_paid_for_by_the_places_they_walk() {
    let object = scans_without_data(QuantisationAfterTheFirstScan::Absent, Scans::Refining);
    let of_a_block = PLACES_WALKED_PAID_AS_SYMBOLS + 1;
    let least = SCANS_WITHOUT_DATA * BLOCKS * of_a_block / SYMBOLS_PAID_AS_ONE_BLOCK;
    let (_, for_symbols) = blocks_paid(&object);
    assert!(for_symbols >= least, "{for_symbols} of {least}");
}

#[test]
fn an_ordinary_picture_is_paid_for_by_its_blocks_and_scans() {
    let baseline = jpegs::colour(256, 256, (2, 2));
    let progressive = baseline.clone().progressive(0);
    for (name, picture) in [
        ("baseline", baseline.clone()),
        ("baseline restarting", baseline.restarting_every(16)),
        ("progressive", progressive.clone()),
        (
            "progressive restarting",
            progressive.clone().restarting_every(16),
        ),
    ] {
        let (in_all, for_symbols) = blocks_paid(&picture.encoded());
        assert!(
            for_symbols * 5 <= in_all,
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
fn from_a_scan_that_cannot_be_followed_on_every_symbol_is_paid_for_as_made_up() {
    let picture = left_to_the_held_decoder(&jpegs::grey(256, 256).progressive(0).encoded());
    let scans = scans_of(&picture);
    let (followed, _) = blocks_paid(&picture);
    let made_up_scan = BLOCKS * BLOCKS_SCANNED_IN_THE_TIME_OF_EVERY_SYMBOL_OF_ONE;
    for (position, scan) in scans.iter().enumerate().skip(1) {
        let mut picture = picture.clone();
        if let Some(first_place) = picture.get_mut(scan + FIRST_PLACE_IN_A_SCAN_OF_ONE_COMPONENT) {
            *first_place = 0;
        }
        let in_all = blocks_attempted(&picture);
        let not_followed = u64::try_from(scans.len() - position).unwrap_or(0);
        assert!(
            in_all >= followed + not_followed * made_up_scan,
            "{position}: {in_all}"
        );
        assert!(
            in_all <= followed + (not_followed + 1) * made_up_scan * 3 / 2,
            "{position}: {in_all}"
        );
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
    let least = BLOCKS * SYMBOLS_OF_A_BLOCK / SYMBOLS_PAID_AS_ONE_BLOCK;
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

#[test]
fn the_coded_bytes_of_a_progressive_picture_are_paid_for_by_each_reading() {
    const LONGER_BY: usize = 90_000;
    let by_rows = jpegs::grey(256, 256).progressive(0).encoded();
    let held = left_to_the_held_decoder(&by_rows);
    let paid_for_longer = |object: &[u8]| {
        let longer = [object, &vec![0; LONGER_BY]].concat();
        blocks_paid(&longer).0 - blocks_paid(object).0
    };
    let of_one_reading = LONGER_BY as u64 / PROGRESSIVE_BYTES_READ_IN_THE_TIME_OF_A_BLOCK;
    assert!(paid_for_longer(&by_rows) >= of_one_reading);
    assert!(paid_for_longer(&held) >= READERS_OF_A_PICTURE_DECODED_WHOLE * of_one_reading);
}
